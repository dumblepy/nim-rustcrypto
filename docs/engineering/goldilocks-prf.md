# Goldilocks field-native keyed-sponge PRF

Status: **experimental**. Not independently audited, not a production approval,
and not a strict-128-bit claim. Gate D (external audit, independent
cryptanalysis, production/release approval) remains open.

This document records the exact construction implemented in
`rustcrypto-ffi/src/plonky3/application_prf.rs` for the P1 / Goldilocks
workstream. It instantiates the published **keyed sponge with a secret
capacity** (sponge-based PRF mode; keyed-sponge analyses include
Andreeva–Daemen–Mennink–Van Assche 2015 and Mennink 2018) with the pinned
upstream Poseidon2 permutation. It does not design a new permutation, change
round constants, or reduce rounds.

Profile revision 2 replaces the revision 1 single-element key. Revision 1 was
about 64 bits of key entropy and did not meet the documented `>= 128-bit`
requirement. Revision 2 uses a typed three-element key (about 192 bits), keeps
the four-lane capacity unchanged, and removes the one-element API from the
public surface with no shim, fallback or automatic conversion.

## Profile

| Item | Value |
|---|---|
| Field | Goldilocks, modulus `2^64 - 2^32 + 1` |
| Permutation | upstream `Poseidon2Goldilocks<12>` from `p3-goldilocks 0.8.0` (`default_goldilocks_poseidon2_12`) |
| State width | 12 |
| Rate | 8 |
| Capacity | 4 |
| Digest | 4 Goldilocks elements = 32 bytes |
| PRF revision | `PRF_REVISION = 2` |
| Key | `PrfKey`, exactly 3 Goldilocks elements = 24 bytes |
| Public PRF domain | `PRF_DOMAIN = 0x5052_4632` (`"PRF2"` big-endian, decimal 1,347,569,202) |
| Capacity tag ASCII | `RCG-GOLDILOCKS-PRF-CAP/v2` (25 bytes) |
| Capacity tags | `PRF_CAPACITY_TAGS[0..3]` from ASCII offsets 0, 8, 16 (LE `u64`) |
| Message length | 2 fields: `[domain, context]` |
| Blocks | 1 (Pad10 with `total_message_len = 2`) |

`PRF_DOMAIN` is a normal `u32` application padding domain and does not collide
with the revision 1 domain `0x5052_4631` (`"PRF1"`), the existing example
domains `42` and `0x1020`, or the ordered Merkle compressor, which uses the
derangement increment `p - 1`.

The three capacity tags are pairwise distinct and non-zero:

| lane | offset | ASCII chunk | LE `u64` |
|---|---|---|---|
| 8 | 0 | `RCG-GOLD` | `0x444c4f472d474352` |
| 9 | 8 | `ILOCKS-P` | `0x502d534b434f4c49` |
| 10 | 16 | `RF-CAP/v` | `0x762f5041432d4652` |

The trailing 25th byte (`2`) of the ASCII profile tag is not used by any chunk.

## Exact construction

```text
prf(key: PrfKey, domain, context):
  state = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]        // 12 Goldilocks lanes
  state[8]  = key[0] + PRF_CAPACITY_TAGS[0]            // lane RATE = 8
  state[9]  = key[1] + PRF_CAPACITY_TAGS[1]
  state[10] = key[2] + PRF_CAPACITY_TAGS[2]
  state[11] = 0
  // Pad10 absorption of one block, total_message_len = 2, domain = PRF_DOMAIN
  // rate lanes 0..8:
  state[0] = domain
  state[1] = context
  state[2] = PRF_DOMAIN + 1                            // sentinel
  state[3..8] = 0
  // capacity lanes 8..12 keep their initial values
  state = Poseidon2<12>(state)
  return state[0..4]
```

The implementation reuses exactly the upstream Pad10 rule and permutation
already used by the application sponge:

- `write_prf_row` calls `SpongeBlock::write_block(row, 0, 2, PRF_DOMAIN,
  &prf_initial_state(key), &[domain, context])`.
- `eval_prf` calls `SpongeBlock::eval_block` with initial-state expressions
  `[0, ..., 0, key[0] + tag[0], key[1] + tag[1], key[2] + tag[2], 0]` and
  message `[domain, context]`, then returns the digest columns of the same row.

The key occupies **three secret capacity lanes**. This is not the unkeyed
application hash and not a Merkle compression. The capacity size remains four
lanes, so the number of AIR constraints does not change.

## Key entropy and generation

Each limb is sampled uniformly from the canonical Goldilocks range
`0 <= x < p` with `p = 2^64 - 2^32 + 1`. Therefore
`log2(p) = 64 + log2(1 - 2^-32 + 2^-64) ~= 63.999999999664` bits per limb and
`3 * log2(p) ~= 191.999999998992` bits for the whole key. This is well above the
documented `>= 128-bit` requirement; the three-limb choice is the smallest
candidate that clears 128 bits without changing the four-lane capacity.

- `PrfKey::generate_with(fill)` performs rejection sampling: it fills 8 bytes,
  interprets them little-endian, accepts values below `p`, and resamples
  otherwise. Out-of-range draws occur with probability
  `(2^64 - p) / 2^64 ~= 2.3283064359965952e-10`, so the expected number of
  draws is about `1.0000000002328306` per limb. Each limb is capped at 1024
  attempts; a `fill` failure or an exceeded cap returns `None`. No partial key
  is returned.
- `PrfKey::generate()` uses the operating-system CSPRNG through `rand10`. It is
  compiled only on native targets (`feature = "rand10"`,
  `not(target_arch = "wasm32")`). On `wasm32`, callers must use
  `generate_with` with WebCrypto or `getrandom`.
- `PrfKey::from_canonical_bytes` decodes exactly 24 bytes as three little-endian
  canonical elements; a single non-canonical limb rejects the whole key.
- `PrfKey::to_canonical_bytes` emits the same 24-byte encoding.

Key material is a typed `PrfKey`; there is no `From<Val>`, no 8-byte key API and
no compatibility shim. The one-element `prf_native(Val, ...)`,
`prf_bytes([u8; 8], ...)`, `write_prf_row(..., Val, ...)` and
`eval_prf(..., AB::Expr, ...)` signatures no longer exist, so old callers fail
to compile rather than silently producing a weaker profile.

## Key and domain policy

- `prf_key_is_acceptable` / `validate_prf_key` reject:
  - an all-zero key (no secret entropy), and
  - any key with `key[i] + PRF_CAPACITY_TAGS[i] == 0` (that keyed capacity lane
    would be public, colliding with the zero tail of the unkeyed initial
    state).
- The circuit accepts any canonical key. Key policy is a caller/API policy, as
  in the BLS keyed-sponge profile.
- `domain` is a public fixed application constant/registered public value. Do
  not reuse one domain for multiple purposes or for revision 1.
- `context` is a caller-chosen field value and must be a constrained wire, not a
  host-only input.
- Outputs are four constrained digest columns. A caller must bind them to public
  values or feed them to another constrained gadget.

## Regression KATs

The vectors below are **self-generated regression vectors**, produced from the
pinned upstream permutation plus the keyed-sponge framing above. They are not
third-party known-answer tests and do not constitute independent validation.
Key bytes are the 24-byte canonical little-endian concatenation of the three
limbs. Each digest is shown as four canonical `u64` elements and as the
concatenation of their little-endian byte encodings.

| # | key (3 x u64) | key bytes (24 B LE) | domain | context | digest (4 x u64) | digest hex (32 B) |
|---|---|---|---|---|---|---|
| 0 | `[0, 0, 0]` | `000000000000000000000000000000000000000000000000` | `0x0000000000000001` | `0x0000000000000002` | `[9170056273853795096, 5866113785300664187, 6474147754439024447, 13436322583363621083]` | `18cb65959895427f7b3fde60689f68513f1fbbc614cbd859db90f26c336877ba` |
| 1 | `[1, 0, 0]` | `010000000000000000000000000000000000000000000000` | `0x0000000000000001` | `0x0000000000000002` | `[4112840107294083569, 9468894712922711837, 542381484155466052, 8515675694830181268]` | `f1493e6d49be13391d2755b39245688344f1d50f16ed860794dbc72cedc12d76` |
| 2 | `[p-1, 0, 0]` | `00000000ffffffff00000000000000000000000000000000` | `0x0000000000000001` | `0x0000000000000002` | `[1485894423262164754, 9455832132976049122, 525869820407885228, 16557517250113533029]` | `127746f81af59e14e2fbc2cd39dd3983acad82c3d0434c0765746ba7361ec8e5` |
| 3 | `[0x0123456789abcdef, 0xfedcba9876543210, 0x0f1e2d3c4b5a6978]` | `efcdab89674523011032547698badcfe78695a4b3c2d1e0f` | `0x0fedcba987654321` | `0x1111222233334444` | `[3831492418652283890, 2935656925330016582, 10683285679002195219, 12187343228269656913]` | `f2235ffd0d322c354609b6786b8cbd281395f1fab8a74294517bc644182422a9` |
| 4 | `[0x0123456789abcdef, 0xfedcba9876543211, 0x0f1e2d3c4b5a6978]` | `efcdab89674523011132547698badcfe78695a4b3c2d1e0f` | `0x0fedcba987654321` | `0x1111222233334444` | `[14068473665015519620, 15329113702843755756, 15243989964873897374, 14606555111615450030]` | `841930a742423dc3ec2c9313b2f3bbd49e95ed5f1b888dd3ae4b01347ce8b4ca` |
| 5 | `[0x0123456789abcdef, 0xfedcba9876543210, 0x0f1e2d3c4b5a6979]` | `efcdab89674523011032547698badcfe79695a4b3c2d1e0f` | `0x0fedcba987654321` | `0x1111222233334444` | `[11792166444493929919, 9429520186752293702, 13899655051805448247, 5175215939883164096]` | `bf7d5758e730a6a346dbbe6da662dc8237d85347a07ee5c0c0e1ac547a0fd247` |
| 6 | `[0x0123456789abcdef, 0xfedcba9876543210, 0x0f1e2d3c4b5a6978]` | `efcdab89674523011032547698badcfe78695a4b3c2d1e0f` | `0x0fedcba987654322` | `0x1111222233334444` | `[10179998512321259527, 13412805311959197070, 633542399045805734, 13662561906898977843]` | `07e8e904b69e468d8ee5ccfc5ddb23baa626468d74cbca0833447fbeaa2b9bbd` |
| 7 | `[0x0123456789abcdef, 0xfedcba9876543210, 0x0f1e2d3c4b5a6978]` | `efcdab89674523011032547698badcfe78695a4b3c2d1e0f` | `0x0fedcba987654321` | `0x1111222233334445` | `[3595488634510245266, 16387823473134534023, 7977506471679138744, 18049559431676451472]` | `92fdef05ddbde53187fdfd559f3e6de3b89bd08ddecbb56e905a6025acea7cfa` |

Case 0 uses `key = [0, 0, 0]` to exercise the native permutation boundary; the
high-level key policy rejects it for actual use. Cases 4 and 5 change only key
limb 1 and limb 2, cases 6 and 7 change only domain and context relative to
case 3, and all their digests differ from case 3.

### Independent reference used by the tests

`rustcrypto-ffi/tests/plonky3_prf.rs` contains a reference function that does
**not** call `SpongeBlock`. It calls the pinned
`p3_goldilocks::default_goldilocks_poseidon2_12()` permutation directly and
hand-writes the Pad10 framing (rate 8, message `[domain, context]`, sentinel
`PRF_DOMAIN + 1`, capacity lanes `key[i] + tag[i]`). Every KAT is required to
match both `prf_native` and this independent reference.

Reproduce with:

```sh
cd rustcrypto-ffi
cargo test --locked --no-default-features --features plonky3 --test plonky3_prf
cd ../examples/plonky3-external-air
cargo test --locked --test prf
```

## Constraints

The AIR core is one row containing the absorption and the full permutation.
Measured symbolic constraint counts in `plonky3_prf.rs`:

- absorption + permutation: **372** constraints
  (`30 rounds x 12 lanes = 360` round-state equalities + `8` rate-lane + `4`
  capacity-lane absorption equalities),
- with four public digest bindings: **376** constraints.

These are measured with `p3_air::get_symbolic_constraints`; no value is
estimated here. The three keyed lanes are expressions over witness columns but
the capacity is still four lanes, so the count is unchanged from revision 1.

## Negative cases covered

- Mutating key lane 0, 1 or 2, the domain column or the context column is
  rejected by the absorption constraints.
- Mutating a public digest limb is rejected by the public binding.
- Mutating the final permutation state is rejected by the round constraints.
- Non-canonical key limbs (value `>= p`) and non-canonical domain/context byte
  encodings are rejected by `prf_bytes`; the key length is fixed at 24 bytes by
  the type.
- `generate_with` retries out-of-range samples, returns `None` when `fill`
  fails, and returns `None` after the 1024-attempt per-limb cap.
- The high-level key policy rejects the all-zero key and each
  `key[i] == -PRF_CAPACITY_TAGS[i]` collision.
- `PRF_REVISION == 2`, the revision 1 domain `0x5052_4631` is not used, and the
  three tags are pairwise distinct.

## Non-claims

- This is not an independent cryptographic audit or cryptanalysis.
- There are no third-party KATs; the KATs above are self-generated regression
  vectors from the pinned upstream permutation and documented framing.
- This is not production-approved, not a strict-128-bit claim, and not
  interchangeable with the BLS12-381 keyed-sponge profile or the unkeyed
  application hash.
- Only the single Goldilocks/Plonky3 revision 2 profile above is covered. No
  cross-profile, cross-field, or third-party-vector claim is made.
- The circuit accepts any canonical key; rejecting zero/capacity-colliding keys
  is a high-level caller policy and must be enforced by applications.
- The 128-bit statement applies to the **key entropy**, not to a separate
  cryptanalytic claim about the keyed mode.
