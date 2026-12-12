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

## Profile

| Item | Value |
|---|---|
| Field | Goldilocks, modulus `2^64 - 2^32 + 1` |
| Permutation | upstream `Poseidon2Goldilocks<12>` from `p3-goldilocks 0.8.0` (`default_goldilocks_poseidon2_12`) |
| State width | 12 |
| Rate | 8 |
| Capacity | 4 |
| Digest | 4 Goldilocks elements = 32 bytes |
| Public PRF domain | `PRF_DOMAIN = 0x5052_4631` (`"PRF1"` big-endian, decimal 1,347,569,201) |
| Capacity tag | `PRF_CAPACITY_TAG = u64::from_le_bytes(*b"RCG-GOLD")` = `0x444c4f472d474352` (non-zero) |
| Message length | 2 fields: `[domain, context]` |
| Blocks | 1 (Pad10 with `total_message_len = 2`) |

`PRF_DOMAIN` is a normal `u32` application padding domain and does not collide
with the existing example domains `42` and `0x1020`. The ordered Merkle
compressor uses the derangement increment `p - 1`, which is disjoint from all
`u32` domains. The capacity tag is derived from the first eight bytes of
`RCG-GOLDILOCKS-PRF-CAP/v1` interpreted little-endian.

## Exact construction

```text
prf(key, domain, context):
  state = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]        // 12 Goldilocks lanes
  state[8] = key + PRF_CAPACITY_TAG                    // lane RATE = 8
  // Pad10 absorption of one block, total_message_len = 2, domain = PRF_DOMAIN
  // rate lanes 0..8:
  state[0] = domain
  state[1] = context
  state[2] = PRF_DOMAIN + 1                            // sentinel
  state[3..8] = 0
  // capacity lanes 8..12 keep their initial values (lane 8 = key + tag)
  state = Poseidon2<12>(state)
  return state[0..4]
```

The implementation reuses exactly the upstream Pad10 rule and permutation
already used by the application sponge:

- `write_prf_row` calls `SpongeBlock::write_block(row, 0, 2, PRF_DOMAIN,
  &initial_state, &[domain, context])`.
- `eval_prf` calls `SpongeBlock::eval_block` with initial-state expressions
  `[0, ..., 0, key + tag, 0, 0, 0]` and message `[domain, context]`, then returns
  the digest columns of the same row.

The key occupies a **secret capacity lane**; this is not the unkeyed
application hash and not a Merkle compression.

## Key and domain policy

- Keys are canonical Goldilocks field elements generated with a CSPRNG and at
  least 128 bits of entropy by high-level callers. `prf_bytes` rejects
  non-canonical 8-byte encodings rather than reducing them.
- `prf_key_is_acceptable` / `validate_prf_key` reject:
  - `key == 0` (no secret entropy), and
  - `key + PRF_CAPACITY_TAG == 0` (the keyed capacity would collide with the
    all-zero unkeyed initial state).
- The circuit accepts any canonical key. Key policy is a caller/API policy, as
  in the BLS keyed-sponge profile.
- `domain` is a public fixed application constant/registered public value. Do
  not reuse one domain for multiple purposes. `context` is a caller-chosen
  field value and must be a constrained wire, not a host-only input.
- Outputs are four constrained digest columns. A caller must bind them to public
  values or feed them to another constrained gadget.

## Regression KATs

The vectors below are **self-generated regression vectors**, produced from the
pinned upstream permutation plus the keyed-sponge framing above. They are not
third-party known-answer tests and do not constitute independent validation.
Each digest is shown as four canonical `u64` elements and as the concatenation
of their little-endian byte encodings.

| # | key | domain | context | digest (4 x u64) | digest hex (32 B) |
|---|---|---|---|---|---|
| 0 | `0x0000000000000000` | `0x0000000000000001` | `0x0000000000000002` | `[8357134084730328776, 14288034824862893521, 7646379158341751876, 12298551932373121679]` | `c816a90c2c81fa73d1055dd2f84b49c64414e90e55651d6a8f3acb6cd23badaa` |
| 1 | `0x0000000000000001` | `0x0000000000000001` | `0x0000000000000002` | `[10039373477632245954, 10106805396500087646, 3388097012999769986, 5590571992380717672]` | `c280bfadfc04538b5e8363c0f595428c82cf694c48f0042f68ba19619bb3954d` |
| 2 | `0xffffffff00000000` (`p - 1`) | `0x0000000000000001` | `0x0000000000000002` | `[12225773347432431875, 13606313627337758128, 997320985747608433, 2732935758158747015]` | `030126a615acaaa9b015069c2756d3bc7153870a2732d70d87d503a39756ed25` |
| 3 | `0x0123456789abcdef` | `0x0fedcba987654321` | `0x1111222233334444` | `[3249168590369625250, 11721879300169547663, 9265555574910196288, 16794847251498113229]` | `a294563c9e5d172d8f3f9c4a1e7baca2409a2951b4dd9580cd987da2974813e9` |
| 4 | `0xdeadbeefcafebabe` | `0x50524631` (`PRF_DOMAIN`) | `0x0000000000000000` | `[16278202798116888830, 1109843821160402003, 10496159255155345674, 9817388908655643098]` | `fee0860333cbe7e1538c6d3c13f5660f0a8976453bd9a991da89479a325f3e88` |
| 5 | `0x0123456789abcdef` | `0x0fedcba987654322` | `0x1111222233334444` | `[17249953075476008292, 15850858131234099754, 4770959350300548939, 16562338668499976066]` | `648de78fed2464ef2a1252297d8ff9db4b1f7e6040da3542823fa899443fd9e5` |
| 6 | `0x0123456789abcdef` | `0x0fedcba987654321` | `0x1111222233334445` | `[14394047996038612378, 9424104706636259264, 6169890945511791543, 5341729543585150188]` | `9a05ceb363eec1c7c01f24b54c25c982b71b211e20db9f55ec349adbb7a2214a` |

Case 0 uses `key = 0` to exercise the native permutation boundary; the
high-level key policy rejects it for actual use. Cases 5 and 6 change only the
domain and context respectively, and their digests differ from case 3.

Reproduce with:

```sh
cd rustcrypto-ffi
cargo test --locked --no-default-features --features plonky3 --test plonky3_prf
```

## Constraints

The AIR core is one row containing the absorption and the full permutation.
Measured symbolic constraint counts in `plonky3_prf.rs`:

- absorption + permutation: **372** constraints
  (`30 rounds x 12 lanes = 360` round-state equalities + `8` rate-lane + `4`
  capacity-lane absorption equalities),
- with four public digest bindings: **376** constraints.

These are measured with `p3_air::get_symbolic_constraints`; no value is
estimated here. The constraint count is independent of whether the key is
constant or witness because the capacity lane is key-dependent.

## Negative cases covered

- Mutating the key column, domain column or context column is rejected by the
  absorption constraints.
- Mutating a public digest limb is rejected by the public binding.
- Mutating the final permutation state is rejected by the round constraints.
- Non-canonical key/domain/context byte encodings are rejected by
  `prf_bytes`.
- The high-level key policy rejects `0` and `-PRF_CAPACITY_TAG`.

## Non-claims

- This is not an independent cryptographic audit or cryptanalysis.
- There are no third-party KATs; the KATs above are self-generated regression
  vectors from the pinned upstream permutation and documented framing.
- This is not production-approved, not a strict-128-bit claim, and not
  interchangeable with the BLS12-381 keyed-sponge profile or the unkeyed
  application hash.
- Only the single Goldilocks/Plonky3 profile above is covered. No cross-profile,
  cross-field, or third-party-vector claim is made.
- The circuit accepts any canonical key; rejecting zero/capacity-colliding keys
  is a high-level caller policy and must be enforced by applications.
