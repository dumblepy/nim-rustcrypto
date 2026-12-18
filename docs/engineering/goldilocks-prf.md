# Goldilocks field-native keyed-sponge PRF

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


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
public surface with no shim, fallback or automatic conversion. Revision 3 is a
separate multi-context profile (four absorbed context elements, domain `PRF3`)
and does not reinterpret revision 2.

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

## Multi-context profile revision 3

`PRF_MULTI_REVISION = 3` is a separate profile for callers whose natural context
is a four-element digest (for example a Merkle leaf). It removes the previous
example-level 4-to-1 linear compression; **all four limbs are absorbed in
canonical order**. Revision 2 remains available for single-field contexts and is
not reinterpreted, truncated or converted into revision 3.

| Item | Value |
|---|---|
| Field / permutation | same Goldilocks / `Poseidon2Goldilocks<12>` (`p3-goldilocks 0.8.0`) |
| State / rate / capacity | 12 / 8 / 4 (unchanged) |
| Key | `PrfKey`, 3 canonical Goldilocks elements (24 bytes) |
| Public multi-context domain | `PRF_MULTI_DOMAIN = 0x5052_4633` (`"PRF3"`) |
| Profile tag | `PRF_MULTI_PROFILE = "RCC-P1/Goldilocks/Poseidon2-keyed-sponge/multi4/v3"` |
| Context | `PRF_CONTEXT_ELEMS = 4` canonical field elements |
| Message length | `PRF_MULTI_MESSAGE_LEN = 5`: `[domain, context[0..4]]` |
| Pad10 sentinel | rate lane 5 (`PRF_MULTI_DOMAIN + 1`) |
| Blocks | 1 |
| Digest | 4 Goldilocks elements = 32 bytes |

```text
prf_multi(key: PrfKey, domain, context[0..4]):
  state[0..12] = 0
  state[8]  = key[0] + PRF_CAPACITY_TAGS[0]
  state[9]  = key[1] + PRF_CAPACITY_TAGS[1]
  state[10] = key[2] + PRF_CAPACITY_TAGS[2]
  state[11] = 0
  // Pad10 absorption of one block, total_message_len = 5:
  state[0] = domain
  state[1..5] = context[0..4]        // canonical order, no compression
  state[5] = PRF_MULTI_DOMAIN + 1    // sentinel
  state[6..8] = 0
  state = Poseidon2<12>(state)
  return state[0..4]
```

APIs: `prf_native_multi`, `prf_bytes_multi`, `write_prf_row_multi` and
`eval_prf_multi`, re-exported from `plonky3::mod`. The row/AIR path calls
`SpongeBlock::write_block(..., 0, 5, PRF_MULTI_DOMAIN, &prf_initial_state(key),
&message)` and `SpongeBlock::eval_block` with the same framing, so the upstream
Pad10 rule and permutation are shared with revision 2 and the application hash.

The query/instantiation bound is unchanged: a single permutation, one absorbed
block, four-lane capacity, digest `state[0..4]`. The AIR cost is identical to
revision 2: **372** core constraints (30 × 12 round equalities + 8 rate + 4
capacity) and **376** with four public digest bindings, measured with
`p3_air::get_symbolic_constraints`.

The removed `examples/plonky3-external-air` AIR `7 / 1` used
`leaf[0] + B*leaf[1] + B^2*leaf[2] + B^3*leaf[3]`, `B = 2^32`, which maps two
different canonical digests to one field element. The new consumer AIR is
`8 / 1`; `7 / 1` is not registered and is rejected. See
[ADR-0124](../adr/ADR-0124-goldilocks-full-digest-prf-context.md).

### Multi-context regression vectors

Self-generated from the pinned upstream permutation plus the framing above (not
third-party KATs). Key bytes are three canonical LE `u64`; context bytes are
four canonical LE `u64`; digest hex is four LE `u64`.

| # | key (3 x u64) | key bytes (24 B LE) | domain | context (4 x u64) | digest (4 x u64) | digest hex (32 B) |
|---|---|---|---|---|---|---|
| 0 | `[0, 0, 0]` | `000000000000000000000000000000000000000000000000` | `0x1` | `[1, 2, 3, 4]` | `[3305044320301923053, 11962005873414499407, 2676026269810567557, 9157442643593953552]` | `edba84664ce0dd2d4fec01e6f69401a68529acd5b627232510816eee90c5157f` |
| 1 | `[1, 0, 0]` | `010000000000000000000000000000000000000000000000` | `0x1` | `[1, 2, 3, 4]` | `[8587048397079966058, 8394656717087163681, 10767409968793475336, 8556837648806906783]` | `6af1096105532b7721c553b1cecf7f740859ef8451866d959f0bd36981febf76` |
| 2 | `[p-1, 0, 0]` | `00000000ffffffff00000000000000000000000000000000` | `0x1` | `[1, 2, 3, 4]` | `[4614418005523790891, 11107465275196061309, 11666584350377016465, 15735588700267077636]` | `2b7c6950bab409407d360c63d1a4259a917c5a8aa708e8a104e0115b8d0a60da` |
| 3 | `[0x0123456789abcdef, 0xfedcba9876543210, 0x0f1e2d3c4b5a6978]` | `efcdab89674523011032547698badcfe78695a4b3c2d1e0f` | `0x0fedcba987654321` | `[1, 2, 3, 4]` | `[13480527613606136895, 15939670419587160323, 13058639013799779497, 8636267203482101652]` | `3f8cd611717414bb03594b6ccb1535dda9dc97d3fe9a39b59427e8c0432fda77` |
| 4 | same as 3 | same as 3 | `0x0fedcba987654321` | `[2, 2, 3, 4]` | `[11156470766640663994, 15422038763509470440, 9715857288981290164, 7803926760356761352]` | `ba8da5800dbfd39ae85449c38b1606d6b49c1e3ebaa8d58608cf3aa40a1e4d6c` |
| 5 | same as 3 | same as 3 | `0x0fedcba987654321` | `[1, 3, 3, 4]` | `[11869387730567047507, 13439492078680270284, 8886321028094638014, 8263525671129868939]` | `5329d4154189b8a4cce5690fd7aa82babe37aaafe48d527b8b6a04dcd0f0ad72` |
| 6 | same as 3 | same as 3 | `0x0fedcba987654321` | `[1, 2, 4, 4]` | `[7955058336703133594, 1028192830253968798, 3665467482409735197, 2176301410622837514]` | `9a37b3d6680b666e9e2de477eedf440e1d14c738415bde320a135b389ac6331e` |
| 7 | same as 3 | same as 3 | `0x0fedcba987654321` | `[1, 2, 3, 5]` | `[7269509903283474767, 6770785730177251674, 14915969266641512384, 16366401447531551487]` | `4f5165d4bd7ce2645ab97f99bfa9f65dc0a7cf12052b00cfff9a8e53672321e3` |
| 8 | same as 3 | same as 3 | `0x1` | `[0, 1, 0, 0]` | `[11057925344027469273, 9534876053143419372, 15856672599500284685, 7414164855224231675]` | `d9e58b5383a47599ecf9fd9c40af52840d63e28cb7370edcfb66d365a767e466` |
| 9 | same as 3 | same as 3 | `0x1` | `[4294967296, 0, 0, 0]` | `[17586393063674748578, 835570365174814105, 8823852342730615136, 125854589186880692]` | `a21eba90506b0ff4999516f1d18a980b60e9f476f49e747ab434d6011520bf01` |

Cases 4–7 change exactly one context limb relative to case 3. Cases 8 and 9 are
the removed linear-map collision pair: the old map gives the same context
(`2^32`) for both, while the revision 3 digests differ. Both contexts are
canonical (`2^32 < p`).

`tests/plonky3_prf.rs` and `tests/plonky3_prf_independent_kat.rs` pin these
vectors and compare `prf_native_multi` against a reference that calls only
`p3_goldilocks::default_goldilocks_poseidon2_12` and hand-writes the Pad10
framing (no `SpongeBlock`, no `prf_native_multi` for expected values).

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
- `generate_with` retries out-of-range samples, returns `PrfKeyError::EntropyFailure`
  when `fill` fails, `PrfKeyError::RejectionExhausted` after the 1024-attempt
  per-limb cap, and resamples the whole key (up to 1024 attempts) until the key
  policy accepts.
- `PrfKey` is not `Copy`; `Clone` is explicit, `Debug` prints
  `PrfKey(<redacted>)`, and `Drop` / `Zeroize` perform best-effort volatile
  zeroization of the owned limbs.
- The high-level key policy rejects the all-zero key and each
  `key[i] == -PRF_CAPACITY_TAGS[i]` collision.
- `PRF_REVISION == 2`, the revision 1 domain `0x5052_4631` is not used, and the
  three tags are pairwise distinct.
- The multi-context profile rejects a non-canonical limb in any of the four
  context positions, key/domain/context mutations, and the removed linear-map
  collision pair (cases 8/9 above).

## Non-claims

- This is not an independent cryptographic audit or cryptanalysis.
- There are no third-party KATs; the KATs above are self-generated regression
  vectors from the pinned upstream permutation and documented framing.
- This is not production-approved, not a strict-128-bit claim, and not
  interchangeable with the BLS12-381 keyed-sponge profile or the unkeyed
  application hash.
- Only the Goldilocks/Plonky3 revision 2 (single context) and revision 3
  (multi-context) profiles above are covered. No cross-profile, cross-field, or
  third-party-vector claim is made.
- The circuit accepts any canonical key; rejecting zero/capacity-colliding keys
  is a high-level caller policy and must be enforced by applications.
- The 128-bit statement applies to the **key entropy**, not to a separate
  cryptanalytic claim about the keyed mode.

## Cross-runtime evidence（S09b 追補）

S09b は revision 3 multi-context profile を consumer runtime へ接続した
（[s09b-p1-p2-kat.md](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s09b-p1-p2-kat.md)）。本節は追補であり、上の profile /
KAT / 非主張を置き換えない。

- PRF 単体 AIR は `9 / 1`。public は `prf_digest` 4 limb（94 B envelope）、
  witness は 64 B、trace 128 × 380、symbolic constraints 376、descriptor
  digest `eccaad96dacb551919aec483b997db0bc632c2a779830ca0c726f77730ceee82`。
- `prf_multi_digest` diagnostic export の 9 vector（zero / one / p−1 / base /
  key-limb mutation / domain / context-limb mutation）を Node WASM と実
  Chromium Worker で比較し、Rust native の固定値と一致した。これは
  **direct native-helper KAT** であり、proof 検証ではない。
- expected public に束縛した real proof は Node / Worker で verify され、
  Worker proof を Node が、Node proof を別 Worker が cross-verify した。
  AIR 7 は `(7,1)/(7,2)` で拒否される。WASI と Nim prover は
  **NOT MEASURED**。
- 9 vector は self-generated regression vector であり、第三者 KAT ではない。
  第三者 KAT / 独立 cryptanalysis / 外部監査は **NOT FOUND / Gate D** の
  ままである。
