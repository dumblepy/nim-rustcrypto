# Poseidon over BN254

> **DEPRECATED legacy hash — opt-in only since 0.4.0（field-only surface）。**
> Poseidon1/BN254 は field-only hash であり BN254 curve DLP には依存しないが、
> 0.4.0 Stage C で standard default bundle から `poseidon` / `bn254_field` archive を
> 除外した。標準 default `import rustcrypto` はこの module を公開しない。
> 0.4.0 以降は明示 opt-in が必要:
> Cargo `bn254-field-only` / `full,bn254-field-only`（または legacy 全体の
> `full,bn254-legacy` / `minimal,bn254-legacy`）、Nim
> `-d:rustcryptoBn254FieldOnly`（または `-d:rustcryptoBn254Legacy`）+
> `nimble fetchRustFfiBn254FieldOnly`（または `nimble fetchRustFfiBn254Legacy`）、
> または対応 opt-in asset `rustcrypto-ffi-bn254-field-only-v<version>-<target>.tar.gz`
> / `rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz`（各 `.sha256` 付き）。
> define なしの直接 import は compile-time fail closed、archive 欠落は link fail closed
> で silent fallback しない。legacy hash compatibility と wire/KAT の意味は opt-in 時に
> 維持する。新規ハッシュ/profile は **Goldilocks / Plonky3（HP-4）**、次に
> **Pasta / Zakura（HP-3）** を優先する。詳細は
> [v0.4.0 release notes](releases/v0.4.0.md)、
> [migration guide](migration-bn254-field-profiles.md)、
> [hash-profiles.md](hash-profiles.md)、
> [ADR-0114](adr/ADR-0114-migration-priority.md)。

Module: `rustcrypto/algorithm/poseidon` (marker type `PoseidonBn254`)

## Fixed parameter profile

- Field: BN254 scalar field `Fr`.
- Parameters: `light-poseidon` 0.4.1, **`bn254_x5`**.
  - S-box: `x^5`.
  - 8 full rounds, partial rounds per state width.
  - Constants compatible with Circom's `Poseidon` implementation for widths `2..=13`.
- The state width is inferred as `inputs.len + 1`, using `Poseidon::new_circom(inputs.len)`.
- Input count: `1..=12`.
- Domain tag: zero (the plain Circom `Poseidon` variant).

A Poseidon implementation with different round constants, S-box, width convention, or
domain tag is **not** interchangeable with this API, even if it is also called
"Poseidon/BN254".

## API

0.4.0 以降、直接 import には `-d:rustcryptoBn254FieldOnly`（または
`-d:rustcryptoBn254Legacy`）と対応 asset が必要である。

```nim
# 例: nim c -d:rustcryptoBn254FieldOnly ...
import rustcrypto/algorithm/bn254_field
import rustcrypto/algorithm/poseidon

let a = fromHexFr("01".repeat(32))  # 32 bytes of 0x01
let b = fromHexFr("02".repeat(32))  # 32 bytes of 0x02
let digest = PoseidonBn254.hash([a, b])
echo digest.frToHex
```

Inputs are canonical big-endian `Fr` values. Non-canonical values raise `ValueError`;
they are never reduced implicitly. Empty input arrays and more than 12 inputs raise
`ValueError`.

## Archive boundary (field-only, opt-in)

Poseidon1/BN254 is a field-only hash. The `poseidon` archive depends on `bn254_field`
and **does not link** the `bn254` curve archive (G1/G2), Groth16, Halo2, or any
prover/proof archive. Since 0.4.0 (Stage C), `bn254_field` / `poseidon` / `poseidon2`
are `optional: true` and **not part of the standard bundle**. The field-only surface is
selected explicitly without the curve:

```sh
cd rustcrypto-ffi
cargo build --locked --release --lib --no-default-features \
  --features bn254-field-only
# or full,bn254-field-only
```

Nim requires `-d:rustcryptoBn254FieldOnly` (or `-d:rustcryptoBn254Legacy` for the
legacy-inclusive surface) plus the matching opt-in asset via
`nimble fetchRustFfiBn254FieldOnly` / `nimble fetchRustFfiBn254Legacy`. A standard
bundle alone fails closed at link time; there is no silent fallback. The archive
`dependencies` / `linkOrder`, fresh-consumer final symbols, and BN254-free standard
bundle are checked by `ci/test_field_profiles.sh` and related gates. Legacy hash
compatibility is preserved when opted in; this does not make BN254 safe for new assets.

Profile identity:

- document HashProfile ID: **1** (see [hash-profiles.md](hash-profiles.md)); revision **1**.
- field profile ID: **1** (BN254 `Fr` legacy, 32B BE); codec version **1**.
- The hash profile ID is a registry identifier in the documentation. The current
  ABI exposes the field profile ID/codec version, not a hash profile ID.

Cross-profile rules:

- The output is not interchangeable with Poseidon2/BN254 (HP-2), Pasta
  `P128Pow5T3` (HP-3), or Poseidon2/Goldilocks (HP-4), even when the output is also
  32 bytes.
- Do not cast, truncate, or reduce a digest from another profile into BN254 `Fr`.
- Domain separation is the caller's responsibility. Different domains or arities
  produce different digests and are separate statements.

## Known vector (light-poseidon README)

Inputs (each 32 bytes of the repeated byte):

```text
[0x01 x 32, 0x02 x 32]
```

Output:

```text
0d54e1938f8a8c1c7deb5e0355f26319207b84fe9ca2ce1b26e735c829821990
```

This vector is asserted by both the Rust and Nim tests.

## C ABI

```c
int rustcrypto_poseidon_bn254_hash(
    const uint8_t *inputs, size_t inputs_len, size_t input_count,
    uint8_t *output, size_t output_len);
```

`inputs_len` must equal `input_count * 32`, `input_count` must be `1..=12`, and
`output_len` must be at least 32. The output is canonical big-endian `Fr`.

## Security notes

- Poseidon parameters are part of the compatibility contract. Do not use this output
  interchangeably with "Poseidon" implementations that use different parameters.
- Domain separation is the caller's responsibility. This module implements the plain
  hash; it does not add application-specific prefixes.
- The implementation is not audited and not production-approved. BN254 curve security
  warning does not by itself invalidate existing hash outputs, but BN254 field-only is
  still a legacy opt-in surface; field-only separation does not make BN254 safe for new
  assets or provide a 128-bit guarantee. No AI-proof / PQ-safe claim is made.
- Do not cast/reduce another profile's digest into BN254 `Fr`, or reuse BN254 digests as
  another profile's output. Legacy compatibility and migration are separate.
