# Groth16/BN254 prover（0.4.0 で削除）

> **REMOVED in 0.4.0（breaking cutover, Branch 129 / #129）。** Groth16/BN254
> prover（module `rustcrypto/algorithm/groth16_prover`、marker
> `Groth16Bn254Prover`、Rust `groth16_prover.rs` / `groth16_prover_ffi.rs`、
> `groth16_prover` archive、C ABI `rustcrypto_groth16_bn254_setup` / `_prove`、
> fixture generator）は **完全削除** された。旧 feature / define / fetch task / asset、
> 旧 circuit builder / PRF / Merkle / Poseidon gadget も削除され、legacy shim・
> silent fallback は存在しない。

## 0.4.0 の挙動

- 旧 module の import は removed 診断で compile に失敗する。旧 C ABI root の link は
  失敗する。退役 archive ID `groth16_prover` は manifest / 配布物から削除された。
- 旧 circuit bytes、proving key、verifying key、proof は現行 API で受理されない。
- 独立 BN254 bundle には prover / circuit API は含まれない ([bn254.md](bn254.md))。
- 旧 Browser / Node / WASI / PocketIC の実行手順・`ci/test_groth16_web.sh` は
  historical であり現行テスト経路ではない（[ADR-0126](adr/ADR-0126-nim-centered-test-platform.md)）。

## 移行先

旧 PK / VK / proof / circuit の再利用・変換・cast・再解釈は禁止する。新しい回路・
setup・鍵・proof を独立に生成する。

- **第一候補:** Goldilocks / Plonky3 external AIR（`Plonky3Backend[P]`）。移行例は
  `examples/plonky3-external-air`（Plonkish から再記述する場合は
  `examples/plonk-bn254-migration` の AIR）。
- **pairing/R1CS が不可欠な場合:** `Groth16Bls12381Prover` v2
  （`groth16-bls12381-prover` feature、`RCCIRB2` / `RCG16B2K` / `RCG16B2P` /
  `RCG16B2V`、prepared key lifecycle、開発用 single-party setup、experimental / opt-in）。
  [groth16-bls12381-prover.md](groth16-bls12381-prover.md)。
- **transparent IPA:** `Zakura` の `ApprovedCircuit` + pinned VK/params。
- 旧 `poseidon` / `select` / `enforceRange` / `boundedSum` / `merkleRoot` / `prf`
  builder 相当は、移行先 AIR/circuit で制約・range・domain separation を明示して再記述
  する。成立しない capability は明示非対応とし、BN254 へ fallback しない。

## 安全性・移行資料

- 独立監査なし・production 未承認。BLS12-381 prover も experimental であり、
  hash gadget の残検証・監査 gate がある。いずれも PQ-safe / AI-proof ではない。
- [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)、
  [ADR-0114](adr/ADR-0114-migration-priority.md)、
  [ADR-0110](adr/ADR-0110-groth16-bls12381.md)。
- 旧設計の記録は [ADR-0070](adr/0070-groth16-prover.md) と
  [groth16-prover-validation.md](engineering/misc/groth16-prover-validation.md) に
  historical として残る。
