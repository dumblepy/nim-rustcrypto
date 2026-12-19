# Groth16 / BN254 verifier（0.4.0 で削除）

> **REMOVED in 0.4.0（breaking cutover, Branch 129 / #129）。** Groth16/BN254
> verifier（module `rustcrypto/algorithm/groth16`、marker `Groth16Bn254`）、
> `groth16` archive、C ABI `rustcrypto_groth16_bn254_*`、旧 fixture
> `tests/fixtures/groth16_bn254_v1.hex` は **完全削除** された。旧 feature
> `bn254-legacy`、Nim define `rustcryptoBn254Legacy`、旧 fetch task / asset も削除され、
> 動作する legacy shim・silent fallback は存在しない。

## 0.4.0 の挙動

- `import rustcrypto/algorithm/groth16` は removed 診断で compile に失敗する。
- 旧 define は warning + 明示 compile-time error、旧 C ABI root の link は失敗する。
- 退役 archive ID `groth16` は `archives.json` から削除され、標準 bundle・独立 BN254
  bundle のどちらにも proof verifier は含まれない。
- 旧 proof / VK / PK / public input / wire magic `RCG16V1` は受理されない。旧 ID/wire を
  別方式へ再割当しない。

## 移行先

旧 proof / VK / PK / SRS / params / public input を新方式へ cast・reduce・truncate・
再解釈・再帰ラップしてはならない。statement を再記述し、新しい circuit / setup / VK /
PK / proof / domain separation を独立に生成・pin する。

| 要件 | 移行先 | 制約 |
|---|---|---|
| 新規 statement の第一候補 | Goldilocks / Plonky3 Hiding FRI external AIR（`Plonky3Backend[P]`、HP-4） | statement / target / security / bounds を個別評価。FRI は自動的に PQ-safe ではない |
| Groth16 の pairing / R1CS が不可欠な場合 | `Groth16Bls12381` verifier / `Groth16Bls12381Prover` v2（`RCCIRB2` / `RCG16B2K` / `RCG16B2P` / `RCG16B2V`） | experimental / opt-in / 未監査。prepared key lifecycle と v2 profile を維持。BN254 からの暗黙移行なし |
| transparent / IPA が適合する場合 | Pasta / Zakura IPA（HP-3、`Zakura` `ApprovedCircuit` + pinned VK/params） | 古典的暗号仮定依存。BN254 proof との互換なし |

- 関連: [groth16-bls12381.md](groth16-bls12381.md) /
  [groth16-bls12381-prover.md](groth16-bls12381-prover.md)、
  [plonky3.md](plonky3.md)、[zakura.md](zakura.md)、
  [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)、
  [ADR-0114](adr/ADR-0114-migration-priority.md)。
- 移行例: `examples/plonky3-external-air`、`examples/zakura-external-circuit`、
  `examples/groth16-bls12381-ic-verifier`。
- 旧設計の記録は [ADR-0118](adr/ADR-0118-groth16-bls12381-v2-cutover.md) 等に historical として残るが、
  現行 API ではない。

## Security

- どの正規移行先も production 承認・独立監査済みではない。BLS12-381 hash gadget は
  experimental であり、pairing / DLP 依存で PQ-safe ではない。Goldilocks FRI も
  hash / Fiat-Shamir / parameter / 量子攻撃を個別評価する必要がある。
- 旧 BN254 proof の検証成功を新規発行・支出認可・note/root 生成の根拠にしない。
