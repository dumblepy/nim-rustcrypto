# BN254 0.4.0 独立化方針

Stage C の migration window は終了した。Stage D は #129 で実装済み。

- BN254 は Fr canonical codec と G1/G2 validation の standalone opt-in。
  Cargo `bn254`、Nim `-d:rustcryptoBn254`、`nimble testBn254`。
- BN254 proof/hash backend、旧 feature・ABI・archive・asset は削除済み。
  旧 proof や key を変換・再利用しない。互換 shim と fallback は提供しない。
- 標準 bundle は BN254 backend を含まない。純粋な `field_profile` codec は残る。
- 移行先は Plonky3、Zakura、experimental BLS12-381 v2。
  各方式の安全性と対応範囲は公開仕様に従う。

## 検証

[独立化契約](bn254-stage-d-inventory.md)、
[依存 closure](bn254-cargo-closure-matrix.md)、
[検証記録](bn254-stage-d-evidence.md)、
[移行ガイド](../migration-bn254-field-profiles.md) を参照する。

[旧段階計画](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/bn254-stage-c-d-plan.md)
