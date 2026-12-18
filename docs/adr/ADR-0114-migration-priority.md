# ADR-0114 — BN254 独立化と ZKP 移行方針

## Status

Accepted。0.4.0 の Stage D は #129 で実装済み。

## Context

BN254 依存 backend を新規の資産・proof 用途の安全性前提にしない。

## Decision

- BN254 は Fr canonical codec と G1/G2 validation の独立 opt-in のみ保持する。
  Cargo `minimal,bn254`、Nim `-d:rustcryptoBn254`。
- Groth16/BN254、PLONK/BN254、Halo2 KZG/BN254、Halo2 IPA/BN254、
  Poseidon/Poseidon2 BN254 と関連 API・ABI・feature・archive を削除する。
- 標準 bundle は BN254 backend を含めない。純粋な field_profile codec の
  ID=1 は backend 非依存で維持する。
- 移行先は Plonky3、Zakura、experimental BLS12-381 v2。
  旧 proof、root、nullifier、PK/VK、SRS、digest の変換・再利用を禁止する。
  旧 ID を再割当せず、互換 shim と silent fallback を提供しない。

## Consequences

consumer は回路と trusted config を移行先に合わせて再実装する。
各方式は experimental / 未監査 / production-blocked。FRI の採用だけで
PQ-safe や 128-bit security を主張しない。

## References

- [独立化契約](../engineering/bn254-stage-d-inventory.md)
- [依存境界](../engineering/bn254-cargo-closure-matrix.md)
- [移行ガイド](../migration-bn254-field-profiles.md)
- [検証記録](../engineering/bn254-stage-d-evidence.md)
- [旧段階計画](https://github.com/dumblepy/nim-rustcrypto/blob/129c1ddc1e2452efe2ff759bfdbbc36b8484af47/docs/adr/ADR-0114-migration-priority.md)
