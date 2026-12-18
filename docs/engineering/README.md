# Engineering

現行の開発・検証・保守資料を配置する。公開 API は [文書索引](../README.md)、
設計判断は [ADR](../adr/README.md) を参照する。

## 検証

- [Runbook](test-platform-runbook.md)
- [対応範囲](wasi-capability-table.md)
- [Proof interop](proof-interop-coverage.md)
- [現行テスト対応](test-migration.md)

## BN254

- [独立化契約](bn254-stage-d-inventory.md)
- [依存 closure](bn254-cargo-closure-matrix.md)
- [検証記録](bn254-stage-d-evidence.md)
- [Halo2 移行](halo2-kzg-migration-guide.md)
- [PLONK 移行](plonk-bn254-migration-guide.md)

## 方式別資料

[Zakura](zakura-migration-guide.md) /
[Groth16](groth16-bls12381-security-review.md) /
[Plonky3](plonky3-application-spec.md) /
[Hash・PRF](goldilocks-prf.md)

計測・検証結果は記録された revision に限定する。旧記録の詳細は Git 履歴を参照する。
