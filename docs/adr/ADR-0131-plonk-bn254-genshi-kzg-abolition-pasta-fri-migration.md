# ADR-0131: PLONK/BN254（genshi KZG / RCPLK1）の新規用途廃止と Pasta IPA / Goldilocks FRI 移行（#120）

## Status

Accepted。0.4.0 で BN254 backend は削除済み。移行例は experimental /
未監査 / production-blocked。

## Context

PLONK/BN254 の genshi KZG と RCPLK1 を新規用途から廃止する。

## Decision

- BN254 の PLONK API、feature、ABI、archive、fixture の実行経路を削除する。
- consumer 所有の回路を Pasta IPA または Plonky3 external AIR に再実装する。
  回路と public input の意味、descriptor と digest を独立に固定する。
- 旧 proof、VK、SRS、root を変換・再解釈しない。BLS12-381 KZG は未採用。
- BN254 standalone は独立 opt-in として維持する。

## Consequences

旧 proof の継続検証は提供しない。移行例は本番承認を意味しない。
検証結果は [evidence](../engineering/plonk-bn254-migration-evidence.md) を参照する。

## References

- [移行ガイド](../engineering/plonk-bn254-migration-guide.md)
- [Zakura](../zakura.md)
- [Plonky3](../plonky3.md)
- [ADR-0114](ADR-0114-migration-priority.md)
