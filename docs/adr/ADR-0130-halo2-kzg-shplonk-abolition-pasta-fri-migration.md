# ADR-0130: Halo2 KZG/BN254 の廃止と移行先

## Status

Accepted。0.4.0 で旧 backend を削除。移行例は experimental /
未監査 / production-blocked。

## Context

BN254 依存の proof backend を新規用途から廃止する。

## Decision

- Halo2 KZG/BN254 SHPLONK の API、ABI、feature、archive を削除する。
- consumer 所有の回路を Pasta/Zakura IPA または Goldilocks/Plonky3 FRI
  に再実装する。旧 proof、VK、SRS、params、root を変換・再利用しない。
- IPA の ApprovedCircuit と digest を独立に固定する。任意の data-only VK
  受理と BLS12-381 KZG は提供しない。
- 旧 wire ID の再割当と silent fallback を禁止する。

## Consequences

旧 proof の継続検証は提供しない。移行例のローカル検証は独立監査や
本番承認を意味しない。FRI の採用だけで PQ-safe を主張しない。

## References

- [ADR-0114](ADR-0114-migration-priority.md)
- [移行ガイド](../engineering/halo2-kzg-migration-guide.md)
- [検証記録](../engineering/halo2-kzg-migration-evidence.md)
- [Zakura](../zakura.md) / [Plonky3](../plonky3.md)
