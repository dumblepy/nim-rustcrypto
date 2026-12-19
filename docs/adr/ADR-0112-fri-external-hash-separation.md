# ADR 0112: FRI transcript と PCS hash の分離は採用しない

## Status

Blocked。研究 PoC の custom crypto/profile は採用せず、現行 Plonky3 profile を維持する。

## Context

FRI の Merkle commitment と Fiat–Shamir transcript に同一 hash family を使う構成に対し、
一方を SHA-256 / Keccak 等へ分離すれば独立性が高まるかが検討された。hash の交換は
transcript challenge、codec、proof identity、security analysis を変え、単なる実装差し替え
ではない。PoC の測定や暗号学的評価は production profile の選定根拠として不足している。

## Decision

既存 `HidingFriPcs` / `MerkleTreeHidingMmcs` / challenger の組を変更しない。新しい外部
hash profile、wire identity、silent fallback は追加しない。consumer AIR と statement の
所有権は consumer にあり、hash/PCS の研究を library-owned AIR や application schema の
追加理由にしない。

再検討する場合は、hash construction、domain/framing、transcript codec、full profile identity、
security argument、negative/interop vectors、Native/WASI/Bare build coverage を先に確定し、
独立した ADR と review を行う。

## Rationale

外部 hash 化だけで soundness、zero knowledge、128-bit security が改善するとは限らない。
新構成は既存 proof と互換でなく、実装・証跡がそろわない状態で採用すると未知の組み合わせを
安全と誤認させる。baseline を固定するほうが検証範囲を明確に保てる。

## Consequences and non-claims

- 現行 Plonky3 profile は [ADR-0091](ADR-0091-plonky3.md) と公開仕様に従う。
- PoC の結果は採用根拠でも性能保証でもない。custom crypto を使用しない。
- この判断は外部 hash profile が原理的に安全でないという主張ではなく、現時点での採用拒否である。

## References

- [Plonky3 公開仕様](../plonky3.md)
- [Plonky3 profile decision](ADR-0091-plonky3.md)
