# ADR 0111: BN254 codec と hash profile の境界

## Status

Accepted。0.4.0 / #129 の現行契約を記録する。BN254 proof/hash backend は削除済み。

## Context

BN254 Fr codec の利用を、BN254 に依存する proof system、hash、gadget、PRF の利用と
混同すると、retired backend が標準 bundle や新規資産へ戻る危険がある。また、field
identifier を hash algorithm や proof profile として扱うと wire identity が曖昧になる。

## Decision

BN254 は standalone opt-in の Fr canonical codec と G1/G2 validation に限る。標準 bundle
から独立し、proof、pairing、signing、hash API を提供しない。BN254 proof backend 由来の
legacy API、feature、archive、asset は削除し、旧入口は build/parse 時に拒否する。

`field_profile` の ID=1 は backend 非依存の canonical codec として維持する。この ID は
BN254 proof/hash profile の受理を意味しない。退役した profile/wire ID は再利用せず、旧
digest や値を別 profile に cast、reduce、truncate、再解釈しない。

現行 hash/proof profile の正規選択先はソースと公開仕様に従う。関連する experimental
BLS12-381 hash 判断は [ADR-0110](ADR-0110-groth16-bls12381.md)、H3 construction は
[ADR-0119](ADR-0119-h3-poseidon-keyed-sponge-prf.md) を参照する。

## Rationale

codec と backend の境界を保つことで BN254 基本データの検証は可能なまま、削除した
cryptographic capability の暗黙復活を防げる。独立 archive / feature により consumer が
BN254 backend を意図せず取り込まないことを検査できる。

## Constraints and non-claims

- standalone BN254 は限定的な field/curve validation であり proof system ではない。
- hash profile を curve codec から導出しない。profile identity と parameter set は個別に pin する。
- BN254 security の評価を、他 curve/profile の保証へ外挿しない。
- migration は consumer が回路と trusted configuration を再構築する作業であり、旧 proof、
  key、root、nullifier、digest の変換は提供しない。

## Consequences

旧依存を含む archive や retired symbol を要求する consumer はリンクに失敗する。
移行先の capability と安全性が旧方式と同等であるとは主張しない。

## References

- [BN254 公開契約](../bn254.md)
- [field profile 公開契約](../field-profiles.md)
- [移行方針](ADR-0114-migration-priority.md)
- [ADR-0110](ADR-0110-groth16-bls12381.md)
