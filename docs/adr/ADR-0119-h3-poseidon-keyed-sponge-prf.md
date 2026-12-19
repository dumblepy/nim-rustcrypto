# ADR 0119: H3 field-native keyed-sponge PRF

## Status

Accepted / implemented as experimental. Third-party KAT, external cryptanalysis, independent audit,
and production approval are not complete.

## Context

H3 は BLS12-381 Fr 上の circuit PRF を必要とする。HMAC-SHA-256 の circuit cost は既定の
constraint budget を大きく超えるため、通常 hash を単純に secret key と連結する方式ではなく、
公表 keyed-sponge construction の profile 固定を評価した。

## Decision

Neptune / Filecoin Poseidon の pinned permutation を keyed sponge として使い、secret key を
capacity に置く。Profile は BLS12-381 `Fr`、rate 2 / capacity 1、`t=3` とし、key, domain,
context は型付き固定 framing で入力する。入力要素数・padding・output reduction・versioned
identity の詳細は [Groth16 prover 公開仕様](../groth16-bls12381-prover.md) と実装/fixture を
正本とする。独自 permutation や HMAC との自動 fallback は設けない。

PRF は Groth16 circuit capability として opt-in にする。既存 BN254、Goldilocks、Pasta profile
とは互換でなく、profile ID、key format、domain policy を共有しない。変更は profile revision
を増やし、既存 key/output を再解釈させない。

## Rationale

公開 keyed-sponge mode の適用により、独自のPRF constructionを設計するのではなく、明示した
permutation / field / framing の組を固定する。secret capacity は key を rate message として
公開 transcript 側へ混入させない。固定 framing は異なる用途や入力型の曖昧な連結を防ぐ。

## Constraints and non-claims

- Neptune/Poseidon の上流 pin と parameter provenance を維持する。round 数や constants を
  独自に変更しない。
- key entropy、domain separation、context framing、canonical field encoding を各入口で検証し、
  malformed / noncanonical input を拒否する。
- この profile は H3 向けであり、一般用途の PRF や MAC、署名鍵導出を置き換えない。
- field-native construction や FRI の採用だけで128-bit security、zero knowledge、PQ安全性を
  主張しない。独立監査と第三者ベクトルの不足を明記する。
- HMAC-SHA-256 を circuit に統合せず、constraint cap を性能都合で引き上げない。

## Consequences

同一 profile revision / key / domain / context に対して決定的な出力を得る。consumer は
用途ごとに domain を分離し、key identity と profile revision を pin する必要がある。
profile の変更は新規互換性のないデータとして扱う。

## References

- [H3 公開 API / circuit 仕様](../groth16-bls12381-prover.md)
- [Groth16 v2-only contract](ADR-0118-groth16-bls12381-v2-cutover.md)
- [BLS12-381 profile status](ADR-0110-groth16-bls12381.md)
