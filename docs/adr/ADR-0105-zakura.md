# ADR 0105: Zakura の独立 Pasta/Vesta IPA profile

## Status

Accepted。独立 opt-in experimental namespace。未監査、production / real-asset 用途は未承認。

## Context

既存 BN254 Halo2 profile の置換先候補として Pasta/Vesta を使う transparent IPA backend を
検討した。Pasta field、proof/key encoding、constraint system は BN254 と互換でなく、既存
namespace や wire identity に重ねると profile を誤認する。Upstream は params の read/write を
提供する一方、公開 VK/PK serialization contract と canonical artifact identity は別途必要だった。

## Decision

Zakura を独立 marker/API、C ABI、方式別 archive、profile identity として提供する。Pasta/Vesta
IPA を採用し、BN254 proof API や wire に fallback しない。公開 API、profile/codec、circuit ID の
正本は [Zakura specification](../zakura.md)。consumer-owned external circuit は compile-time
descriptor を使い、caller が申告する ID だけで identity を信頼しない。

Params artifact は pinned derivation / encoding revision と期待 digest に照合し、decode 前に
length/resource limits を検査する。cache identity は profile、revision、k、canonical digest を
束縛する。Prepared key / handle は descriptor と shape に束縛し、TOCTOU と同一 ID の異なる
circuit を拒否する。key generation の resource admission を allocation より前に行い、witness
secret は unwind を含む drop path で消去する。u128 conservation profile の domain と値は circuit
内で拘束し、host 側検証だけに依存しない。

重い k=14 external profiles は明示 opt-in とし、default/lightweight profile の代替にしない。
性能測定は安全制約や `k` を弱める根拠にしない。

## Rationale

分離 namespace と explicit profile ID は BN254/Pasta の誤混同を防ぐ。Pinned params digest、
descriptor binding、resource admission は未信頼 artifact / concurrent work / stale handle に
対する境界を明示する。Circuit-side conservation constraints により statement の意味を
verifier が実際に確認する。

## Constraints and non-claims

- Proof/VK/PK/params の変換や legacy BN254 proof verification を提供しない。
- Canonical serialization / upstream key format の不足を埋める self-asserted pin は信頼しない。
- Built-in と external circuit の identity、profile、shape、digest を曖昧化しない。
- k=14 は重い opt-in。過去の Native/WASI 計測は環境・revision 固有で、SLO ではない。
- Local positive/negative tests は独立監査、soundness review、production approval ではない。

## Consequences

consumer は回路・params・VK identity を自身の trusted configuration により pin し、明示 profile
を選ぶ必要がある。Migration は circuit の再実装と新規 proof/key 作成であり、旧 proof/assets
の互換利用ではない。

## References

- [Zakura public contract](../zakura.md)
- [ZKP dependency pins](../zkp-dependencies.md)
- [BN254 retirement and migration](ADR-0114-migration-priority.md)
