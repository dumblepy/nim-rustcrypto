# ADR 0118: Groth16 / BLS12-381 v2-only cutover

## Status

Accepted / implemented。v2 が唯一の正規 profile。Experimental、未監査、production / 実資産
用途は未承認。

## Context

同一 capability に v1 と v2 の circuit IR、key/proof envelope、C ABI、Nim API が併存し、
一部 proof/VK envelope identity が曖昧になっていた。追加の prepared-key 経路も handle、
memory budget、ABI lifecycle の監査対象を広げていた。後方互換を残すと旧形式の誤受理や
consumer ごとの異なる契約が続く。

## Decision

BLS12-381 Groth16 は v2 wire/API だけを公開し、旧 revision の proof、VK、PK、circuit IR、
C ABI、Nim define、feature と prepared-key handle を受け付けない。旧形式は全入口で fail
closed とする。互換 parser、silent migration、fallback は設けない。

v2 の正確な wire framing、codec、error mapping、circuit grammar は
[公開仕様](../groth16-bls12381-prover.md)を正本とする。Rust/Nim boundary は不透明 handle と
caller-owned buffer に限り、Rust memory を Nim に移譲しない。prepared-key cache を追加せず、
key decode / validation と bounded resource admission を維持する。

H3 field-native PRF は別 capability とし、HMAC-SHA-256 を circuit IR に統合しない。
profile selection と construction は [ADR-0110](ADR-0110-groth16-bls12381.md) および
[ADR-0119](ADR-0119-h3-poseidon-keyed-sponge-prf.md) に従う。

## Rationale

単一 revision にすることで profile identity をwire上で一意にし、旧 parser と ABI surface を
除去できる。prepared-key handle をなくすことで lifecycle / memory cache の追加状態を避け、
consumer が stale key を暗黙再利用する経路を閉じる。

## Migration

consumer は v2 用 circuit、key、proof を再生成し、新しい profile identity を pin する。
旧資産の変換、再解釈、proof continuity は提供しない。更新作業は互換維持より厳格な拒否を
優先する。

## Constraints and non-claims

- local tests / builds は独立監査、trusted ceremony、production approval を意味しない。
- strict 128-bit security、第三者監査済み、既存資産との互換性を主張しない。
- performance の過去値は特定 revision の計測であり現行保証ではない。

## Consequences

旧 consumer は再 setup / 再 proof / 再 pin が必要。wire と symbol closure は単一化されるが、
旧 proof を検証し続ける用途はサポートしない。

## References

- [v2 公開仕様](../groth16-bls12381-prover.md)
- [BLS12-381 profile decision](ADR-0110-groth16-bls12381.md)
- [H3 PRF decision](ADR-0119-h3-poseidon-keyed-sponge-prf.md)
- [移行先 profile と利用契約](../groth16-bls12381-prover.md)
