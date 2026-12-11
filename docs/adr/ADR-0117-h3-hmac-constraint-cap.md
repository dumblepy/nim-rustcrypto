# ADR 0117 — H3 HMAC-SHA-256 の constraint cap と統合方針

状態: **Accepted — C（field-native PRF）を H3 の experimental 開発経路として採用。**
exact keyed construction の選定・実装・検証は未完了。production / audit 承認ではない。

> **2026-12-11 V2-CUTOVER 追記:** [ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md)
> により Groth16/BLS12-381 は `RCCIRB2` / `RCG16B2K` / `RCG16B2P` / `RCG16B2V` の
> 正規契約へ移行する。HMAC-SHA-256 は `RCCIRB2` に統合せず、本 ADR の
> 32,768 constraints cap と v2-only 契約は維持する。HMAC PoC は独立した比較 evidence として保存する。
> **maintainer の C 選択により、H3 の A/B/C/D 選択待ちは解消した。**

日付: 2026-12-11

> **2026-12-11 C1 追記:** C 案の exact keyed construction は
> [ADR 0119](ADR-0119-h3-poseidon-keyed-sponge-prf.md)（Poseidon keyed sponge、
> secret capacity / rate 2 / capacity 1）で確定した。H3-C1 は完了。C2–C5 の
> 実装・計測・検証は PENDING / NOT MEASURED であり、本 ADR の C 方針と 32,768 cap を
> 変更しない。HMAC は引き続き比較 evidence のみ。

> **2026-12-11 C2–C4 完了追記:** H3-C2/C3/C4 の Rust/C ABI 範囲を実装・実測した。
> PRF 単体は **237 constraints**（builder estimate と一致）。T07/T08 PASS。
> T10（2 real Merkle32 + 2 PRF + u128 2-in/2-out conservation）は単一 proof で
> estimated **21,808** / actual **21,212**（<= 32,768）、全 mutation 拒否（core 実測）。
> canonical C ABI の PRF setup/prove/verify と resource/malformed 負例を
> `rustcrypto-ffi/tests/groth16_bls12381_ffi.rs` に追加し PASS。HMAC は引き続き
> 比較 evidence のみで統合しない。C5 の Nim/WASM/Chromium/WASI/ICP PRF
> cross-runtime と第三者 KAT・外部監査は **NOT MEASURED / NONE**（Gate D）であり、
> 本 ADR の C 方針・32,768 cap・v2-only 契約は不変。

関連:

- Branch 124 ルール（2026-12-11 実装優先方針）
- [ADR 0116](ADR-0116-experimental-hash-profile-selection.md)（experimental profile 選定）
- [ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md)（v2-only cutover。HMAC は統合しない）
- [ADR 0119](ADR-0119-h3-poseidon-keyed-sponge-prf.md)（C 案の exact keyed construction）
- [H3 PRF 評価](../engineering/h3-prf-construction-evaluation.md)
- [H3 Poseidon PRF engineering](../engineering/h3-poseidon-prf.md)
- [H3 HMAC-SHA-256 PoC](../engineering/h3-hmac-sha256-poc.md)
- [docs/groth16-bls12381-prover.md](../groth16-bls12381-prover.md)

## Context

H3 の fallback として HMAC-SHA-256 の native + R1CS PoC を実装した。

- profile: `RCCIRB1/H3/HMAC-SHA-256/v1`
- output: 32-byte typed digest（`Fr` への切り詰めなし）
- native: RFC 4231 KAT 14 tests
- R1CS: `ark-crypto-primitives 0.5.1` の `Sha256Gadget` で 7 tests
- **実測 constraints: 200,368**（32B key/domain、16B context の profile）
- RFC 4231 case 2 でも **158,040 constraints**

既存 `RCCIRB2` / Groth16-BLS12-381 の制約上限は `MAX_CONSTRAINTS = 32,768`
である。HMAC-SHA-256 を同一 IR/上限に統合すると、上限を約 6 倍に上げる必要がある。
これは DoS / heap / ingress / WASM memory / PK size に影響する。

## Decision

1. **C. field-native PRF を採用する方針を確定する。** BLS12-381 `Fr` 上で、公表された安全性根拠と exact keyed mode を持つ construction を選定し、experimental native / R1CS / typed builder の実装・計測を進める。これは個別の Poseidon/Poseidon2 PRF の安全性承認ではない。
2. **現行の 32,768 constraints cap を維持する。** PRF 単体だけでなく、2 real Merkle32 memberships + 2 PRF outputs + u128 range / 2-in/2-out value conservation の T10 composite 全体を単一 proof として cap 内に収める。実際の synthesis と builder の保守的 cost estimate を検証する。制約・depth・range・security parameters の弱体化は禁止する。
3. 既存の Neptune/Filecoin Poseidon と公開された keyed sponge 等を第一の調査対象とし、既存 profile と同一の permutation であることだけを PRF 根拠としない。採用可能な候補を L1 > L2 > L3（ADR-0115）で比較する。必要なら別の field-native candidate に進む。独自 PRF・独自定数・根拠のない round 削減、旧 BN254 の構成の流用は不可。
4. **HMAC-SHA-256 は RCCIRB2 に統合しない。** 既存 PoC の exact framing、32-byte typed digest、実測値とテストは変更せず比較 evidence として保持する。HMAC の Fr への変換・切り詰め・silent fallback は禁止する。
5. 既存 v2-only 契約と verify-only closure を維持する。選定した PRF の profile/revision/capability、opcode/arity/cost、canonical encoding、circuit digest/PK/VK binding、typed output を ADR に記録する。既存 v2 の意味を書き換えず、必要な新 profile/revision のみを明示的に導入し、fresh setup / 独立 pin を行う。旧 v1 の復活・互換 alias/shim は禁止する。
6. 方針決定により experimental 調査・実装は着手可能。現行 runtime の未実装 PRF は引き続き fail closed（UNSUPPORTED_PROFILE または未対応 opcode の拒否）とし、候補の exact specification と実装・検証要件を満たすまで PRF capability の提供済みを主張しない。外部監査・production 承認は Gate D に残す。
7. H1/H2/H-FRI の独立進捗を止めない。適合する C の候補を見つけられない場合は試行内容・技術的理由・再開条件を記録する。A/B/D へ自動移行せず、方針変更は別 ADR と maintainer 判断を要する。

### Alternatives considered（今回の採否）

| 案 | 判断 | 理由 |
|---|---|---|
| A. HMAC 専用の別 proof system / circuit profile | 不採用（現方針） | 複数 proof と statement binding の複雑性。PoC evidence は保持 |
| B. cap 引き上げ | 不採用（現方針） | resource / DoS / PK / WASM の負担増。32,768 cap を維持 |
| C. field-native PRF | **採用（experimental 開発方針）** | 単一 proof、既存 cap、有限体上の計算効率を両立する候補を選定・検証 |
| D. non-adoption | 不採用（現方針） | PRF を必要とする H3 / T10 を実装目標に残す |

## Required evidence before integration

- exact keyed construction の ADR: 公表仕様・PRF 安全性仮定と適用範囲・parameter provenance・依存 pin・選定理由・既知の攻撃・残リスク。hash の collision/preimage resistance を PRF の識別不能性と混同しない。
- key entropy/生成・canonical encoding、domain registry/回路束縛、context/arity/padding/length framing、出力型・長さ・用途別安全性評価。単一 Fr を strict 128-bit の保証とみなさず、必要な typed multi-element digest を切り詰めない。
- native reference と R1CS gadget の一致、独立 KAT と再現手順、T07/T08 の domain/key/context/output mutation、未拘束 witness・noncanonical/unknown profile 拒否。host-only 計算や未拘束 digest は不可。
- 実際の constraint count と保守的 cost estimate、単体および T10 の 2 real paths / 2 PRF / u128 range / conservation の正常・負例と 32,768 cap 内での setup/prove/verify。上限超過は fail closed。
- proof/PK/VK bytes、prove/verify p50/p95、peak RSS、WASM memory、ICP instructions、DoS / resource cap / malformed input / entropy failure / zeroization。既存 node/circuit/PK cap も維持する。
- Rust/Nim/C ABI/archives/Node WASM/Chromium Worker/WASI/ICP の cross-runtime、verify-only closure、既存 H1/H2 と v2-only regression。
- 独立レビュー、audit scope、残リスク、ceremony/key provenance/release 承認は Gate D。実資産利用不可。experimental 完了と production 承認を区別する。

## Non-goals / non-claims

- 本 ADR は C の開発方針のみを承認し、特定の PRF construction、安全性、HMAC の product 採用、cap 変更、production を承認しない。
- HMAC を Poseidon PRF と同一視しない。
- 32-byte digest を単一 `Fr` に切り詰めない。
- 既存 H1/H2 の Poseidon/Merkle32 実装を変更しない。

## Consequences

### 正の影響

- 200k constraints の HMAC を既存 32k cap に無理に押し込まず、DoS / resource 影響を
  分離して評価できる。
- H1/H2/H-FRI を H3 の未決事項で止めない。

### 負の影響・制約

- H3 の product API は未提供。exact construction の選定、native/R1CS 実装、単一 proof の T10、cross-runtime 検証は未完了。
- 適合候補がなければ C の技術的 blocker を記録し、他案の採用には別途判断が必要。

## References

- [H3 HMAC-SHA-256 PoC](../engineering/h3-hmac-sha256-poc.md)
- [H3 PRF evaluation](../engineering/h3-prf-construction-evaluation.md)
- [ADR 0116](ADR-0116-experimental-hash-profile-selection.md)
- [docs/groth16-bls12381-prover.md](../groth16-bls12381-prover.md)
- RFC 2104 / RFC 4231 / FIPS 198-1
