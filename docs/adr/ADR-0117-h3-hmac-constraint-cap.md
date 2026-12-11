# ADR 0117 — H3 HMAC-SHA-256 の constraint cap と統合方針

状態: **Proposed / BLOCKED（cap 変更・別 proof 統合は未承認）**。HMAC-SHA-256 は H3 の
experimental PoC として実装済み。production / audit 承認ではない。

> **2026-12-11 V2-CUTOVER 追記:** [ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md)
> により Groth16/BLS12-381 は `RCCIRB2` / `RCG16B2K` / `RCG16B2P` / `RCG16B2V` の
> 正規契約へ移行する。HMAC-SHA-256 は `RCCIRB2` に統合せず、本 ADR の
> 「32,768 constraints cap を維持し、HMAC は別 profile / 別 proof 経路とする」
> 決定を維持する。v2 cutover は本 ADR の A/B/C/D の選択を変更しない。

日付: 2026-12-11

関連:

- Branch 124 ルール（2026-12-11 実装優先方針）
- [ADR 0116](ADR-0116-experimental-hash-profile-selection.md)（experimental profile 選定）
- [ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md)（v2-only cutover。HMAC は統合しない）
- [H3 PRF 評価](../engineering/h3-prf-construction-evaluation.md)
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

1. **現行の 32,768 constraints cap を変更しない。** HMAC-SHA-256 を
   `RCCIRB2` / 既存 Groth16-BLS12-381 setup にそのまま統合しない。
2. **HMAC-SHA-256 は別 profile / 別 proof 経路として扱う。** 32-byte typed digest を
   保持し、BLS `Fr` への切り詰め・混在を行わない。
3. product 統合の選択肢は次のいずれかであり、**ADR と実測 evidence なしに実施しない**。
   - **A. 別 proof system / 別 circuit profile**: HMAC 用の制約上限・PK/VK・
     proof envelope を分離する。Groth16/BLS と相互運用しない。
   - **B. cap 引き上げ**: DoS / heap / ingress / WASM memory / PK size の
     evidence を提出し、新 profile/revision として上限を変更する。
   - **C. field-native PRF の採用**: Poseidon 等の field-native keyed construction で
     32,768 以下に収まる profile を別途承認する。HMAC を無断で置換しない。
   - **D. non-adoption**: H3 を non-goal とし、`prf` を unsupported のままにする。
4. **H3 の完了を H1/H2/H-FRI の前提にしない。** 現行の BLS Poseidon/Merkle32 と
   P1/P2 composite は H3 と独立して進める。
5. 既存 revision 1 の `prf` は引き続き `UNSUPPORTED_PROFILE`。HMAC PoC は
   product API ではない。

## Required evidence before integration

- 選択した経路（A/B/C/D）の ADR。
- HMAC profile の exact framing、key/domain/context の拘束、canonical encoding。
- 32-byte digest の wire/API（`Fr` と混ぜない）。
- constraint count、proof/PK/VK bytes、prove/verify p50/p95、peak RSS、WASM memory、
  ICP instructions（該当 target）。
- DoS / resource cap / malformed input / entropy failure / zeroization。
- 独立レビュー、audit scope、残リスク。
- Nim/FFI/WASM/ICP の cross-runtime と verify-only closure。

## Non-goals / non-claims

- 本 ADR は HMAC-SHA-256 の product 採用・cap 変更・production 承認をしない。
- HMAC を Poseidon PRF と同一視しない。
- 32-byte digest を単一 `Fr` に切り詰めない。
- 既存 H1/H2 の Poseidon/Merkle32 実装を変更しない。

## Consequences

### 正の影響

- 200k constraints の HMAC を既存 32k cap に無理に押し込まず、DoS / resource 影響を
  分離して評価できる。
- H1/H2/H-FRI を H3 の未決事項で止めない。

### 負の影響・制約

- H3 の product API は未提供のまま。`prf` は unsupported。
- HMAC を採用する場合、別 proof / 別 profile の実装と cross-runtime 検証が必要。
- cap 引き上げを選ぶ場合、既存 profile の resource evidence と再監査が必要。

## References

- [H3 HMAC-SHA-256 PoC](../engineering/h3-hmac-sha256-poc.md)
- [H3 PRF evaluation](../engineering/h3-prf-construction-evaluation.md)
- [ADR 0116](ADR-0116-experimental-hash-profile-selection.md)
- [docs/groth16-bls12381-prover.md](../groth16-bls12381-prover.md)
- RFC 2104 / RFC 4231 / FIPS 198-1
