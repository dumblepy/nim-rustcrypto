# ADR 0115 — BLS12-381 hash / PRF の experimental 採用・実装方針

状態: **Accepted direction / experimental implementation AUTHORIZED**。Neptune/Filecoin は第一実装候補。現行 runtime の未実装 capability は unsupported。production 未承認。

> 2026-12-11 追補: exact profile とライブラリ選定は
> [ADR-0116](ADR-0116-experimental-hash-profile-selection.md) に記録した。
> 本 ADR は H0c/H0d の履歴と Gate D の残リスクを保持する。

日付: 2026-12-10（初版）、2026-12-11（方針改訂）

関連:

- Branch 124 ルール（2026-12-10 追補、H0a–H0c / H-FRI / P0–P3）
- 親 Issue #115（BN254 廃止・移行）
- #119（Groth16/BLS12-381 の hash-free profile）、#123（field / hash 契約）
- [ADR 0110](ADR-0110-groth16-bls12381.md)（Groth16/BLS12-381 experimental）
- [ADR 0111](ADR-0111-bn254-field-only-and-hash-profiles.md)（field / hash profile registry）
- [ADR 0113](ADR-0113-bls12381-hash-gadget-blocked.md)（BLS hash gadget の条件付き不採用）
- [ADR 0114](ADR-0114-migration-priority.md)（BN254 廃止 → Goldilocks / Pasta → BLS fallback）
- [H0a: Goldilocks / Pasta 評価](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0a-goldilocks-pasta-evaluation.md)
- [H0b: BLS12-381 hash 候補比較](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0b-bls-hash-candidates.md)
- [H0d: Neptune / Filecoin Poseidon 隔離 PoC](../engineering/h0d-neptune-poc.md)
- [H0d: Neptune 独立 KAT・監査 mapping・残リスク](../engineering/h0d-neptune-kat-audit.md)
- [H3: PRF / keyed construction 評価](../engineering/h3-prf-construction-evaluation.md)
- [docs/hash-profiles.md](../hash-profiles.md)（HP-5 は unsupported）
- [docs/engineering/groth16-to-plonky3-migration.md](../engineering/groth16-to-plonky3-migration.md)（H-FRI）

## Context

Branch 124 の 2026-12-10 追補は、P0 = BN254 廃止、P1 = Goldilocks / Plonky3、
P2 = Pasta / Zakura、P3 = BLS12-381 fallback の順序を定めた。H0a は P1 / P2 の
表現力を評価し、H0b は BLS12-381 `Fr` hash の候補を比較した。本 ADR は H0c として、
その結果から **exact な hash profile を承認できるか**を判定する。
2026-12-11 の改訂では、ADR-0114 に従い、代替方式が要件を満たせない場合に
BLS12-381 を条件付きで採用可能とする方針を明示し、承認に必要な evidence を
得るための技術検証 H0d を行った。今回の規範改訂では、個別の事前承認を不要とし experimental 選定・実装へ進む権限を委譲する。

H0a の結論:

- Goldilocks は 2-path Merkle32 + shared root + boolean direction + secret witness +
  2-in/2-out value conservation + WASM の実装を持つ。u128 range はあるが、
  **u128 の 2-in/2-out を同一 AIR で束縛する composite は未提供**。
- Pasta/Zakura は Merkle32 single path、u128 range、u64 value conservation を
  個別 circuit として持つ。2-path shared-root と u128 conservation は未提供。
- **PRF は両者とも未承認・未実装**。hash / nullifier を PRF と表示しない。
- どちらも Groth16 proof/VK/pairing interop を提供しない。Groth16 interop が
  要件なら BLS12-381 fallback を別要件として評価する。

H0b の結論:

| 候補 | 状態 | 主な blocker |
|---|---|---|
| Neptune / Filecoin Poseidon（BLS12-381 Fr、t=3、R_F=8、R_P=55、alpha=5、domain tag 3） | native + bellpepper R1CS、ADBK 2020 監査、上流回帰 vector | `blstrs::Scalar` と arkworks の型橋渡し、独立 KAT 未確認、2020 年監査の pinned HEAD への mapping、WASM/FFI 未検証 |
| ark-crypto-primitives Poseidon（0.5.1 / 0.6.1、0.5.0 は yank） | arkworks 型の native + `PoseidonSpongeVar` | BLS Fr の承認済み production parameter set がない（test-only default は alpha=17 / R_P=31）、domain/padding 未定義、監査なし、0.5.1 の Poseidon 差分未確認、0.6.1 は arkworks 0.6 系への移行 |
| HorizenLabs Poseidon2（zkhash 0.2.0） | native permutation/compression | R1CS gadget なし、監査 NONE FOUND、profile/API が Filecoin と別 |
| Dusk Poseidon252 | PLONK gadget | R1CS gadget ではない。R1CS には新規 gadget が必要 |
| SHA-256（ark-crypto-primitives） | primitive の独立 KAT、R1CS `Sha256Gadget` | 32-byte digest で単一 `Fr` API と非互換。別 profile / wire / API が必要。制約コスト大、gadget 監査なし |

全候補の詳細、URL、version/commit、license/MSRV、parameter provenance、audit、
constraint 数、未確認事項は
[H0b](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0b-bls-hash-candidates.md) を single source of truth とする。

## Decision

## 2026-12-11 maintainer 規範方針 — 実装優先・選定権限の委譲

本方針は #124 に関する旧 ADR・Issue・branch rule の外部監査待ち、第三者 KAT 待ち、個別 maintainer 承認待ち、PoC のみ、全 capability 一括承認という停止条件を置換する。**本方針自体が experimental 実装の包括承認である。実装者は以下に従ってライブラリ・exact profile・API/ABI/wire を選定し ADR/evidence に記録し、個別承認を待たず実装・統合・試験を進める。** 本番・実資産用途の承認は委譲しない。

1. 方式の優先順位: P0 BN254 廃止を最優先、P1 Goldilocks/Plonky3、P2 Pasta/Zakura、P3 BLS12-381/Groth16 fallback の順。P1/P2 の機能不足は実装で解消を試み、要件を満たせない場合は次順位へ進む。独立 workstream は並行可。Groth16/pairing interop は P3 の固有要件であり、特定 consumer の依頼を待たず experimental fallback を整備する。P0 の Stage C/D は #115 と連携し、#124 を待たない。破壊的 release/legacy 削除の実施は #115 の責務。
2. ライブラリの優先順位（方式・capability ごと）: **L1 = 使用 version/commit と範囲を第三者監査がカバーする実装 > L2 = 未監査または監査範囲未確認だが広く利用され継続的にメンテナンスされている実装 > L3 = その他の技術的に採用可能な上流実装・公表標準仕様に基づく実装。** L1 がない/不適合なら L2、次に L3 を採用する。利用実績、保守状況、license/MSRV、pin、既知脆弱性、制約系/target 互換性と選定理由を記録する。監査の古い版を現版の監査とみなさない。監査有無は順位・残リスクであり experimental 着手の必須条件ではない。既知の重大な欠陥や技術的不適合は順位にかかわらず除外する。
3. 着手 gate: 公表仕様、parameter provenance、依存 pin、既知の安全性問題、実装経路、profile 分離を確認し provisional exact profile を記録する。H1–H6 の experimental 実装、明示 opt-in Rust/Nim/FFI/WASM/ICP 統合、fixture/test key、CI を許可する。独立 KAT、native/circuit equality、negative constraints、canonical encoding、cross-runtime、性能/資源上限は実装と並行し、未達を完了としない。外部 vector がなければ公表仕様から独立した参照実装を作り KAT を生成し出典・再現手順を記録する。自己生成 regression vector を独立 KAT と偽らない。
4. production gate: 新規外部監査、完全な audit mapping、独立暗号レビュー、厳密な 128-bit margin の再評価、ceremony/key provenance/release 承認は Gate D の残課題として維持し、experimental 開発を止めない。単一 Fr digest を strict 128-bit と表示しない。既知の break や制約欠落は修正/隔離し代替候補へ進む。
5. 未監査、外部 KAT 不在、個別承認待ちだけを理由に BLOCKED/permanent unsupported/不採用終了にしない。不適合時は adapter 改修・次候補・別 profile・次順位を試す。真の技術的 blocker は capability/target 単位で試行・理由・再開条件を記録し、他の実装可能な作業をすべて継続する。
6. 不変の安全性境界: 新 profile/revision/capability、独立 circuit/PK/VK pin、新 setup、verify-only closure、明示 opt-in、fail-closed。RCCIRB1 revision 1 と既存 API/wire を再解釈しない。BN254 定数の変換、独自暗号方式・根拠のない定数/round 変更、旧 proof/root/PK/VK の転用、silent fallback、host-only hash/PRF、未拘束 witness、制約/depth/range の弱体化は禁止。Gate D 未了の実資産利用は禁止する。

### BLS12-381 の実装経路

- Neptune 13.0.0 / Filecoin Poseidon（BLS12-381 Fr、t=3、R_F=8、R_P=55、alpha=5、arity 2、MerkleTree tag 3、Grain LFSR、外部 canonical 32B BE）を provisional experimental node-hash 候補とする。ADBK 2020 監査は旧版のみ。PoC の native/bellpepper/arkworks 238 constraints、wrong-output rejection を出発点とし bridge の健全性と残リスクを検証する。別 arity/leaf domain は exact profile を固定する。
- 不適合時は L1/L2/L3 順で ark-crypto-primitives 0.5.1 / 0.6.1 以降（0.5.0 yank、0.6 系互換性確認）、公表 BLS parameter の Poseidon/Poseidon2、SHA-256 等を評価・実装する。test-only parameter を流用しない。別方式は別 profile/typed digest/API/wire。
- PRF は独立 construction。[ADR-0117](ADR-0117-h3-hmac-constraint-cap.md) C を現行方針とし、field-native keyed mode を選定・experimental 実装する。HMAC-SHA-256 PoC は比較 evidence のみ。key/domain/context 全拘束、typed output と cap を要求し、自動 fallback は禁止。
- H0d の残検証、H1/H2/H3、H4–H6、H-FRI を並行する。

## H0d — 既存 PoC と残検証（H1–H6 と並行）

以下は既存 PoC と残 evidence。旧停止条件は解除し、H1–H6 と並行して実施する。

- [x] P1/P2 では満たせない要件と P3 の採用理由を記録する（PoC と並行可）。
      H0a の gap（u128 2-in/2-out composite、PRF、Groth16/pairing interop）を
      P3 評価の条件として記録した。現時点で specific consumer の Groth16 interop
      要件は未提示だが Groth16 固有の fallback 整備は許可する。
- [x] Neptune/Filecoin の version/commit、仕様、license/MSRV、parameter provenance、
      exact arity/domain/padding/encoding、出力長を固定する。
      → [H0d PoC evidence](../engineering/h0d-neptune-poc.md)
- [x] 隔離した test/example で native と bellpepper R1CS の挙動を確認し、
      arkworks R1CS への安全な接続・制約の完全性を検証する。型変換だけで制約系が
      共有できるとは仮定せず、host-only witness/hash check を採用しない。
      → `examples/bls12381-hash-poc/`（238 constraints、wrong output rejection）
- [ ] 独立 KAT、canonical field 境界、native/circuit equality、wrong output /
      adversarial witness の rejection を検証する。
      canonical 境界・native/circuit equality・wrong output rejection は PoC で確認済み。
      **独立第三者 KAT は NOT FOUND**（[KAT/audit evidence](../engineering/h0d-neptune-kat-audit.md)）。
- [ ] ADBK 2020 監査の対象 commit/profile と pinned version の差分、最新解析、
      collision/preimage security bound、未監査箇所と残リスクを記録する。
      → 調査は [KAT/audit evidence](../engineering/h0d-neptune-kat-audit.md) に記録。
      ADBK は 2020 の `f08cc42` と fix commit のみで、13.0.0/HEAD への mapping は
      **NOT VERIFIED**。
- [ ] WASM/FFI の隔離した互換性検証、constraint count、性能・資源上限を実測し、
      再現コマンド、toolchain、commit、結果、未測定項目を engineering evidence に残す。
      constraint count は PoC で実測（238 / 237）。WASM は
      `cargo check --target wasm32-unknown-unknown` 成功。FFI、runtime WASM、
      性能・資源上限は **NOT MEASURED**。
- [ ] 現行の段階別 gate に基づき capability ごとの採用候補・不採用理由を提示し、
      委譲された権限で exact profile 選定を記録する。技術的条件未達なら別候補へ。
      **残検証**。独立 KAT・audit mapping・WASM/FFI・性能は未完了だが着手を止めない。

隔離 PoC 自体は synthetic/test fixture のみとする。H1–H6 では新 profile/revision の experimental opt-in API/ABI/IR/archives を実装し、検証後に registry を同期する。既定 feature・本番鍵・資産認可へは組み込まない。
BN254 定数の移植、独自 parameter/round 削減、未承認 PRF、他 field emulation による
抜け道、旧 proof/root/PK/VK の cast/reduce/再解釈、silent fallback を禁止する。
PoC 用の KAT は採用前の evidence であり、正式 HP-5 KAT や production 承認とは区別する。

## 段階別 gate と status

| Phase | 状態 |
|---|---|
| H0a/H0b | 評価済み |
| H0c | experimental 選定権限付与。exact profile の記録・検証を継続 |
| H0d | PoC 実装済み。独立 KAT NOT FOUND、audit mapping NOT VERIFIED、runtime WASM/FFI/性能 NOT MEASURED |
| H1/H2 | 着手可能、未完了 |
| H3 | 評価済み、着手可能、未完了 |
| H-FRI | 一部完了、Goldilocks/Pasta の u128 2-path composite を継続 |
| H4–H6 | capability ごとに統合・試験・計測を継続 |
| Gate D | production 未承認、実資産用途禁止 |

experimental 完了には exact profile、独立参照 KAT、native/circuit equality、canonical 境界、adversarial constraints、IR/PK/VK pin、新 setup、cross-runtime 試験・性能/資源測定・回帰を要求する。外部監査・独立暗号レビュー・ceremony/key provenance/release 承認は production gate。未実施を PASS としない。既存 revision 1 の意味は変更しない。

## References

- [H0a: Goldilocks / Pasta 評価](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0a-goldilocks-pasta-evaluation.md)
- [H0b: BLS12-381 hash 候補比較](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0b-bls-hash-candidates.md)
- [H0d: Neptune / Filecoin Poseidon 隔離 PoC](../engineering/h0d-neptune-poc.md)
- [H0d: Neptune 独立 KAT・監査 mapping・残リスク](../engineering/h0d-neptune-kat-audit.md)
- [H3: PRF / keyed construction 評価](../engineering/h3-prf-construction-evaluation.md)
- [ADR-0113](ADR-0113-bls12381-hash-gadget-blocked.md)
- [ADR-0114](ADR-0114-migration-priority.md)
- [docs/hash-profiles.md](../hash-profiles.md)
- [docs/field-profiles.md](../field-profiles.md)
- [docs/groth16-bls12381-prover.md](../groth16-bls12381-prover.md)
- [docs/engineering/groth16-to-plonky3-migration.md](../engineering/groth16-to-plonky3-migration.md)
- Filecoin Poseidon spec: <https://spec.filecoin.io/algorithms/crypto/poseidon>
- Neptune: <https://github.com/lurk-lab/neptune>
- ark-crypto-primitives: <https://github.com/arkworks-rs/crypto-primitives>
- HorizenLabs Poseidon2: <https://github.com/HorizenLabs/poseidon2>
- Dusk Poseidon252: <https://github.com/dusk-network/Poseidon252>
- FIPS 180-4: <https://csrc.nist.gov/pubs/fips/180-4/upd1/final>
