# PR 説明案: #124 Poseidon/Merkle32/PRF gadget 移植と P1/P2/P3 target 統合

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **LOCAL FIXES READY / NOT MERGE READY（PR #127 CI re-run pending）**。
2026-12-14 の新しい CI 失敗（F01–F04）を受けて旧 PR READY は失効した。
M01–M05 の local 修正・回帰は完了したが、M06 の新しい GitHub Actions run は
commit/push 権限が必要なため未実行。詳細は
[pr127-merge-verification](pr127-merge-verification.md)。

- 最終 candidate: HEAD `3a3599f9a0d0bd2c719b2a5ced64bce7a04c664b` + M01–M05 未コミット変更
- 日付: 2026-12-14
- ブランチ: `124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後`
- `git add` / `git commit` は実行していない。

## 1. 目的とスコープ

#124 は Poseidon / Merkle32 / PRF の hash-dependent gadget、external consumer
composite、API / ABI、試験・性能・配布を **experimental** として完成させる。
優先順位は P0 BN254 廃止（#115）、P1 Goldilocks / Plonky3、P2 Pasta / Zakura、
P3 BLS12-381 / Groth16 fallback。本 PR は次を含む。

- P1 Goldilocks PRF の full-digest multi-context profile（revision 3）と
  AIR 8 / AIR 9。
- P1/P2/P3 の PRF secret handling、entropy failure、zeroization の記録。
- P1/P2 external consumer の C ABI / Nim / Node / real Chromium Worker /
  WASI / PocketIC verify-only 統合。
- BLS12-381 v2 の T01–T14 evidence 更新と cross-runtime KAT。
- 性能・資源の profiling / n>=20 統計 / stress / prepared-key 推奨判断。
- docs / CI 索引 / Nimble / PR 説明の同期（S10a）。

**非目標**: 所有権・台帳・資産移行・nullifier uniqueness・note encryption。
BN254 の破壊的廃止（#115）、curve/core/ceremony 本体、production/release
承認。外部監査・第三者 KAT・実資産利用は Gate D のまま。

## 2. 主要変更（S01–S09）

### S01 — Goldilocks PRF full-digest context

- revision 2 の単一 context を残し、revision 3 を別 profile として追加。
  `PRF_MULTI_DOMAIN = "PRF3"`、`PRF_MULTI_MESSAGE_LEN = 5`
  （`[domain, context[0..3]]`）、Pad10 sentinel は rate lane 5。
- 旧 example の 4→1 線形圧縮（`leaf[0] + B*leaf[1] + ...`）を廃止。
  `[0,1,0,0]` と `[2^32,0,0,0]` が同一 context になる collision を回帰 vector
  として固定し、revision 3 では digest が異なることを確認。
- consumer composite は AIR `8 / 1`。trace 128 × 655、symbolic constraints
  2,432、proof は約 521–524 KB（run 依存）。旧 AIR `7 / 1` は
  `(7,1)` / `(7,2)` の全入口で拒否し、alias / fallback はない。
- PRF 単体は AIR `9 / 1`（S09a）。trace 128 × 380、constraints 376、
  proof 377,571 B、descriptor digest
  `eccaad96dacb551919aec483b997db0bc632c2a779830ca0c726f77730ceee82`。

### S02 — 秘密鍵・entropy・zeroization

- P1 `PrfKey` から `Copy` を除去し、明示 `Clone`、redacted `Debug`、
  `Drop` / `Zeroize` / `ZeroizeOnDrop` を実装。
- `generate_with` / `generate` を `Result` 化し、`EntropyFailure` /
  `RejectionExhausted` を返す。OS CSPRNG は native のみ、wasm は
  caller が WebCrypto / getrandom を渡す。
- P1 key policy（全ゼロ、`key[i] + tag[i] == 0`）は API/caller 側であり、
  回路は canonical key を受け入れる。この区別を
  [prf-secret-handling](prf-secret-handling.md) に記録。
- P2 / P3 の zeroization 未実装・秘密値の `Copy` などは **既知のギャップ**
  として記録し、S02 の対象外とした。全メモリ消去・side-channel 定数時間性は
  主張しない。

### S03 — P2 wasm compile

- `examples/zakura-external-circuit` の `zakura-halo2-proofs` を target 別
  依存に分離（native `batch+multicore`、wasm `batch`）。
- `wasm32-unknown-unknown` / `wasm32-wasip1` の check と wasm release build が
  PASS。R08 の 25 errors（`maybe_rayon` / `current_num_threads` /
  `par_chunks_mut`）は解消。
- compile PASS は runtime PASS ではない。runtime は S05 で別に検証。

### S04 — P1 consumer runtime

- AIR 6 / 8 / 9 を wasm adapter、Node / real Chromium module Worker、
  Rust/Nim PocketIC verify-only canister、fixtures、smoke に登録。
- AIR 8 の Chromium Worker prove p95 5,419 ms / verify p95 50 ms、
  PocketIC p95 711,089,979 instructions（5B 内）。AIR 9 は Worker
  prove 3,266 ms / verify 30.8 ms、ICP p95 474,997,446 instructions。
- WASI は AIR 6/8 の一時 verifier で手動 cross-verify PASS。恒久 adapter は
  未整備で CI gate は **NOT MEASURED**。Nim prover も手動 smoke のみ。

### S05 — P2 external circuit runtime

- consumer 側 `external_circuit_ffi!` で composite `0x2_0003` の 5 C ABI
  roots、Nim raw/type-first wrapper、Node / real Chromium Worker、
  WASI verify-only、ICP canister build を追加。core archive に外部 symbol は 0。
- `0x2_0003` は native / C ABI / Nim / Node / Worker / WASI が PASS。
  **ICP runtime は BLOCKED**: `canister_init` の k=14 keygen が PocketIC の
  25 分窓でも完了せず、upstream に VK serialization が無いため prepared VK を
  永続化できない。
- S09a/S09b で PRF 単体 `0x2_0004`（k=8）を追加し、C ABI / Nim / Node /
  Worker / ICP は PASS。WASI は **NOT MEASURED**。

### S06 — 性能収束

- BLS T10 の PK decode を `--split` で分離。native parallel の decode split
  total 8.51 s のうち deserialize 5.64 s（約 66%）、batch check 2.66 s
  （約 31%）。
- production code の改善は採用せず（chunked check / Reader move / 順序変更は
  安全性・status・予算の再設計が必要）、**native/Browser とも prepared key を
  推奨**。canonical T10 は 5 s 目標 **NOT MET**（R11 n=20: serial p95
  20,715 ms / parallel 9,511 ms）。prepared は 3,812 / 1,248 ms で MET。

### S07 — 実メモリ・stress

- native 120 cycles / 6 threads × 40 / T10 2 keys / cap・rollback・in-flight
  release、Browser 2 Workers × 120 cycles・T10 を実行。leak / deadlock / UAF /
  会計不整合なし。T10 予約 33,077,284 B（native）/ 33,077,188 B（WASM）、
  8 handle 317,836,952 B（384 MiB の 79%）。
- RSS と予約の乖離、WASM high-water 非 shrink を記録。

### S08 — 統計的不足の補完

- BLS Nim n=20（setup / prepare / canonical / prepared / verify / 拒否分離）、
  Browser square n=20（全 proof verify、cold prepare p95 40.5 ms）、
  Chromium Worker square n=20、WASI square n=20、PocketIC square n=20 を取得。
- P1 native n=20（prove p95 3,913 ms）、P2 native n=20（1,766 ms）、
  P1 Node/Worker n=20、P2 Node/Worker n=10（時間制約）を取得。
- MET / NOT MET / NOT MEASURED を分離。T10 canonical/Browser T10、
  P1/P2 Browser、P2 n=20、T10 Worker/WASI/ICP n=20、IC heap/ingress、
  mainnet/mobile は未達または未測定。

### S09 — 実 proof・独立参照・KAT

- S09a: P1 AIR 9 の 9 tests、P2 `0x2_0004` の 6 tests。real
  keygen/setup/prove/verify、key/domain/context/output mutation、collision
  vector、wrong descriptor/VK/proof、非canonical 入力を拒否。
- S09b: BLS PRF 7 vector + Poseidon 3 + Merkle32 root を Rust / Nim / Node /
  Chromium Worker で一致。Nim は expected public に束縛した real
  prove/verify、Node/Worker は direct diagnostic KAT。P1 AIR 9 は Node/
  Worker/ICP と direct `prf_multi_digest` 9 vector、P2 `0x2_0004` は
  C ABI/Nim/Node/Worker/ICP。
- **第三者 KAT は NOT FOUND**。self-generated regression と同一 repo 内の
  独立実装 KAT を区別し、外部妥当性・安全性の保証とはしない。

## 3. 破壊的変更と migration

1. **Goldilocks PRF revision 3 / AIR 8**: multi-context は revision 2 と別
   profile。旧 4→1 線形圧縮の AIR 7 は正規経路ではなく、`(7,1)` / `(7,2)`
   は全入口で拒否。旧 AIR 7 の proof/public/descriptor は受理しない。
2. **P1 AIR 9**: PRF 単体用の新 AIR。public は `prf_digest` 4 limb のみ、
   witness は 64 B。AIR 8 composite とは別 descriptor。
3. **P2 `0x2_0004`**: PRF 単体 circuit。composite `0x2_0003` とは独立の
   circuit id / digest / k=8。既存 `0x2_0003` の semantics は変更しない。
4. **key / setup / descriptor の再生成**: 変更した回路は fresh
   setup / keys / manifest / fixtures / 再証明が必要。P1 revision 3 は
   typed 3-element key のままだが context framing が変わる。旧 1-element /
   旧 8-byte key API は存在しない。
5. **prepared-key memory budget（ADR-0123）**: decoded key memory の予約・
   rollback・last Arc Drop 課金を導入。native 384 MiB / Browser 64 MiB の
   予算で、既存 envelope cap 8/64 MiB と 2/16 MiB を維持。旧 API の
   `_key_*` / `_prove_prepared` は復活させない。
6. **旧 v1 / BN254 wire**: BLS v2-only。旧 v1 wire / profile / key は
   fail closed。BN254 の本格廃止は #115 の責務。

## 4. 検証状況（S10a + S10b）

S10b/S10c は履歴的な最終 candidate gate（`s10-final-verification.md` / `s10c-final-verification.md`）。2026-12-14 の PR #127 CI 失敗（F01–F04）を受け、M01–M05 の local 修正・回帰を追加した。以下は local 判定であり、M06 の新しい PR CI は未実行のため **MERGE READY ではない**。

| 系列 | 状態 | 根拠 / 備考 |
|---|---|---|
| S01 P1 AIR 8 real proof / negative | **PASS** | `spend_u128_prf` 7 / matrix 8 / ffi 6 tests、collision regression |
| S02 P1 secret handling | **PASS（P1）** | redacted Debug / zeroize / entropy failure / policy tests。P2/P3 は既知ギャップ |
| S03 P2 wasm compile | **PASS** | wasm32-unknown / wasip1 check + release build |
| S04 P1 target runtime | **PASS** | Node/Worker/ICP/WASI（AIR 6/8/9）、Nim prover AIR 6/8/9 を CI 統合。AIR 3/4 回帰 PASS |
| S05 P2 target runtime | **PASS（ADR-0125 scope）** | native/C ABI/Nim/Node/Worker/WASI（0x2_0003/0x2_0004）、0x2_0004 ICP/WASI PASS。P2 ICP 代表は 0x2_0004、0x2_0003 composite ICP のみ後続 Issue |
| S06 performance convergence | **PASS（計測）** | prepared 推奨。T10 canonical 5 s は NOT MET |
| S07 memory / stress | **PASS** | native/Browser stress、leak/UAF/deadlock なし |
| S08 statistical gaps | **PASS（計測）** | MET / NOT MET / NOT MEASURED を分離。T10 Worker/WASI/ICP n=20 等は未測定 |
| S09a P1/P2 unit real proof | **PASS（native）** | AIR 9 9 tests、`0x2_0004` 6 tests |
| S09b cross-runtime KAT | **PASS（同一 repo）** | BLS 7 PRF + Poseidon 3 + Merkle、P1 9 vector、P2 runtime。第三者 KAT は NOT FOUND |
| S10a docs / CI / Nimble / PR 説明 | **PASS** | 本ファイルと index / Nimble を同期。静的検査は §7 |
| S10b final gate | **PASS（履歴）** | 16 gate strict PASS / FAIL 0、T01–T14 matrix 全 PASS |
| S10c T-A01–A07 | **PASS（履歴）** | strict fail-closed、全 test 接続、制約負例、G2 subgroup、mutation killed 17 / survived 0 |
| M01 Zakura guard | **PASS（local）** | ANSI/CRLF parser、8 target / 61 passed / 1 ignored、73 checks |
| M02/M03 feature contracts | **PASS（local）** | Poseidon1 field-only、BLS hash bench required-features、default 369 passed |
| M04 CI contract | **PASS（local）** | feature contract 20、strict 73、false-green 修正 |
| M05 local regression | **PASS（local）** | 49 実行 / 48 PASS + 順序依存 1 再実行 PASS、T01–T14 全 PASS |
| M06 PR CI | **NOT RUN（blocker）** | commit/push 権限が必要。PR #127 の新 Actions run 未起動 |
| external-git-consumer | **N/A（PR 必須外）** | §0 により下流公開取得は要件外。旧 b6a162e の機構 PASS は履歴 |
| 第三者 KAT / 外部監査 / production | **NONE / NOT APPROVED** | Gate D |

主要な実測値（詳細は各 evidence）:

- BLS T10: estimated 21,808 / actual 21,212 constraints、proof 276 B、
  PK 6,203,284 B、VK 676 B。prepared p95 3,812 ms（serial）/
  1,248 ms（parallel）。R11 n=20。
- BLS cross-runtime T13: 9/9 PASS。PocketIC square 261,399,467 instructions
  （n=20、local replica）。
- P1 AIR 8: 128×655、constraints 2,432、native n=20 prove p95 3,913 ms。
- P1 AIR 9: 128×380、constraints 376、proof 377,571 B、ICP p95
  474,997,446 instructions。
- P2 `0x2_0003`: k=14、custom constraints 42、witness 2,320 B、
  proof 7,744 B。native n=20 prove p95 1,766 ms。
- P2 `0x2_0004`: k=8、witness 96 B、public 1 値、proof 2,848 B、
  ICP 269,656,338 instructions。

**未達 / 未測定（PR 説明に開示）**:

- ICP `0x2_0003` の runtime は BLOCKED（k=14 init / VK serialization 不在）。
  ADR-0125 の maintainer 承認により、P2 ICP の代表は `0x2_0004` とし、
  `0x2_0003` composite ICP のみ後続 Issue に分離する。`0x2_0003` の他 target は
  必須のまま PASS。
- P1 AIR 9 の WASI runtime、Nim prover CI、P2 `0x2_0004` の WASI は S10 追補で
  PASS。
- mainnet ICP、mobile 実機、macOS arm64、非 Chromium engine は NOT MEASURED。
- T10 Worker/WASI/ICP n=20、Browser T10 cold 分布、IC heap/ingress 分離は
  NOT MEASURED。
- BLS T10 canonical、P1 Node/Worker、P2 Browser は 5 s 目標 NOT MET。
- P2/P3 の secret zeroization は既知ギャップ。

## 5. CI / consumer 索引

### 5.1 追加・更新した entry point

- `rustcrypto.nimble`:
  - 新規 `testZakuraExternalRuntime` → `bash ci/test_zakura_external_runtime.sh`。
  - 既存 `benchGroth16Bls12381NimHash`、`benchP1P2PrfComposites`、
    `benchBrowserPrepared` の説明・数値は変更しない。
- `ci/test_zakura_external_runtime.sh`（S05/S09b で追加）:
  C ABI staticlib / root ownership、Node + real Chromium Worker、WASI
  verify-only、Nim C ABI、ICP canister build、`0x2_0004` canister を実行。
  ICP `0x2_0003` は best-effort で `BLOCKED` を記録し、他 target の PASS を
  失わない。既定で重い P2 n=20 bench は `ZAKURA_EXTERNAL_RUN_BENCH=1` の
  opt-in。
- `ci/test_plonky3_application.sh`:
  AIR 6/8/9 の fixture 存在/checksum と application tests を含む。web / ic
  script は `web/plonky3-external-air/smoke.mjs` の AIR 9 case と
  `web/plonky3-ic/smoke.cjs` の `prf_unit` fixture を実行する。
- **未配線**: `ci/test_zakura.sh` は `test_zakura_external_runtime.sh` をまだ
  直接呼ばない。重複実行を避けるため、S10b で (a) `ci/test_zakura.sh` から
  呼ぶ、(b) Nimble 専用タスクに留める、(c) affected gate のみ追加、のいずれ
  かを決めて配線する。本 S10a では実行中 script を変更していない。

### 5.2 ブランチ内ライブラリ利用・上流依存

当該 candidate を checkout し、同ブランチの library を local path/ビルド済み archive 経由で利用する examples/tests を実行または既存同一 source/lock/feature の evidence を照合する。`ci/test_plonky3_application.sh`（fresh AIR/consumer、web/ic 含む）と Zakura/BLS のローカル試験を利用。上流依存の lockfile/feature/target/ライセンスと manifest/verify-only を確認。external-git consumer（`PLONKY3_EXTERNAL_GIT_SHA`）は設定不要で、SKIP は N/A として扱う。第三者 downstream compatibility・公開配布は #124 の受け入れ条件外。既存試験は維持する。

## 6. 残リスク / blockers

1. **ICP `0x2_0003` runtime BLOCKED**: k=14 keygen が PocketIC の init 窓で
   完了しない。upstream に VK canonical serialization が無く、prepared VK を
   canister 間で永続化できない。再開条件は VK serialization / 高速 VK 導出 /
   実ネット相当上限での正式計測。build と symbol closure の PASS を runtime
   PASS と扱わない。
2. **P1 WASI / Nim prover / P2 unit WASI の未統合**: 恒久 adapter / CI が
   無い。NOT MEASURED を PASS としない。
3. **Gate D 未了**: 第三者 KAT、独立 cryptanalysis、外部監査、ceremony /
   key provenance、release / production 承認。実資産利用は不可。
4. **性能**: BLS T10 canonical / Browser T10 / P1 Browser / P2 Browser は
   5 s 目標未達。prepared を推奨するが、SLA 保証ではない。
5. **統計の限界**: 単一 host・単一 run・記述統計。P2 Node/Worker は n=10、
   T10 Worker/WASI/ICP と mainnet/mobile は NOT MEASURED。
6. **既知の secret handling ギャップ**: P2 `Fp` key の `Copy` / zeroization /
   Debug redaction、P3 `Fr` key の専用 zeroization。P1 trace の成功経路は
   `RowMajorMatrix` の Drop に委ねられ、全メモリ消去を保証しない。
7. **旧 profile / wire の拒否**: 旧 AIR 7、BLS v1、BN254 legacy の扱いを
   再解釈しない。BN254 本格廃止は #115。

## 7. 静的検査（S10a で実行）

- docs link 検査（コード片を除外）。
- `bash -n` 既存 CI（変更していない script を含む）。
- `nimble tasks` で新規 `testZakuraExternalRuntime` を確認。
- `git diff --check`。
- `git status --short` で秘密 / fixture / 生成物（`target/`、`dist/`、
  vendor archive、`.diff` 等）の混入を監査。
- 重い gate（cargo test / web / ICP / stress / benchmark）は S10b が実行する。
  本 S10a では実行していない。

## 8. Gate D / production 非承認

- 本 PR は experimental であり、production 承認ではない。
- Gate D（第三者 KAT、独立 cryptanalysis、外部監査、ceremony/key
  provenance、release 承認）は未了。
- 全ての KAT は self-generated regression または同一リポジトリ内の独立実装
  であり、第三者 KAT ではない。単一 field 出力を strict 128-bit と表示しない。
- PocketIC は mainnet ではない。mobile / macOS 実機も未測定。

## 9. 後続 Issue 候補

1. BLS T10 canonical decode の安全な高速化（deserialize / point recovery）。
2. Browser T10 cold 分布と T10 Worker/WASI/ICP n=20。
3. P2 ICP `0x2_0003` の VK canonical serialization / init 予算。
4. P1 AIR 9 WASI adapter / Nim prover CI、P2 `0x2_0004` WASI。
5. P2 Node/Worker n=20 の nightly / manual 分離。
6. P2/P3 secret handling（zeroization / redacted Debug / entropy Result）。
7. mainnet ICP / mobile / macOS arm64 runner と実測。
8. Gate D の第三者 KAT / 外部監査 / ceremony。

## 10. 参照

- [docs index](../README.md)
- [ADR-0124](../adr/ADR-0124-goldilocks-full-digest-prf-context.md)
- [ADR-0125](../adr/ADR-0125-p2-icp-verify-only-scope.md)
- [h6-t01-t14-evidence](h6-t01-t14-evidence.md)
- [p1-p2-prf-target-matrix](p1-p2-prf-target-matrix.md)
- [prf-independent-kat](prf-independent-kat.md)
- [prf-secret-handling](prf-secret-handling.md)
- [prf-unit-real-proof](prf-unit-real-proof.md)
- [p1-prf-target-runtime](p1-prf-target-runtime.md)
- [pasta-prf-target-runtime](pasta-prf-target-runtime.md)
- [s06-performance-convergence](s06-performance-convergence.md)
- [s08-statistical-gaps](s08-statistical-gaps.md)
- [s09b-bls-kat](s09b-bls-kat.md)
- [s09b-p1-p2-kat](s09b-p1-p2-kat.md)
- [s10-final-verification](s10-final-verification.md)
- [s10c-ci-fail-closed](s10c-ci-fail-closed.md)
- [s10c-test-integration](s10c-test-integration.md)
- [s10c-constraint-negatives](s10c-constraint-negatives.md)
- [s10c-g2-decode](s10c-g2-decode.md)
- [s10c-mutation-testing](s10c-mutation-testing.md)
- [s10c-final-verification](s10c-final-verification.md)
- [m01-zakura-test-guard](m01-zakura-test-guard.md)
- [m02-m03-feature-contracts](m02-m03-feature-contracts.md)
- [m04-ci-contract](m04-ci-contract.md)
- [m05-local-regression](m05-local-regression.md)
- [pr127-merge-verification](pr127-merge-verification.md)

**LOCAL FIXES READY / NOT MERGE READY**（2026-12-14）。M01–M05 は local で PASS（T01–T14 全 PASS、mutation killed 17 / survived 0）だが、M06 の新しい PR #127 CI run は commit/push 権限が必要なため未実行。external-git consumer・下流公開取得は N/A、P2 `0x2_0003` ICP は ADR-0125 に従い承認済み例外。merge/release/production 承認ではない。
