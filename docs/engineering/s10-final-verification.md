# S10b: 最終候補の検証と PR 準備（#124）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **NOT PR READY（2026-12-14 方針更新）**。最新の判定は §15 を参照。以下の §1–14 は実行時の履歴であり、当時の SKIP/BLOCKED/PASS を保存する。external-git consumer 最終 SHA は現在の PR 必須範囲外（N/A）。P2 composite ICP は ADR-0125 に従い分離済み。

- 検証開始: 2026-12-12T19:58Z / 最終 gate 終了: 2026-12-12T22:46Z
- 対象 commit: `b6a162ecae5affbf870b70861ffb197466aa0fdc`（HEAD）
- working tree: **dirty**。検証時点で tracked modified 52 ファイル /
  untracked 45 ファイル（`git status --porcelain -uall`。本 doc 追加後は
  untracked 46）。S01–S09 の既存変更に
  加え、S10a が `docs/README.md`、`docs/engineering/{h6-t01-t14-evidence,
  p1-p2-prf-target-matrix,pasta-prf,prf-independent-kat,pr-description}.md`、
  `rustcrypto.nimble`、branch rule を同時編集している。本 S10b は **ソース・
  tests・ci・web・archives.json・docs/README・branch rule を変更していない**。
- toolchain: `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1` /
  Nim 2.2.12 / nimble 0.24.1 / Node v24.22.1 / wasm-bindgen-cli 0.2.129 /
  Chromium 158.0.8127.18（Playwright）/ pocket-ic-server 16.0.0
  （`@dfinity/pic` 0.25.0）/ clang 21.1.8。
- hardware: AMD EPYC Processor (with IBPB)、8 vCPU（1 thread/core）、
  Linux 7.0.0-42-generic x86_64、メモリ 23 GiB。macOS arm64 / mobile 実機 /
  mainnet ICP は対象外。
- lock: `rustcrypto-ffi/Cargo.lock` SHA-256
  `b65c4249ff2bd8cc451b35bc957dacb1db844551e62c6a07741df9063a8b7234`。
- 再現時の環境変数: 既に provision 済みの依存を使うため
  `BLS12381_BROWSER_DEPS_INSTALLED=1`、`ZKP_RUST_WASM_TARGETS_INSTALLED=1`、
  `GROTH16_BROWSER_DEPS_INSTALLED=1` を指定した（`npm ci` /
  `playwright install` は実行していない）。`CARGO_TARGET_DIR` は
  `/application/rustcrypto-ffi/target` を共有した。

> 数値はすべて実行ログからの転記であり、捏造した値はない。proof は OS CSPRNG
> を使うため長さ・ハッシュは実行ごとに変わり得る。PocketIC は local replica
> であり mainnet の quote ではない。

## 1. gate 結果一覧

| # | gate | command | exit | 所要 | 判定 |
|---:|---|---|---:|---:|---|
| 1 | BLS 中核（S07 stress 含む） | `bash ci/test_groth16_bls12381.sh` | 0 | 2,675 s | **PASS** |
| 2 | BLS square web/WASI/Browser/ICP | `bash ci/test_groth16_bls12381_web.sh` | 0 | 15 s | **PASS** |
| 3 | BLS T10/PRF web/WASI/Browser/ICP | `bash ci/test_groth16_bls12381_prf_web.sh` | 0 | 273 s | **PASS** |
| 4 | BLS fuzz/robustness | `bash ci/test_groth16_bls12381_fuzz.sh` | 0 | 50 s | **PASS** |
| 5 | P1 application 総合 | `bash ci/test_plonky3_application.sh` | 0 | 1,307 s | **PASS**（external-git のみ SKIP） |
| 6 | P1 application web/Worker | `bash ci/test_plonky3_application_web.sh` | 0 | 260 s | **PASS** |
| 7 | P1 application PocketIC | `bash ci/test_plonky3_application_ic.sh` | 0 | 52 s | **PASS** |
| 8 | P2 Zakura native/Nim | `bash ci/test_zakura.sh` | 0 | 97 s | **PASS** |
| 9 | P2 external runtime matrix | `bash ci/test_zakura_external_runtime.sh` | 0 | 504 s | **PASS（`0x2_0003` ICP は BLOCKED）** |
| 10 | 既存 Groth16/BN254 web | `bash ci/test_groth16_web.sh` | 0 | 9 s | **PASS** |
| 11 | Poseidon2 wasm | `bash ci/test_poseidon2_wasm.sh` | 0 | 144 s | **PASS** |
| 12 | archive split / root ownership | `RUSTCRYPTO_ARCHIVE_SPLIT_REBUILD=1 bash ci/test_archive_split.sh` | 0 | 24 s | **PASS** |
| 13 | release consumer（初回） | `bash ci/test_release_consumer.sh` | **1** | 852 s | **FAIL（disk full。環境要因）** |
| 13b | release consumer（再実行） | 同上 | 0 | 866 s | **PASS** |
| 14 | migration priority + profile KAT | `RUN_PROFILE_TESTS=1 bash ci/test_migration_priority.sh` | 0 | 214 s | **PASS** |
| 15 | Zakura consumer | `bash ci/test_zakura_consumer.sh` | 0 | 100 s | **PASS** |
| 16a | Zakura verify-only closure | `bash ci/test_zakura_verifyonly.sh` | 0 | 64 s | **PASS** |
| 16b | Zakura wasm archive | `bash ci/test_zakura_wasm_archive.sh` | 0 | 98 s | **PASS** |
| 17 | 静的検査 | `git diff --check` / `bash -n` / YAML・JSON / docs link / `nimble tasks` | 0 | — | **PASS** |
| 18 | feature closure / symbol | gate 1 の `cargo tree`・`nm`、gate 5/9 の root 検査 | 0 | — | **PASS** |
| 19 | fresh consumer / source pin | gate 5 の path-based fresh consumer / fresh AIR、gate 13 | 0 | — | **PASS（external-git は SKIP）** |
| 20 | working tree / merge 監査 | `git merge-tree`、`git status -uall`、`git diff --check` | 0 | — | **PASS** |

gate 13 の初回 FAIL は `nimble install` 中に `Error: errno: 28 No space left
on device` で停止したもので、ディスク使用率 100% が原因である。旧 `/tmp/opencode`
のキャッシュ・過去セッションの target を削除して空きを確保した後、同じ
candidate で再実行し PASS した（コード・テストの失敗ではない）。

## 2. BLS12-381 / Groth16

### 2.1 gate 1: 中核回帰（PASS / 2,675 s）

| 検査 | 結果 |
|---|---|
| verifier-only dependency isolation（`cargo tree`） | PASS。`ark-bn254` / `ark-r1cs-std` / legacy `full` / prover feature 不在 |
| verifier-only archive root | PASS。`verify` / `vk_validate` / `proof_validate` のみ、prove/setup/legacy BN254 root 不在 |
| default full isolation | PASS。Groth16/BLS の archive・legacy root を生成しない |
| wasm32-unknown-unknown / wasip1 | PASS（verifier / full+prover / prover-only の 3 通り） |
| Rust verifier/prover `--lib`（no-default） | **23 passed / 0 failed**（146.29 s） |
| Rust full+prover `--lib`（BN254 との cross-reject 含む） | **24 passed / 0 failed**（135.96 s） |
| Poseidon/Merkle32 gadget | **9 passed / 0 failed**（1.30 s） |
| canonical RCCIRB2 setup/prove | **19 passed / 0 failed**（1,872.42 s） |
| canonical C ABI（prepared key 含む） | **18 passed / 1 ignored / 0 failed**（108.32 s） |
| v2 prepared-key lifecycle/cap/concurrency | **6 passed**（115.41 s） |
| prepared-key memory / rollback | **5 passed**（4.00 s） |
| S07 prepared-key stress（120 cycles / 6 threads / T10 cap） | **5 passed**（49.24 s） |
| PK decode canonical/subgroup/infinity 負例 | **4 passed**（2.65 s） |
| v1 circuit/key/proof/VK rejection | **5 passed**（0.02 s） |
| RCCIRB2/PRF deterministic fuzz | **7 passed**（49.05 s） |
| Nim verifier/prover（vendor bundle 同期後） | PASS |

T10 の制約数は estimated 21,808 / actual 21,212（`<= 32,768`）で、期待値
`21,212` の frozen assert を通過した。inventory は
`bn254_refs=268 / bls12381_refs=159`。

### 2.2 gate 2: square fixture の web/WASI/Browser/ICP（PASS / 15 s）

- Node WASM: prepare 32.86 ms / 2 回目 16.72 ms、first prove 48.05 ms /
  cached 31.66 ms、proof 276 B、prepared 3,320 B。
- 実 Chromium module Worker（COOP/COEP なし、single-thread）: prepare
  30.2 ms、first prove 43.9 ms / cached 29.2 ms、`witnessZeroized=true`。
- WASI verify: honest / tampered / wrong input を区別して PASS。
- PocketIC: verifier instructions **261,303,929**、malformed / tampered /
  wrong public を拒否。
- T01 direct KAT: PRF 7 vector + Poseidon 3 vector + Merkle32 root が
  Node / Worker で Rust native と一致（root
  `7380346e644c7ac0783d8c80ce7bd2aa8697742d434e40db5966eb552faf78d6`）。

### 2.3 gate 3: T10 単一 proof の web/WASI/Browser/ICP（PASS / 273 s）

- fixture: `PROFILE=rccirb2-h3-poseidon-keyed-sponge-prf`、circuit 836 B、
  proof 276 B、public 160 B、witness 4,480 B、PK 6,203,284 B、VK 676 B、
  estimated constraints 21,808。
- Node WASM: prepare 60,589.6 ms、first prove 12,298.8 ms / cached
  11,554.5 ms、WASM high-water 103,350,272 B、peak RSS 173,252 KiB。
- 実 Chromium Worker: prepare 58,704 ms、first prove 11,893.5 ms /
  cached 11,814.5 ms、WASM high-water 83,165,184 B。
- PocketIC: verifier instructions **326,871,560**（5B 以内）、
  malformed / tampered を拒否。
- Node ↔ Worker の proof は毎回異なり、両方向の cross-verify が PASS。
- T01 KAT は Node / Worker とも一致。

### 2.4 gate 4: fuzz（PASS / 50 s）

`7 passed / 0 failed`。non-canonical field、parser robustness、PRF/T10 の
resource cap、ランダム秘密 witness の prove が panic しないことを確認した。

## 3. P1（Goldilocks / Plonky3）

### 3.1 gate 5: application 総合（PASS / 1,307 s）

`report.txt` の内訳:

- PASS: framework-boundary / rust-library-plonky3 / external-air-prover-tests /
  external-air-verify-only-tests / fixtures / bundle-prover /
  bundle-verify-only / nim-application / nim-application-typed /
  nim-application-provider / nim-application-coexistence /
  nim-application-verify-only / nim-application-contracts / web-worker /
  minimal-deps / ic-pocket-ic / fresh-consumer / bundle-tamper /
  fresh-air-consumer / fresh-consumer-wasm。
- **SKIP**: external-git-consumer（`PLONKY3_EXTERNAL_GIT_SHA` 未設定。
  published full SHA が必要で、PASS ではない）。

fixtures は 7 pair（deposit / deposit_v2 / spend / spend_v2 / spend_u128 /
spend_u128_prf / prf_unit）を生成し、各 proof を生成時に native verify した。
verify-only bundle から `rustcrypto_plonky3_app_prove` が除かれていること、
manifest tamper が fail closed になること、別 AIR id/revision の fresh
consumer が動くことを確認した。

### 3.2 gate 6: web/Worker（PASS / 260 s）

runtime wasm は 3,291,589 B（section 除去前 4,192,862 B、delta -901,273 B）。
Chromium Worker の 1 sample:

| case | proof bytes | prove p95 | verify p95 |
|---|---:|---:|---:|
| deposit | 919,547 | 9,848.4 ms | 104.2 ms |
| spend | 997,275 | 10,074.6 ms | 102.1 ms |
| deposit_v2 | 442,555 | 4,574.3 ms | 59.2 ms |

AIR 3/4/6/8/9 と各 negative を含む smoke が PASS。Node と実 Worker の
cross-verify、`prf_multi_digest` の 9 vector direct KAT も含む。

### 3.3 gate 7: PocketIC verify-only（PASS / 52 s）

Rust / Nim canister の p95 verifier instructions（両者同値）:

| AIR | p95 instructions | proof bytes |
|---|---:|---:|
| deposit | 1,097,106,481 | 919,995 |
| spend | 1,288,711,444 | 997,019 |
| deposit_v2 | 657,073,137 | 443,579 |
| spend_v2 | 727,902,246 | 485,947 |
| spend_u128 | 687,534,840 | 519,755 |
| spend_u128_prf (AIR 8) | 709,167,331 | 522,923 |
| prf_unit (AIR 9) | 482,604,451 | 378,211 |

全て 5B instructions 以内。verify-only canister に prover / wasm-bindgen
symbol が無いことを `llvm-nm` で確認した。

## 4. P2（Pasta / Zakura）

### 4.1 gate 8: native/Nim（PASS / 97 s）

- Rust zakura unit: **74 passed**（2.09 s）
- verifier-only unit: **33 passed**（0.17 s）
- codec property: **4 passed**（0.07 s）
- application fixture: **1 passed**（11.85 s）
- external circuit PRF: **6 passed**（0.00 s）+ **14 passed**（10.65 s）
- Nim integration / umbrella import smoke: PASS
- full+zakura staging を split し、vendor へ同期（native bundle 35 archives /
  763 unique objects / 189 roots / 82,521,652 B）。

### 4.2 gate 9: external runtime matrix（EXIT 0 / 504 s）

`runtime-summary.json`:

```json
{"chrome":"PASS","icp":"BLOCKED (see docs/engineering/pasta-prf-target-runtime.md)",
 "icpPrfUnit":"PASS","node":"PASS","wasi":"PASS","nim":"PASS",
 "cAbi":"PASS","p2Bench":"SKIPPED"}
```

- consumer C ABI roots は 10 個（`zakura_external_prf_*` 5 +
  `zakura_external_prf_unit_*` 5）で、core archive への漏れは 0。
- Node: prepare 63,152.4 ms / prove 33,403.9 ms。
- 実 Chromium Worker: prepare 63,189.7 ms / prove 34,523.1 ms /
  verify 489.2 ms。`0x2_0004` は prepare 612.7 ms / prove 453.7 ms。
- WASI verify-only、Nim C ABI（`0x2_0003` / `0x2_0004`）: PASS。
- ICP `0x2_0003`（composite, k=14）: **BLOCKED**。`canister_init` の
  k=14 keygen が PocketIC の 120 s poll 窓内に完了しない（既知 blocker）。
- ICP `0x2_0004`（PRF unit, k=8）: **PASS**。canister 1,342,654 B、
  honest verifier instructions 269,440,788、negative は status 8 / -100。
- P2 n=20 benchmark は opt-in 未設定のため **SKIPPED**（PASS ではない）。

## 5. 既存機能・配布

- gate 10 `test_groth16_web.sh`: PASS（9 s）。Browser 71.8 ms、WASI 39.8 ms、
  Node 78.7 ms、PocketIC verifier instructions 133,409,264。
- gate 11 `test_poseidon2_wasm.sh`: PASS（144 s）。Poseidon2/BN254 の wasm
  archive・symbol・WASI/plain wasm runtime KAT。
- gate 12 `test_archive_split.sh`（rebuild あり）: PASS（24 s）。native
  manifest は 35 archives / 189 roots、wasm32-unknown / wasip1 は
  34 archives / 159 roots。sha256 単独・複数方式・umbrella の 3 consumer が
  重複/未解決なしでリンクし、未使用コードが残らないことを `nm` で確認。
- gate 13b `test_release_consumer.sh`: PASS（866 s）。native /
  wasm32-unknown-unknown / wasm32-wasip1 の bundle を隔離 Nimble
  (`NIMBLE_DIR`) へ install し、手動 `--passL` なしで sha256 + halo2 consumer
  が動作。`verification: true`。
- gate 14 `test_migration_priority.sh`（`RUN_PROFILE_TESTS=1`）: PASS
  （214 s）。`minimal,plonky3` / `minimal,zakura` /
  `minimal,groth16-bls12381` は `ark-bn254` 非依存、BLS fallback は opt-in、
  BN254 legacy は 17 ファイルの allowlist 内。profile KAT は
  **59 / 49 / 32 passed**。
- gate 15 `test_zakura_consumer.sh`: PASS（100 s）。リポジトリ外 consumer の
  prepare/prove/verify と負例。
- gate 16a `test_zakura_verifyonly.sh`: PASS（64 s）。verify-only archive に
  内部 prover symbol が無いこと。
- gate 16b `test_zakura_wasm_archive.sh`: PASS（98 s）。wasm32 archive
  35 archives / 706 unique objects / 189 roots / 39,688,722 B、
  zakura roots 30。archive/compile check であり Browser runtime ではない。

## 6. 静的検査・依存・ライセンス・差分監査

### 6.1 静的検査（gate 17）

- `git diff --check`: EXIT 0。
- `bash -n ci/*.sh`: 全 script 構文 OK。
- `.github/workflows/*.yml` の YAML parse、tracked `*.json` 14 ファイルの
  JSON parse: 失敗 0。
- docs 相対リンク: fenced/inline code を除いて 1,181 リンクを検査し
  **missing 0**。
- `nimble tasks`: EXIT 0（33 行）。S10a が追加した
  `testZakuraExternalRuntime` を含む。

### 6.2 依存・feature closure（gate 18）

- gate 1 の `cargo tree --locked --no-default-features --features
  groth16-bls12381 -e features,no-dev` で verifier-only graph に
  `ark-bn254` / `ark-r1cs-std` / legacy `full` / prover feature が無いことを
  確認。
- `nm -g --defined-only` で verifier archive の root が
  `verify` / `vk_validate` / `proof_validate` のみ、prover archive が
  canonical な prover/prepared root のみで、retired v2/key/prove_prepared
  root を持たないことを確認。
- P1 verify-only bundle から `rustcrypto_plonky3_app_prove` が不在。
- P2 consumer archive は 10 roots をちょうど所有し、core archive への
  external symbol 漏れは 0。ICP verify-only canister に prover symbol なし。
- `rustcrypto-ffi/Cargo.lock` で main から追加された crate は
  `bellpepper`, `bellpepper-core`, `blake2s_simd`, `blstrs`,
  `byte-slice-cast`, `neptune`, `trait-set`。license は
  MIT/Apache-2.0 または MIT（`blstrs` 0.7.1 は MIT/Apache-2.0）。
  GPL/AGPL 等の copyleft は無い。ライセンス全文の再配布物監査は未実施。

### 6.3 main 差分・merge（gate 20）

- `main` = `0e21e66035b5c6fce11642516c94cf9d56a77ef8`（#126）。HEAD は
  main の子孫で **22 commits ahead**。
- `git merge-tree --write-tree main HEAD` は EXIT 0（merge conflict なし）。
  未コミット変更は commit ではないため、merge-tree はコミット済み範囲の
  検査である。
- `git diff --stat main...HEAD`: 174 files changed、+46,264 / -1,491。
- working tree 監査: `target/`、`dist/`、`vendor/`、`node_modules/`、
  vendor archive、`.diff`、`.wasm`/`.a`/`.rlib`、秘密鍵・`.env`・
  `id_rsa` 等の混入は **none**。変更はソース・tests・docs・ci・web・
  example のテキストと、review 対象の新規 source/doc のみ。
- `git add` / `git commit` は実行していない。

## 7. 既知の FAIL / BLOCKED / SKIP / NOT MEASURED

### PR をブロックするもの

1. **P2 ICP `0x2_0003`（k=14）**: PocketIC の `canister_init` が k=14 の
   keygen を 120 s 窓内に完了できず **BLOCKED**。upstream に VK の canonical
   serialization が無いため prepared VK の永続化もできない。G2 の必須経路。
   再開条件: VK canonical serialization、高速 VK 導出、または実ネット相当の
   keygen 上限の設計。詳細は
   [pasta-prf-target-runtime](pasta-prf-target-runtime.md) §7。
2. **external-git consumer**: published full SHA が無いため **SKIP**。
   path-based fresh consumer / fresh AIR / release consumer は PASS だが、
   published source pin の検証を PASS とは扱わない（G4）。
3. **`ci/test_zakura_external_runtime.sh` の恒久配線**: 本 S10b の許可
   ファイルは本 doc のみで `ci/*` を変更できないため、
   `ci/test_zakura.sh` への配線を実施していない。CI 配線そのものは未了。
4. **P1 AIR 9 の WASI runtime**: 恒久 adapter が無く **NOT MEASURED**
   （compile PASS を runtime PASS としない）。
5. **P1 Nim prover**: AIR 6/8/9 の Nim prover wrapper は恒久 CI 未統合
   （Nim canister の verify は PASS）。S04 の手動 evidence のみ。

### PR 後に残すもの（§5）

- 第三者 KAT / 独立 cryptanalysis / 外部監査 / ceremony・key provenance:
  **NOT FOUND / NOT CLAIMED**（Gate D）。
- mainnet ICP、mobile 実機、macOS arm64 実機: **NOT MEASURED**。
- BLS T10 の cold 分布、T10 の Chromium Worker / WASI / PocketIC n=20、
  IC heap / ingress 分離、P2 n=20、P1 Worker の tampered 拒否コスト:
  **NOT MEASURED**（S08 に記録済み）。
- 性能目標: BLS T10 canonical / Browser T10 cached は **NOT MET**。
  prepared を推奨経路とする S06 の採否判断を維持。
- P2 n=20 benchmark は opt-in のため本 gate では **SKIPPED**。

### 実行できなかった / 実行しなかった gate

| 項目 | 理由 | 再開条件 |
|---|---|---|
| external-git consumer | published full SHA 不在 | 公開済み SHA を `PLONKY3_EXTERNAL_GIT_SHA` に設定 |
| P2 ICP `0x2_0003` runtime | k=14 init が完走しない | VK serialization / 高速 keygen / 実ネット上限 |
| P2 n=20 bench | `ZAKURA_EXTERNAL_RUN_BENCH` 未設定 | `=1` で再実行 |
| mainnet / mobile / macOS arm64 | 実機・権限・cycles なし | 実環境の確保 |
| BLS T10 cold / T10 Worker・WASI・ICP n=20 | S08 の NOT MEASURED を維持 | 専用 harness と予算 |
| 第三者 KAT / 外部監査 / Gate D | 外部依頼なし | 監査・KAT の受領 |
| Windows | project.mdc の対象外 | 対象環境拡大時 |

## 8. G1–G5 判定（AND）

| gate | 判定 | 根拠 |
|---|---|---|
| **G1** Safety/correctness | **PASS（条件付き）** | S01/S02/S07/S09 完了。T10 estimated 21,808 / actual 21,212、stress 5 tests、fuzz 7、v1/AIR 7/非canonical は fail closed。P2/P3 の secret handling 既知ギャップは開示済みで、新たな重大欠陥は検出されなかった |
| **G2** Runtime | **未達** | P1 は native/C ABI/Nim/Node/Worker/PocketIC PASS だが AIR 9 WASI は NOT MEASURED、P2 は `0x2_0003` ICP が **BLOCKED**。必須経路の未解決 BLOCKED があるため不通過 |
| **G3** Evidence | **PASS（条件付き）** | S06/S08 完了。MET / NOT MET / NOT MEASURED を分離し、prepared 推奨・後続改善 6 項目・資源上限を記録。未達性能を SLA として隠していない |
| **G4** Regression | **未達** | 実行可能な CI 相当 gate は全て PASS したが、external-git consumer が SKIP、`ci/test_zakura.sh` への runtime gate 配線が未了。S10b の受入条件を完全には満たさない |
| **G5** Final audit | **未達** | G2/G4 が未達で、ICP `0x2_0003` BLOCKED と未配線が残る。S01–S10 の未完了 0 にはできない |

**総合: NOT PR READY。** G1–G5 は AND 条件であり、G2/G4/G5 が未達。
ICP `0x2_0003` の init blocker が解消し、external-git consumer の source pin
検証と CI 配線が完了するまで PR READY にしない。

## 9. PR 説明案（ドラフト）

> タイトル: `feat(zkp): #124 experimental Poseidon/Merkle32/PRF gadgets for
> Goldilocks, Pasta and Groth16/BLS12-381`
>
> ## Summary
> - field-native PRF（ADR-0117 C）と full-digest context（ADR-0124）を
>   Goldilocks / Pasta に実装し、P1 AIR 8/9 と P2 `0x2_0003`/`0x2_0004` を
>   native Rust / C ABI / Nim / Node / 実 Chromium Worker / WASI / PocketIC の
>   対応 target で検証した。
> - Groth16/BLS12-381 は `RCCIRB2` / `RCG16B2K/P/V`（codec/profile 2）に
>   v2 専用化し、v1 を全入口で fail closed にした。T10 は 2 Merkle32 +
>   2 PRF + u128 conservation を単一 proof で実現（estimated 21,808 /
>   actual 21,212）。
> - prepared-key のメモリ予算・stress・rollback、PK decode の内訳計測、
>   S06/S08 の採否判断と後続改善を記録した。
>
> ## Verification（本 PR の最終 candidate）
> | gate | result |
> |---|---|
> | BLS core / stress / fuzz | PASS |
> | BLS square / T10 web + WASI + Browser + PocketIC | PASS |
> | P1 application / web / PocketIC | PASS（external-git は SKIP） |
> | P2 zakura / external runtime matrix | PASS（`0x2_0003` ICP は BLOCKED） |
> | Groth16/BN254 web、Poseidon2 wasm | PASS |
> | archive split / release consumer / migration / consumers | PASS |
> | static / docs / license / merge / working tree | PASS |
>
> ## Known limitations
> - P2 `0x2_0003` の PocketIC `canister_init`（k=14 keygen）は **BLOCKED**。
>   VK serialization 不在のため prepared VK を永続化できない。
> - P1 AIR 9 の WASI runtime と P1 Nim prover は NOT MEASURED / CI 未統合。
> - external-git consumer は published full SHA 不在で SKIP。
> - T10 canonical / Browser T10 cached は性能目標 NOT MET（prepared 推奨）。
> - 第三者 KAT・外部監査・ceremony・mainnet・mobile は未実施（Gate D / §5）。
>
> ## Non-goals
> - merge / release / production 承認ではない。experimental profile であり、
>   ownership・nullifier uniqueness・note encryption は対象外。

## 10. 残リスク

- ICP `0x2_0003` の未検証は、P2 composite の canister 経路が実環境で
  動くことを保証しない。k=8 の `0x2_0004` PASS を composite の代替にしない。
- local PocketIC の instructions / cycles は mainnet の保証ではない。
- Browser は Chromium 158 の single-thread のみ。COOP/COEP・
  SharedArrayBuffer・他 engine・mobile は未検証。
- P2/P3 の secret handling は Rust/Drop/Zeroize の範囲を超える
  （JS コピー・allocator 残留・WASM high-water 非 shrink）保証をしない。
- performance の p50/p95 は単一 host・限られた sample の記述統計であり、
  再現保証・信頼区間ではない。
- 依存ライセンスは主要追加 crate の SPDX を確認したが、配布物の
  ライセンス全文同梱・SBOM は未整備。
- S10a の doc 編集と本 S10b は同じ working tree で並行しており、本記録の
  対象は上記 snapshot である。以後の doc/nimble 変更は再検証対象になり得る。

## 11. raw log

すべて repo 外の `/tmp/opencode/s10b/` に保存した（`git add` 対象外）。

| log | 内容 |
|---|---|
| `01_bls_core.log` | gate 1（BLS 中核 + S07 stress） |
| `02_bls_web.log` / `02_bls_web_artifacts/` | gate 2 |
| `03_bls_prf_web.log` / `03_bls_prf_web/` | gate 3（T10、matrix JSON 含む） |
| `04_bls_fuzz.log` | gate 4 |
| `05_plonky3_app.log` / `05_plonky3_app_artifacts/` | gate 5（`report.txt`, fixtures, measurements） |
| `06_plonky3_web.log` / `06_plonky3_web_artifacts/` | gate 6（`worker-metrics.json`） |
| `07_plonky3_ic.log` / `07_plonky3_ic_artifacts/` | gate 7（`measurements.json`） |
| `08_zakura.log` | gate 8 |
| `09_zakura_runtime.log` / `09_zakura_runtime_artifacts/` | gate 9（`runtime-summary.json`） |
| `10_groth16_web.log` | gate 10 |
| `11_poseidon2_wasm.log` / `11_poseidon2_artifacts/` | gate 11 |
| `12_archive_split.log`, `12b_archive_split_rebuild.log` | gate 12 |
| `13_release_consumer.log`（FAIL）, `13b_release_consumer.log`（PASS） | gate 13 |
| `14_migration_priority.log` | gate 14 |
| `15_zakura_consumer.log` | gate 15 |
| `16a_zakura_verifyonly.log`, `16b_zakura_wasm_archive.log` | gate 16 |
| `17_static.log`, `nimble-tasks.txt` | gate 17 |
| `18_licenses.log`, `metadata-all.json` | gate 18（license） |
| `20_merge_audit.log`, `20_worktree_audit.log` | gate 20 |

補足: gate 13 の初回失敗でディスクが 100% になったため、過去セッションの
`/tmp/opencode` キャッシュ（`s04-*`, `s09b-app`, `target-s01/s06/s07` 等）を
削除して再実行した。repo 内のファイルは削除していない。

## 12. 本作業で変更したファイル

- `docs/engineering/s10-final-verification.md`（本ファイル、新規）のみ。
- `src/*`、`tests/*`、`ci/*`、`docs/README.md`、`.agent/rules/*`、
  `archives.json`、web、`rustcrypto.nimble` は変更していない。
- `git add` / `git commit` は実行していない。

## 13. S10 追補（P1 AIR 9 WASI / Nim prover、P2 0x2_0004 WASI）

S10b の後に、G2 の NOT MEASURED を減らす追加検証を行った。

- P1 AIR 6/8/9 の恒久 `wasm32-wasip1` verifier を
  `ci/test_plonky3_application_web.sh` に統合。Node WASI で
  `spend_u128` 104.130 ms / `spend_u128_prf` 98.037 ms /
  `prf_unit` 58.067 ms、すべて PASS。AIR 3/4 の既存 WASI も PASS。
- P1 Nim prover の AIR 6/8/9 real prove/verify を
  `examples/plonky3-external-air/nim/air_prf_smoke.nim` として追加し、
  `ci/test_plonky3_application.sh` に統合。wrong public / truncated proof /
  truncated witness を拒否。`bash ci/test_plonky3_application.sh` 29m54s exit 0。
- P2 `0x2_0004`（`PrfCircuit`, k=8）の WASI verify-only を
  `examples/zakura-external-circuit-wasi` に追加。honest/pinned/wrong VK/
  tampered/wrong public/truncated を PASS。既存 `0x2_0003` WASI も PASS。
  `bash ci/test_zakura_external_runtime.sh` exit 0。
- これにより G2 の残 blocker は **P2 `0x2_0003` の ICP k=14 init
  （VK serialization 不在）** のみ。P1 AIR 9 WASI/Nim、P2 0x2_0004 WASI は
  NOT MEASURED から PASS へ更新した。
- G2 は依然として未達（ICP composite blocker）。G4 は external-git SKIP の
  ため未達。PR READY ではない。

## 14. external-git consumer の機構検証（2026-12-14）

最終 candidate `3d28483b3faec7dc1d79d0a959ae3d5229575cd7` は未 push のため、
published full SHA を用いた final-candidate 検証はできない。maintainer 判断で
既存の published `b6a162ecae5affbf870b70861ffb197466aa0fdc`
（`https://github.com/itsumura-h/nim-rustcrypto.git`）に対して
`ci/test_plonky3_external_git_consumer.sh` の**機構のみ**を検証した。

```text
external Git consumer PASS
  (sha=b6a162ecae5affbf870b70861ffb197466aa0fdc,
   url=https://github.com/itsumura-h/nim-rustcrypto.git)
EXTERNAL_GIT_EXIT=0
```

- これは Git dependency / lockfile / isolated target / Nim manifest resolver /
  verify-only の機構が published SHA で動くことの確認である。
- `b6a162e` は S01–S10 前の commit であり、**最終 candidate の G4 PASS ではない**。
  最終 candidate を publish した full SHA で再実行するまで G4 は未達のまま。
- G2 は ADR-0125 の maintainer 承認スコープで PASS。G4/G5 は未達のため
  PR READY ではない。

## 15. Maintainer 方針変更と最終検証範囲（2026-12-14）

**2026-12-14 maintainer 方針変更（依存方向）**: #124 の PR 前検証は、本リポジトリが利用する上流依存（Cargo/Nimble/lockfile/feature/target/ライセンス等）と、当該ブランチの実装・同ブランチからビルドしたライブラリの動作確認に限定する。本リポジトリに依存する第三者・下流プロジェクトの互換性、GitHub からの取得、published full SHA を使う external-git consumer、公開 release/install は PR Ready の必須条件外。外部 AIR/circuit は同ブランチの examples/test harness でローカル path/成果物を使用して検証する（固定 application circuit を core に混入させない）。project.mdc の MUST、上流依存の再現性、内部 Rust/C ABI/Nim/WASM/WASI/ICP、archive/manifest/verify-only、安全性・回帰は維持。既存 external-git 試験は削除せず任意/既存 CI 用として残す。SKIP や過去 SHA の機構 PASS を最新実装の PASS と偽らない。

- 旧 §14 の機構 PASS/SKIP は履歴で、最終 SHA の検証を実施したことにはしない。現在は N/A であり blocker ではない。
- 既存ローカル gate（BLS、Plonky3、Zakura、fresh AIR/local path、manifest/archive、verify-only、migration、静的検査）の実績を最終実装 candidate と照合する。コード/lock/feature/test/環境が一致する evidence を再利用し、変更や不足のみ再検証。公開 release の追加検証は要求しない。
- G1/G3 の条件付き PASS の残課題は現行ルールに従い確認。G2 は ADR-0125 scope PASS。G4/G5 は最終照合・監査まで未達。今回の方針更新自体は試験結果ではない。
