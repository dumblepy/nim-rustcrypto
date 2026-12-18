# PR #127 merge 検証（2026-12-14）

> **0.4.0 breaking cutover（#129、2026-12-18）追記 — Historical / superseded:**
> 本書は PR #127 merge verification 記録 である。本文中の BN254 `bn254-legacy` / `bn254-field-only`、
> `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly`、旧 modules / C ABI / archives /
> fixtures / test counts、"BN254 legacy remains" 等の記述は、0.4.0 で退役 backend が
> 完全削除されたため現行仕様ではない。現行契約・実行結果は
> [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md) /
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) と
> [v0.4.0 release notes](../releases/v0.4.0.md) を参照する。

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **LOCAL FIXES READY / NOT MERGE READY（PR CI 再実行待ち）**。  
基準 branch HEAD `69f0dcde14628046e3f0da2ff9fa62cc5eac58e0`、main
`0e21e66035b5c6fce11642516c94cf9d56a77ef8`。作業 HEAD は
`3a3599f9a0d0bd2c719b2a5ced64bce7a04c664b` + M01–M05 の未コミット変更。
M01–M05 は local で完了したが、M06 の新しい GitHub Actions run は未実行であり、
PR #127 の required checks はまだ緑ではない。

## 1. 基準 CI failure（一次証跡）

[run 49258039635](https://github.com/dumblepy/nim-rustcrypto/actions/runs/49258039635)
attempt 1、head `69f0dcde…`。19 jobs 中 success 14 / failure 4 / manual
benchmark skipped 1。

| ID | job | 原因 | 修正 |
|---|---|---|---|
| F01 | Zakura/Pasta | Cargo の色付き `Running` 行を `ci/test_zakura.sh` の正規表現が認識せず、8 target 全実行・61 passed なのに false negative | M01: `--color never` + ANSI/CRLF 正規化 parser、8 target/負例 contract |
| F02 | Poseidon2/Halo2 | `poseidon1_smoke` の `required-features=["full"]` と field-only WASI build の矛盾（required-features は AND） | M02: `["bn254-field-only"]` へ変更、default/full smoke に `--features bn254-field-only` |
| F03 | Linux package | `groth16_bls12381_hash_bench` の required-features 未宣言で E0432 | M03: `["groth16-bls12381-prover"]` を宣言 |
| F04 | macOS arm64 | F03 と同一原因（共通 example discovery） | M03 の共通修正、M06 で macOS runner 確認 |

## 2. 修正（M01–M04）

- **M01**: `ci/parse_zakura_external_log.py` を追加。ANSI SGR/OSC、CRLF を正規化し、
  `Running` 行と libtest 結果を同一ブロックに対応づける。required 8 target、
  unit/doc/example 衝突、重複、0 passed、failed、filtered、未知 ignore を拒否。
  `ci/test_zakura.sh` は `CARGO_TERM_COLOR=never ... --color never | tee` + parser。
  parser contract 20 checks を追加（既存 52 + 20 + 1 = 73 checks）。
- **M02**: `poseidon1_smoke` の required-features を `["bn254-field-only"]` に変更。
  default/full smoke は `--features bn254-field-only` を追加し、field-only は
  `--no-default-features --features bn254-field-only` のまま。legacy→field-only
  implication は不採用（deps/cfg isolation 維持）。
- **M03**: `groth16_bls12381_hash_bench` に
  `required-features=["groth16-bls12381-prover"]` を追加。required-features
  未宣言 example は 1→0。
- **M04**: `ci/test_feature_contract.sh`（20 checks / static 13）で manifest と
  実 cargo check を検証。workflow の false-green（migration KAT SKIP、
  Plonky3 Worker/PocketIC/fresh-consumer SKIP、legacy wasm SKIP）を修正し、
  timeout を明示。mutation は `src`/`tests` 未変更のため S10c の
  17 killed / survived 0 を同一性確認で再利用。

## 3. local 回帰（M05）

`docs/engineering/m05-local-regression.md` に 49 実行の詳細を保存。

- 49 実行、**PASS 48 / 順序依存 FAIL 1（再実行で PASS）**、合計 10,773 s。
- M01–M04: feature contract 20、static 13、strict contract 73、
  Zakura 61 passed / 1 ignored（8/8 target）、Nim 11、Poseidon1 全経路、
  default test 369 passed / 1 ignored。
- BLS core: hash 11、prover 20、ffi 18+1 ignored、Merkle32 ignored 1、
  prepared 6/5/5、PK decode 5、reject 5、fuzz 7、Nim 36。
  T10 estimated 21,808 / actual 21,212。
- BLS web / PRF web: 9/9 matrix、notMeasured 0、PocketIC 326,868,361 instructions。
- P1: application PASS 23 / SKIP 1 / FAIL 0、web/ic PASS、Nim 53。
- P2: strict runtime PASS（0x2_0004 ICP PASS、0x2_0003 のみ既知 timeout）、
  verify-only / consumer / wasm archive / isolation / C header / tarball PASS。
- package/legacy: Poseidon1/2、Groth16 web、archive split 34/34/34・159 roots、
  migration KAT 59/49/32、Halo2 KZG/IPA/Poseidon2、Bulletproofs、Plonky3 legacy、
  branch-85 ICP、halo2-axiom lint、lean、field profiles、staging PASS。
- 静的: `git diff --check`、`bash -n` 全 ci、YAML 2、JSON 15、TOML 24、
  docs link 1,159 / missing 0、secret/generated artifact 混入なし、
  feature closure/nm、merge-tree clean。
- T01–T14: 全 14 項目 PASS（T01 第三者 KAT は NOT FOUND = Gate D、
  T13 の P2 0x2_0003 ICP のみ ADR-0125 の承認済み例外）。

## 4. M06 未実行（blocker）

M06a は AGENTS.md の `git add/commit` 禁止を遵守するため、本作業では
commit/push を行っていない。したがって PR #127 の新しい `pull_request`
workflow は未起動で、M06b の 18 required/non-manual jobs の success は
確認できていない。

M06 で必要な確認:

1. 最新 main と head の差分/merge conflict、test merge SHA。
2. 新 Actions run の全 18 required/non-manual jobs success。
3. F01–F04 と前回未到達 step（Zakura 全 8 test、strict P2 runtime、
   C header/verify-only/staging/両 wasm、Poseidon1 native/full/field-only
   WASI/plain wasm、Poseidon2 Halo2、Linux Docker package+staging、
   macOS arm64 package+Bash 3.2 boundary+staging）。
4. 新規 feature contract / KAT strict / skip guard / timeout step の実行。
5. 0x2_0003 ICP の承認済み timeout 以外の必須 failure がないこと。
6. CI artifact への raw log 保存。

このため現時点は **NOT MERGE READY（CI FAIL / re-run pending）**。

## 5. G1–G5（local 判定）

| gate | local 状態 |
|---|---|
| G1 Safety/correctness | **PASS（local）** — T01–T14、S10c mutation 17 killed / survived 0、fail closed |
| G2 Runtime/feature | **PASS（local）** — M01/M02/M03/M05、P1/P2/P3 targets、ADR-0125 例外のみ |
| G3 Evidence/resources | **PASS（local）** — M05e 同一性再利用、未達/NOT MEASURED 開示 |
| G4 Regression/CI | **未達** — local 16+ gate PASS だが、最新 PR head の required workflow は未実行 |
| G5 Final audit/merge | **未達** — M06 の CI 結果と GitHub required status 待ち |

## 6. N/A / 承認済み例外 / NOT MEASURED / 残リスク

- **N/A**: external-git consumer、第三者下流互換、公開 release/install
  （maintainer 方針 §0）。
- **承認済み例外**: P2 0x2_0003 ICP の既知 init timeout（ADR-0125）のみ。
  0x2_0004 ICP、Chromium Worker、WASI、PocketIC、C ABI、manifest closure は必須。
- **NOT MEASURED / M06**: Linux Docker package、macOS arm64 / Bash 3.2
  boundary、macOS staging。
- **NOT MEASURED（後続）**: mainnet/mobile、T10 cold、T10 Worker/WASI/ICP
  n=20、IC heap/ingress、P2 n=20。
- **残リスク**: Gate D（第三者 KAT、独立 cryptanalysis、外部監査、ceremony/
  key provenance、release/production）は未了。本 doc は merge/release/
  production 承認ではない。

## 7. Maintainer handoff（M06a/M06b）

本作業では AGENTS.md の `git add` / `git commit` 禁止を遵守し、commit/push を
実行していない。M06 を進めるための候補とコマンドは以下。

- 候補: HEAD `3a3599f9a0d0bd2c719b2a5ced64bce7a04c664b` + M01–M05 の
  working tree 変更（commit 前）。
- commit 例（maintainer が実行）:

```sh
cd /application
git add -A
git commit -F - <<'MSG'
fix(ci): #124 PR #127 の CI 失敗（F01–F04）と feature 契約を修正

- M01: Zakura 色付き Cargo ログを ANSI/CRLF 正規化 parser で認識
- M02: poseidon1_smoke を bn254-field-only 契約に修正
- M03: groth16_bls12381_hash_bench の required-features を追加
- M04: feature contract / strict gate / workflow false-green を修正
- M05: T01–T14 local regression（49 実行、48 PASS + 順序依存 1 再実行 PASS）
MSG
git push origin HEAD
```

- 旧 run の rerun ではなく、新しい `pull_request` workflow を起動する。
- M06b で確認する必須 job/step:
  - 18 required/non-manual jobs の success（manual benchmark のみ skip 可）
  - F01–F04 の解消と前回未到達 step（Zakura 8 target、strict P2 runtime、
    C header/verify-only/staging/両 wasm、Poseidon1 native/full/field-only
    WASI/plain wasm、Poseidon2 Halo2、Linux Docker package+staging、
    macOS arm64 package+Bash 3.2 boundary+staging）
  - feature contract / KAT strict / skip guard / timeout step
  - 0x2_0003 ICP の承認済み timeout 以外の必須 failure がないこと
  - run URL / head / base / merge SHA / attempt / job / step / 結論を保存
- M06a の commit/push は maintainer の権限・branch protection に従う。
  force push / 保護解除は行わない。

## 8. M03d local prep（Docker/macOS 実機の代替）

- Linux host `bash test.sh`: exit 0 / 469 s。cargo test 369 passed / 1 ignored、
  archive split 3 target、Nim 330 OK、exec smoke PASS。
- `RUSTCRYPTO_STAGE_REAL_TARGETS="linux-x86_64 wasm32-unknown-unknown wasm32-wasip1" RUSTCRYPTO_STAGE_REQUIRE_REAL=1 ci/test_release_archive_staging.sh`:
  3 target 19 case PASS。
- GNU bash 3.2.57(2)（Linux build）で `test.sh` 全体: exit 0、369 passed / 1 ignored、
  3 target archive split、Nim tests、exec smoke PASS。Bash 3.2 の実 script 実行でも
  互換性を確認。
- ただし **Docker コンテナ内 gate と macOS `/bin/bash` 実機は未実行**。
  M03d は完了扱いにせず、M06 の Linux Docker / macOS arm64 job で確認する。


## 8. 2026-12-15 — BLS native CI の重複実行削減

[run 49394639634/job 152027790791](https://github.com/dumblepy/nim-rustcrypto/actions/runs/49394639634/job/152027790791) では debug `groth16_bls12381_prover` 20件が1629.64s、FFI 18件が58.38s、hash 11件が2.35s。workflow と `ci/test_groth16_bls12381.sh` が同一 suite を重複実行し、2回目の prover suite 中に cancelled。その他通常17 job は success（manual benchmark は skipped）。

採用: 分割より先に重複削減と release test。workflow の単独 hash/prover/FFI step を削除し native gate に一本化。native gate の unfiltered FFI suite が既に実行する prepared_ subset を削除。prover/FFI/prepared memory/PK decode を release へ切替、ignored Merkle32 と stress の release を維持。debug unit（2 feature 構成）/hash/reject/fuzz、migration/PoC、archive closure、Nim、WASM checks と既存 web/ICP job は変更しない。テスト関数・入力・制約・assert・feature・資源上限は変更しない。新しい nonzero libtest summary guard と ignored Merkle32 exact success guard を追加。ジョブ名と60分timeoutを維持し、必須 status の変更は不要。

検証: 編集時のコマンド集合比較、stub cargo の成功/0件/失敗/結果欠落/非ゼロ伝播を確認。実 Cargo/Nim toolchain が利用できないため実 proof/CI の再実行は未確認。次の PR CI の全18通常 job と BLS native gate の実行時間を確認し、必要なら並列分割を検討する。M05b/M06c/M06b/G4 は未完了、MERGE READY ではない。
