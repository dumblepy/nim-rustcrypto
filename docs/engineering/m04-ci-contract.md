# M04: CI/feature 契約の再発防止（#124 / PR #127）

> **0.4.0 breaking cutover（#129、2026-12-18）追記 — Historical / superseded:**
> 本書は CI contract / field-only example 記録 である。本文中の BN254 `bn254-legacy` / `bn254-field-only`、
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


状態: **実装・ローカル検証済み（下記 §5）。PR CI での実行確認は M06。**

- 日付: 2026-12-14 JST
- 対象 HEAD: `3a3599f`（M01–M03 の未コミット変更を含む作業ツリー）
- 対象: `ci/test_feature_contract.sh`（新規）、`ci/test_strict_gate_contract.sh`、
  `.github/workflows/test.yml`、`rustcrypto.nimble`、本ドキュメント
- 関連: `.agent/rules/branch/124-...mdc` §3 M04 / §4 M05 / §6 G1–G4、
  [M01 guard](m01-zakura-test-guard.md)、
  [M02/M03 feature 契約](m02-m03-feature-contracts.md)、
  [S10c T-A01](s10c-ci-fail-closed.md)、[T-A02](s10c-test-integration.md)、
  [T-A03/A04/A06](s10c-constraint-negatives.md)、[T-A05](s10c-g2-decode.md)、
  [T-A07](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s10c-final-verification.md)
- 非対象: 暗号パラメータ・制約・proof backend・KAT・archive 契約・性能値。
  本 M04 はテスト/CI/manifest 宣言の再発防止のみを扱う。
- `git add` / `git commit` は実行していない。`.agent/rules`、`rustcrypto-ffi/src`、
  `rustcrypto-ffi/tests`、`examples/**`、`ci/test_zakura.sh`、
  `ci/parse_zakura_external_log.py`、`ci/test_poseidon1_wasm.sh` は本 M04 で
  変更していない（M01–M03 の既存差分はそのまま）。

## 0. 結論

| 項目 | 状態 | 根拠 |
|---|---|---|
| M04a: manifest feature 契約 | 実装済み | `ci/test_feature_contract.sh`（20 checks / 0 failure） |
| M04a: actual cargo check | PASS | default/field-only/BLS verify-only/BLS prover + 期待失敗 2 件（§1.3） |
| M04a: failure fixture | PASS | 6 fixture（正常 1 / 拒否 5）と実 manifest 変異（§1.4） |
| M04b: workflow/script 監査 | 監査 + 最小修正 | false-green 候補の修正 3 件、timeout 追加 2 件（§2） |
| M04b: `continue-on-error` | 0 件 | `test.yml` / `release.yml` に存在しない |
| M04c: T-A01–A07 mapping | 差分レビュー済み | 弱体化なし。M01 guard は 20 checks 追加（§3） |
| M04c: mutation 再利用 | 可 | `src/`・`tests/`・制約・feature closure の同一性を確認（§3.3） |
| strict gate contract | **73 checks / 0 failures / PASS** | 既存 52 + M01 20 + M04a static 1 |
| PR CI（M06） | 未実施 | 本サブエージェントのスコープ外 |

`rustcrypto-ffi/Cargo.toml` は M02/M03 が既に修正済みであり、M04 はそれを
**変更せず** 契約として固定した。

## 1. M04a: Cargo manifest feature 契約と actual compile

### 1.1 固定した契約

Cargo の `required-features` は **全要素の AND**（OR ではない）。M02/M03 の
失敗は「宣言された feature」と「script が実際に渡す feature」の不一致だった。
`ci/test_feature_contract.sh` は次を fail-closed に固定する。

| # | 契約 | 根拠 |
|---|---|---|
| C1 | `[[example]] poseidon1_smoke` の `required-features` は `["bn254-field-only"]` **完全一致** | F02: `full` 宣言が field-only WASI build を拒否した |
| C2 | `[[example]] groth16_bls12381_hash_bench` の `required-features` は `["groth16-bls12381-prover"]` **完全一致** | F03/F04: 未登録で default build が E0432 |
| C3 | 上記 2 example に `full` / `bn254-legacy` を足さない（AND の誤用防止） | M02 §3.1 |
| C4 | `[[example]]` 名の重複禁止（二重登録の検出） | M03b |
| C5 | `default == ["full"]`、`full` は opt-in BLS profile を含まない | ADR-0114 / `test_migration_priority.sh` §2 と一致 |
| C6 | `bn254-field-only` は `dep:ark-bn254` / `dep:ark-ff` / `dep:light-poseidon` を含み、curve/proof root（`ark-ec`, `ark-groth16`, `ark-r1cs-std`, `ark-relations`, `ark-serialize`, `snark-verifier`, `genshi-*`, `halo2-axiom`, `blst`, `bulletproofs`, `plonky2`, `neptune`, `blstrs`, `bn254-legacy`）を含まない | M02 §5 の closure |
| C7 | `groth16-bls12381`（verify-only）は `dep:ark-bls12-381` を含み、prover root（`ark-r1cs-std`, `ark-relations`, `chacha20`, `rand_core`, `neptune`, `blstrs`, `generic-array`, `getrandom`, `groth16-bls12381-prover`）を含まない | M03 verify-only closure |
| C8 | `groth16-bls12381-prover` は `groth16-bls12381` を含む | BLS prover の前提 |
| C9 | `cargo metadata` 上でも C1/C2 が一致し、**全 48 example target が `required-features` を宣言**している | autodiscovery の再発防止（M03b） |
| C10 | default build は `groth16_bls12381_hash_bench` / `poseidon1_smoke`（feature 不足時）を **拒否**する | F02/F03 の逆方向の再発防止 |

`Cargo.toml` を独自パーサで読まない。manifest は Python 3 標準 `tomllib`、
target 一覧は `cargo metadata --locked --no-deps --format-version 1`、
宣言の実効性は実 `cargo check` で確認する。

### 1.2 script の構成

`ci/test_feature_contract.sh`（`set -euo pipefail`、PASS/FAIL を明示）:

| mode | 内容 | cargo 必要 |
|---|---|---|
| 既定（full） | C1–C10 + manifest 自己試験 + metadata + 実 cargo check 6 件 | 要 |
| `--static-only` | C1–C8 + manifest 自己試験のみ | 不要 |
| `--self-test` | 6 fixture の受入/拒否のみ | 不要 |
| `--manifest PATH` | 任意 manifest に対して同じ検査（変異テスト用。repo の file は変更しない） | mode による |

- 実 `cargo check` は「compile のみ」で、codegen/link は行わない
  （`cargo build` を追加しない）。
- `--static-only` は `ci/test_strict_gate_contract.sh` が呼ぶ。contract job は
  意図的に Rust toolchain を持たないため、ここでは manifest 宣言と
  checker 自身の拒否試験だけを行う。**stub/static が実 compile を置換しない**
  ことは mode の分離と CI job の分離で保証する（実 compile は
  `archive-split-native` job）。

failure fixture は `/tmp` 内に合成 manifest を作り、repo には生成物を残さない。

```text
valid fixture accepted
missing required-features rejected
wrong feature (full) rejected
duplicate example registration rejected
field-only proof root rejected
prover not implying verify-only rejected
```

### 1.3 actual cargo check の結果

環境: Linux x86_64、`cargo 1.99.1` / `rustc 1.99.1`、`python3 3.14.4`。
作業ツリーは M01–M03 の未コミット差分を含む。target dir は既存 build の
warm cache（下記「時間」は local の増分。cold CI の実測ではない）。

| # | command（cwd = `rustcrypto-ffi`） | 結果 | 確認内容 |
|---|---|---|---|
| A1 | `cargo check --locked --examples` | **exit 0** | default/full: hash bench は prover feature 不足で自動除外、他 47 example が compile |
| A2 | `cargo check --locked --no-default-features --features bn254-field-only --lib --examples` | **exit 0** | field-only: `poseidon1_smoke` が利用可能、curve/proof 不要 |
| A3 | `cargo check --locked --no-default-features --features groth16-bls12381 --examples` | **exit 0** | BLS verifier-only で prover/hash/BN254 proof root を要求しない |
| A4 | `cargo check --locked --no-default-features --features groth16-bls12381-prover --example groth16_bls12381_hash_bench` | **exit 0** | prover 明示時のみ bench が compile |
| A5 | `cargo check --locked --example groth16_bls12381_hash_bench`（default） | **exit 101 / 期待どおり拒否** | `requires the features: \`groth16-bls12381-prover\`` |
| A6 | `cargo check --locked --example poseidon1_smoke`（default） | **exit 101 / 期待どおり拒否** | `requires the features: \`bn254-field-only\`` |
| A7 | `cargo metadata --locked --no-deps --format-version 1` | 48 example / 未宣言 0 | C9 |
| A8 | `bash ci/test_feature_contract.sh` | **20 checks / 0 failure / PASS** | A1–A7 を包含 |

A5/A6 は「宣言が実効である」ことの確認であり、失敗することが正しい。
feature を足して成功させてはならない。

### 1.4 実 manifest の変異試験（repo は変更しない）

`/tmp` に複製した `Cargo.toml` から `groth16_bls12381_hash_bench` の
`required-features` 行だけを削除して `--static-only --manifest` で検査した。

```text
FAIL manifest contract: groth16_bls12381_hash_bench: required-features is [], expected ['groth16-bls12381-prover'] (Cargo ANDs every entry; `full` is not an OR alternative)
feature contract: 7 checks, 1 failure(s)
exit 1
```

合成 fixture（§1.2）でも「欠落」「誤 feature」「重複」「field-only への
proof root 混入」「prover が verify-only を含まない」を拒否する。合格 fixture を
受理するため、checker が常時 FAIL する偽陽性でもない。

## 2. M04b: workflow / 親 script の false-green 監査

監査対象: `.github/workflows/test.yml`（19 jobs）と、それが呼ぶ
`test.sh` / `ci/test_*.sh` / `ci/build_*.sh`。承認済み例外は
**P2 `0x2_0003` known init timeout、external-git N/A、manual benchmark** のみ。

### 2.1 監査結果

| # | false-green 候補 | 根拠（変更前） | 判定 | 対応 |
|---|---|---|---|---|
| B1 | `continue-on-error` | `test.yml` / `release.yml` に 0 件（grep） | 問題なし | 変更なし |
| B2 | preferred-profile KAT が CI で SKIP | `ci/test_migration_priority.sh` L126–138 は `RUN_PROFILE_TESTS=1` のときだけ 3 suite を実行し、既定は `SKIP:` で exit 0。workflow の `zkp-groth16-bls12381` は env 未設定だった | **false-green**（PR で KAT 未実行のまま job success） | PR strict 既定へ: step に `RUN_PROFILE_TESTS: "1"`、さらに 3 suite の `test result: ok. N passed`（N>0）を要求 |
| B3 | Plonky3 application の Worker/PocketIC/WASM が SKIP で job success | `ci/test_plonky3_application.sh` L405–439/464–479 は wasm-bindgen / PocketIC / Chromium 不在時に `SKIP` を report して exit 0。job 名は「native + Nim + Worker + ICP」 | **false-green 候補**（前提 step が失敗すれば job は落ちるが、script 単体は skip を許容） | workflow に report 検査 step を追加: `^SKIP (web-worker\|ic-pocket-ic\|fresh-consumer-wasm)` と `DONE` 欠落を失敗にする。`external-git-consumer` のみ承認済み例外 |
| B4 | legacy Plonky3 wasm adapter が SKIP で job success | `ci/test_plonky3.sh` L250–253 は wasm-bindgen 不在時に「skipping」を tee して exit 0 | **false-green 候補** | workflow に `web-smoke.txt` 検査 step を追加（skip 文言の拒否 + `plonky3 web(node) verify/prove: true` の要求） |
| B5 | minimal-deps の Node/export audit が SKIP | `ci/test_plonky3_minimal_deps.sh` L338/398/400/402 は skip を数えるが `failures == 0` なら PASS | 残余リスク（B3 と同じ job 内で wasm-bindgen/Node 必須の Worker が先に検証されるため、環境欠落は B3 の guard で job 失敗になる） | 変更なし（§4 に記録） |
| B6 | BLS gate の wasm target 不在 SKIP | `ci/test_groth16_bls12381.sh` L400/415 は target 不在で skip し exit 0 | 問題なし（job が `dtolnay/rust-toolchain` の `targets:` で両 target を導入し、install 失敗は step 失敗） | 変更なし |
| B7 | host 依存の SKIP（exit 0） | `ci/test_field_profiles.sh` L20–23、`ci/test_archive_split.sh` L28–31、`ci/test_groth16_bls12381.sh` L38–39 は Linux x86_64 以外で skip | 問題なし（呼出し job は ubuntu-26.04 のみ。macOS job はこれらを呼ばない） | 変更なし |
| B8 | job timeout 未設定 | `linux-x86_64-docker-compose` と `macos-arm64-smoke` に `timeout-minutes` が無い（既定 360 分） | ハング時に長時間 success 待ち。失敗にはなるが遅い | `120` / `60` を追加 |
| B9 | stale artifact / cache | Cargo は registry cache のみ（target cache なし、`--locked`）。Playwright/browser cache は package-lock hash。artifact upload は `if-no-files-found: ignore` だが gate 判定には使わない。`test_archive_split.sh` は job 内で `dist/` を再生成 | 問題なし（PASS 判定が cache に依存しない） | 変更なし |
| B10 | 0 件実行 | M01 parser が `passed > 0` を要求。plonky3 integration は `test result: ok. [1-9]...` を grep。B2 で KAT 3 suite の非 0 を追加 | 改善 | 変更は B2 のみ |
| B11 | 未知 report / 不正 status | strict runtime validators が未知値を拒否。contract の負例（`icp=BLOCKED`、`icpPrfUnit=FAIL`、matrix 8/9、`NOT MEASURED` 等）で確認済み | 問題なし | 変更なし |
| B12 | 承認済み例外の逸脱 | P2 `0x2_0003` は `PASS` / `BLOCKED_KNOWN_INIT_TIMEOUT` / `UNEXPECTED_PASS` のみ。`0x2_0004` FAIL は拒否。external-git は N/A、manual bench は `workflow_dispatch` / `NOT_RUN_OPTIONAL` | 問題なし | 変更なし |

### 2.2 `|| true` の分類（gate を弱めないことの確認）

`ci/*.sh` の `|| true` は 25 script / 71 箇所。すべて次の 3 分類のいずれかで、
PASS 判定を握りつぶす用途は無い。

1. **idempotent な target 導入**: `rustup target add ... || true`
   （`test_zakura_web.sh`, `test_zakura_browser.sh`, `test_zakura_wasm_archive.sh`）。
   後続の build が target 不在で失敗する。
2. **探索/収集の非致命化**: tool 探索（`find_llvm_tool`, `command -v nm`,
   `rustc --print sysroot`）、report 文字列の grep。結果は直後に空/非空で
   assert される（例: `test_zakura_external_runtime.sh` L314–325 の
   `leaked == "0"`、`test_zakura_verifyonly.sh` L116–127 の `hits` 非空で fail）。
3. **証跡収集**: `test_groth16_bls12381.sh` の report copy / git status /
   nm 探索、benchmark script の測定値読み取り。合否には使わない。

### 2.3 workflow への変更（差分）

1. `archive-split-native`: `timeout-minutes` 30 → 45、feature contract step を追加。
2. `ci-strict-gate-contract`: static feature contract を実行（job コメント更新）。
   Rust toolchain は追加しない（実 compile は 1. の job）。
3. `zkp-plonky3`: `Reject skipped legacy wasm adapter smoke` を追加。
4. `zkp-plonky3-application`: `Reject skipped required runtimes in the application report`
   を追加。
5. `zkp-groth16-bls12381`: migration step を strict 化（`RUN_PROFILE_TESTS=1`、
   3 suite の非 0 件要求）。
6. `linux-x86_64-docker-compose` / `macos-arm64-smoke`: timeout 追加。

既存の必須 job/step は削除・無効化していない。Zakura 8 target、strict P2
runtime、P1/P2/P3 の web/WASI/ICP、Poseidon1/2、BLS、archive staging、
macOS native / Bash 3.2 boundary は維持。

### 2.4 `rustcrypto.nimble`

`testFeatureContract` task を追加（`bash ci/test_feature_contract.sh`）。
`testStrictGateContract` は static 契約を含む 73 checks を実行する。
migration priority の nimble task は開発用の opt-in のまま（CI 側だけ strict）。

## 3. M04c: T-A01–A07 mapping と mutation 再利用

### 3.1 差分レビュー（soundness / false-green 対策を弱めていないこと）

| ID | 対象 evidence | M01–M04 の変更 | 判定 |
|---|---|---|---|
| T-A01 | [strict gate fail-closed](s10c-ci-fail-closed.md): 5 runtime gate の strict 既定、child failure/timeout 伝播 | `ci/test_strict_gate_contract.sh` は **52 → 73 checks**（M01 20 + M04 static 1 を追加、既存 check の削除 0）。`CONTINUE`/`allow_optional` の既定は不変（BLS/BLS PRF/Zakura は strict 0、workflow も 0 を明示） | 弱体化なし |
| T-A02 | [未接続 test の接続](s10c-test-integration.md): external 8 target、`plonky3_prf` 13 / KAT 10、BLS ignored Merkle32 | `ci/test_zakura.sh` は inline regex を `ci/parse_zakura_external_log.py` に置換。8 target の required 検査、0 passed、failed、filtered、ignore 名、重複、header/result 対応、cargo/tee 失敗伝播を **追加**。expected 61 passed / 1 ignored は不変 | 強化（削除なし） |
| T-A03 | u128 range/carry/conservation 負例 | `rustcrypto-ffi/src`・`tests` は未変更。Cargo.toml は example 宣言のみ | 影響なし |
| T-A04 | Merkle32 direction/wire binding | 同上（`tests/groth16_bls12381_hash.rs` 等は未変更） | 影響なし |
| T-A05 | G2 subgroup / parallel PK decode | 同上 | 影響なし |
| T-A06 | mutation 17 killed / survived 0、M02/M06/M09/M19 補強 | 制約・test・feature closure は未変更。test-only hook は引き続き `groth16-bls12381-test-hooks` のみで default/full 非含有 | 同一性成立（§3.3） |
| T-A07 | [最終回帰](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s10c-final-verification.md) | 本 M04 のローカル結果は M01–M03 の再発防止試験であり、最新 PR head の CI 証跡ではない | M06 で再判定 |

追加された再発防止試験（記録）:

| # | 再発防止試験 | 内容 | 結果 |
|---|---|---|---|
| R1 | M01 正常系 | plain / Cargo ANSI / CRLF / GitHub Actions 色 / 新規 integration target | 5/5 accept |
| R2 | M01 負例 | target 欠落、0 passed、failed、filtered、全 ignored、新規 ignore、結果行欠落、別 target の成功流用、重複、example 名衝突、孤児結果行、ignore 数不一致 | 12/12 reject |
| R3 | M01 本番配線 | 色付き log を `cargo\|tee` + parser で受理、cargo 失敗/tee 失敗を伝播 | 3/3 期待どおり |
| R4 | M02 feature fail/pass | field-only で `poseidon1_smoke` build PASS（M02 R2）、default で feature 不足のまま FAIL（A6） | 再現・固定 |
| R5 | M03 feature fail/pass | prover 明示で hash bench PASS（A4）、default で FAIL（A5）、default examples PASS（A1） | 再現・固定 |
| R6 | manifest 契約 | C1–C8 の静的契約 + 変異 manifest の拒否 | 7 + 5 fixture |
| R7 | metadata 契約 | 48 example の required-features 宣言 | PASS |

### 3.2 T-A01–A07 と M04 の対応

- T-A01 の 52 checks は M01 の 20 checks と M04 の static 1 check を加えて
  73 checks。`CI_STRICT_GATE_CONTRACT_ONLY` は引き続き **test-only seam** で、
  CI/通常 gate は設定しない。stub は real compile を置換しない（mode/job 分離）。
- T-A02 の実 test count（external 8 target = 61 passed / 1 ignored）は
  M01 の実ログで確認済み。M04 の feature contract は test count を扱わない。
- T-A03–A05 の制約負例は source/test が同一のため既存 evidence を再利用。
- T-A06 の mutation は再実行しない（§3.3）。変異実装・test hook は正規成果物に
  混入していない（`src`/`tests` の `git diff` 空、`groth16-bls12381-test-hooks`
  は default/full 非含有）。
- T-A07 は M06 の PR CI 結果で再判定する。

### 3.3 mutation 再利用の同一性（実行コマンドと結果）

```text
$ git diff --name-only HEAD -- rustcrypto-ffi/src rustcrypto-ffi/tests examples
（出力なし）

$ git diff --numstat -- rustcrypto-ffi/Cargo.toml
12  1  rustcrypto-ffi/Cargo.toml   # [[example]] 2 件の宣言とコメントのみ
```

- `rustcrypto-ffi/examples/poseidon1_smoke.rs` の差分は Usage コメント 2 行のみ
  （KAT hex / 非canonical 拒否ロジックは不変）。
- `rustcrypto-ffi/Cargo.toml` の差分は `[[example]]` の `required-features`
  宣言のみで、`[features]` / dependencies / profile は不変。
- `ci/test_zakura.sh` / `ci/test_strict_gate_contract.sh` は **harness** であり、
  S10c mutation の対象（`src/` の制約・`tests/`）ではない。

したがって S10c T-A06 の「mutation 17 killed / survived 0（P2 `s_range` は
未測定）」は、source/test/feature closure の同一性が保たれているため再利用する。
M04 で constraint/source を変更していないので、新規 mutation は不要。
新たな mutation を実行した場合は、baseline PASS → compilable mutant の対象
assertion FAIL → restore PASS を満たさない限り killed と数えない（既存方針を維持）。

## 4. 残余リスク（M05/M06 で扱う）

1. **B5 minimal-deps skip**: `ci/test_plonky3_minimal_deps.sh` の Node/export
   audit は skip を許容する。同一 job の application report guard（B3）が
   Worker 実行を必須化するため環境欠落は job 失敗になるが、wasm-bindgen の
   version 差などで個別 audit だけが skip する可能性は残る。M05 で
   `minimal-deps-report.txt` の `SKIP:` を拒否するか、script 側で非 0 終了に
   するかを判断する（本 M04 の変更許可ファイル外）。
2. **Nim test の 0 件検出**: `nimble test` / `nim c -r` は 0 件でも exit 0 に
   なり得る。M01 の実測 11 `[OK]` は記録済みだが、明示的な非 0 assert は
   未実装。M05 の Nim gate で検討する。
3. **`timeout(1)` 不在**: BLS web / Plonky3 web/IC は `timeout` が無い場合
   shell-level limit 無しで実行する（job timeout が上限）。結果を success に
   変えるものではないが、wall-clock 保証は job timeout のみ。
4. **macOS**: 本環境は Linux x86_64 のため、`test.sh`、system Bash 3.2
   boundary、macOS staging は未実行。M03 の共通原因修正の確認は M06。
5. **PR CI**: 追加した feature contract step、KAT strict 化、report guard は
   まだ GitHub で実行していない。`archive-split-native` の timeout 45 分と
   cold `cargo check` の実測は M06 で確認する。
6. **進捗記録**: `.agent/rules` は本サブエージェントの変更許可対象外のため、
   M04 のチェックボックス更新は親セッションが行う。`docs/README.md` の索引も
   同様に未更新。

## 5. 実行コマンドと結果

環境: Linux x86_64、`cargo 1.99.1` / `rustc 1.99.1`、`python3 3.14.4`、
`nimble 0.24.1`、`node v24.22.1`。日付 2026-12-14。

| # | command | 結果 |
|---|---|---|
| V1 | `bash ci/test_feature_contract.sh` | **20 checks, 0 failure(s) / PASS** |
| V2 | `bash ci/test_feature_contract.sh --static-only` | **13 checks, 0 failure(s) / PASS** |
| V3 | 変異 manifest + `--static-only --manifest`（§1.4） | **exit 1**（期待どおり拒否） |
| V4 | `bash ci/test_strict_gate_contract.sh` | **73 checks, 0 failure(s) / PASS** |
| V5 | `RUN_PROFILE_TESTS=1 bash ci/test_migration_priority.sh` | **exit 0**（200 s）。KAT suites **59 / 49 / 32 passed**、`SKIP:` なし |
| V6 | `grep -cE '^test result: ok\. [1-9][0-9]* passed' migration.log` | **3**（workflow の strict 判定と一致） |
| V7 | `bash -n ci/test_feature_contract.sh ci/test_strict_gate_contract.sh` | 構文エラーなし |
| V8 | `python3 -c "import yaml; yaml.safe_load(...test.yml)"` | 19 jobs / parse OK |
| V9 | `nimble tasks`（`testFeatureContract` 表示） | OK |
| V10 | `git diff --check` | 空白エラーなし |
| V11 | A1–A6 の `cargo check`（§1.3） | 4 PASS / 2 expected-fail（exit 101） |
| V12 | `git diff --name-only HEAD -- rustcrypto-ffi/src rustcrypto-ffi/tests examples` | 出力なし（同一性） |

再実行していないもの（同一性確認により既存 evidence を再利用）:

- `cargo test --locked`（M02/M03 が同一 source/lock/feature で exit 0、369 passed）。
- `bash ci/test_poseidon1_wasm.sh` / `bash ci/test_zakura.sh` /
  `bash ci/test_groth16_bls12381.sh`（M01–M03 の実測を維持。M04 は
  `ci/test_zakura.sh` を変更していない）。
- Linux Docker package（本環境に docker なし）、macOS native（Linux host）。

## 6. 変更ファイル

- `ci/test_feature_contract.sh`（新規、実行可能）
- `ci/test_strict_gate_contract.sh`（M04a static 契約の接続 1 check のみ。
  M01 の parser 20 checks と既存 52 checks は不変）
- `.github/workflows/test.yml`（feature contract step、KAT strict 化、
  Plonky3 skip guard 2 件、timeout 2 件、コメント）
- `rustcrypto.nimble`（`testFeatureContract` task）
- `docs/engineering/m04-ci-contract.md`（本ファイル）

`git add` / `git commit` は未実行。
