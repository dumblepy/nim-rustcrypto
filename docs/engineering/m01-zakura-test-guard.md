# M01: Zakura external-circuit test guard を出力形式から独立させる

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **実装・ローカル検証済み（下記「6. 実行記録」）。PR CI 再実行は M06 で確認する。**

- 日付: 2026-12-14
- 対象: `ci/test_zakura.sh`, `ci/parse_zakura_external_log.py`（新規）,
  `ci/test_strict_gate_contract.sh`, 本ドキュメント
- 関連: `.agent/rules/branch/124-...mdc` §1.1 F01 / §3 M01 / §6 G2・G4、
  [S10c T-A02](s10c-test-integration.md),
  [ADR-0125](../adr/ADR-0125-p2-icp-verify-only-scope.md)
- 非対象: `rustcrypto-ffi/Cargo.toml`・`examples/**`（M02/M03 が担当）、
  `.github/workflows/test.yml`（今回は変更不要と判断。後述）

## 1. 事象（F01）

GitHub Actions run 49258039635 の Zakura job（step: Run Zakura native
Rust/Nim tests）は exit 1 で失敗し、次のメッセージを出した。

```
external zakura test targets were not executed: ['tests/external_circuit.rs', ... 8 paths]
```

しかし同じログで 8 integration target はすべて実行され、**61 passed / 0 failed /
1 ignored** だった（external_circuit 2, ffi 5, prf 8+1 ignored, prf_independent_kat 6,
prf_real 6, two_path_u128 10, two_path_u128_prf 14, two_path_u128_prf_matrix 10）。
unit/doc の 0 件はこの 8 target の成功数とは別物。

原因は `ci/test_zakura.sh` L92 の `re.match(r"\s*Running ...")`。Cargo は色付き
出力で status 行を

```
\x1b[1m\x1b[92m     Running\x1b[0m tests/external_circuit.rs (target/release/deps/external_circuit-891823a64b818e3f)
```

と書くため、行頭が ESC になり `^\s*Running` が一致しない。`target` が一度も
設定されず `counts` が空になり、8 target すべてが「未実行」と誤判定されていた。
つまり **false negative**（テストは緑、gate が赤）であり、required list の
削除や guard の無効化は原因を隠すだけで不適切。

## 2. 再現

- 実 Cargo（`examples/zakura-external-circuit`, `cargo 1.99.1`）で
  `CARGO_TERM_COLOR=always cargo test --locked --release` を実行し、色付き
  `Running` 行を含むログを得た。この色付きログを旧 regex に通すと
  `counts = {}`、missing が 8 target すべてになることを確認した（修正前の
  誤拒否を再現）。
- 同じ crate を `--color never` で実行した非色付きログも取得し、修正後の
  parser が色付き/非色付きで **同一出力・同一 exit** になることを確認した
  （§6 R4）。
- 恒久的な回帰 fixture は `ci/test_strict_gate_contract.sh` 内の小さな node
  generator で生成する（機密情報なし、実 target 名と実 count、unit/doc 0 件、
  prf の既知 1 ignored を含む）。生成物は `/tmp` の作業ディレクトリのみで、
  repository に log を追加しない。

## 3. parser 設計（`ci/parse_zakura_external_log.py`）

```
python3 ci/parse_zakura_external_log.py <cargo-test-log>
# exit 0 = 8 target すべて実行・成功, 1 = 拒否, 2 = usage/IO エラー
```

1. **正規化**: OSC（`ESC ] ... BEL/ST`）→ CSI（SGR 等）→ 2-byte escape の順に
   除去し、CRLF/CR を LF に統一する。UTF-8 は `errors="replace"` で読み、
   先頭 BOM を捨てる。色・改行形式・ターミナル設定に依存しない。
2. **header と結果の対応づけ**: Cargo の
   `Running [unittests|benches|examples] <path> (<exe>)` と `Doc-tests <crate>` を
   「テストバイナリ 1 個の開始」としてブロック化し、直後の
   `running N tests` と `test result: ok|FAILED. P passed; F failed; I ignored;
   M measured; X filtered out` を **同じブロックにだけ**対応づける。
   結果行のない header、header のない結果行、二重の `running N tests` は拒否。
3. **required target の同定**: 必須 8 target は manifest の integration test 名
   （`external_circuit`, `ffi`, `prf`, `prf_independent_kat`, `prf_real`,
   `two_path_u128`, `two_path_u128_prf`, `two_path_u128_prf_matrix`）で定義し、
   `Running tests/<name>.rs` との完全一致を要求する。
   - 同じ名前が `unittests`/`examples`/`benches`/`Doc-tests` で現れた場合は
     「unit/doc/example との衝突」として拒否。
   - integration でも `tests/<name>.rs` 以外の path は曖昧として拒否。
   - 同一 target が 2 回実行されたら重複/不明瞭として拒否。
   - required 以外の integration target（将来の新規回帰テスト）は許可し、
     一覧に表示する（crate 全体実行なので新 target は自動的に gate に入る）。
4. **整合性検査**: 各ブロックで `running N == passed + failed + ignored`、
   かつ `test ... ok|FAILED|ignored` 行数 == 同 total を要求する。結果行の
   取り違え・複製・切り詰めをここで落とす。
5. **必須条件**: `status == ok`、`passed > 0`、`failed == 0`、
   `filtered == 0`、`measured == 0`。
6. **ignored の限定**: `prf::dump_native_kat` のみ許可
   （`#[ignore = "manual helper to regenerate the self-generated regression
   vectors"]`）。`... ignored` 行の実名と summary の ignored 数が一致すること
   を要求し、それ以外の ignore は無条件で拒否する。全 ignored は `passed == 0`
   でも落ちる。
7. **表示**: 8 target の name / passed / failed / ignored / filtered / path、
   その他実行された binary（unit/doc 0 件を含む）、合計を出力する。

## 4. 正常・負例（`ci/test_strict_gate_contract.sh`）

fixture は plain / Cargo のみ ANSI / CRLF / GitHub Actions 相当（Cargo status と
libtest summary の両方が色付き）を生成する。負例は 1 点だけを壊し、他の target は
正常のままにして「別 target の成功で相殺されない」ことを確認する。

| # | case | 期待 | 実際の拒否理由（代表） |
|---|---|---|---|
| 1 | plain（8 target + 既知 ignore + unit/doc 0） | ok | — |
| 2 | ANSI（`Running` 前後に SGR） | ok | — |
| 3 | CRLF | ok | — |
| 4 | CI 相当（Cargo + libtest 色付き） | ok | — |
| 5 | 新規 integration target 追加 | ok | 一覧に追加表示 |
| 6 | 1 target 欠落 | fail | `required target tests/external_circuit.rs was not executed` |
| 7 | required target が 0 passed | fail | `executed 0 passing tests` |
| 8 | failed > 0 | fail | `result status is FAILED` / `1 test(s) failed` |
| 9 | required test が filtered | fail | `4 test(s) were filtered out` |
| 10 | required test が全 ignored | fail | `executed 0 passing tests` + unknown ignore |
| 11 | 新規 ignore（`new_manual_helper`） | fail | `unexpected ignored test(s)` |
| 12 | 結果行欠落 | fail | `has no libtest 'test result:' line` |
| 13 | 別 target の成功行を誤流用 | fail | declared 5 と result 2 の不一致 |
| 14 | 重複/不明瞭（同一 target 2 回） | fail | `was executed 2 times (ambiguous result)` |
| 15 | example target が required 名と衝突 | fail | `is executed as 'examples/two_path_u128.rs'` |
| 16 | header のない結果行 | fail | `result line without a preceding ... header` |
| 17 | ignored 数と ignored 行の不一致 | fail | 3 種の不整合を同時に報告 |

本番配線（`cargo test ... | tee` + parser）も同じ harness で検証する。
`ZAKURA_EXTERNAL_GUARD_CONTRACT_ONLY=1` は **test-only seam** で、本スクリプトの
external test 節だけを実行する（Zakura stack 全体を再 build しない）。
CI も通常の gate もこの変数を設定しない。

| case | 期待 |
|---|---|
| stub cargo が色付き正常ログを出力 | ok（`--color never` を渡しても色付きログを受理） |
| stub cargo が exit 1 | fail（`set -o pipefail` で cargo 失敗が伝播） |
| stub tee が exit 1 | fail（tee 失敗が伝播） |

既存 52 checks（T-A01 の各 gate validator、child failure/timeout 伝播）は変更せず、
本節の 20 checks を追加して **72 checks / 0 failures**。`CI_STRICT_GATE_CONTRACT_ONLY`
の既存設計もそのまま（stub contract 専用で、本番 gate の代用にはしない）。

## 5. CI 配線

`ci/test_zakura.sh`:

- external test 節を `run_external_zakura_tests()` にまとめ、
  `CARGO_TERM_COLOR=never cargo test --locked --release --color never
  --manifest-path examples/zakura-external-circuit/Cargo.toml 2>&1 | tee "$log"`
  の後で `ci/parse_zakura_external_log.py "$log"` を実行する。
  `set -euo pipefail` は維持し、`if ! ... | tee ...` で cargo/tee の非ゼロを
  そのまま失敗にする（parser は失敗時に到達しない）。失敗時は log の path を
  表示して残し、成功時のみ削除する。
- required 8 target の定義・検査は script から parser へ移動しただけで、
  guard は弱めていない（target 欠落・0 passed・failed・filtered・想定外 ignore は
  従来どおり fail）。むしろ重複・誤対応・ignored 名の検査が増えた。
- `.github/workflows/test.yml` は変更不要。workflow は `bash ci/test_zakura.sh` を
  呼ぶだけで、色設定は script 側で固定する。後続 step（external-circuit example
  単体実行、isolation / verify-only / C header / consumer / staging / 両 wasm）も
  既存のまま。

## 6. 実行記録

実行環境: ローカル Ubuntu コンテナ、`cargo 1.99.1`、Python 3、Node 24、
Playwright chromium headless shell、Nim 2.2.x。日付 2026-12-14。

| # | command | 結果 |
|---|---|---|
| R1 | `bash ci/test_strict_gate_contract.sh` | **72 checks, 0 failure(s) / PASS**（既存 52 + 新規 20） |
| R2 | `bash ci/test_zakura.sh`（strict 既定） | 最終行 `==> Zakura tests passed (linux-x86_64)` まで到達 |
| R3 | `bash -n ci/test_zakura.sh` / `bash -n ci/test_strict_gate_contract.sh` | 構文エラーなし |
| R4 | 実 Cargo の色付き/非色付きログを parser に投入 | 両方 exit 0、出力は byte 一致（8/8, 61 passed, 1 ignored） |
| R5 | `git diff --check` | 空白エラーなし |
| R6 | workflow YAML parse | 変更なし・parse OK |

R2 の内訳（実ログ）:

- core `zakura` lib: 74 passed / 0 failed
- `zakura-verify-only` lib（`zakura::` filter）: 33 passed / 0 failed / 25 filtered
- codec property: 4 passed、application fixture: 1 passed
- external 8 target: `8/8 required executed`、**61 passed / 0 failed / 1 ignored**
  （prf のみ `dump_native_kat` を allowed ignore として表示）
- Nim 統合テスト: 11 ケース `[OK]`（旧 gate では guard 失敗により未到達だった）
- strict P2 runtime: `chrome=PASS`, `node=PASS`, `wasi=PASS`, `nim=PASS`,
  `cAbi=PASS`, `icpPrfUnit=0x2_0004 PASS`,
  `icp=BLOCKED_KNOWN_INIT_TIMEOUT`（ADR-0125 の承認済み例外のみ）
- `strict gate: PASS (strict; required runtime reports validated)`
- umbrella `nim c --compileOnly` 完了

## 7. 残課題

- 実際の PR #127 head での GitHub Actions 再実行と、F01 で未到達だった後続
  step（isolation / verify-only / C header / local consumer / staging / 両 wasm /
  external-circuit example 単体）の実行確認は **M06** で行う。本ドキュメントの
  ローカル結果は PR CI の代用ではない。
- F02（Poseidon1 field-only）と F03/F04（BLS example の required-features）は
  本 M01 の範囲外（M02/M03）。`examples/**` と `Cargo.toml` は変更していない。
- parser は libtest の pretty 形式（`running N tests` / `test ... ok` /
  `test result:`）を前提にしている。`--format terse`・`--report-time`・
  `--nocapture` 併用時に libtest がこれらの行を出さない場合は fail closed に
  なるため、`ci/test_zakura.sh` の呼び出しオプションを変えるときは本 contract を
  更新する。required target の追加・rename は
  `ci/parse_zakura_external_log.py` の `REQUIRED_TARGETS` と本 contract の
  fixture を同時に更新する。
- 承認済み ignore は `prf::dump_native_kat` の 1 件のみ。新たな ignore は
  contract が拒否するので、追加する場合は KAT coverage の代替手段と併せて
  明示的に許可リストを更新する。
