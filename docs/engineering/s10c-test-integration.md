# S10c T-A02: 未接続テストの必須 gate 統合

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **実装・ローカル gate 実行済み（下記「8. 実行記録」参照）。**

- 日付: 2026-12-14
- 対象 script: `ci/test_zakura.sh`, `ci/test_plonky3_application.sh`,
  `ci/test_groth16_bls12381.sh`
- 関連: `.agent/rules/branch/124-...mdc` §3 S10c T-A02 / §4 G2・G4、
  [S10b final verification](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s10-final-verification.md)、
  [P1/P2 target matrix](p1-p2-prf-target-matrix.md)
- 非対象（他担当）: `ci/test_zakura_external_runtime.sh`（T-A01）、
  `.github/workflows/*.yml` と `rustcrypto.nimble`（T-A01）、
  `tests/` と `src/`（T-A03〜A05）

## 1. 監査で見つかった未接続テスト

| # | 未接続だった test | 実行されていなかった理由 | 対応 |
|---|---|---|---|
| 1 | `examples/zakura-external-circuit/tests/{prf_real,ffi,prf,two_path_u128,two_path_u128_prf_matrix,external_circuit}.rs` | `ci/test_zakura.sh` が external crate を `--test two_path_u128_prf --test prf_independent_kat` の 2 target に限定していた | crate 全体を `--locked --release` で実行し、8 target の実行と非 0 test 数を script 内で assert |
| 2 | `rustcrypto-ffi/tests/plonky3_prf.rs`（13 tests） | `ci/test_plonky3_application.sh` が `--lib plonky3` のみで、integration test target を指定していなかった | `--no-default-features --features plonky3 --test plonky3_prf` を明示接続 |
| 3 | `rustcrypto-ffi/tests/plonky3_prf_independent_kat.rs`（10 tests） | 同上 | `--test plonky3_prf_independent_kat` を明示接続 |
| 4 | `rustcrypto-ffi/tests/groth16_bls12381_ffi.rs::canonical_merkle32_roundtrip_through_c_abi` | `#[ignore = "7,584-constraint Merkle32 setup is too slow for the default FFI suite"]` で default suite から外れ、他の script も実行していなかった | `ci/test_groth16_bls12381.sh` で `--release ... -- --ignored --exact` により明示実行 |

## 2. 変更内容

### 2.1 `ci/test_zakura.sh`

```bash
cargo test --locked --release \
  --manifest-path "$repo_root/examples/zakura-external-circuit/Cargo.toml" \
  2>&1 | tee "$external_log"
```

- 実行 cwd は従来どおり `rustcrypto-ffi`（`CARGO_TARGET_DIR` は
  `rustcrypto-ffi/target`）。`--manifest-path` は絶対パスなので cwd 依存しない。
- `--test` filter を外したので、今後 target が追加されても自動的に gate に入る。
- 直後に python3 で log を解析し、次の 3 条件を検査する（fail closed）。
  1. 期待する 8 つの integration test target が `Running tests/<name>.rs` として
     実行されている（未実行・rename を検出）。
  2. 各 target の `test result: ok. N passed` が **N > 0**。
  3. `failed > 0` の target が無い。
- `set -euo pipefail` のため cargo 自体の失敗も tee 経由で script 終了コードに伝播する。
- log は `mktemp`（`TMPDIR` 既定）に置き、EXIT trap で削除する。生成物は残さない。

`verify-only` の扱い:

- `examples/zakura-external-circuit` の `verify-only` feature は
  `rustcrypto-ffi/zakura-verify-only` へ転送するだけで、**crate 内に
  `verify-only` 専用の test target を持たない**（`src/` に `verify-only` 分岐が
  無く、`tests/ffi.rs` は prover 用 C ABI root を import するため
  verify-only ではコンパイルできない）。したがって `--features verify-only` の
  別実行はしない。verify-only の閉包は次の既存 gate が担当する。
  - `ci/test_zakura.sh` 内の `--features zakura-verify-only --lib zakura::`
  - `ci/test_zakura_verifyonly.sh`（archive 閉包）
  - `ci/test_zakura_external_runtime.sh` の ICP verify-only canister build
    （T-A01 管轄。**test ではなく build gate である**点を明記）

### 2.2 `ci/test_plonky3_application.sh`

`--lib plonky3` の直後に 2 target を追加した。

```bash
cargo test --locked --release --no-default-features --features plonky3 --test plonky3_prf
cargo test --locked --release --no-default-features --features plonky3 --test plonky3_prf_independent_kat
```

- feature は既存 library test と同じ `plonky3`（P1 AIR/prf module を含む）。
  integration 側は不要な default feature（`full`）を落とすため
  `--no-default-features` を併用する。
- 出力を `$out_dir/rust-plonky3-prf.txt` /
  `$out_dir/rust-plonky3-prf-independent-kat.txt` に保存し、
  `test result: ok. [1-9][0-9]* passed` を要求する（0 件実行で PASS しない）。
- 既存の external AIR crate の 2 実行（prover / verify-only）は**コマンドを変えず**、
  log 保存と「非 0 test 数」検査だけを追加した。verify-only では
  prover 系 test file が `#![cfg(not(feature = "verify-only"))]` で空になるため、
  非 0 判定は「1 つ以上の target が 1 件以上実行した」ことを意味する
  （空 target 自体は正常。既存挙動を維持）。

### 2.3 `ci/test_groth16_bls12381.sh`

`--test groth16_bls12381_ffi`（default suite）の直後に追加した。

```bash
cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_ffi \
  canonical_merkle32_roundtrip_through_c_abi -- --ignored --exact
```

- `--exact` により ignored test のうち該当 1 件だけを実行する
  （将来 `#[ignore]` が増えても巻き込まない）。
- `--release` は ignore 理由（7,584 constraint の setup コスト）に対する既存方針に合わせる。
- 既存の prepared-key subset（`prepared_` filter）と other targets は変更していない。

**BLS ignored Merkle32 test が同等実経路でカバー済みか**:

- gadget 制約そのものは `tests/groth16_bls12381_hash.rs`（MockProver/R1CS）と
  `tests/groth16_bls12381_prover.rs::merkle32_canonical_all_left_all_right_mixed_and_negative_paths`、
  `t10_two_merkle_two_prf_u128_conservation_single_proof`（real prove/verify）が
  カバーしている。
- しかし **Merkle32 回路を C ABI（`setup` → `prove` → `verify`）で往復する test は
  これ 1 件だけ**で、default FFI suite は Poseidon/PRF のみ。よって「同等実経路で
  カバー済み」とは判定せず、明示実行を gate に追加した。

## 3. test target / feature / command / count 一覧

counts は「8. 実行記録」のログから採取した実測値（`passed` / `ignored`）。

### 3.1 `ci/test_zakura.sh`

| test target | feature / profile | command | tests | ignored |
|---|---|---|---|---|
| `--lib zakura::`（unit） | `--no-default-features --features zakura`, release | `cargo test --lib` | 74 | 0 |
| `--lib zakura::`（verify-only） | `--no-default-features --features zakura-verify-only`, release | 同上 | 33（filter `zakura::` で 25 件除外＝意図的） | 0 |
| `tests/zakura_codec_props.rs` | `zakura`, debug | `cargo test --test zakura_codec_props` | 4 | 0 |
| `tests/zakura_application.rs` | `zakura`, debug | `cargo test --test zakura_application` | 1 | 0 |
| `tests/external_circuit.rs` | example crate 既定, release | `cargo test --manifest-path examples/zakura-external-circuit/Cargo.toml` | 2 | 0 |
| `tests/ffi.rs` | 同上 | 同上 | 5 | 0 |
| `tests/prf.rs` | 同上 | 同上 | 8 | 1（`dump_native_kat`: 期待値再生成の手動 helper。検証 test ではない） |
| `tests/prf_independent_kat.rs` | 同上 | 同上 | 6 | 0 |
| `tests/prf_real.rs` | 同上 | 同上 | 6 | 0 |
| `tests/two_path_u128.rs` | 同上 | 同上 | 10 | 0 |
| `tests/two_path_u128_prf.rs` | 同上 | 同上 | 14 | 0 |
| `tests/two_path_u128_prf_matrix.rs` | 同上 | 同上 | 9（T-A03 の追加 2 件を含む実行時点の値） | 0 |
| `tests/algorithm/test_zakura.nim` | `-d:rustcryptoZakura` | `nim c -r` | 11 | 0 |
| `ci/test_zakura_external_runtime.sh` | — | `bash`（T-A01） | T-A01 | T-A01 |

Nim 側の test 件数は `nim c -r` の `[OK]` 行から採取した（11 件）。

### 3.2 `ci/test_plonky3_application.sh`

| test target | feature | command | tests | ignored |
|---|---|---|---|---|
| `--lib plonky3` | `--features plonky3`（release） | `cargo test --lib plonky3` | 60（filter で 327 件除外＝`plonky3` module 以外は意図的対象外） | 0 |
| `--test plonky3_prf` | `--no-default-features --features plonky3`（release） | `cargo test --test plonky3_prf` | 13 | 0 |
| `--test plonky3_prf_independent_kat` | 同上 | `cargo test --test plonky3_prf_independent_kat` | 10 | 0 |
| external AIR（prover） | example crate 既定（release） | `cargo test --manifest-path examples/plonky3-external-air/Cargo.toml` | lib 43 + integration 53 + doctest 0 = 96 | 0 |
| external AIR（verify-only） | `--features verify-only`（release） | 同上 | 10（lib 1 + `descriptor_provenance` 6 + `prf` 3。prover 系 6 target は `#![cfg(not(feature = "verify-only"))]` で 0 件＝正常） | 0 |

external AIR の integration 内訳（本セッションの実行値）: `cubic_air` 3 /
`descriptor_provenance` 6 / `hash_bearing_composite` 3 / `prf` 3 /
`prf_unit_real` 9 / `spend_u128` 7 / `spend_u128_prf` 7 /
`spend_u128_prf_ffi` 6 / `spend_u128_prf_matrix` 9 = 53。
verify-only では prover 系 file が `#![cfg(not(feature = "verify-only"))]` で空 target になる。

### 3.3 `ci/test_groth16_bls12381.sh`

| test target | feature | command | tests | ignored |
|---|---|---|---|---|
| `--lib groth16_bls12381`（prover profile） | `--no-default-features --features groth16-bls12381-prover` | `cargo test --lib groth16_bls12381` | 23（filter で 34 件除外） | 0 |
| `--lib groth16_bls12381`（full+prover） | `--features full,groth16-bls12381-prover` | 同上 | 24（filter で 337 件除外） | 0 |
| `--test groth16_bls12381_hash` | prover | `cargo test` | 11（T-A04 の追加 2 件を含む実行時点の値） | 0 |
| `--test groth16_bls12381_prover` | prover | `cargo test` | 19（本セッション未実行。source 上の件数） | 0 |
| `--test groth16_bls12381_ffi`（default） | prover | `cargo test` | 18 | 1（`canonical_merkle32_roundtrip_through_c_abi`） |
| `--test groth16_bls12381_ffi canonical_merkle32_roundtrip_through_c_abi` | prover, release | `-- --ignored --exact` | 1 | 0（明示実行） |
| `--test groth16_bls12381_ffi prepared_` | prover | `cargo test ... prepared_` | 6（13 filtered out＝意図的 subset） | 0 |
| `--test groth16_bls12381_prepared_memory` | prover | `cargo test` | 5（本セッション未実行。source 上の件数） | 0 |
| `--test groth16_bls12381_prepared_stress` | prover, release | `cargo test` | 5（本セッション未実行。source 上の件数） | 0 |
| `--test groth16_bls12381_pk_decode_negative` | prover | `cargo test` | 5（T-A05 の追加を含む実行時点の値） | 0 |
| `--test groth16_bls12381_reject` | prover | `cargo test` | 5（本セッション未実行。source 上の件数） | 0 |
| `--test groth16_bls12381_fuzz` | prover | `cargo test` | 7（本セッション未実行。source 上の件数） | 0 |
| Nim `test_groth16_bls12381{,_prover}.nim` | prover bundle | `nim c -r` | 本セッション未実行（T-A07 で実行） | 0 |

`tests/groth16_bls12381_ffi.rs` は 19 `#[test]` 中 1 件が `#[ignore]`。
default 実行は 18 件 + ignored 1 件、明示実行で残り 1 件が走る。

## 4. 0 件実行・filter 除外・未意図 ignore の防止

| gate | 0 件検出 | filter 除外検出 | 未意図 ignore 検出 |
|---|---|---|---|
| zakura external crate | python3 で 8 target の `passed > 0` を必須化 | `Running tests/<name>.rs` の存在を必須化（target 名 rename/削除を検出） | `ignored` 数を log に明示し、既知の意図的 ignore（`tests/prf.rs::dump_native_kat` 1 件）と一致することを実行記録で確認（assert はしない） |
| plonky3 prf integration | `grep -Eq 'test result: ok\. [1-9][0-9]* passed'` | `--test <name>` を明示指定（存在しない target は cargo がエラー） | 両 file とも `#[ignore]` 0 件（source で確認） |
| plonky3 external AIR | 同上（prover / verify-only） | `--manifest-path` 全体実行（filter 無し） | `#[ignore]` 0 件、`cfg` は verify-only のみ |
| BLS FFI ignored | `--exact` で 1 件指定。`test result: ok. 1 passed` を run log に残す | filter は test 名（完全一致） | 既知 ignore は 1 件のみ。default suite の 18 件実行 + 明示 1 件で 19 件すべて実行 |

## 5. 失敗伝播

- 3 script とも `set -euo pipefail`。cargo / nim / python3 の非 0 終了で
  script が非 0 終了する。
- `ci/test_zakura.sh`: `cargo test | tee` の pipeline は pipefail で cargo の
  終了コードを保持し、後段の python3 assert も非 0 で終了する。
- `ci/test_plonky3_application.sh`: `cargo test ... 2>&1 | tee ...` は subshell 内で
  実行され、subshell の終了コードが `set -e` で script を止める。続く grep は
  「0 件実行」を検出すると非 0。
- `ci/test_groth16_bls12381.sh`: `run_in_crate` は
  `( cd "$crate_dir" && "$@" ) 2>&1 | tee "$tmp/$name"` を実行し、pipefail で
  cargo の失敗が `current_step` の失敗として EXIT trap → 非 0 終了になる。
- 親 gate への伝播:
  - `.github/workflows/test.yml` job `zakura` step
    "Run Zakura native Rust/Nim tests" → `bash ci/test_zakura.sh`
  - `.github/workflows/test.yml` job `zkp-plonky3-application` step
    "Test Plonky3 external AIR application" → `./ci/test_plonky3_application.sh`
  - `.github/workflows/test.yml` job `zkp-groth16-bls12381` step
    "Run Groth16/BLS12-381 isolation and test gate" → `bash ci/test_groth16_bls12381.sh`
  - `rustcrypto.nimble` task `testZakura` / `testGroth16Bls12381` も同じ script を呼ぶ。
    plonky3 application には nimble task が無い（workflow のみ）。
  - GH Actions は step の非 0 で job を失敗させ、job は required workflow の一部。

## 6. 既存の重複実行と整理

| 重複 | 状態 | 判断 |
|---|---|---|
| workflow step "Run Zakura external-circuit example" (`cd examples/zakura-external-circuit && cargo test --locked`) | `ci/test_zakura.sh` の新しい crate 全体実行（release）と対象が重なる | workflow は T-A01 管轄のため**変更しない**。debug profile と release profile の差はあるが、テスト対象は同一。重複を許容（実行時間のみ）。T-A01/T-A07 で workflow 側 step の削除可否を判断する |
| nimble task `testZakuraExternalCircuit`（`cargo test --locked`、debug） | 同上 | 同上（nimble は T-A01 管轄） |
| workflow step "Run canonical Groth16/BLS12-381 C ABI tests"（`--test groth16_bls12381_ffi`） | `ci/test_groth16_bls12381.sh` の同名 target と完全重複（同一 feature・debug） | 既存であり本タスクの範囲外。新規に増やしていない。T-A01/T-A07 で workflow step の削除可否を判断 |
| `ci/test_zakura.sh` 内 `--test two_path_u128_prf --test prf_independent_kat` | crate 全体実行に包含 | **解消**（subset 指定を削除） |
| `cargo test --lib plonky3` と `--test plonky3_prf*` | 対象が別（unit vs integration） | 重複ではない |
| `ci/test_groth16_bls12381.sh` の `--test groth16_bls12381_ffi` と `prepared_` subset | 後者は前者の部分集合（意図的な attribution 用） | 既存方針を維持 |

## 7. 未実行・対象外

- `examples/zakura-external-circuit` の `verify-only` feature での test 実行:
  上記 2.1 の理由で対象外（test target 不在、prover root import で compile 不可）。
- `.github/workflows/*.yml` への新規 step 追加・重複 step 削除: T-A01 管轄。
- `rustcrypto.nimble` の task 追加・削除: T-A01 管轄。
- `docs/README.md` の索引追加: 本タスクの変更対象外（S10a/S10b 側で同期）。
- 下流公開 consumer / external-git consumer: §0 方針により必須外。
- `ci/test_zakura_external_runtime.sh` の strict 判定: T-A01 管轄。本 gate は
  同 script を呼ぶだけで、判定は同 script に委ねる。

## 8. 実行記録

環境: Linux x86_64、`cargo 1.99.1`、`Nim 2.2.12`、`nproc=8`。
実行日: 2026-12-14（UTC）。ログは `/tmp/opencode/ta02/` に保存。
HEAD は `907f693`（`git add` / `git commit` は未実行。作業ツリーには
T-A01/T-A03/T-A04/T-A05 の同時編集中の差分が含まれる）。

### 8.1 `bash ci/test_zakura.sh`

- 実行 1回目（02:36–02:54 UTC）: **EXIT=2**。
  原因は本タスクの変更ではなく、T-A01 が編集中の
  `ci/test_zakura_external_runtime.sh` が script 実行中に書き換わり
  `line 351: syntax error` になったため（実行前 SHA `8fb6f43a…`、
  失敗時点で `9a69f0f0…`）。**本タスクの追加部分はその手前で PASS**
  （external crate 8 target + Nim integration tests）。
- 実行 2回目（03:33–03:44 UTC、最終）: **EXIT=0**。
  `ci/test_zakura_external_runtime.sh` の SHA-256 は実行前・実行後とも
  `e53c7cd728aa69c98cc78fcbbfe242b5b18a5335aeaf72c823d1bbfae034dcd4`。
  同 script 内の判定は `strict gate: PASS (strict; required runtime reports
  validated)` で、T-A01 の strict 結果と矛盾しない
  （`Zakura external-circuit runtime smoke: PASS (Node + Chromium Worker)`）。
- 主要 counts（実行 2 回目 log）:

| target | 結果 |
|---|---|
| `--lib zakura::` | 74 passed / 0 failed / 0 ignored |
| `--lib zakura::`（verify-only） | 33 passed / 0 failed / 25 filtered out（filter `zakura::` による意図的除外） |
| `tests/zakura_codec_props` | 4 passed |
| `tests/zakura_application` | 1 passed |
| external `tests/external_circuit` | 2 passed |
| external `tests/ffi` | 5 passed |
| external `tests/prf` | 8 passed / 1 ignored（`dump_native_kat` 手動 helper） |
| external `tests/prf_independent_kat` | 6 passed |
| external `tests/prf_real` | 6 passed |
| external `tests/two_path_u128` | 10 passed |
| external `tests/two_path_u128_prf` | 14 passed |
| external `tests/two_path_u128_prf_matrix` | 9 passed |
| Nim `tests/algorithm/test_zakura.nim` | `[OK]` 11 件 |
| external crate `--lib` unittests | 0 tests（crate に unit test 無し。想定どおり） |

script 内の assert 出力:
`external zakura test targets: tests/external_circuit.rs=2 passed/0 ignored, tests/ffi.rs=5 passed/0 ignored, tests/prf.rs=8 passed/1 ignored, tests/prf_independent_kat.rs=6 passed/0 ignored, tests/prf_real.rs=6 passed/0 ignored, tests/two_path_u128.rs=10 passed/0 ignored, tests/two_path_u128_prf.rs=14 passed/0 ignored, tests/two_path_u128_prf_matrix.rs=9 passed/0 ignored`

### 8.2 `bash ci/test_plonky3_application.sh /tmp/opencode/ta02/plonky3-app`

- 実行（02:56–03:29 UTC）: **EXIT=0**、`report.txt` の PASS 23 / SKIP 1 / FAIL 0。
- 呼び出し先 `ci/test_plonky3_application_web.sh` と
  `ci/test_plonky3_application_ic.sh` の SHA-256 は実行前後で不変
  （`50cec190…` / `edf8d21e…`）。
- 本タスクで追加した接続:

| 追加 gate | 結果 |
|---|---|
| `report_line PASS rust-integration-plonky3-prf` | 13 passed / 0 failed / 0 ignored |
| `report_line PASS rust-integration-plonky3-prf-independent-kat` | 10 passed / 0 failed / 0 ignored |
| `PASS rust-library-plonky3`（既存） | 60 passed / 327 filtered out |
| `PASS external-air-prover-tests`（既存 + log/0件検査） | lib 43 + integration 53 + doctest 0 |
| `PASS external-air-verify-only-tests`（既存 + log/0件検査） | lib 1 + `descriptor_provenance` 6 + `prf` 3 = 10（prover 系 6 target は 0 件＝`cfg` により正常） |

- SKIP は `external-git-consumer`（`PLONKY3_EXTERNAL_GIT_SHA` 未設定）1 件のみ。
  §0 方針どおり必須外。
- external AIR prover の integration 内訳: `cubic_air` 3 / `descriptor_provenance` 6 /
  `hash_bearing_composite` 3 / `prf` 3 / `prf_unit_real` 9 / `spend_u128` 7 /
  `spend_u128_prf` 7 / `spend_u128_prf_ffi` 6 / `spend_u128_prf_matrix` 9 = 53。

### 8.3 `ci/test_groth16_bls12381.sh` の該当 test

script 全体（vendor bundle の上書きと Nim を含む）は、T-A03/A04/A05 が
同時に `tests/` を編集していたため本セッションでは実行せず、変更箇所に
関係する target を同一コマンド・同一 feature で個別に実行した。

| command | 結果 |
|---|---|
| `cargo test --locked --no-default-features --features groth16-bls12381-prover --test groth16_bls12381_ffi` | **EXIT=0** 18 passed / 0 failed / **1 ignored**（157.41s） |
| 同 + `canonical_merkle32_roundtrip_through_c_abi -- --ignored --exact`（release） | **EXIT=0** 1 passed / 0 failed / 18 filtered out（13.02s） |
| 同 + `prepared_` | **EXIT=0** 6 passed / 13 filtered out |
| `--lib groth16_bls12381`（prover profile） | **EXIT=0** 23 passed / 34 filtered out |
| `--lib groth16_bls12381`（`full,groth16-bls12381-prover`） | **EXIT=0** 24 passed / 337 filtered out |
| `--test groth16_bls12381_hash` | **EXIT=0** 11 passed |
| `--test groth16_bls12381_pk_decode_negative` | **EXIT=0** 5 passed |

未実行（本タスクで変更していない target。T-A07 の full gate で実行）:
`groth16_bls12381_prover`、`groth16_bls12381_prepared_memory`、
`groth16_bls12381_prepared_stress`、`groth16_bls12381_reject`、
`groth16_bls12381_fuzz`、archive split / wasm check / Nim テスト。

### 8.4 guard（0 件実行・target 欠落）の動作確認

script を実行せず、判定ロジック単体を合成 log で確認した。

| 入力 | 結果 |
|---|---|
| 8 target すべて `0 passed` の合成 log | python3 guard が `external zakura test targets executed 0 tests: [...]` で **exit 1** |
| `tests/ffi.rs` のみを含む合成 log | `external zakura test targets were not executed: [...]` で **exit 1** |
| `test result: ok. 0 passed; …` 1 行 | `grep -Eq 'test result: ok\. [1-9][0-9]* passed'` が **exit 1**（plonky3 側 guard） |
| `test result: ok. 13 passed; …` 1 行 | 同 grep が **exit 0** |

実 log では 8 target すべてが `passed > 0`、plonky3 側も
`13 / 10 / 43+53 / 10` で guard を通過している。

### 8.5 静的検査

- `bash -n ci/test_zakura.sh` / `ci/test_plonky3_application.sh` /
  `ci/test_groth16_bls12381.sh`: OK
- `git diff --check`: 警告なし
- `git add` / `git commit`: 未実行
