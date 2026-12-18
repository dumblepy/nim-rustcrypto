# Pasta/Zakura external circuit: native multicore / wasm serial target 分岐（S03）

> **0.4.0 追補（#129）— Historical / superseded:** 本文中の `bn254-legacy` 等の
> 旧 BN254 feature 記述は削除済み経路である。現行は独立 BN254 `bn254` opt-in と
> 非 BN254 正規 API（Zakura / Plonky3 / BLS v2 等）を使う。

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **native / `wasm32-unknown-unknown` / `wasm32-wasip1` の locked
build/check が PASS。ただし wasm は compile のみで runtime 未検証。**

- 日付: 2026-12-12
- 対象: `examples/zakura-external-circuit/Cargo.toml`
- 関連: [P2 target matrix（R08）](p1-p2-prf-target-matrix.md) /
  [Pasta PRF](pasta-prf.md) /
  [Pasta PRF composite](pasta-prf-composite.md)
- 上位方針: `.agent/rules/branch/124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後.mdc`
  の S03（G2 の前提）

## 1. 何を直したか

R08 の時点で `examples/zakura-external-circuit` は
`zakura-halo2-proofs` に **全 target で** `features = ["batch", "multicore"]`
を指定していた。`multicore` は `maybe_rayon` を parallel モードにするため、
thread/atomics を持たない `wasm32-unknown-unknown` では
`maybe_rayon::current_num_threads` / `par_chunks_mut` / `par_iter` が
解決できず `zakura-pasta-curves` の compile が 25 errors で失敗していた。
これは回路・制約の欠陥ではなく **依存 feature の選択ミス**である。

`rustcrypto-ffi`（library 側）はすでに次の target 分岐を持っている。

```toml
[dependencies]
zakura-halo2-proofs = { version = "4.0.0", default-features = false, features = ["batch"], optional = true }

[target.'cfg(not(target_arch = "wasm32"))'.dependencies]
zakura-halo2-proofs = { version = "4.0.0", default-features = false, features = ["batch", "multicore"], optional = true }
```

S03 では example 側を同じ形に揃えた。

```toml
[dependencies]
rustcrypto-ffi = { path = "../../rustcrypto-ffi", default-features = false, features = ["zakura"] }
zakura-halo2-gadgets = { version = "4.0.0" }

[target.'cfg(not(target_arch = "wasm32"))'.dependencies]
zakura-halo2-proofs = { version = "4.0.0", default-features = false, features = ["batch", "multicore"] }

[target.'cfg(target_arch = "wasm32")'.dependencies]
zakura-halo2-proofs = { version = "4.0.0", default-features = false, features = ["batch"] }
```

- `rustcrypto-ffi` と `zakura-halo2-gadgets` は共通 `[dependencies]` のまま。
- `halo2-axiom` は **追加していない**。この example は
  `rustcrypto-ffi` を `default-features = false, features = ["zakura"]` で
  使うため `bn254-legacy` を有効化せず、`halo2-axiom` は依存グラフに入ら
  ない（`Cargo.lock` に entry が無い）。`[patch.crates-io]` も不要。
- `getrandom` / `rand10` / `rand_core` の追加 target 依存も **不要**だった。
  `rustcrypto-ffi` が
  `[target.'cfg(target_arch = "wasm32")'.dependencies] getrandom = { version = "0.2", features = ["js"], optional = true }`
  と
  `[target.'cfg(all(target_arch = "wasm32", target_os = "unknown"))'.dependencies] getrandom04 = { version = "0.4", package = "getrandom", features = ["wasm_js"] }`
  を既に持ち、`zakura` feature が `dep:rand10`（rand 0.10 +
  `sys_rng`）を有効化する。Cargo の feature/target 解決で wasm 側の
  entropy backend がそのまま揃う。
- `Cargo.lock` は **cargo の解決結果のまま**（手編集なし）。今回の変更は
  feature 選択のみで package/version 集合が変わらないため、lock に差分は
  出ていない（`git status --porcelain` は `Cargo.toml` のみ）。

## 2. feature 解決の確認

`cargo tree --locked --target <target> -e features -i zakura-halo2-proofs`:

| target | `batch` | `multicore` | 由来 |
|---|---|---|---|
| `x86_64-unknown-linux-gnu` | あり | **あり** | `rustcrypto-ffi` と example の双方 |
| `wasm32-unknown-unknown` | あり | **なし** | `rustcrypto-ffi` と example の双方 |
| `wasm32-wasip1` | あり | **なし** | `rustcrypto-ffi` と example の双方 |

native で `multicore` が残るため、既存の native 並列経路（
`maybe_rayon` threads / `par_iter`）は R08 以前と同じ feature 集合で
コンパイルされる。example が `multicore` を落としたのは wasm だけで、
native の性能・挙動を変える意図はない（本タスクでは native の計測は
再取得していない）。

## 3. 実行コマンドと結果（2026-12-12）

toolchain: `rustc 1.99.1` / `cargo 1.99.1`。host は Linux x86_64。
Cargo.lock は変更せず、すべて `--locked` で実行した。

| command | result |
|---|---|
| `cargo check --locked --target wasm32-unknown-unknown --lib` | **PASS**（13.55s） |
| `cargo check --locked --target wasm32-wasip1 --lib` | **PASS**（15.43s） |
| `cargo build --locked --release --target wasm32-unknown-unknown --lib` | **PASS**（1m00s） |
| `cargo test --locked --test two_path_u128_prf` | **PASS** 14 passed / 0 failed（90.37s） |
| `cargo test --locked --test prf_independent_kat` | **PASS** 6 passed / 0 failed（0.03s） |
| `cargo test --locked --test prf` | **PASS** 8 passed / 1 ignored / 0 failed（0.20s） |
| `cargo test --locked --test two_path_u128` | **PASS** 10 passed / 0 failed（72.23s） |

- wasm check のビルドログでは `maybe-rayon v0.1.1` が **serial 構成で
  `Checking` を完了**し、`current_num_threads` / `par_chunks_mut` /
  `par_iter` の error は再発していない（R08 の 25 errors は解消）。
- wasip1 の check ログでも `getrandom v0.4.4` / `rand v0.10.1` が
  target 向けにコンパイルされ、link 前段の type check まで通過した。
- `--release` wasm build は `zakura_external_circuit` の release 成果物まで
  到達した。これは **compile/build の PASS** であり、wasm 上での
  prepare/prove/verify 実行を意味しない。
- native 回帰は debug profile の correctness test のみ。R08 の 14 tests と
  同じ構成で PASS し、既存の `two_path_u128`（10 tests）と `prf`
  （8 + 1 ignored）も維持されている。
- `git diff --check`: PASS（exit 0）。

## 4. PASS と NOT PASS の区別

| 項目 | 状態 |
|---|---|
| native lib check / 4 本の test | PASS |
| `wasm32-unknown-unknown` lib check / release build | PASS（compile のみ） |
| `wasm32-wasip1` lib check | PASS（compile のみ） |
| wasm runtime（prepare/prove/verify） | **NOT MEASURED** |
| C ABI / Nim の external circuit 入口 | **NOT SUPPORTED**（設計上。external circuit は Rust の compile-time `ApprovedCircuit` 登録のみ） |
| Node WASM / Browser Worker / ICP verify-only | **NOT SUPPORTED**（外部 circuit 用 adapter/canister 入口が無い） |
| wasm の k / memory / verifier 経路 | **NOT MEASURED** |

`cargo check` / `cargo build` の PASS は **runtime PASS ではない**。
`ci/test_zakura_wasm_archive.sh` の PASS も library の serial archive を
作れることの確認であり、外部 circuit の wasm 実行の証拠にはならない。

## 5. 残課題（S05 以降）

- **runtime adapter（S05a/S05b）**: 外部 circuit 用の C ABI / Nim /
  Node / 実 Browser Worker / WASI / ICP verify-only の最小 adapter は
  未実装。必要になるのは
  - external circuit の circuit ID / VK pin と manifest/root ownership、
  - prover と verify-only の分離、caller buffer/status、
  - wasm 側の `k` / memory budget / entropy 経路。
  これらは S03 の build 分岐とは別作業であり、S03 の PASS で閉じない。
- **wasm runtime の実測**: adapter 追加後に `wasm32-unknown-unknown`
  （Node/Worker）と `wasm32-wasip1` で実際の prepare/prove/verify を
  実行し、proof bytes / linear memory / 時間を記録する必要がある。
- **性能**: native の multicore 挙動は feature 集合として維持しているが、
  本タスクでは R11 相当の再計測を行っていない。数値を性能 evidence として
  流用しない。
- **第三者 KAT / 監査**: 本ファイルの PASS は target 適合性の evidence
  であり、暗号の独立評価ではない（Gate D は §5 のまま）。

## 6. 変更ファイル

- `examples/zakura-external-circuit/Cargo.toml`（target 別 feature 分岐）
- `examples/zakura-external-circuit/README.md`（target 表の更新）
- 本ファイル（新規）

`examples/zakura-external-circuit/src/*` / `tests/*` / `Cargo.lock` /
`rustcrypto-ffi/*` / `web` / `ci` / `.agent/rules/*` /
`docs/engineering/p1-p2-prf-target-matrix.md` / `docs/README.md` は
**変更していない**。`git add` / `git commit` は実行していない。
