# M02/M03: Cargo `required-features` 契約の修正（#124 / PR #127）

> **0.4.0 breaking cutover（#129、2026-12-18）追記 — Historical / superseded:** 本書は
> Branch M02/M03 時点の feature contract 記録である。本書が扱う `bn254-field-only` /
> `bn254-legacy` features、`poseidon1_smoke` / Poseidon/BN254 example、旧 defines /
> blocks は **0.4.0 で完全削除（REMOVED）** され、現行では unknown feature / compile
> error として拒否される。現行の独立 BN254 opt-in は `bn254` feature（`minimal,bn254`）
> と `-d:rustcryptoBn254` のみで、hash/proof API を含まない。現行仕様は
> [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md) と [v0.4.0 release notes](../releases/v0.4.0.md)。

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


> **履歴記録（2026-12-14、Stage C 前）:** 本文の `full` は当時 `bn254-legacy` を
> 含んでいた。0.4.0（Stage C）では `full` から `bn254-legacy` と `bn254-field-only` を
> 除外しており、現行状態は [migration-priority-evidence.md](migration-priority-evidence.md)
> §4h を参照する。

更新: 2026-12-14 JST。対象 HEAD: `3a3599f9a0d0bd2c719b2a5ced64bce7a04c664b`。
本ファイルは #124 の M02（F02）と M03（F03/F04）の再現・修正・検証を記録する。
暗号パラメータ、制約、proof backend、既存 KAT、archive 契約は変更していない。

## 0. 結論

| 項目 | 状態 |
|---|---|
| F02: field-only WASI で `poseidon1_smoke` が `requires features: full` | 修正済み |
| F03/F04: default `cargo test` / `cargo check --examples` で BLS hash bench が E0432 | 修正済み |
| `poseidon1_smoke` の required-features | `["bn254-field-only"]` |
| `groth16_bls12381_hash_bench` の required-features | `["groth16-bls12381-prover"]`（新規宣言） |
| field-only / default(full) / BLS verifier-only / BLS prover の compile・smoke | 成功（§4） |
| macOS native / Linux Docker package | 本環境では未実行（§5） |

`git add` / `git commit` は実行していない。

## 1. 失敗の再現

### 1.1 F02（M02a）

```sh
cd rustcrypto-ffi
cargo build --locked --release --no-default-features --features bn254-field-only \
  --example poseidon1_smoke --target wasm32-wasip1
```

修正前の結果: exit 101。

```text
error: target `poseidon1_smoke` in package `rustcrypto-ffi` requires the features: `full`
Consider enabling them by passing, e.g., `--features="full"`
```

`ci/test_poseidon1_wasm.sh` は同じ field-only 構成で WASI build を行うため、
example の `required-features = ["full"]` と矛盾していた。
`src/lib.rs` では `poseidon` / `poseidon2` が
`#[cfg(any(feature = "bn254-legacy", feature = "bn254-field-only"))]` であり、
Poseidon1 native hash 自体は field/hash capability だけで足りる。
Cargo の `required-features` は **全要素の AND** であり、`full` と
`bn254-field-only` の OR を意味しない。

### 1.2 F03（M03a）

```sh
cd rustcrypto-ffi
cargo check --locked --examples
```

修正前の結果: exit 101（default = `full`）。

```text
error[E0432]: unresolved import `ark_bls12_381`
  --> examples/groth16_bls12381_hash_bench.rs:18:5
error[E0432]: unresolved import `rust_crypto_ffi::groth16_bls12381_hash`
  --> examples/groth16_bls12381_hash_bench.rs:19:22
note: found an item that was configured out
  --> src/lib.rs:66:9
   | #[cfg(feature = "groth16-bls12381-prover")]
   | pub mod groth16_bls12381_hash;
```

`cargo test --locked`（default）も同じ example を autodiscovery で compile するため
同じ E0432 で失敗していた。F04（macOS arm64）も同一原因と記録されており、
本環境では Linux 側の同一エラーを再現した。

## 2. 原因

- `rustcrypto-ffi/Cargo.toml` の `[[example]] poseidon1_smoke` が
  `required-features = ["full"]` を持ち、field-only WASI build を拒否していた。
- `[[example]] groth16_bls12381_hash_bench` が `[[example]]` に登録されておらず、
  `required-features` 未宣言（空）のまま default build に含まれていた。
  この example は `ark_bls12_381::Fr` と
  `rust_crypto_ffi::groth16_bls12381_hash`（prover cfg）を import する。

## 3. 修正（M02b / M03b）

### 3.1 `poseidon1_smoke`

`rustcrypto-ffi/Cargo.toml`:

```toml
[[example]]
name = "poseidon1_smoke"
required-features = ["bn254-field-only"]
```

`ci/test_poseidon1_wasm.sh`:

- native / default smoke: `--features bn254-field-only` を追加（default は保持）
- wasm32-wasip1 / default smoke: 同上
- field-only 呼出し: 従来通り
  `--no-default-features --features bn254-field-only` のまま
- plain wasm（`wasm32-unknown-unknown` cdylib + rustc 直接リンク）は変更なし

`examples/poseidon1_smoke.rs` の Usage コメントも、必要な feature を明示する形に更新した。
KAT hex と all-ff 非canonical 拒否のロジックは変更していない。

**`bn254-legacy` → `bn254-field-only` の implication は採用しない。**
`full`（`bn254-legacy` を含む）から field-only を暗黙に有効化すると、
feature 間の deps/cfg isolation の意味が変わり、意図しない構成の組み合わせが
成立し得るため。default/full 側は明示的に capability を足す方式に統一した。

`poseidon1_web` の `required-features = ["full"]` は現状維持。
この target は script が `cargo build --lib` と rustc 直接コンパイルで扱うため、
`cargo metadata` 上でも未使用 target の required-features は CI を妨げない
（§4 の metadata 確認）。

### 3.2 `groth16_bls12381_hash_bench`

```toml
[[example]]
name = "groth16_bls12381_hash_bench"
required-features = ["groth16-bls12381-prover"]
```

既存の BLS example 群と同じ owning feature を宣言した。二重登録はしていない。
autodiscovery off、`test.sh` の `--lib` 縮小、`full` への prover 追加、
dummy main は行っていない。

### 3.3 example 監査（M03b）

`cargo metadata --locked --no-deps --format-version 1` と実ファイルを照合した。

- 修正前: `examples without required-features: ["groth16_bls12381_hash_bench"]`
- 修正後: `examples without required-features: []`
- `poseidon1_smoke` → `["bn254-field-only"]`
- `groth16_bls12381_hash_bench` → `["groth16-bls12381-prover"]`
- `poseidon1_web` → `["full"]`（script は cargo target として使わない）

integration test は `#![cfg(feature = "...")]`（BLS/P1/P2）または default `full`
の module を前提としており、今回の変更対象ではない。新規・変更 example の
required-features 漏れは他に無い。

## 4. 検証結果

すべて `rustc 1.99.1` / `cargo 1.99.1` / Node v24.22.1 / Linux x86_64。

| 検証 | コマンド | 結果 |
|---|---|---|
| field-only lib+examples check | `cargo check --locked --no-default-features --features bn254-field-only --lib --examples` | exit 0 |
| F02 再現コマンド（修正後） | `cargo build --locked --release --no-default-features --features bn254-field-only --example poseidon1_smoke --target wasm32-wasip1` | exit 0 |
| field-only native smoke | `cargo run --locked --release --no-default-features --features bn254-field-only --example poseidon1_smoke` | `poseidon1 smoke: ok` |
| field-only Node WASI smoke | 上記 wasm を `ci/poseidon2_wasm_smoke.mjs` で実行 | `wasm smoke: ok` |
| Poseidon1 script 全経路 | `bash ci/test_poseidon1_wasm.sh` | exit 0。KAT、all-ff 拒否、default/full native、default/full WASI、field-only WASI、plain wasm すべて ok |
| field-only dependency tree | `cargo tree --locked --no-default-features --features bn254-field-only -e normal` | proof backend なし（`ark-groth16` / `ark-r1cs-std` / `halo2*` / `genshi*` / `blst` / `neptune` / `blstrs` / `snark-verifier` / `plonky2` / `zakura` を検出せず）。`ark-ec` は `ark-bn254` 自身の依存としてのみ出現 |
| default examples check | `cargo check --locked --examples` | exit 0（hash bench は feature 不足で自動除外） |
| default test | `cargo test --locked` | exit 0。20 result 行、合計 369 passed / 0 failed / 1 ignored（doc test） |
| BLS verifier-only examples | `cargo check --locked --no-default-features --features groth16-bls12381 --examples` | exit 0 |
| BLS prover example | `cargo check --locked --no-default-features --features groth16-bls12381-prover --example groth16_bls12381_hash_bench` | exit 0 |
| BLS hash bench smoke | `RUNS=1 WARMUP=2 cargo run --locked --release --no-default-features --features groth16-bls12381-prover --example groth16_bls12381_hash_bench` | exit 0。§4.1 の実測値 |
| migration priority | `RUN_PROFILE_TESTS=1 bash ci/test_migration_priority.sh` | exit 0。`PASS: preferred-profile KAT suites`、最終 binary 32 passed / 0 failed / 25 filtered |
| Poseidon2 regression | `bash ci/test_poseidon2_wasm.sh` | exit 0（native / WASI / plain wasm） |
| 差分検査 | `git diff --check` | exit 0 |
| shell 構文 | `bash -n ci/test_poseidon1_wasm.sh` | exit 0 |
| workflow YAML | `python3 -c "import yaml; yaml.safe_load(open('.github/workflows/test.yml'))"` | 成功 |

補足: default/full で `cargo check --locked --example poseidon1_smoke` を
feature 指定なしで実行すると、修正後は
`requires the features: bn254-field-only` で意図通り失敗する。
default/full の呼出し側は `--features bn254-field-only` を明示する契約である
（script と example の Usage を同期済み）。

### 4.1 benchmark smoke の実測値

`RUNS=1 WARMUP=2`（性能正式計測ではない）:

```json
{"kind":"result","runtime":"native","runs":1,"warmup":2,
 "poseidon_ms_p50":0.018042,"poseidon_ms_p95":0.018042,
 "prf_ms_p50":0.027981,"prf_ms_p95":0.027981,
 "merkle32_all_left_ms_p50":0.609214,"merkle32_all_left_ms_p95":0.609214,
 "merkle32_all_right_ms_p50":0.741130,"merkle32_all_right_ms_p95":0.741130,
 "merkle32_mixed_ms_p50":0.712717,"merkle32_mixed_ms_p95":0.712717}
```

## 5. Feature 契約（修正後）

| 構成 | Poseidon1 hash | `poseidon1_smoke` | BLS hash bench |
|---|---|---|---|
| default = `full` | 利用可（`bn254-legacy`） | `--features bn254-field-only` が必要 | 自動除外（prover feature 不足） |
| `--no-default-features --features bn254-field-only` | 利用可 | そのまま利用可 | 自動除外 |
| `--no-default-features --features bn254-legacy` | 利用可 | **不可**（field-only を明示） | 自動除外 |
| `--no-default-features --features groth16-bls12381` | 不可 | 自動除外 | 自動除外（verify-only） |
| `--no-default-features --features groth16-bls12381-prover` | 不可 | 自動除外 | 利用可 |

`bn254-field-only` は `ark-bn254` / `ark-ff` / `light-poseidon` のみで、
curve/proof backend を含まない。`full` は従来通り `bn254-legacy` を含む。
BLS verifier-only closure に prover/hash/BN254 proof root を追加していない。

## 6. 残課題

- **M03d（Linux Docker package）**: 本環境に `docker` が無く
  （`docker: command not found`）、`docker compose exec -T app bash -lc '/application/test.sh'`
  は実行できない。CI の `Linux x86_64 (Docker)` job で確認する。
- **macOS arm64（F04 / M06）**: 実行ホストが Linux x86_64 のため、
  `./test.sh` と system Bash 3.2 boundary、macOS staging は未実行。
  共通原因（example の required-features）は修正済みだが、
  実機 CI の再実行確認が必要。
- **PR CI 再実行（M06）**: 本修正を反映した head で workflow 全体
  （Poseidon1/2 job、Linux Docker job、macOS job）を再実行し、
  F02/F03/F04 と後続 step の成功を確認する必要がある。
- 本サブエージェントの変更範囲外として、M01 の
  `ci/test_zakura.sh` / `ci/test_strict_gate_contract.sh` の未コミット差分が
  作業ツリーに存在する（本作業では触れていない）。
  M04a の lightweight regression 接続も M01 側の harness 所有者が担当する。

## 7. 変更ファイル

- `rustcrypto-ffi/Cargo.toml`（required-features の修正・追加のみ）
- `ci/test_poseidon1_wasm.sh`
- `rustcrypto-ffi/examples/poseidon1_smoke.rs`（Usage コメントのみ）
- `docs/engineering/m02-m03-feature-contracts.md`（本ファイル）
