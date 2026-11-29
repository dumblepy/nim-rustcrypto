# ブランチ88 非回帰・verify-only 監査

- 実施日: 2026-11-28
- 対象ブランチ: `88-性能最適化-halo2-ipaのicp検証コスト削減公開params事前生成poseidon2-chipの列行最適化`
- 監査開始時 HEAD: `77cfd1c`
- 作業ディレクトリ: Rust は `/application/rustcrypto-ffi`、Nim は `/application`
- 本監査は **verify-only の非回帰確認** であり、ソース・fixture は一切変更していない。追加したファイルは本ドキュメントのみ。

> 注: 監査中に別エージェントが `rustcrypto-ffi/src/halo2_ipa_registry.rs` を編集していた。最初の lib テスト実行時（15:02 UTC 頃）はその作業中コードのテストモジュールがコンパイルエラーになり、`poseidon1_halo2` / `poseidon2_halo2` / `poseidon2_chip` の 3 コマンドが `error: could not compile` で失敗した。ファイル更新が止まったことを確認してから同じコマンドを再実行し、すべて成功した。以下の結果は再実行後のもの。ソース修正は行っていない。

## 環境

| 項目 | 値 |
|---|---|
| OS | Linux 7.0.0-42-generic x86_64 (Ubuntu) |
| nproc | 8 |
| rustc | 1.99.1 (58cf8f9c3 2026-10-13) |
| cargo | 1.99.1 (5f94df478 2026-08-27) |
| nim | 2.2.12 (Linux amd64) |
| node | v24.22.1 |
| llvm-nm | LLVM 21 系 (`/usr/bin/llvm-nm-21`) |
| wasm targets | `wasm32-unknown-unknown`, `wasm32-wasip1` インストール済み |

## 1. Rust unit / integration テスト

すべて `cd /application/rustcrypto-ffi` で実行。`--locked` 付き。

| コマンド | 結果 |
|---|---|
| `cargo test --locked --lib halo2_ipa` | **pass** 53 passed / 0 failed（228 filtered out） |
| `cargo test --locked --lib poseidon1_halo2` | **pass** 7 passed / 0 failed |
| `cargo test --locked --lib poseidon2_halo2` | **pass** 22 passed / 0 failed |
| `cargo test --locked --lib poseidon2_chip` | **pass** 24 passed / 0 failed |
| `cargo test --locked --lib halo2`（KZG を含む halo2 系全体） | **pass** 84 passed / 0 failed（197 filtered out） |
| `cargo test --locked --lib halo2::`（KZG モジュール限定の内訳） | **pass** 31 passed / 0 failed |
| `cargo test --locked --lib groth16` | **pass** 2 passed / 0 failed |
| `cargo test --locked --lib plonk_bn254` | **pass** 1 passed / 0 failed |
| `cargo test --locked --test halo2_robustness` | **pass** 12 passed / 0 failed |
| `cargo test --locked --test halo2_multi_fixture` | **pass** 1 passed / 0 failed |
| `cargo test --locked --test groth16_prover` | **pass** 6 passed / 0 failed |
| `cargo test --locked --test halo2_ipa_codec_robustness` | **pass** 14 passed / 0 failed |
| `cargo test --locked --features halo2-ipa-verify-only --test halo2_ipa_codec_robustness` | **pass** 11 passed / 0 failed |

補足:

- `--lib halo2` は名前部分一致のため Halo2 IPA / Poseidon1/2 Halo2 を含む。KZG 単体の内訳として `--lib halo2::`（31 passed）も記録した。
- verify-only 版 codec テストは 11 件で、prover 専用ケースが feature で除外されるため default の 14 件より少ない。失敗ではない。
- 最初の `--lib halo2_ipa` 実行（同時編集前）は 47 passed だった。再実行時は同時編集で追加されたテストを含み 53 passed。いずれも 0 failed。

## 2. verify-only シンボル監査

### 2.1 verify-only ビルド

```
cd /application
bash ci/halo2_ipa_params_artifacts.sh   # artifacts are generated, not committed

cd /application/rustcrypto-ffi
cargo build --locked --release --lib --features halo2-ipa-verify-only
```

結果: **成功**（`Finished release profile [optimized]`、約 1 分 09 秒）。
`target/release/librust_crypto_ffi.a` のサイズ: 52,589,164 bytes。

```
nm -g --defined-only target/release/librust_crypto_ffi.a
```

で定義済みグローバルシンボルを抽出した結果、`rustcrypto_halo2_ipa_bn254_` 接頭辞では次の 6 個のみ:

- `rustcrypto_halo2_ipa_bn254_instances_validate`
- `rustcrypto_halo2_ipa_bn254_proof_validate`
- `rustcrypto_halo2_ipa_bn254_verify`
- `rustcrypto_halo2_ipa_bn254_verify_pinned`
- `rustcrypto_halo2_ipa_bn254_vk_validate`
- `rustcrypto_halo2_ipa_bn254_vk_validate_pinned`

**不在を確認したシンボル**:

- `rustcrypto_halo2_ipa_bn254_prepare` — 不在
- `rustcrypto_halo2_ipa_bn254_prove` — 不在
- `rustcrypto_halo2_ipa_bn254_pk_validate` — 不在

**残存を確認したシンボル**: 上記 6 個の verify / validate 系（`verify`, `verify_pinned`, `vk_validate`, `vk_validate_pinned`, `proof_validate`, `instances_validate`）。

### 2.2 verify-only + params artifact ビルド

```
cd /application/rustcrypto-ffi
cargo build --locked --release --lib --features "halo2-ipa-verify-only,halo2-ipa-params-artifact"
```

結果: **成功**（約 1 分 02 秒）。アーカイブサイズ 52,573,680 bytes。
シンボル集合は 2.1 と同一で、`prepare` / `prove` / `pk_validate` は **不在**、verify/validate 6 個は **存在**。

### 2.3 default ビルドとの対照

```
cd /application/rustcrypto-ffi
cargo build --locked --release --lib
```

結果: **成功**。アーカイブサイズ 58,839,188 bytes（SHA-256 先頭 16 桁 `7e09f2893da02d1a`）。
`rustcrypto_halo2_ipa_bn254_` シンボルは 9 個で、verify-only で消えた 3 個が存在する:

- `rustcrypto_halo2_ipa_bn254_prepare`
- `rustcrypto_halo2_ipa_bn254_prove`
- `rustcrypto_halo2_ipa_bn254_pk_validate`

以上から、`halo2-ipa-verify-only` は prover/keygen 系 C ABI を確実に落とし、検証系 API は維持している。`halo2-ipa-params-artifact` を併用してもこの性質は変わらない。

## 3. wasm import / size 監査

`ci/test_halo2_ipa_wasm.sh` を実行（成果物は `/tmp/opencode/b88/wasm-artifacts`）。

```
cd /application
bash ci/test_halo2_ipa_wasm.sh /tmp/opencode/b88/wasm-artifacts
```

結果: **pass**（`Halo2 IPA wasm checks passed`）

- wasm32-unknown-unknown / wasm32-wasip1 の両 static archive で Halo2 IPA 7 シンボルすべて存在
- native fixture smoke: `halo2 ipa bn254 fixture smoke: ok`
- wasm32-wasip1 (Node WASI): `ok`
- wasm32-unknown-unknown (WebAssembly): `ok`

サイズ:

| 成果物 | bytes |
|---|---|
| `wasm32-unknown-unknown/release/librust_crypto_ffi.a` | 35,853,004 |
| `wasm32-wasip1/release/librust_crypto_ffi.a` | 34,924,126 |
| `halo2_ipa_verify.wasm` (wasip1 example) | 9,178,439 |
| `halo2_ipa_verify_web.wasm` (unknown example) | 9,544,604 |

import 一覧（`WebAssembly.Module.imports`）:

- `halo2_ipa_verify.wasm` (wasip1): 7 imports
  - `wasi_snapshot_preview1.{clock_time_get, environ_get, environ_sizes_get, fd_write, proc_exit, random_get, sched_yield}`
- `halo2_ipa_verify_web.wasm` (unknown): 29 imports
  - `__wbindgen_placeholder__.*`（`__wbg_getRandomValues`, `__wbg_crypto`, `__wbg_process`, `__wbg_call`, `__wbindgen_throw` など）
  - `__wbindgen_externref_xform__.{__wbindgen_externref_table_grow, __wbindgen_externref_table_set_null}`

`random_get` / `__wbg_getRandomValues` は wasm-bindgen の getrandom シム由来で、実行時 smoke は両ターゲットとも成功している。verify 専用 wasm から prover 専用 C ABI は出力されていない（上記シンボル検査）。

`ci/test_poseidon2_halo2_wasm.sh` は**未実行**。wasm 内で k=10 の prove を含む重い実行（既定タイムアウト 1800 秒）であり、本監査では必須チェックと IPA wasm 監査を優先したため。Poseidon2 の native 非回帰は §1 の lib テスト 22 件で確認済み。

## 4. 既存 CI スクリプト

```
cd /application
bash ci/test_halo2_ipa_codec_robustness.sh
```

結果: **pass**

- default: 14 passed / 0 failed
- `halo2-ipa-verify-only`: 11 passed / 0 failed

§1 の個別実行と同じテストの再実行であり、スクリプト自体の sanity 確認として記録する。

## 5. Nim 静的リンク

default release アーカイブを同期してから Nim テストを実行。

```
cd /application/rustcrypto-ffi
cargo build --locked --release --lib

cd /application
nim r --hints:off src/rustcrypto/tools/sync_local_rustcrypto_ffi.nim
nim c -r --hints:off --warnings:off -o:/tmp/opencode/b88/test_halo2_ipa tests/algorithm/test_halo2_ipa.nim
```

結果: **pass**（終了コード 0、`[OK]` 17 件、`[FAILED]` なし）

確認された項目:

- fixture の proof 検証、公開 instance wire format
- 改変 instance / 改変・切断 proof / 不正 magic・長さ・空 blob / 非 canonical Fr の拒否
- prepare/prove/verify roundtrip
- Poseidon2 fixture 検証、V2 VK pin、digest/instance 不一致拒否
- 任意 arity（0..12 入力）の encode / fixture / roundtrip

同期で更新された vendor archive:

- `src/rustcrypto/vendor/rustcrypto-ffi/linux-x86_64/librust_crypto_ffi-linux-x86_64.a`
- `src/rustcrypto/vendor/rustcrypto-ffi/wasm32-unknown-unknown/librust_crypto_ffi-wasm32-unknown-unknown.a`
- `src/rustcrypto/vendor/rustcrypto-ffi/wasm32-wasip1/librust_crypto_ffi-wasm32-wasip1.a`

## 6. 結論

- Halo2 IPA 本体、Poseidon1 Halo2、Poseidon2 Halo2 / Chip、KZG (`halo2`)、Groth16、Plonk BN254、および既存 integration テストに **失敗はない**。
- `halo2-ipa-verify-only` は `prepare` / `prove` / `pk_validate` を archive から除去し、verify/validate 系 6 シンボルを維持する。`halo2-ipa-params-artifact` 併用時も同じ。
- wasm32-unknown-unknown / wasm32-wasip1 の両方で Halo2 IPA のビルド・シンボル・runtime smoke が通る。
- Nim 静的リンクでも 17 件すべて成功し、branch 88 の artifact と現行回路の整合が取れている。
- **Groth16 / KZG / Poseidon1 / その他プロファイルに非回帰を確認**（本監査の範囲内）。

## 7. 残ギャップ

- 外部監査は未実施（ブランチルールの未完了項目）。本監査は既存テストとビルド面の確認であり、暗号学的な第三者レビューの代替ではない。
- `ci/test_poseidon2_halo2_wasm.sh` は未実行（§3 参照）。
- ICP/PocketIC の命令数・cycles 非回帰は本監査では再計測していない（`docs/benchmarks-branch88.md` の既存測定に依存）。
- 監査中に他エージェントが `src/halo2_ipa_registry.rs` と docs を並行編集していた。本ドキュメントの結果はファイル更新停止後に取得したが、以後の変更で再現しない可能性がある。最終 PR 前に CI 全体を再実行すること。
