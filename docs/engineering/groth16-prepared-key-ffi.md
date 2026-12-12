# Groth16 / BLS12-381 v2 prepared-key C ABI と PK decode 高速化 — implementation evidence

状態: **experimental implementation / benchmark evidence**。production の性能・
安全性承認ではない。独立監査は **NONE**。単一マシン・単一実行であり、他 machine /
target / circuit へ一般化しない。未測定は **NOT MEASURED** と明記する。

- 日付: 2026-12-12
- 対象 profile: `groth16-bls12381-rccirb2-rcg16b2`
  （`RCCIRB2`、PK `RCG16B2K`、proof `RCG16B2P` 276 B、VK `RCG16B2V`）
- 正本: [ADR-0121](../adr/ADR-0121-groth16-prepared-key-c-abi.md)
- 関連: [ADR-0120](../adr/ADR-0120-groth16-prepared-key-cache.md) /
  [groth16-optimization](groth16-optimization.md) /
  [ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md)

> `SETUP=development-fixed-seed-NOT-PRODUCTION`。PK/VK/proof は本番鍵ではなく、
> ceremony の成果物でもない。

## 1. 実装

### 1.1 v2-only prepared-key C ABI

`rustcrypto-ffi/src/groth16_bls12381_prover.rs` に process-global registry と
6 個の C ABI root を追加した。

```text
rustcrypto_groth16_bls12381_prepare
rustcrypto_groth16_bls12381_prepared_prove
rustcrypto_groth16_bls12381_prepared_release
rustcrypto_groth16_bls12381_prepared_count
rustcrypto_groth16_bls12381_prepared_bytes
rustcrypto_groth16_bls12381_prepared_clear
```

- registry は `Mutex<HashMap<u64, Entry { key: Arc<PreparedProvingKey>, bytes }>>`。
- handle は `AtomicU64` の非ゼロ値（0 は invalid）。
- `prepare` は Rust の `prepare`（`load_key`）を 1 回だけ実行する。
- `prepared_prove` は lock 下で `Arc` を clone して即 unlock し、
  `prove_prepared` を呼ぶ。in-flight 中の release/clear は `Arc` で安全。
- 無効/解放済み handle は `RUSTCRYPTO_ERR_INVALID_PARAMETER` (15)。
- 成功時だけ 276 B proof を書く。panic は ABI 外に出さない。

旧 revision 1 の `_key_prepare` / `_key_release` / `_prove_prepared` は追加して
いない。ADR 0118 の削除方針を維持する。

### 1.2 resource cap

- `MAX_PREPARED_KEYS = 8`
- `MAX_PREPARED_BYTES = 64 MiB`（canonical `RCG16B2K` envelope 長の合計）
- `prepare` は decode 前と挿入時の 2 回、lock 下で count と
  `bytes + key_len` を確認し、超過は `RESOURCE_LIMIT` (28)。
- cap 超過時は entry を格納せず `*handle_out` も書かない。

### 1.3 PK decode の batch check

`Reader` は compressed point を `deserialize_compressed_unchecked` で読み、
全点を保持してから `G1Affine::batch_check` / `G2Affine::batch_check` で一括検証
する。不正点の status は従来どおり `INVALID_CURVE_POINT` (21)。

- `load_key` の `encode_vk` → `parse_vk` ラウンドトリップを削除した。
- `parse_vk` が担っていた VK 点の infinity 拒否は、VK の
  alpha/beta/gamma/delta/IC 読み取り時の明示チェックで維持する。
- VK の長さ・`ic_count`・digest・circuit 契約は変更しない。
- 点検証は trailing-byte / `gamma_abc` count 検査より先に実行する。
- `groth16-bls12381-parallel` に `ark-serialize/parallel` を追加した。native
  parallel build の `batch_check` は rayon 並列、wasm/既定 build は serial。

### 1.4 prover-only wasm build

`groth16-bls12381-prover` に `dep:getrandom` を追加した。wasm32 の
`getrandom 0.2` は既存定義どおり `js` feature 付きである。

```sh
cd rustcrypto-ffi
cargo check --locked --no-default-features \
  --features groth16-bls12381-prover --target wasm32-unknown-unknown
cargo check --locked --no-default-features \
  --features groth16-bls12381-prover --target wasm32-wasip1
```

### 1.5 header / archive / CI

- `docs/groth16-bls12381.h` に新 ABI、handle lifecycle、8 / 64 MiB cap、
  concurrency、v2-only（v1 非互換）を追記。
- `rustcrypto-ffi/tools/archives.json` の prover entry に `rootSymbols` を追加し、
  verifier の `forbiddenSymbolPrefixes` に `_prepare` / `_prepared_` を追加。
- `ci/test_groth16_bls12381.sh` に prover-only wasm check、prepared FFI subset、
  manifest/nm の新 root 検査、verifier からの prepared root 排除検査を追加。
- `rustcrypto.nimble` に `benchGroth16Bls12381PkDecode` task を追加。

## 2. 測定環境

| 項目 | 値 |
|---|---|
| 日付 | 2026-12-12 |
| HEAD commit | `3f3439941c2806d8b64c4aa39aff671d3cfc4717` |
| working tree | **dirty**（本作業の未コミット変更を含む） |
| toolchain | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)` |
| target | `x86_64-unknown-linux-gnu` |
| CPU | AMD EPYC Processor (with IBPB)、8 vCPU、KVM guest |
| build | `--release`、`--locked --no-default-features` |
| setup | development fixed-seed single-party setup |
| security status | experimental、independent audit **NONE**、production 非承認 |

## 3. 再現コマンド

```sh
cd /application/rustcrypto-ffi

# PK decode: serial
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --example groth16_bls12381_pk_decode_bench -- \
  --case prf --runs 20 --warmup 2

cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --example groth16_bls12381_pk_decode_bench -- \
  --case t10 --runs 3 --warmup 1

# PK decode: parallel
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover,groth16-bls12381-parallel \
  --example groth16_bls12381_pk_decode_bench -- \
  --case prf --runs 20 --warmup 2

cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover,groth16-bls12381-parallel \
  --example groth16_bls12381_pk_decode_bench -- \
  --case t10 --runs 3 --warmup 1
```

保存ログ（一時領域、リポジトリ未 commit）:

- `/tmp/opencode/pk_decode_prf_serial.json`
- `/tmp/opencode/pk_decode_prf_parallel.json`
- `/tmp/opencode/pk_decode_t10_serial.json`
- `/tmp/opencode/pk_decode_t10_parallel.json`

## 4. 測定 circuit

| case | statement | public | private | estimated | actual |
|---|---|---:|---:|---:|---:|
| `prf` | `prf(domain=const 0x2222, key=private0, context=private1) == public0` | 1 | 2 | 240 | **235** |
| `t10` | 2 Merkle32 + 2 PRF + u128 `bounded_sum` 2-in/2-out conservation | 5 | 140 | 21,808 | **21,212** |

サイズは両 case で proof 276 B。`prf` は VK 484 B / PK 69,956 B、`t10` は
VK 676 B / PK 6,203,284 B。actual constraints は 235 / 21,212 のままである。

## 5. PK decode（`prepare`）実測

単位 ms。変更前は ADR 0120 の `prepare`（点ごとの checked decode）の値。
変更後は本実装の `prepare`（unchecked decode + 一括 batch check）。

| case | mode | 変更前 p50 / p95 | 変更後 p50 / p95 | 倍率（p50 / p95） |
|---|---|---:|---:|---:|
| prf | serial | 165.258 / 181.250 | 180.741 / 192.872 | 0.91x / 0.94x |
| prf | parallel | 165.541 / 208.761 | **86.387 / 105.276** | **1.92x / 1.98x** |
| t10 | serial | 16,213.542 / 16,259.166 | 15,782.983 / 16,181.456 | 1.03x / 1.00x |
| t10 | parallel | 16,499.291 / 17,217.875 | **7,742.486 / 7,788.311** | **2.13x / 2.21x** |

- PRF は 20 runs / warmup 2、T10 は 3 runs / warmup 1。p95 は n=3 では最大値。
- **serial の改善は主張しない。** unchecked decode でも `x` からの平方根計算は
  必要で、これが支配的である。PRF serial は約 9% 遅く、T10 serial はほぼ同等
  （測定ばらつきの範囲）。batch check の並列化以外に利得はない。
- parallel は `ark-serialize/parallel` の効果で約 1.9–2.2x 速い。native opt-in の
  み。
- 同じ seed・同じ PK で `prove` と `prove_prepared` の proof bytes は一致し、
  prepared proof は verify 0。bench は不一致または verify 失敗で失敗する。
- peak RSS（case 終了時 `VmHWM`）: prf serial 5,628 KiB / parallel 6,944 KiB、
  t10 serial 125,360 KiB / parallel 141,028 KiB。

## 6. C ABI / cap / concurrency の検証

`rustcrypto-ffi/tests/groth16_bls12381_ffi.rs`（prover-only feature）:

- `prepare` → `prepared_prove` → `verify`、canonical `prove` との proof bytes 一致。
- wrong circuit / wrong magic / wrong codec / wrong profile / wrong digest /
  malformed VK point / malformed query point の拒否。
- invalid handle（0、`u64::MAX`）、double release、release 後の prove、clear 後の
  prove と release。
- 8 handle 上限: 9 個目が `RESOURCE_LIMIT`、release 後に再 prepare 可能。
- 64 MiB 上限: 合成した大きな envelope を 4 個格納後に `RESOURCE_LIMIT`。
  count は 8 未満なので byte cap が先に効く。
- `prepared_count` / `prepared_bytes` の増減、`prepared_clear` の冪等性。
- 同一 handle を 4 threads から同時 `prepared_prove` し、全 proof が verify。
- in-flight proof と release の競合を 3 回実行。proof が間に合えば verify 0、
  遅れれば `INVALID_PARAMETER`。panic/UB なし。release 後の新規 call は invalid。

64 MiB テストの大きな envelope は、実 PK の query count を上限まで増やし、点を
infinity に置き換えて parse を安価にしたもの。decode/accounting の検証専用で
proof には使わない。

## 7. build / target 検証

| コマンド | 結果 |
|---|---|
| `cargo check --locked --no-default-features --features groth16-bls12381-prover` | **PASS** |
| `cargo check --locked --no-default-features --features groth16-bls12381-prover,groth16-bls12381-parallel` | **PASS** |
| `cargo check --locked --no-default-features --features groth16-bls12381-prover --target wasm32-unknown-unknown` | **PASS**（新規に成立） |
| `cargo check --locked --no-default-features --features groth16-bls12381-prover --target wasm32-wasip1` | **PASS** |
| `cargo test --locked --no-default-features --features groth16-bls12381-prover --lib groth16` | **PASS** |
| `cargo test --locked --no-default-features --features groth16-bls12381-prover --test groth16_bls12381_ffi` | **PASS**（18 passed / 1 ignored） |
| `cargo check --locked --features full,groth16-bls12381-prover --target wasm32-unknown-unknown` | **PASS**（既存 gate、回帰なし） |

wasm/WASI/ICP の decode p50/p95 は **NOT MEASURED**。parallel は wasm で使わない。

## 8. NOT MEASURED / 残課題

- **NOT MEASURED**: 他 CPU / macOS arm64 / mobile 実端末 / wasm / WASI / ICP の
  decode p50/p95。
- **NOT MEASURED**: fresh process 間のばらつき、長時間運用の RSS、64 MiB cap の
  実運用での償却。
- **NOT MEASURED**: serial decode の改善（改善していない）。T10 は 3 sample。
- **NOT MEASURED**: `prepared_bytes` と実際の RSS の関係。bytes は canonical
  envelope 長のみを数える。
- **独立監査 / Gate D**: NONE。第三者監査、独立暗号レビュー、ceremony /
  key provenance、release 承認、strict 128-bit の再評価は未完了。

## 9. 非主張

- 本測定は production の性能・安全性承認ではない。
- fixed seed の development setup であり、本番鍵・ceremony の証拠ではない。
- 単一マシン・単一実行の参考値であり、desktop / mobile / ICP の目標達成を
  保証しない。T10 は 3 sample のみ。
- serial decode の高速化は主張しない。parallel は native opt-in のみ。
- 暗号パラメータ、制約、Merkle depth、range、canonical 検査を性能のために
  弱めていない。
- prepared-key C ABI は v2 専用であり、revision 1 の handle ABI の互換・復活
  ではない。
- 単一 `Fr` digest を strict 128-bit と表示しない。
