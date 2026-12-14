# ADR 0121 — Groth16 / BLS12-381 の v2 prepared-key C ABI と PK decode 高速化

状態: **Accepted / implemented（experimental）。production / 実資産利用 / 独立監査 /
ceremony は未承認（Gate D 未了）**

日付: 2026-12-12

関連:

- Branch 124 ルール（2026-12-11 V2-CUTOVER / H5 / 2026-12-12 最適化）
- [ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md)（v2 一本化。revision 1 の
  prepared-key C ABI を削除）
- [ADR 0120](ADR-0120-groth16-prepared-key-cache.md)（Rust-only
  `PreparedProvingKey` / `prepare` / `prove_prepared`、parallel MSM）
- [Groth16 optimization evidence](../engineering/groth16-optimization.md)
- [Prepared-key FFI evidence](../engineering/groth16-prepared-key-ffi.md)
- `docs/groth16-bls12381.h`

## Context

ADR 0120 は Rust-only の prepared PK cache（`PreparedProvingKey` / `prepare` /
`prove_prepared`）を導入し、C ABI には公開しない決定を記録した。H5 の実測では
T10（21,212 constraints、PK 6,203,284 B）の `prove` のうち約 16 秒が PK の
checked decode であり、同一 PK を再利用する consumer にとって支配的な固定費で
あった。ADR 0120 の Rust-only cache はこの固定費を除去できるが、C/Nim/WASM
consumer は依然として呼び出しごとに decode を支払う。

また ADR 0120 の測定時点では、PK decode の点検証は 1 点ずつ
`deserialize_compressed`（canonical encoding + on-curve + subgroup）で行われ、
並列化されていなかった。`groth16-bls12381-prover` 単独の wasm32 build は
`getrandom` の wasm `js` feature を `full` 経由でしか有効にしておらず、prover-only
wasm profile が成立しない既存制約があった。

本 ADR は次を確定する。

1. revision 1 の prepared-key ABI を復活させない **v2 専用**の C ABI。
2. PK decode の点検証を unchecked decode + 一括 `batch_check` に変更し、
   native parallel opt-in では rayon で並列化する。
3. prover-only wasm build の feature 修正。

既存 `setup` / `prove` / `verify` の挙動・status code・`RCG16B2P`/`RCG16B2V`
envelope は変更しない。

## Decision

### 1. v2-only の prepared-key C ABI

新規 symbol は次の 6 個である。**旧 v1 の `_key_prepare` / `_key_release` /
`_prove_prepared` は復活させない。** 同名・別名の互換 alias も作らない。

```c
int rustcrypto_groth16_bls12381_prepare(
    const uint8_t *circuit, size_t circuit_len,
    const uint8_t *key, size_t key_len,
    uint64_t *handle_out);

int rustcrypto_groth16_bls12381_prepared_prove(
    uint64_t handle,
    const uint8_t *circuit, size_t circuit_len,
    const uint8_t *public_inputs, size_t public_len,
    const uint8_t *witness, size_t witness_len,
    rustcrypto_groth16_bls12381_random_cb random,
    uint8_t *output, size_t output_len);

int rustcrypto_groth16_bls12381_prepared_release(uint64_t handle);
size_t rustcrypto_groth16_bls12381_prepared_count(void);
size_t rustcrypto_groth16_bls12381_prepared_bytes(void);
int rustcrypto_groth16_bls12381_prepared_clear(void);
```

- `prepare` は Rust の `prepare`（`load_key`）を **1 回だけ**呼ぶ。magic /
  codec version / hash profile / revision / circuit digest / canonical circuit
  bytes / query 長 / 点検証の status は `prove` と同一である。
- `PreparedProvingKey` をそのまま再利用し、C ABI 用に canonical `RCG16B2K`
  envelope 長（`key_len`）を entry に保存する。PK は公開素材なので zeroize
  しない。
- handle は `AtomicU64` の非ゼロ値。0 は常に invalid。`u64` の wrap で 0 に
  なった場合は読み飛ばす。
- `prepared_prove` は registry lock 下で `Arc<PreparedProvingKey>` を clone し、
  直ちに lock を解放してから `prove_prepared` を呼ぶ。in-flight 中に
  release/clear されても `Arc` が生存するため安全に完了する。
- 無効・解放済み・clear 済み handle、handle 0 は
  `RUSTCRYPTO_ERR_INVALID_PARAMETER` (15)。成功時だけ 276 B proof を書く。
- `prepared_release` は exactly once。二重 release は invalid。
  `prepared_clear` は全 entry を削除し、以後の旧 handle は invalid。
- `prepared_count` / `prepared_bytes` は観測用。bytes は canonical envelope 長の
  合計であり、RSS や in-memory 構造体サイズではない。
- panic は `catch_unwind` で ABI 外に出さない。

### 2. resource cap

- `MAX_PREPARED_KEYS = 8`。
- `MAX_PREPARED_BYTES = 64 MiB`（canonical `RCG16B2K` bytes の合計）。
- `prepare` は decode 前に lock 下で count と `bytes + key_len` を確認し、
  超過なら `RUSTCRYPTO_ERR_RESOURCE_LIMIT` (28)。decode 後の挿入時にも同じ
  確認を再実行し、並行 `prepare` の race で cap を超えない。
- cap 超過時は何も格納せず、`*handle_out` も書かない。

### 3. PK decode の batch check

- `Reader::g1/g2` は `deserialize_compressed_unchecked` を使う。これは
  canonical field encoding と `x` からの平方根存在を検査するが、点ごとの
  on-curve/subgroup 検査を省略する。
- 読み終えた全 G1/G2 point を保持し、`G1Affine::batch_check` /
  `G2Affine::batch_check`（`ark_serialize::Valid`）で一括検証する。不正点の
  status は従来どおり `RUSTCRYPTO_ERR_INVALID_CURVE_POINT` (21)。
- `load_key` の `encode_vk` → `parse_vk` 再検証ラウンドトリップを削除する。
  `parse_vk` が担っていた「VK 点は infinity を許さない」契約は、VK の
  alpha/beta/gamma/delta/IC 読み取り時に明示的な infinity 拒否として維持する。
  VK の長さ・`ic_count`・digest・circuit 契約も既存のまま。
- 点検証は trailing-byte / `gamma_abc` count 検査より前に実行し、従来の
  「点エラーが先」という検証順序を維持する。G1 全点 → G2 全点の順になるため、
  複数の不正点がある場合に最初に報告される点は変わり得るが status は同一。
- `groth16-bls12381-parallel` に `ark-serialize/parallel` を追加する。native
  parallel build では `batch_check` が rayon で並列になる。wasm と既定 build は
  serial のまま。
- エラーコード・canonical 検査・query 長検査・制約は弱めない。

### 4. prover-only wasm build

`groth16-bls12381-prover` feature に `dep:getrandom` を追加する。wasm32 の
`getrandom 0.2` は既存定義どおり `js` feature 付きであり、これにより

```sh
cargo check --locked --no-default-features \
  --features groth16-bls12381-prover --target wasm32-unknown-unknown
cargo check --locked --no-default-features \
  --features groth16-bls12381-prover --target wasm32-wasip1
```

が成立する。既存の `full,groth16-bls12381-prover` wasm check は維持する。
parallel feature は wasm で有効化しない。

## Evidence

詳細と再現コマンドは
[Prepared-key FFI evidence](../engineering/groth16-prepared-key-ffi.md) に置く。
native x86_64、development fixed seed、`--release`、単一マシン。

### PK decode（`prepare`）p50 / p95

| case | mode | 変更前（ADR 0120） | 変更後 | 倍率（p50 / p95） |
|---|---|---:|---:|---:|
| prf (235 constraints) | serial | 165.258 / 181.250 ms | 180.741 / 192.872 ms | 0.91x / 0.94x |
| prf | parallel | 165.541 / 208.761 ms | **86.387 / 105.276 ms** | **1.92x / 1.98x** |
| t10 (21,212 constraints) | serial | 16,213.542 / 16,259.166 ms | 15,782.983 / 16,181.456 ms | 1.03x / 1.00x |
| t10 | parallel | 16,499.291 / 17,217.875 ms | **7,742.486 / 7,788.311 ms** | **2.13x / 2.21x** |

- PRF は 20 runs / warmup 2、T10 は 3 runs / warmup 1。p95 は n=3 では最大値。
- serial は平方根計算（unchecked decode でも必要）が支配的で、batch check の
  並列化以外の利得はない。PRF serial は約 9% 遅く、T10 serial はほぼ同等
  （測定ばらつきの範囲）。**serial の改善は主張しない。**
- parallel は `ark-serialize/parallel` による一括点検証で約 1.9–2.2x 速くなる。
  これは `groth16-bls12381-parallel` の native opt-in に限る。
- 同じ seed・同じ PK で `prove` と `prove_prepared` の proof bytes は一致し、
  全 proof が verify 0。proof 276 B、VK 484 / 676 B、PK 69,956 / 6,203,284 B、
  actual constraints 235 / 21,212 は不変。

### C ABI / cap / concurrency

`tests/groth16_bls12381_ffi.rs` で次を検証した。

- `prepare` → `prepared_prove` → `verify`、canonical `prove` との proof bytes 一致。
- wrong circuit / wrong key / tampered header / malformed VK point / malformed
  query point の拒否。
- invalid handle、double release、release 後の prove、clear 後の prove。
- 8 handle 上限（9 個目 `RESOURCE_LIMIT`）と、release 後の再 prepare。
- 64 MiB 上限（合成した大きな envelope で 4 個格納後に `RESOURCE_LIMIT`）。
- `prepared_count` / `prepared_bytes` の増減と `prepared_clear`。
- 同一 handle を 4 threads から同時 `prepared_prove` し全 proof が verify。
- in-flight proof と release の競合で panic/UB がなく、release 後の新規 call が
  invalid。

### wasm

- prover-only `wasm32-unknown-unknown` / `wasm32-wasip1` の `cargo check` が
  PASS。既存 `full,groth16-bls12381-prover` も PASS。
- wasm/Worker/WASI/ICP の decode 性能・benchmark は **NOT MEASURED**。parallel は
  wasm で使わない。

## Consequences

### 正の影響

- C/Nim/WASM consumer も checked decode を 1 回に抑え、同一 PK の複数 proof で
  T10 の固定費を除去できる。
- native parallel build では decode の点検証が約 1.9–2.2x 速くなる。
- 旧 v1 handle を復活させず、v2 専用の明示 API として境界を保つ。
- prover-only wasm build が `full` に依存せず成立する。

### 負の影響・制約

- process-global な registry（最大 8 handle / 64 MiB）を持つ。consumer は
  release を忘れると `RESOURCE_LIMIT` に達する。
- `prepared_bytes` は canonical envelope 長の合計で、実際の RSS ではない。
- serial build の decode 性能は改善しない。parallel は native opt-in のみ。
- 64 MiB は envelope 長の cap であり、parsed key の in-memory サイズを直接制限
  しない。大きな PK を多数保持すると RSS は cap 以上になり得る。
- 既存 `setup`/`prove`/`verify` の呼び出しごとの decode 契約は変わらない。

## NOT MEASURED / non-claims

- **NOT MEASURED**: 他 CPU / macOS arm64 / mobile 実端末 / wasm / WASI / ICP の
  decode p50/p95。
- **NOT MEASURED**: fresh process 間のばらつき、長時間運用の RSS、64 MiB cap の
  実運用での償却。
- **NOT MEASURED**: serial decode の改善（改善していない）。T10 は n=3 であり
  p95 は最大値。
- 本 ADR は production の性能・安全性承認ではない。fixed seed の development
  setup であり、本番鍵・ceremony の証拠ではない。
- 第三者監査、独立暗号レビュー、ceremony / key provenance、release 承認、
  strict 128-bit の再評価は **Gate D** の未完了項目として維持する。
- 制約・depth・range・canonical 検査を性能のために弱めていない。
- 単一 `Fr` digest を strict 128-bit と表示しない。

## Supersedes / superseded

- ADR 0120 の §2「C ABI / Nim は追加しない」を置換する。Rust-only cache の契約
  （§1、§4）は維持する。
- ADR 0120 §3 の parallel feature に `ark-serialize/parallel` を追加する。parallel
  が native 専用 opt-in である点は維持する。
- ADR 0118 の v2-only wire/API と、revision 1 prepared-key ABI の削除は維持する。
  本 ADR は v1 の互換・復活ではない。
- ADR 0110 の revision 1 wire/API は引き続き履歴（superseded by ADR 0118）。

## References

- [ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md)
- [ADR 0120](ADR-0120-groth16-prepared-key-cache.md)
- [Prepared-key FFI evidence](../engineering/groth16-prepared-key-ffi.md)
- [Groth16 optimization evidence](../engineering/groth16-optimization.md)
- `docs/groth16-bls12381.h`
- `ci/test_groth16_bls12381.sh`
