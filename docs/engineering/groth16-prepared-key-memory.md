# Groth16 / BLS12-381 prepared-key の実メモリ予算 — implementation evidence

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental implementation / R05 evidence**。production の性能・安全性
承認ではない。独立監査は **NONE**。実 RSS / WASM linear memory は本作業では
測定していない。見積もり値と test 結果だけを記録する。

- 日付: 2026-12-12
- 対象: `rustcrypto-ffi` の v2 prepared registry、`web/groth16-bls12381-prover`
- 正本: [ADR-0123](../adr/ADR-0123-groth16-prepared-key-memory-budget.md)
- 関連: [ADR-0120](../adr/ADR-0120-groth16-prepared-key-cache.md) /
  [ADR-0121](../adr/ADR-0121-groth16-prepared-key-c-abi.md) /
  [prepared-key FFI](groth16-prepared-key-ffi.md) /
  [browser PK cache](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/browser-pk-cache.md)
- 実装: `rustcrypto-ffi/src/groth16_bls12381_prover.rs`、
  `web/groth16-bls12381-prover/src/lib.rs`、
  `rustcrypto-ffi/tests/groth16_bls12381_prepared_memory.rs`

> `SETUP=development-fixed-seed-NOT-PRODUCTION`。以下の数値は予算計算と
> test fixture の値であり、実メモリ測定ではない。

## 1. 見積もり式

`estimate_prepared_memory(circuit, envelope_len)` は次を計算する。

```text
header_len = fixed_header + circuit_definition_len
           + G1 + 3*G2 + ic_count_field + (public_count+1)*G1
           + beta_g1 + delta_g1 + 5*count_fields
remaining  = max(envelope_len - header_len, 0)
max_points = remaining / 48                    // 最小圧縮点長
point_bytes = max_points * size_of::<G1Affine>()
parsed_bytes  = point_bytes + 6 * VEC_HEADER
scratch_bytes = point_bytes + 2 * VEC_HEADER   // Reader の複製
reservation   = parsed_bytes + scratch_bytes + envelope_len
```

- `size_of::<G1Affine>()` / `size_of::<G2Affine>()` / `size_of::<Fr>()` は
  tested target で 104 / 200 / 32 B。圧縮長 48 / 96 / 32 ではない。
- 全点を G1 と仮定する。G1 の 104/48 は G2 の 200/96 より大きいため、
  G1/G2 混在の per-byte 上界になる。
- `VEC_HEADER` は `3 * size_of::<usize>()`（Vec の ptr/len/cap）。
- すべて checked arithmetic。overflow は `usize::MAX` に飽和し、cap 判定で
  必ず `RESOURCE_LIMIT` になる。
- 見積もりは `load_key` が circuit と一致しない query count も decode し得る
  ことを前提に、circuit の推定制約数ではなく envelope 残長から点数の上界を
  取る。

### 1.1 計算例

square fixture（1 public / 1 private、PK 1,660 B）:

```text
parsed_bytes          = 2,328
decode_scratch_bytes  = 2,232
reservation_bytes     = 6,220
```

T10 envelope 長 6,203,284 B、5 public の回路で計算した上界:

```text
parsed_bytes          = 13,438,816
decode_scratch_bytes  = 13,438,720
reservation_bytes     = 33,080,820
```

これは実 T10 circuit definition より短い定義を使った上界なので、実 T10 の
見積もりはこれ以下になる。Browser 64 MiB には 2 個（66,161,640 B）が収まる。

## 2. 定数と境界

| 対象 | key 数 | envelope bytes | memory budget |
|---|---:|---:|---:|
| native | 8（不変） | 64 MiB（不変） | **384 MiB（新規）** |
| Browser | 2（不変） | 16 MiB（不変） | **64 MiB（新規）** |

native 384 MiB の根拠:

- 既存 `prepared_key_byte_cap_returns_resource_limit` は 3 本の G1 query と
  1 本の G2 query を持つ合成 envelope（点データ 15,728,640 B）を **4 個**
  格納できることを要求する。
- 4 個の full reservation は 4 × 約 84 MB ≒ 336 MB で 256 MiB を超える。
- 既存 cap の意味と status を変えずに 4 個を許すため 384 MiB とする。
  8 個の T10（33,080,820 B/個、合計約 265 MB）も収まる。
- 本番定数を test 用に緩めていない。test は実定数で動作する。

Browser 64 MiB は 2 T10 の上界 66,161,640 B が収まる。余裕は約 0.9 MiB しか
ないため、見積もり式・circuit 定義長・size_of を変えた場合は再計算が必要。

## 3. 予約・rollback・Drop 課金

### 3.1 native

```text
prepare:
  count / envelope bytes / memory を lock 下で確認
  memory_bytes += reservation_bytes        // decode 前
  decode（lock 外）
  成功: Arc<PreparedEntryInner { key, reservation_bytes }>
  挿入時に count / envelope bytes / memory を再確認
  失敗: RESOURCE_LIMIT、entry を lock 外で drop → saturating_sub
```

- `PreparedReservation` は decode 失敗・挿入失敗・panic で Drop され、
  `memory_bytes` を戻す。成功時は `core::mem::forget` で entry に所有権を
  移す。
- `PreparedEntryInner::drop` が `memory_bytes` を saturating_sub する。
  最後の `Arc` が落ちるまで課金されるため、in-flight proof 中に release /
  clear しても、その proof が終わるまで予算は戻らない。
- `prepared_release` は `keys.remove` の結果を lock 外で drop する。
  `prepared_clear` は `mem::take(&mut state.keys)` の結果を lock 外で drop
  する。**Drop が同じ registry mutex を再 lock するため、lock 保持中の
  drop は禁止。**
- poison 時は `into_inner` で回復する既存方針を Drop でも使う。
- `prepared_memory_bytes()` は lock 下の `memory_bytes` を返し、
  `catch_unwind` で panic を閉じ込める。`prepared_memory_limit()` は定数を
  返す。C ABI root は追加しない。

### 3.2 Browser

- `CacheEntryInner { prepared, reservation_bytes }` の Drop が
  `static AtomicUsize` を saturating_sub する。
- `prepare` は `Mutex<HashMap>` 保持中に count / bytes / memory を確認し、
  `AtomicUsize::try_update` で予約する。decode は lock 外。
- decode 失敗・挿入時再確認失敗・panic では `CacheReservation` または
  `CacheEntryInner` の Drop が atomic counter を戻す。
- `release_prepared` / `clear_prepared` は map から外した entry を lock 外で
  drop する。
- `prepared_bytes()` は従来どおり envelope bytes。`prepared_memory_bytes()` /
  `prepared_memory_limit()` は `f64`（wasm-bindgen で `u64` は BigInt になる
  ため）。

## 4. 検証

### 4.1 新規 test

```sh
cd /application/rustcrypto-ffi
CARGO_TARGET_DIR=/tmp/opencode/target-r05 \
  cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --test groth16_bls12381_prepared_memory
```

結果: **5 passed / 0 failed / 0 ignored**。

- `estimate_is_nonzero_covers_envelope_and_saturates_on_overflow`
  - square で `parsed_bytes` / `decode_scratch_bytes` / `reservation_bytes` が
    非ゼロ、reservation ≥ envelope、和が一致。
  - `usize::MAX` 入力で `reservation_bytes == usize::MAX`（wrap しない）。
  - 5 public・envelope 6,203,284 B の上界 2 個が Browser 64 MiB に収まる。
- `prepare_charges_memory_and_release_or_clear_returns_to_zero`
  - prepare 後に `prepared_memory_bytes() == reservation_bytes`。
  - release / clear 後に 0。
- `failed_or_malformed_prepares_do_not_leak_reservations`
  - wrong circuit、wrong magic、malformed VK point、truncated envelope の
    前後で memory 0。
- `handle_cap_and_memory_limit_are_observed_together`
  - 8 handle で memory = 8 × reservation、9 個目が `RESOURCE_LIMIT`、
    release ごとに 1 個分減る。
- `concurrent_prepare_prove_release_and_clear_leave_no_leak`
  - 4 threads が prepare / prove / release / clear を反復。
    proof 成功時は verify 0、clear 競合時は invalid handle を許容。
    最後に memory / bytes / count がすべて 0。

### 4.2 既存回帰

```sh
CARGO_TARGET_DIR=/tmp/opencode/target-r05 \
  cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_ffi
```

結果: **18 passed / 1 ignored**（既存の Merkle32 slow test は ignored のまま）。
`prepared_key_byte_cap_returns_resource_limit` は 4 個格納後に
`RESOURCE_LIMIT` となる既存期待を維持している。

### 4.3 build / wasm

```sh
cd /application/rustcrypto-ffi
CARGO_TARGET_DIR=/tmp/opencode/target-r05 \
  cargo check --locked --no-default-features \
  --features groth16-bls12381-prover --lib

cd /application/web/groth16-bls12381-prover
cargo check --locked --target wasm32-unknown-unknown
```

結果: どちらも PASS。Browser の実 test（Node / Chromium Worker）は本作業では
再実行していない。既存 `ci/test_groth16_bls12381_web.sh` の square 経路は
API を壊していない（`prepare` / `prepared_prove` / `release_prepared` /
`prepared_bytes` / `clear_prepared` の signature と意味は不変）。

## 5. 残課題

- **NOT MEASURED**: native RSS / peak RSS、長時間運用、allocator
  fragmentation。見積もりと実 RSS の差は未定量。
- **NOT MEASURED**: Browser / Worker の linear memory 増分。
- **NOT MEASURED**: macOS arm64、mobile 実機、WASI、ICP。
- 見積もりは `ProvingKey` と decode 一時領域のみ。prove 時の MSM/FFT、
  caller の envelope / witness buffer、JS/WASM のコピーは含まない。
- native 384 MiB は現行 envelope cap に対する backstop であり、通常運用では
  handle cap / envelope cap が先に効く。
- Gate D（第三者 KAT、独立 cryptanalysis、外部監査、ceremony / key
  provenance、release 承認）は未完了。
