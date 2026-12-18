# ADR 0123 — Groth16 / BLS12-381 prepared-key の実メモリ予算

状態: **Accepted / implemented（experimental）。production / 実資産利用 / 独立監査 /
ceremony は未承認（Gate D 未了）**

日付: 2026-12-12

関連:

- [ADR 0121](ADR-0121-groth16-prepared-key-c-abi.md)（v2 prepared-key C ABI と
  PK decode 高速化。本 ADR の残課題 R05 を扱う）
- [ADR 0120](ADR-0120-groth16-prepared-key-cache.md)（Rust-only prepared key）
- [Prepared-key FFI evidence](../engineering/groth16-prepared-key-ffi.md)
- [Prepared-key memory evidence](../engineering/groth16-prepared-key-memory.md)
- [Browser PK cache](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/browser-pk-cache.md)
- Branch 124 ルール R05a–R05c

## Context

ADR 0121 の native prepared registry は 8 handle / 64 MiB、Browser は 2 handle /
16 MiB を上限とする。しかしこれらの値は **canonical `RCG16B2K` envelope bytes**
の合計であり、decode 後の `ProvingKey<Bls12_381>` が保持する点ベクタ、
decode 中の一時ベクタ、batch check の作業領域、in-flight な `Arc` の寿命を
制限しない。T10 PK は envelope 6,203,284 B だが、parsed key と decode 中の
複製を合わせると envelope の数倍のメモリを使う。

R05a の調査で、次の乖離が確認された。

- `prepared_bytes()` は envelope 長だけを数える。
- `load_key` は unchecked decode した全点を `Reader` に保持し、さらに
  `ProvingKey` の各 query ベクタへコピーするため、decode 中は点データが
  一時的に二重になる。
- `prepared_release` / `prepared_clear` は registry から entry を外すが、
  in-flight の proof が `Arc` を保持している間は parsed key が生存する。

## Decision

### 1. 保守的な見積もり関数

`rustcrypto-ffi/src/groth16_bls12381_prover.rs` に次を追加する。

```rust
pub struct PreparedMemoryEstimate {
    pub parsed_bytes: usize,
    pub decode_scratch_bytes: usize,
    pub reservation_bytes: usize,
}

pub fn estimate_prepared_memory(
    circuit: &Circuit,
    envelope_len: usize,
) -> PreparedMemoryEstimate;
```

- envelope の固定ヘッダ長は circuit の canonical definition から計算する。
  残りバイト数を最小圧縮点長 48 B で割った値を点数の上界とする。
- 点数 × `size_of::<G1Affine>()` を点メモリの上界とする。G1 の
  bytes-per-envelope-byte が G2 より大きいため、全点 G1 と仮定すれば
  G1/G2 混在の上界になる。
- `parsed_bytes` = 点メモリ上界 + 6 本の Vec ヘッダ。
- `decode_scratch_bytes` = 同じ点メモリ上界 + `Reader` の 2 本の Vec ヘッダ。
- `reservation_bytes` = `parsed_bytes + decode_scratch_bytes + envelope_len`。
- すべて checked arithmetic。overflow は `usize::MAX` に飽和させ、cap 判定で
  必ず拒否する。

**逸脱（理由）**: 指示の式は圧縮長 `48 * G1 + 96 * G2 + 24 * Fr` だったが、
parsed `G1Affine` / `G2Affine` / `Fr` の in-memory サイズは tested target で
それぞれ 104 / 200 / 32 B である。圧縮長で数えると parsed vector を約半分に
過小評価するため、`size_of` を使う。`ProvingKey` に `Fr` の Vec は存在しない
ので Fr 項は 0 である。これは RSS の測定ではなく、予算のための上界である。

### 2. cap

```text
native  MAX_PREPARED_KEYS         = 8          （不変）
native  MAX_PREPARED_BYTES        = 64 MiB     （不変。canonical envelope）
native  MAX_PREPARED_MEMORY_BYTES = 384 MiB    （新規）
Browser MAX_BROWSER_PREPARED_KEYS         = 2      （不変）
Browser MAX_BROWSER_PREPARED_BYTES        = 16 MiB （不変）
Browser MAX_BROWSER_PREPARED_MEMORY_BYTES = 64 MiB （新規）
```

native を指示の 256 MiB ではなく 384 MiB とする理由: 既存
`prepared_key_byte_cap_returns_resource_limit` は約 15.7 MB の合成 envelope を
**4 個**格納できることを要求する。4 個の full reservation は 256 MiB を超える
（envelope 4 × 15.7 MB ≒ 63 MB、reservation はその約 5.3 倍）。既存の
handle / envelope cap の意味と status を維持するため、4 個が収まる 384 MiB を
採用する。8 個の T10（合成見積もり 33,080,820 B/個）も 384 MiB に収まる。
本番定数をテスト用に緩めることはしない。

### 3. 予約・挿入・rollback

- `prepare` は count / envelope bytes / memory を lock 下で確認し、
  `memory_bytes += reservation_bytes` を **decode 前**に予約する。
- 予約は RAII guard が保持する。decode 失敗、lock 競合による挿入失敗、panic
  のいずれでも guard または entry の Drop が counter を saturating_sub する。
- decode 成功後、lock 下で count / envelope bytes / memory を再確認する。
  競合で超過した場合は挿入せず `RUSTCRYPTO_ERR_RESOURCE_LIMIT` を返し、
  予約を rollback する。`*handle_out` は書かない。
- `PreparedEntry` は `Arc<PreparedEntryInner>` を持ち、
  `PreparedEntryInner { key, reservation_bytes }` の Drop が最後の `Arc` の
  解放時に memory を戻す。in-flight proof は解放まで課金される。
- `prepared_release` は handle と envelope bytes を即時解放する。memory は
  entry の Drop に任せる。`prepared_clear` は map を `mem::take` して lock を
  解放してから drop する。**Drop が registry mutex を再 lock するため、
  release / clear は lock 保持中に entry を drop しない。**
- double release / invalid handle / handle 0 の status は不変。

### 4. 観測

Rust のみに次を追加し、C ABI root は増やさない。

```rust
pub fn prepared_memory_bytes() -> usize;
pub fn prepared_memory_limit() -> usize;
```

Browser は wasm-bindgen の `f64` で次を追加する。

```rust
pub fn prepared_memory_bytes() -> f64;
pub fn prepared_memory_limit() -> f64;
```

`docs/groth16-bls12381.h`、`rustcrypto-ffi/tools/archives.json`、Nim wrapper は
変更しない。

### 5. Browser

`CacheEntry` は `Arc<CacheEntryInner { prepared, reservation_bytes }>` を持つ。
`static AtomicUsize` の memory counter と `Mutex<HashMap>` を併用し、decode 前に
予約、失敗時は rollback、最後の `Arc` の Drop で減算する。release / clear は
map から外した entry を lock 外で drop する。既存の handle cap、double release、
clear semantics、`prepared_bytes()` の意味は不変。

## Consequences

### 正の影響

- envelope 長では見えなかった parsed key / decode 一時領域 / in-flight `Arc` を
  同じ予算で数える。
- 失敗・panic・競合で予約が leak しない。
- 既存の 8 handle / 64 MiB envelope / 2 handle / 16 MiB envelope の契約と
  status を維持する。
- C ABI / header / archives / Nim の互換面を増やさない。

### 負の影響・制約

- 見積もりは RSS でも WASM linear memory でもない。allocator overhead、
  fragmentation、prove 時の MSM/FFT、caller buffer は含まない。
- native 384 MiB は現在の envelope cap と見積もり式に対して backstop であり、
  通常の T10 8 handle では envelope cap / count cap が先に効く。
- Browser 64 MiB は 2 T10（合成見積もり 2 × 33,080,820 B）が収まるが余裕は
  約 0.9 MiB である。見積もり式や定数を変える場合は再確認が必要。
- 実メモリを厳密に制限するものではない。長時間運用の RSS は未測定。

## NOT MEASURED / non-claims

- **NOT MEASURED**: native の実 RSS、peak RSS、allocator fragmentation。
- **NOT MEASURED**: Browser / Worker の linear memory 増分。
- **NOT MEASURED**: macOS arm64、mobile 実機、WASI、ICP。
- 本 ADR は production の性能・安全性承認ではない。fixed seed の development
  setup であり、本番鍵・ceremony の証拠ではない。
- 第三者監査、独立暗号レビュー、ceremony / key provenance、release 承認、
  strict 128-bit の再評価は Gate D の未完了項目として維持する。
- 暗号パラメータ、制約、Merkle depth、range、canonical 検査をメモリ予算の
  ために弱めていない。

## References

- [ADR 0120](ADR-0120-groth16-prepared-key-cache.md)
- [ADR 0121](ADR-0121-groth16-prepared-key-c-abi.md)
- [Prepared-key memory evidence](../engineering/groth16-prepared-key-memory.md)
- [Browser PK cache](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/browser-pk-cache.md)
- `rustcrypto-ffi/tests/groth16_bls12381_prepared_memory.rs`
