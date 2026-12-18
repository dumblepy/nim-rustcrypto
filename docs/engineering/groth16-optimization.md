# Groth16 / BLS12-381 v2 最適化 evidence — prepared PK cache / parallel MSM / synthesis allocation

状態: **experimental benchmark / implementation evidence**。production の性能・
安全性承認ではない。独立監査は **NONE**。単一マシン・単一実行であり、他 machine /
target / circuit へ一般化しない。数値は本稿の実行で得た実測値のみを載せ、未測定は
**NOT MEASURED** と明記する。

- 日付: 2026-12-12
- 対象 profile: `groth16-bls12381-rccirb2-rcg16b2`
  （`RCCIRB2`、PK `RCG16B2K`、proof `RCG16B2P` 276 B、VK `RCG16B2V`）
- 正本: [ADR-0120](../adr/ADR-0120-groth16-prepared-key-cache.md)
- 関連: [H5 v2 benchmarks](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h5-v2-benchmarks.md) /
  [H3 PRF benchmarks](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h3-prf-benchmarks.md) /
  [H3 T10 constraints](h3-t10-constraints.md) /
  [ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md)

> `SETUP=development-fixed-seed-NOT-PRODUCTION`。PK/VK/proof は本番鍵ではなく、
> ceremony の成果物でもない。以下の数値はこの環境の参考記録である。

## 1. 何を変えたか

### 1.1 Rust-only prepared proving-key cache

`groth16_bls12381_prover` に `PreparedProvingKey` / `prepare` / `prove_prepared`
を追加した。`prepare` は `prove` と同じ `load_key` を 1 回だけ実行し、circuit
digest と PK envelope の cache identity を保持する。`prove_prepared` は circuit
digest を再確認してから、同じ `prove_with_key` 経路で 276 B `RCG16B2P` を返す。

- C ABI / Nim / C header / WASM / WASI / ICP には公開しない。
- `_key_prepare` / `_key_release` / `_prove_prepared` は追加しない。
- v1 の prepared-key handle の復活ではない（ADR-0120 §2、ADR-0118 維持）。
- `prove` の挙動・status・envelope は変更していない。

### 1.2 parallel MSM feature

`groth16-bls12381-parallel` を追加し、`ark-ec/parallel` と
`ark-groth16/parallel` を有効化した。`groth16-bls12381-prover` には含めない。
native 専用 opt-in で、`prove` と `prove_prepared` の両方が arkworks の
parallel MSM を使う。wasm は parallel off で build する。

### 1.3 synthesis allocation 最適化（制約不変）

`Assigned::generate_constraints` で次を行った。opcode、cost、parser、circuit
digest、witness の意味は変えていない。

- `slots` を `public + private + ops` で事前確保。
- Merkle direction の所属判定を `BTreeSet` から `Vec<bool>` に変更。
- op ごとの `Vec<SlotVar>`（全引数 clone）を廃止し、`op.args()` を参照して
  `slots` を直接インデックス。
- Merkle direction の一時 `Vec` を固定長配列に変更。

制約数が不変であることは test と bench の両方で assert する。

- `synthesis_allocation_keeps_prf_and_t10_constraint_counts`:
  PRF bench 回路 **235**、T10 **21,212**。
- bench は各 case で `circuit_constraint_count` を 1 回実行し、凍結値と異なれば
  失敗する。

range/opcode を変える最適化（新しい revision が必要）は行っていない。

## 2. 測定環境

| 項目 | 値 |
|---|---|
| 日付 | 2026-12-12 |
| HEAD commit | `0589232cf33385a93f8c5efbd1590ea9e8002143` |
| working tree | **dirty**（本作業の未コミット変更を含む。測定はこの working tree） |
| toolchain | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)` |
| target | `x86_64-unknown-linux-gnu`（native） |
| CPU | AMD EPYC Processor (with IBPB)、8 vCPU、1 thread/core、KVM guest |
| memory | 23 GiB |
| OS | Linux `7.0.0-42-generic` x86_64（Ubuntu 24.04 base） |
| build | `--release`、`--locked --no-default-features`、default release（opt-level 3） |
| setup | development fixed-seed single-party setup |
| security status | experimental、independent audit **NONE**、production 非承認 |

PRF は 20 runs / warmup 2、T10 は重いため 3 runs / warmup 1。p50/p95 は sample を
sort した nearest-rank `round((n-1) * p)` で、信頼区間ではない。n=3 の p95 は
最大値である。peak RSS は各 case を別プロセスで実行し、Linux
`/proc/self/status` の `VmHWM` を case 終了時に読んだ値（cargo/rustc の build は
含まない）。

## 3. 再現コマンド

```sh
cd /application/rustcrypto-ffi

# PRF: serial
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --example groth16_bls12381_opt_bench -- \
  --case prf --runs 20 --warmup 2 --out /tmp/opencode/opt_prf_serial.json

# PRF: parallel
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover,groth16-bls12381-parallel \
  --example groth16_bls12381_opt_bench -- \
  --case prf --runs 20 --warmup 2 --out /tmp/opencode/opt_prf_parallel.json

# T10: serial（3 runs）
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --example groth16_bls12381_opt_bench -- \
  --case t10 --runs 3 --warmup 1 --out /tmp/opencode/opt_t10_serial.json

# T10: parallel（3 runs）
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover,groth16-bls12381-parallel \
  --example groth16_bls12381_opt_bench -- \
  --case t10 --runs 3 --warmup 1 --out /tmp/opencode/opt_t10_parallel.json
```

保存ログ（一時領域、リポジトリ未 commit）:

- `/tmp/opencode/opt_prf_serial.json` / `.stdout.json` / `.stderr.log`
- `/tmp/opencode/opt_prf_parallel.json` / `.stdout.json` / `.stderr.log`
- `/tmp/opencode/opt_t10_serial.json` / `.stdout.json` / `.stderr.log`
- `/tmp/opencode/opt_t10_parallel.json` / `.stdout.json` / `.stderr.log`

## 4. 測定 circuit

| case | statement | public | private | estimated constraints | actual constraints |
|---|---|---:|---:|---:|---:|
| `prf` | `prf(domain=const 0x2222, key=private0, context=private1) == public0`（tag 9） | 1 | 2 | 240 | **235** |
| `t10` | 2 Merkle32 + 2 PRF + u128 `bounded_sum` 2-in/2-out conservation | 5 | 140 | 21,808 | **21,212** |

`t10` は `tests/groth16_bls12381_prover.rs::t10_fixture` と同一構成。
`MAX_CONSTRAINTS = 32,768` 以下。数値を性能のために弱めていない。

### 4.1 サイズ

| case | circuit B | proof B | VK B | PK B |
|---|---:|---:|---:|---:|
| `prf` | 84 | 276 | 484 | 69,956 |
| `t10` | 836 | 276 | 676 | 6,203,284 |

`t10` は fixture（[H3 evidence](h3-poseidon-prf.md)）と一致する。

## 5. 実測結果

### 5.1 PRF（20 runs / warmup 2）

単位 ms。`prove_parse` は毎回 `prove` で `RCG16B2K` を checked decode する経路。
`prove_prepared` は `prepare` + cache 済み PK。`prepare` は別系列で 20 回測定し、
最後の key を reuse した。

| mode | setup p50 / p95 | prepare p50 / p95 | prove_parse p50 / p95 | prove_prepared p50 / p95 | 改善 p50 / p95 |
|---|---:|---:|---:|---:|---:|
| serial | 92.066 / 99.888 | 165.258 / 181.250 | 258.764 / 295.926 | 92.149 / 130.173 | **2.81x / 2.27x** |
| parallel | 49.971 / 59.078 | 165.541 / 208.761 | 224.914 / 263.993 | 59.775 / 80.414 | **3.76x / 3.28x** |

- verify p50 / p95: serial `prove` 7.399 / 8.335、prepared 7.205 / 9.901。
  parallel `prove` 8.083 / 11.385、prepared 8.747 / 11.963。
- peak RSS: serial 5,800 KiB、parallel 7,476 KiB。
- 全 20 sample の honest verify が status 0。同じ seed の `prove` と
  `prove_prepared` の proof bytes は一致。
- `prepare` 165 ms は 1 proof あたり 259 ms の decode より小さく、2 回目以降で
  元が取れる。

### 5.2 T10（3 runs / warmup 1）

単位 ms。n=3 のため p95 は最大値。参考値であり分布の推定ではない。

| mode | setup p50 / p95 | prepare p50 / p95 | prove_parse p50 / p95 | prove_prepared p50 / p95 | 改善 p50 / p95 |
|---|---:|---:|---:|---:|---:|
| serial | 4,705.613 / 4,848.451 | 16,213.542 / 16,259.166 | 19,430.366 / 19,455.700 | 3,873.449 / 3,933.827 | **5.02x / 4.95x** |
| parallel | 1,350.573 / 1,672.075 | 16,499.291 / 17,217.875 | 17,713.700 / 18,427.473 | 1,484.380 / 1,889.464 | **11.93x / 9.75x** |

- verify p50 / p95: serial `prove` 9.305 / 10.223、prepared 9.189 / 10.081。
  parallel `prove` 8.854 / 10.695、prepared 10.930 / 16.376。
- peak RSS: serial 125,996 KiB、parallel 145,760 KiB。
- 全 3 sample の honest verify が status 0。同じ seed の proof bytes は一致。
- `prove_parse` の約 16.2 s は PK decode（= `prepare`）が支配する。prepared は
  その固定費を除去し、serial 3.87 s / parallel 1.48 s になる。
- 償却: serial は `prepare + 1 proof ≈ 20.08 s` で `prove` 1 回とほぼ同等。
  2 回目以降は約 5 倍速い。parallel も 1 回目は `16.50 + 1.48 = 17.98 s` で
  `prove` 1 回（17.71 s）とほぼ同等、2 回目以降は約 12 倍速い。
- 以前の H3/H5 で報告した T10 `prove` p50 約 19.96 s は、本稿の `prove_parse`
  19.43 s と同じ経路（毎回 decode）であり、decode が大部分を占めていたことを
  本測定で分離した。

### 5.3 serial と parallel の比較（prepared）

| case | serial prepared p50 | parallel prepared p50 | parallel 倍率 |
|---|---:|---:|---:|
| `prf` | 92.149 ms | 59.775 ms | 1.54x |
| `t10` | 3,873.449 ms | 1,484.380 ms | 2.61x |

setup も parallel で短縮した（PRF 1.84x、T10 3.48x）。decode（`prepare`）は
並列化されないため serial/parallel でほぼ同じである。

## 6. 制約不変・意味不変の確認

| 確認 | 結果 |
|---|---|
| PRF bench circuit actual constraints | **235**（test + bench で assert） |
| T10 actual constraints | **21,212**（test + bench で assert） |
| estimated constraints | 240 / 21,808（不変） |
| proof bytes | 全 case 276（`RCG16B2P`） |
| `prove` vs `prove_prepared` | 同一 seed・同一 PK で proof bytes 一致 |
| circuit digest / PK envelope | 既存 `RCG16B2K` の検査を再利用し、変更なし |
| witness / assignment の zeroize | 既存 `Assigned` / `WipeAssignment` 経路のまま |

## 7. build / target 検証

| コマンド | 結果 |
|---|---|
| `cargo check --locked --no-default-features --features groth16-bls12381-prover` | **PASS** |
| `cargo check --locked --no-default-features --features groth16-bls12381-prover,groth16-bls12381-parallel` | **PASS** |
| `cargo check --locked --no-default-features --features groth16-bls12381 --target wasm32-unknown-unknown` | **PASS**（verify-only、parallel off） |
| `cargo check --locked --features full,groth16-bls12381-prover --target wasm32-unknown-unknown` | **PASS**（CI が使う supported prover wasm profile、parallel off） |
| `cargo check --locked --no-default-features --features groth16-bls12381-prover --target wasm32-wasip1` | **PASS**（parallel off） |
| `cargo check --locked --no-default-features --features groth16-bls12381-prover --target wasm32-unknown-unknown` | **FAIL（既存制約）**。`getrandom` 0.2 の wasm `js` feature が `full` 経由でしか有効にならず、prover-only wasm32-unknown profile は HEAD 時点で成立しない。本変更（parallel は off）はこの解決経路に影響しない。CI は `full,groth16-bls12381-prover` を検査する。 |

wasm の p50/p95・runtime は **NOT MEASURED**。parallel feature は wasm で
有効化しない。

## 8. NOT MEASURED / 残課題

- **synthesis allocation 最適化の isolated A/B**: NOT MEASURED。本稿の改善は
  PK cache と parallel の複合であり、allocation 変更だけの寄与は分離していない。
  制約不変のみを assert している。
- **cold / warm 分離、fresh process 間のばらつき、PK cache の長期 RSS**:
  NOT MEASURED。各 case 1 プロセス・warmup 後の値のみ。
- **並行スレッドからの同時 `prove_prepared`**: NOT MEASURED。
- **wasm / Browser Worker / WASI / ICP の p50/p95**: NOT MEASURED。
- **mobile 実端末 / macOS arm64 / 他 CPU**: NOT MEASURED。
- **prove の内訳**（synthesis / FFT / MSM / serialize の個別時間）: NOT MEASURED。
  decode と prepared の差、serial と parallel の差からの推論のみ。
- **独立監査 / Gate D**: NONE。第三者監査、独立暗号レビュー、ceremony /
  key provenance、release 承認、strict 128-bit の再評価は未完了。

## 9. 非主張

- 本測定は production の性能・安全性承認ではない。
- fixed seed の development setup であり、本番鍵・ceremony の証拠ではない。
- 単一マシン・単一実行の参考値であり、desktop / mobile / ICP の目標達成を
  保証しない。T10 は 3 sample のみである。
- 暗号パラメータ、制約、Merkle depth、range、canonical 検査を性能のために
  弱めていない。
- `PreparedProvingKey` は Rust-only であり、C ABI/Nim の互換や v1 prepared-key
  handle の復活ではない。
- 単一 `Fr` digest を strict 128-bit と表示しない。

## 10. 追記: R09 PK decode cold/warm profiling（2026-12-12）

§5 の数値は当時の測定としてそのまま保持し、置き換えない。R09 で PK decode の
cold/warm 分離、`prove` と `prove_prepared` の差による decode share、R05 の
memory estimate を追加測定した。詳細・実測値・不採用候補・NOT MEASURED は
[groth16-pk-decode-profiling](groth16-pk-decode-profiling.md) を正とする。

要点のみ:

- serial/parallel の decode は依然として canonical prove の大部分を占める
  （PRF 約 6–7 割、T10 約 8 割）。
- **serial decode の改善は主張しない。** 本追記で serial 最適化は採用していない。
- 追加した負例（非canonical / 非subgroup / infinity 配置 / truncated envelope /
  wrong digest / wrong VK count）で `prepare` の失敗と reservation 非漏洩を確認した。
- 上記 R09 の数値は単一マシン・日付・dirty working tree の reference であり、
  本節 §5 の過去値を上書きしない。

## 11. 追記: S06 性能収束（2026-12-12）

§5 の prepared / parallel MSM / synthesis allocation の数値は当時の測定として
保持し、置き換えない。S06 は `groth16_bls12381_pk_decode_bench` に opt-in の
`--split` を追加し、PK decode の **unchecked deserialize（点復元）** と
**`Valid::batch_check`** を example 内で分離した。production の
`groth16_bls12381_prover.rs` は変更していない。

- T10 parallel（n=3）: decode split total 8,511 ms のうち deserialize
  5,638 ms（約 66%）、batch check 2,658 ms（約 31%）。`ark-serialize/parallel`
  による check 短縮は有効だが、残存コストは deserialize / point recovery が
  支配する。
- serial の chunked check、`Reader` の二重保持削減、checked decode への回帰、
  VK 再検証の追加削除は、時間改善の根拠・安全性・status 順序のいずれかから
  **不採用**。Browser の SIMD / Worker / threads も R10 の不採用を維持する。
- desktop T10 canonical は R11 n=20 p95 20.715 s serial / 9.511 s parallel で
  5 s 目標未達。prepared は 3.812 / 1.248 s で目標内のため、**prepared key を
  推奨経路**とする。Browser T10 cached は p50 12.886 s（R10 n=3）で未達。
- 全数値・採否・後続改善・NOT MEASURED は
  [s06-performance-convergence](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s06-performance-convergence.md) を正とする。
