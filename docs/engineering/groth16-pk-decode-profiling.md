# Groth16 / BLS12-381 PK decode の profiling — cold/warm・decode share・prepared memory

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental profiling evidence（R09）**。production の性能・安全性承認では
ない。独立監査は **NONE**。単一マシン・単一実行であり、他 machine / target /
circuit へ一般化しない。本稿は数値をそのまま記録し、改善しなかった項目を改善と
表示しない。未測定は **NOT MEASURED** と明記する。

- 日付: 2026-12-12
- 対象 profile: `groth16-bls12381-rccirb2-rcg16b2`
  （`RCCIRB2`、PK `RCG16B2K`、proof `RCG16B2P` 276 B、VK `RCG16B2V`）
- ブランチルール: [R09](../../.agent/rules/branch/124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後.mdc)
- 関連: [groth16-optimization](groth16-optimization.md) /
  [groth16-prepared-key-ffi](groth16-prepared-key-ffi.md) /
  [groth16-prepared-key-memory](groth16-prepared-key-memory.md) /
  [ADR-0120](../adr/ADR-0120-groth16-prepared-key-cache.md) /
  [ADR-0121](../adr/ADR-0121-groth16-prepared-key-c-abi.md) /
  [ADR-0123](../adr/ADR-0123-groth16-prepared-key-memory-budget.md)

> `SETUP=development-fixed-seed-NOT-PRODUCTION`。PK/VK/proof は本番鍵ではなく、
> ceremony の成果物でもない。

## 1. 目的と範囲

R09 の目的は、serial / parallel の PK decode と cold start を、deserialize・
subgroup/batch check・synthesis/prove から分離して profiling し、上流の安全な
高速経路・割当削減を評価することである。次を守る。

- 全点の canonical / subgroup / infinity 検証を維持する。
- エラー順序、status、circuit digest / PK binding を変えない。
- cap（`MAX_CONSTRAINTS`、`MAX_KEY_BYTES`、`MAX_PREPARED_*`）と検証を緩めない。
- 改善しなかった候補は理由と実測（または未測定）を残す。

本稿が追加したのは **benchmark と negative test と本ドキュメント**であり、
`groth16_bls12381_prover.rs` の公開 API・decode 経路は変更していない。

## 2. 測定環境

| 項目 | 値 |
|---|---|
| 日付 | 2026-12-12 |
| HEAD commit | `df3e3dc9d2bf4fdcc74eeb7150997757808a11a9` |
| working tree | **dirty**（R05 / R09 の未コミット変更を含む。測定はこの working tree） |
| toolchain | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)` |
| target | `x86_64-unknown-linux-gnu`（native） |
| CPU | AMD EPYC Processor (with IBPB)、8 vCPU、1 thread/core、KVM guest |
| memory | 23 GiB（`MemTotal` 24,604,100 kB） |
| OS | Linux `7.0.0-42-generic` x86_64（Ubuntu 24.04 base） |
| build | `--release`、`--locked --no-default-features`、default release（opt-level 3） |
| setup | development fixed-seed single-party setup |
| security status | experimental、independent audit **NONE**、production 非承認 |

PRF は 20 runs / warmup 2、T10 は 3 runs / warmup 1。p50/p95 は sample を sort した
nearest-rank `round((n-1) * p)` で、信頼区間ではない。n=3 の p95 は最大値である。
peak RSS は各 case を別プロセスで実行し、Linux `/proc/self/status` の `VmHWM` を
case 終了時に読んだ値（cargo/rustc の build は含まない）。

## 3. 追加した計測

`rustcrypto-ffi/examples/groth16_bls12381_pk_decode_bench.rs` を拡張した。

### 3.1 cold / warm decode

- `prepare_cold_ms`: そのプロセスで**最初**の `prepare()` 1 sample。
- `prepare_warm_ms_*`: cold の後、`warmup` 回を捨てた後の `runs` sample。
- `prepare_warm_over_cold_ratio_p50`: warm p50 / cold 1 sample。
- 既存 consumer 向けに `prepare_ms_*` は warm 系列の alias として残した。

cold は 1 sample しかない。cold に page fault・allocator・rayon pool 初期化などの
効果が含まれるが、統計的な分布は **NOT MEASURED**。

### 3.2 decode share

同一 run 内で、同じ PK envelope・同じ public/private・同じ seed を使って
`prove()`（毎回 `load_key`）と `prove_prepared()`（decode なし）を続けて測る。

```text
decode_share_ms    = prove_ms - prove_prepared_ms
decode_share_ratio = decode_share_ms / prove_ms
```

両経路は同じ `prove_with_key` を通るため、差は原理的に `load_key`（deserialize +
batch check + 構造検査 + digest 再計算）である。ただし前後 2 回の測定の差分なので
run 内のばらつきを含む。synthesis / FFT / MSM / serialize の内訳ではない。

`prepare_ms`（decode 単体）と `decode_share_ms`（prove 内の decode）は別の位相で
測った値であり、完全には一致しない（§5）。両方を記録し、片方を他方の代用にしない。

### 3.3 memory estimate

`estimated_memory` に R05 の `estimate_prepared_memory` の
`reservation_bytes` / `parsed_bytes` / `decode_scratch_bytes` を追加した。
`prepared_envelope_bytes` は canonical `RCG16B2K` envelope 長（既存の `pk_bytes`
と同値）である。これは **accounting budget** であり、RSS / WASM linear memory
ではない。prove 時の MSM/FFT scratch、caller buffer、allocator fragmentation は
含まない。

### 3.4 維持した検査

- `actual constraints` が `prf` **235** / `t10` **21,212** と一致しない場合は失敗。
- `prove` と `prove_prepared` の proof bytes が 1 sample でも異なれば失敗。
- 全 sample の canonical / prepared proof を verify し、1 つでも非 0 なら失敗。
- proof 276 B、VK 484 / 676 B、PK 69,956 / 6,203,284 B を JSON に記録。

## 4. 再現コマンド

```sh
cd /application/rustcrypto-ffi

# PRF: serial
CARGO_TARGET_DIR=/tmp/opencode/target-r05 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover \
  --example groth16_bls12381_pk_decode_bench -- \
  --case prf --runs 20 --warmup 2 \
  --out /tmp/opencode/pk_decode_prof_prf_serial.json

# PRF: parallel
CARGO_TARGET_DIR=/tmp/opencode/target-r05 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover,groth16-bls12381-parallel \
  --example groth16_bls12381_pk_decode_bench -- \
  --case prf --runs 20 --warmup 2 \
  --out /tmp/opencode/pk_decode_prof_prf_parallel.json

# T10: serial（3 runs）
CARGO_TARGET_DIR=/tmp/opencode/target-r05 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover \
  --example groth16_bls12381_pk_decode_bench -- \
  --case t10 --runs 3 --warmup 1 \
  --out /tmp/opencode/pk_decode_prof_t10_serial.json

# T10: parallel（3 runs）
CARGO_TARGET_DIR=/tmp/opencode/target-r05 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover,groth16-bls12381-parallel \
  --example groth16_bls12381_pk_decode_bench -- \
  --case t10 --runs 3 --warmup 1 \
  --out /tmp/opencode/pk_decode_prof_t10_parallel.json
```

保存ログ（一時領域、リポジトリ未 commit）:

- `/tmp/opencode/pk_decode_prof_t10_serial.json` / `.stdout.json` / `.stderr.log`
- `/tmp/opencode/pk_decode_prof_t10_parallel.json` / `.stdout.json` / `.stderr.log`
- PRF は初回実行の stdout を本稿の表に記録した。同名の
  `/tmp/opencode/pk_decode_prof_prf_{serial,parallel}.json` は測定後の再実行で
  上書きされており、その値は §5.5 の host 競合記録である。
  `/tmp/opencode/pk_decode_prof_prf_serial_nice.json` は追加の再実行記録。

## 5. 実測結果

単位 ms。`cold` は 1 sample、`warm p50 / p95`、`canonical` は decode 込みの
`prove`、`prepared` は decode なしの `prove_prepared`。

共通のサイズ・制約・検証結果:

| case | circuit B | proof B | VK B | PK B | estimated / actual constraints | 全 sample verify | proof bytes 一致 |
|---|---:|---:|---:|---:|---:|---|---|
| `prf` | 84 | 276 | 484 | 69,956 | 240 / **235** | true | true |
| `t10` | 836 | 276 | 676 | 6,203,284 | 21,808 / **21,212** | true | true |

`actual` は `cs.num_constraints()` の実測で、凍結値と異なれば bench は失敗する。
`verify` は canonical / prepared の全 `runs` sample を対象とする。

### 5.1 PRF（20 runs / warmup 2）

| mode | cold | warm p50 / p95 | canonical p50 / p95 | prepared p50 / p95 | decode share p50 / p95 | share ratio p50 |
|---|---:|---:|---:|---:|---:|---:|
| serial | 184.798 | 185.053 / 204.260 | 283.681 / 334.494 | 93.457 / 102.983 | 194.920 / 231.511 | 0.671 |
| parallel | 105.760 | 136.430 / 171.266 | 157.723 / 210.387 | 57.022 / 85.520 | 97.058 / 129.379 | 0.638 |

- warm p50 / cold 比: serial 1.001、parallel 1.290。cold は 1 sample であり、
  parallel の cold < warm を高速化の主張には使わない。
- decode share ratio（p50 から再計算）: serial 0.687、parallel 0.615。
  PRF では decode が canonical prove の約 6–7 割を占める。
- `prepare` 単体 warm p50 と decode share p50 は serial 185.1 vs 194.9 ms、
  parallel 136.4 vs 97.1 ms。-phase 間のばらつきを含む参考値であり、同一測定では
  ない。
- peak RSS: serial 5,772 KiB、parallel 7,268 KiB。

### 5.2 T10（3 runs / warmup 1）

n=3 のため p95 は最大値。分布の推定ではない。

| mode | cold | warm p50 / p95 | canonical p50 / p95 | prepared p50 / p95 | decode share p50 / p95 | share ratio p50 |
|---|---:|---:|---:|---:|---:|---:|
| serial | 16,245.356 | 17,085.473 / 18,172.640 | 19,430.274 / 20,270.699 | 3,630.286 / 3,697.421 | 15,732.853 / 16,640.413 | 0.815 |
| parallel | 8,538.303 | 8,176.410 / 8,557.810 | 8,962.329 / 9,653.138 | 1,241.857 / 1,262.820 | 7,769.393 / 8,411.281 | 0.869 |

- warm p50 / cold 比: serial 1.052、parallel 0.958。cold は 1 sample であり、
  cold start の優劣は判断しない。
- decode share ratio（p50 から再計算）: serial 0.810、parallel 0.867。
  T10 では decode が canonical prove の約 8 割を占める。
- `prepare` 単体 warm p50 は serial 17,085 ms / parallel 8,176 ms。decode share
  p50 は serial 15,733 ms / parallel 7,769 ms で、同じ桁・同じ傾向だが一致はしない。
- peak RSS: serial 140,644 KiB、parallel 152,932 KiB。

### 5.3 serial と parallel の decode

| case | serial warm p50 | parallel warm p50 | serial / parallel |
|---|---:|---:|---:|
| `prf` | 185.053 | 136.430 | 1.36x |
| `t10` | 17,085.473 | 8,176.410 | 2.09x |

decode 経路で parallel feature が変えるのは `ark-serialize` の `Valid::batch_check`
が `rayon` の `par_bridge().try_for_each(check)` になる点である（`ark-serialize`
0.5.0 の実装。同 feature は prove の MSM も並列化するが、`prepare` は MSM を
呼ばない）。point の deserialize（BLS12-381 の `x` からの平方根計算）は
serial / parallel で同じコードを通る。したがって上の差は **batch check 側の
並列化で短縮できた部分**の観測であり、deserialize と check の厳密な分離ではない。
PRF では差が約 49 ms、T10 では約 8,909 ms で、T10 では subgroup check の寄与が
大きいことが示唆される（推論であり isolated measurement ではない）。

### 5.4 memory estimate（R05 accounting）

`estimate_prepared_memory(circuit, envelope_len)` の実測入力に対する値。RSS では
ない。`reservation = parsed + scratch + envelope` が成立する。

| case | envelope B | parsed B | decode scratch B | reservation B | reservation / envelope | scratch / reservation |
|---|---:|---:|---:|---:|---:|---:|
| `prf` | 69,956 | 150,216 | 150,120 | 370,292 | 5.293 | 0.405 |
| `t10` | 6,203,284 | 13,437,048 | 13,436,952 | 33,077,284 | 5.332 | 0.406 |

- `prf` / `t10` とも parsed と scratch がほぼ同量で、reservation の約 40% を
  decode 一時領域が占める。これは保守的上界であり、実測 RSS の内訳ではない。
- `t10` の 33,077,284 B は実 T10 circuit 定義長を使った値で、既存
  [prepared-key memory §1.1](groth16-prepared-key-memory.md) の 33,080,820 B
  （より短い 5-public 定義による上界）をわずかに下回る。
- Browser 64 MiB に 2 個、native 384 MiB に 8 個が収まる範囲は変わらない
  （R05 の cap は不変）。
- peak RSS は §5.1 / §5.2 のとおりで、reservation を上限として一致するものでは
  ない（prove 時の MSM/FFT scratch や allocator 挙動を含むため）。

### 5.5 再現性 — 共有 guest 上の host 競合

本測定は共有 KVM guest 上で行った。表の 4 実行の後、別 workload が同居した状態で
PRF を再実行した。同じ binary・同じ seed でも絶対値は次のように変動した（単位 ms）。

| run | mode | warm p50 | canonical p50 | prepared p50 | decode share ratio p50 |
|---|---|---:|---:|---:|---:|
| 表（初回） | serial | 185.053 | 283.681 | 93.457 | 0.671 |
| 再実行 | serial | 194.469 | 480.411 | 146.541 | 0.675 |
| 表（初回） | parallel | 136.430 | 157.723 | 57.022 | 0.638 |
| 再実行 | parallel | 311.002 | 368.145 | 144.216 | 0.625 |

- canonical / prepared の絶対値は最大で約 1.7x / 1.6x 変動した。一方
  decode share ratio は 0.625–0.675 の範囲に留まった。
- したがって **絶対時間の再現性は NOT MEASURED** であり、表の値を machine 間比較や
  SLA に使わない。本稿の結論は「decode が prove の大部分を占める」という比率と、
  serial 改善を採用しなかった判断に限定する。
- この再実行は、他 workload が存在する共有環境で benchmark を解釈する際の注意点
  として記録する。数値を都合よく選択する目的では使用しない。

## 6. serial 改善候補の評価

本体へ計測フックを追加せず、コードと既存 evidence、本測定から評価した。
**採用した serial 最適化はない。serial の改善は主張しない。**

### 6.1 `load_key` 内の deserialize と batch check の分離

- `Reader::take_g1` / `take_g2` は `deserialize_compressed_unchecked` で点を読み、
  `g1_points` / `g2_points` に保持する。`Reader::finish` が
  `G1Affine::batch_check` → `G2Affine::batch_check` を実行する。
- この 2 つを外部 API だけで分離することはできない。分離には本体へ timer や
  callback を追加する必要があり、公開 API・エラー順序・status を変えずに安全に
  行う手段がないため、**本番コードへ計測用フックを追加しなかった**。
- 代わりに `prepare`（decode 全体）と `prove_prepared`（decode なし）の差で
  decode 全体を分離した（§5 の decode share）。deserialize と check の個別時間は
  **NOT MEASURED**。

### 6.2 chunked `batch_check`

- 現状は全点を reader に保持して 1 回だけ check する。chunk 化すると一時保持を
  減らせる可能性はあるが、(a) `check()` の総数は変わらない、(b) parallel build は
  すでに iterator 全体を並列化している、(c) chunk 境界の追加とエラー順序の再設計が
  必要、という理由で採用しない。
- 参考: R05 の見積もりでは T10 の `decode_scratch_bytes` 13,436,952 B と
  `parsed_bytes` 13,437,048 B がほぼ同量で、reservation 33,077,284 B の約 41% を
  scratch が占める。reader の重複点を最終 `ProvingKey` へ move できれば予算を
  下げられる可能性はあるが、これは **未実装・未測定**であり、時間短縮の根拠には
  しない。

### 6.3 checked decode → unchecked decode + 後段 check の順序

- 現行実装はすでに unchecked deserialize + 一括 check である。点ごとに checked
  deserialize する旧経路へ戻す（または順序を入れ替える）案は、既存 evidence
  （[prepared-key FFI §5](groth16-prepared-key-ffi.md)）で PRF serial が約 9% 遅く、
  T10 serial はほぼ同等だった。本測定でも serial の改善は見えないため採用しない。
- trailing-byte 検査より前に点検証を行う現在の順序は、旧 `load_key` の status を
  保つために維持する。順序変更は不正入力の status を変え得るので行わない。

### 6.4 VK 再検証の削除

- `encode_vk` → `parse_vk` のラウンドトリップは既に削除済みで、VK 点の infinity
  拒否は読み取り時の明示チェックで維持している（[prepared-key FFI §1.3](groth16-prepared-key-ffi.md)）。
- 追加で削除できる VK 再検証は残っていない。再追加はコスト増のみで、採用しない。

### 6.5 その他

- `prepare` は `circuit.digest()` と `proving_key_digest`（envelope 全体の SHA-256）
  も行う。これは prepared key の cache identity の一部であり、削除・遅延化は API
  意味論の変更になるため採用しない。
- cap、canonical/subgroup/infinity 検査、digest binding を緩める案は不採用。
  性能を理由に検証を弱めていない。

## 7. 負例（新規 test）

`rustcrypto-ffi/tests/groth16_bls12381_pk_decode_negative.rs`（4 tests）を追加した。
C ABI `rustcrypto_groth16_bls12381_prepare` を通し、失敗前後で
`prepared_memory_bytes()` / `prepared_count` / `prepared_bytes` が 0 のままである
ことを毎回確認する。

| test | 入力 | 期待 status |
|---|---|---|
| `non_canonical_and_non_subgroup_query_points_are_rejected` | G1 query の非canonical `x = p` | `INVALID_CURVE_POINT` (21) |
| 同上 | G2 query の非canonical `c0 = p` | `INVALID_CURVE_POINT` (21) |
| 同上 | on-curve だが非subgroup の G1 query | `INVALID_CURVE_POINT` (21)（batch check） |
| `infinity_placement_and_wrong_vk_count_are_rejected` | VK IC 点 / gamma_g2 が infinity | `INVALID_CIRCUIT_DATA` (25) |
| 同上 | IC count を `public_count + 2` に改変 | `INVALID_CIRCUIT_DATA` (25) |
| 同上 | beta_g1（VK 外）が infinity | `OK`（decode の契約どおり） |
| `truncated_envelope_and_wrong_digest_do_not_leak` | 末尾 1 B / 24 B 欠落、31 B 未満 | `INVALID_CIRCUIT_DATA` (25) |
| 同上 | circuit digest 1 bit 改変 / 別 circuit | `VERSION_MISMATCH` (32) |
| `repeated_invalid_pk_does_not_panic_or_leak` | 非subgroup 64 回 + 非canonical 32 回 | 毎回 21、memory 0、panic なし |

非canonical 点は BLS12-381 の独自 compressed layout（flag は先頭 byte、
compression bit 必須）に合わせて `x = p` を構成した。非subgroup 点は
`deserialize_compressed_unchecked` が通り
`is_in_correct_subgroup_assuming_on_curve()` が false になる点を探索して構成した。
そのため「deserialize は通るが batch check で落ちる」経路を実際に通している。

実行結果: **4 passed / 0 failed**。

## 8. 既存回帰

同じ `CARGO_TARGET_DIR=/tmp/opencode/target-r05`、`--release`、
`--no-default-features --features groth16-bls12381-prover` で実行した。

| コマンド | 結果 |
|---|---|
| `cargo test --test groth16_bls12381_pk_decode_negative` | **4 passed / 0 failed** |
| `cargo test --test groth16_bls12381_ffi` | **18 passed / 1 ignored**（既存の Merkle32 slow test） |
| `cargo test --test groth16_bls12381_prepared_memory` | **5 passed / 0 failed** |
| `cargo test --test groth16_bls12381_prover` | **19 passed / 0 failed** |
| `cd /application && git diff --check` | **PASS**（whitespace error なし） |

bench 4 実行はいずれも exit 0 で、`actual constraints` 235 / 21,212、全 sample の
proof verify、canonical/prepared の proof bytes 一致を確認した。

## 9. 採用しなかった最適化（まとめ）

| 候補 | 判定 | 理由 |
|---|---|---|
| serial の chunked batch check | 不採用 | check 総数は不変。parallel は既に全体を並列化。エラー順序の再設計が必要。時間改善は未測定 |
| reader の点を最終 key へ move して重複を削除 | 不採用 | 予算削減の可能性はあるが `load_key` の構造変更が必要。時間・RSS とも未測定 |
| checked deserialize へ戻す / 検証順序の入替 | 不採用 | 既存 evidence で serial は改善せず（PRF 約 9% 遅い）、status 順序を変える危険 |
| VK 再検証の追加削除 | 不採用 | 既に削除済み。残る再検証はない |
| 計測用フックを本体へ追加 | 不採用 | 公開 API / エラー順序を変えずに安全に分離できない |
| cap / canonical / subgroup / infinity 検査の緩和 | 不採用 | セキュリティ要件。性能根拠にしない |

## 10. NOT MEASURED / 残課題

- **NOT MEASURED**: `load_key` 内の deserialize と G1/G2 batch check の個別時間。
  本体へ計測フックを追加しない方針のため、`prepare` と `decode_share` の全体値のみ。
- **NOT MEASURED**: cold start の分布。cold は 1 sample のみ。fresh process 間の
  ばらつき、OS page cache・allocator の影響も分離していない。
- **NOT MEASURED**: 提案した chunked batch check / reader 重複削除の実装時性能と
  実 RSS。§6.2 の 41% は R05 の見積もりからの算術であり実測ではない。
- **NOT MEASURED**: synthesis / FFT / MSM / serialize の個別時間。decode share は
  `prove` と `prove_prepared` の差であり、prove 内訳ではない。
- **NOT MEASURED**: WASM / WASI / ICP（PocketIC）の decode p50/p95、Browser
  Worker の linear memory。parallel feature は wasm で使わない。
- **NOT MEASURED**: macOS arm64 / mobile 実機 / 他 CPU。
- **NOT MEASURED**: allocator fragmentation、長時間運用の RSS、64 MiB / 384 MiB
  cap の実運用での償却。
- **NOT MEASURED**: 並行 `prepare` / `prove_prepared` と decode の相互作用。
- **独立監査 / Gate D**: NONE。第三者監査、独立暗号レビュー、ceremony /
  key provenance、release 承認、strict 128-bit の再評価は未完了。

## 11. 非主張

- 本測定は production の性能・安全性承認ではない。
- fixed seed の development setup であり、本番鍵・ceremony の証拠ではない。
- **serial decode の高速化は主張しない。** 本作業で serial の改善は採用・実測して
  いない。
- 単一マシン・単一実行の参考値であり、desktop / mobile / ICP の目標達成を保証
  しない。T10 は 3 sample、cold は 1 sample。
- cold と warm p50 の大小は case ごとに一定しない（PRF parallel は cold 105.8 <
  warm 136.4、T10 serial は cold 16,245 < warm 17,085、T10 parallel は cold
  8,538 > warm 8,176 ms）。cold は 1 sample なので、いずれも高速化・劣化の証拠に
  しない。
- 暗号パラメータ、制約、Merkle depth、range、canonical / subgroup / infinity
  検査、cap を性能のために弱めていない。
- 単一 `Fr` digest を strict 128-bit と表示しない。

## 12. S06 追記 — example-local な deserialize / batch check 分離（2026-12-12）

§5–§10 の R09 数値は当時の測定としてそのまま保持し、置き換えない。S06 では
`groth16_bls12381_pk_decode_bench` に opt-in の `--split` を追加し、
`RCG16B2K` の点順序を example 内で鏡写しにして **unchecked deserialize（点復元を
含む）** と **`G1/G2Affine::batch_check`** を別々に測った。production の
`Reader` / `load_key` には計測フックを追加していない（§6.1 の方針を維持）。

要点（詳細・全数値・採否は [s06-performance-convergence](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s06-performance-convergence.md)
を正とする）:

- T10 parallel（n=3）: split total 8,511 ms のうち deserialize 5,638 ms
  （約 66%）、batch check 2,658 ms（約 31%）。serial（n=3）は check
  11,362 ms / deserialize 7,561 ms。
- PRF parallel（n=20）: deserialize 62.1 ms / check 32.6 ms。serial は
  71.3 / 129.6 ms。`ark-serialize/parallel` は check を約 4 倍短縮するが、
  deserialize は並列化しない。
- split total / `prepare` は 0.925–1.144 で、構造検査・digest・PK SHA-256 を
  除外する一方、証明後の別位相で割当を行う。**split total を prepare の加算
  分解として扱わない**。
- production の改善は採用していない。canonical T10 は引き続き 5 s 目標未達で、
  prepared key を推奨経路とする。
