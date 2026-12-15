# S06 — BLS12-381 Groth16 性能収束（PK decode の内訳・改善採否・prepared 推奨）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental profiling / convergence evidence（S06）**。production の性能・
安全性承認ではなく、独立監査は **NONE**。単一 Linux x86_64 host・単一 working
tree・少数サンプルの記述統計であり、他 machine / target / circuit へ一般化しない。
未測定は **NOT MEASURED** と明記する。本作業は **production の証明・検証経路を
変更していない**（`rustcrypto-ffi/src/groth16_bls12381_prover.rs` は不変）。

- 日付: 2026-12-12
- profile: `groth16-bls12381-rccirb2-rcg16b2`
  （`RCCIRB2`、PK `RCG16B2K`、proof `RCG16B2P` 276 B、VK `RCG16B2V`）
- ブランチルール: [S06](../../.agent/rules/branch/124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後.mdc)
- 既存 evidence（**本稿は置き換えない**）:
  [groth16-pk-decode-profiling](groth16-pk-decode-profiling.md)（R09）/
  [r11-performance-matrix](r11-performance-matrix.md)（R11）/
  [groth16-optimization](groth16-optimization.md) /
  [browser-pk-cache-profiling](browser-pk-cache-profiling.md)（R10）/
  [groth16-prepared-key-stress](groth16-prepared-key-stress.md)（S07）

> `SETUP=development-fixed-seed-NOT-PRODUCTION`。PK/VK/proof は test-only であり、
> ceremony・本番鍵・第三者 KAT・独立監査の証拠ではない。

## 1. 目的と結論

S06 の目的は、BLS canonical / Browser T10 の **PK decode（deserialize / point
recovery / subgroup check）**、**synthesis/FFT/MSM/serialize**、**copy / linear
memory** の内訳を、既存 API を壊さない計測で分離し、安全で有効な改善だけを採用
することである。結論は次のとおり。

1. **production code の改善は採用しなかった。** `load_key` / `Reader` /
   `batch_check` / `prove` / `prove_prepared` は不変。R09/S07 の検査・cap・
   error status・digest binding を維持している。
2. 計測用に `groth16_bls12381_pk_decode_bench` へ **`--split`（opt-in）** を追加
   した。これは `RCG16B2K` の点順序を example 内で鏡写しにし、**unchecked
   deserialize（点復元を含む）** と **`G1/G2Affine::batch_check`（on-curve /
   subgroup）** を別々に測る。production の `Reader` に計測フックは追加していない。
3. T10 の checked decode は **deserialize が支配的**である。native parallel
   build では decode split total 8.51 s のうち deserialize 5.64 s（約 66%）、
   batch check 2.66 s（約 31%）。`ark-serialize/parallel` は check を約 4.3 倍
   速くするが、deserialize は並列化しない。
4. desktop T10 の **canonical は 5 s 目標を満たさない**（R11 n=20 の p95
   20.715 s serial / 9.511 s parallel）。**prepared は満たす**（3.812 s /
   1.248 s）。正式計測後も canonical が未達のため、**prepared key を推奨経路**
   とし、canonical は制約・安全性を維持したまま後続改善とする。
5. Browser T10 は cache 済み prove でも **p50 12.886 s（R10 n=3）で 5 s 目標
   未達**。cache は「毎回 decode する経路」に対する大幅な改善だが、目標達成では
   ない。SIMD / Worker / WASM threads は R10 の不採用判断を維持する。

## 2. 基準 source と測定環境

| 項目 | 値 |
|---|---|
| HEAD commit | `b6a162ecae5affbf870b70861ffb197466aa0fdc` |
| working tree | **dirty**（本作業の example 追記と、他担当の既存変更を含む） |
| `groth16_bls12381_prover.rs` | **未変更**。SHA-256 `aa1154bcf01654236d74a23a2ae473086d3e42978883295eb4293556465f6a6e`（`985c434` と同一） |
| `groth16_bls12381_pk_decode_bench.rs` | `--split` 追記後 SHA-256 `ea009b2308e480c24913e4463025046f3b3b538e4aeb65526664bdaae9a163c3` |
| lockfile | `rustcrypto-ffi/Cargo.lock` SHA-256 `b65c4249ff2bd8cc451b35bc957dacb1db844551e62c6a07741df9063a8b7234` |
| toolchain | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)` |
| target | `x86_64-unknown-linux-gnu`（native） |
| CPU | AMD EPYC Processor (with IBPB)、8 vCPU、1 thread/core、KVM guest |
| build | `--release`、`--locked --no-default-features`。serial は `groth16-bls12381-prover`、parallel は同 + `groth16-bls12381-parallel` |
| setup | development fixed-seed single-party setup |
| security status | experimental、independent audit **NONE**、production 非承認 |

R11 は HEAD `df3e3dc…` の **dirty working tree**（現在 `985c434` として commit
済みの prepared-key / batch-check 変更を含む）で測定された。現在の
`groth16_bls12381_prover.rs` は `985c434` と同一 SHA-256 であり、R11 の
source と一致する範囲で基準値として再利用する。R11 の数値はそのまま保持し、
本稿の再測定で上書きしない。

## 3. 基準値（R11 n=20）と本作業の再測定

単位 ms。`prepare` は checked decode 単体、`canonical` は毎回 decode する
`prove`、`prepared` は `prove_prepared`、`decode share` は同一 run の
`canonical - prepared`。p50/p95 は harness の nearest-rank。

### 3.1 R11 の基準（再利用。変更しない）

| 系列 | n | prepare warm p50 / p95 | canonical p50 / p95 | prepared p50 / p95 | decode share p50 / p95 | share ratio p50 |
|---|---:|---:|---:|---:|---:|---:|
| T10 serial | 20 | 16,786.549 / 17,261.552 | 19,837.371 / 20,714.652 | 3,668.571 / 3,812.157 | 16,276.040 / 16,929.291 | **0.817** |
| T10 parallel | 20 | 7,839.771 / 8,265.418 | 8,962.006 / 9,510.615 | 1,179.295 / 1,248.079 | 7,795.921 / 8,307.541 | **0.872** |
| PRF serial | 20 | 204.260 / 225.694 | 252.332 / 291.806 | 88.963 / 104.323 | 162.890 / 189.523 | 0.648 |
| PRF parallel | 20 | 103.953 / 138.754 | 168.192 / 200.837 | 52.687 / 61.228 | 114.639 / 142.520 | 0.695 |

出典: [r11-performance-matrix §3.2 / §3.4](r11-performance-matrix.md)。T10 の
decode share ratio は **0.817（serial）/ 0.872（parallel）** で、本作業の基準で
ある。

### 3.2 本作業の再測定（最適化後ではない）

| 系列 | n | prepare warm p50 / p95 | canonical p50 / p95 | prepared p50 / p95 | decode share p50 / p95 | share ratio p50 |
|---|---:|---:|---:|---:|---:|---:|
| PRF serial | 20 | 199.969 / 236.804 | 276.805 / 350.532 | 96.892 / 111.810 | 185.410 / 236.541 | 0.657 |
| PRF parallel（`--split` run） | 20 | 100.607 / 120.587 | 170.439 / 195.519 | 55.570 / 74.561 | 115.485 / 135.553 | 0.669 |
| T10 serial（`--split` run） | 3 | 16,536.612 / 16,992.659 | 19,887.698 / 20,175.788 | 3,750.896 / 3,936.857 | 16,136.802 / 16,238.931 | 0.811 |
| T10 parallel（必須 run） | 3 | 9,001.196 / 9,355.969 | 10,711.033 / 10,782.729 | 1,595.430 / 1,833.487 | 8,949.242 / 9,237.959 | 0.830 |
| T10 parallel（`--split` run） | 3 | 9,202.699 / 9,620.503 | 9,924.625 / 10,137.781 | 1,467.920 / 1,636.681 | 8,468.057 / 8,501.100 | 0.851 |

- これは **source を変えていない再測定**であり、before/after の改善比較ではない。
  PRF serial canonical p50 は R11 252.3 → 本作業 276.8 ms（1.10 倍）、T10 parallel
  canonical p50 は 8,962.0 → 10,711.0 ms（1.20 倍）で、R11 §5.5 が記録した
  shared host の最大約 1.7 倍変動の範囲内である。速度改善・劣化の主張には使わない。
- T10 serial は必須コマンドではないため `--split` run の値を使う。`--split` は
  **証明 sample の後**に走るため、canonical / prepared の sample には影響しない。
- T10 は n=3 であり p95 は最大値である。**T10 の 20 sample は S08 の責務**で、
  本稿は n=3 の参考値と R11 n=20 を区別する。

サイズ・制約・検証（全 run 共通）:

| case | circuit B | proof B | VK B | PK B | estimated / actual constraints | 全 sample verify | proof bytes 一致 |
|---|---:|---:|---:|---:|---:|---|---|
| `prf` | 84 | 276 | 484 | 69,956 | 240 / **235** | true | true |
| `t10` | 836 | 276 | 676 | 6,203,284 | 21,808 / **21,212** | true | true |

proof は 276 B の `RCG16B2P`、constraints は凍結値 235 / 21,212 と一致し、
canonical と prepared の proof bytes も一致した。したがって本作業の計測追加は
回路・proof semantics を変えていない。

## 4. PK decode の内訳（`--split`）

### 4.1 分離したもの / できなかったもの

`--split` は `RCG16B2K` の点順序（alpha, beta/gamma/delta, IC, beta/delta G1,
a/b_g1 query, b_g2 query, h/l query）を example 内で解析し、同じ
`deserialize_compressed_unchecked` と `Valid::batch_check` を呼ぶ。分離できる
のは次の 2 相である。

- **deserialize**: 48 B / 96 B の compressed 点を読み、canonical `x` 検査と
  `x` からの点復元（平方根）を行う `*_deserialize_compressed_unchecked`。
- **batch check**: 復元済み点に対する on-curve / subgroup 検査
  `G1Affine::batch_check` / `G2Affine::batch_check`。parallel build では
  `ark-serialize/parallel` により rayon で実行される。

一方、次は **production `Reader` の内部にしかなく、本計測では分離していない**。

- envelope magic / codec version / profile / revision / circuit digest /
  circuit bytes の構造検査と status 順序。
- `circuit.digest()`、`circuit.to_bytes()` 比較、`prepare` の PK envelope
  SHA-256（`proving_key_digest`）。
- `Reader` の `Vec` 伸長・点の二重保持・最終 `ProvingKey` 構築。
- synthesis / FFT / MSM / proof serialize の個別時間。

`--split` は **production のフックではない**。`load_key` の中に timer や
callback を追加すると、公開 API・エラー順序・status を維持したまま安全に
分離する手段がないため、R09 と同じ方針で本番コードには入れていない。

example 側の parser は envelope 全体を消費し、trailing bytes が 0 であることを
確認する。T10 の 90,634 G1（× 48 B）と 19,291 G2（× 96 B）は、固定 header と
合わせて PK 6,203,284 B に一致する。したがって点スライスの切り出しは canonical
`RCG16B2K` のレイアウトと整合している。

### 4.2 実測（T10）

単位 ms。split は証明 sample の後に別位相で測った値である。

| mode | n | G1 / G2 点数 | deserialize p50 / p95 | batch check p50 / p95 | split total p50 / p95 | total / prepare p50 |
|---|---:|---:|---:|---:|---:|---:|
| T10 serial | 3 | 90,634 / 19,291 | 7,560.512 / 7,643.329 | 11,361.970 / 11,974.293 | 18,922.483 / 19,617.622 | 1.144 |
| T10 parallel | 3 | 90,634 / 19,291 | 5,637.861 / 6,761.212 | 2,657.886 / 2,873.199 | 8,511.060 / 9,419.098 | 0.925 |

G1 / G2 の内訳（p50）:

| mode | G1 deserialize | G2 deserialize | G1 check | G2 check |
|---|---:|---:|---:|---:|
| T10 serial | 5,017.433 | 2,321.675 | 9,372.552 | 1,989.418 |
| T10 parallel | 3,772.317 | 1,905.390 | 2,131.334 | 526.551 |

- parallel build の split total 8.51 s の内訳は deserialize 約 66%、
  batch check 約 31%。**deserialize / point recovery が最大の残存コスト**である。
- serial build は check が約 60%、deserialize が約 40%。parallel 化で check は
  **11,362 → 2,658 ms（約 4.3 倍短縮）** するが、deserialize は短縮しない。
- serial / parallel の deserialize 差（7,560 vs 5,638 ms）は同じコードであり、
  **別 run・別位相の host 変動**である。deserialize が parallel 化されたとは
  解釈しない。R11 §5.5 と同じく絶対時間の再現性は保証しない。
- split total / prepare は 1.144（serial）と 0.925（parallel）で、1 に一致しない。
  split は構造検査・digest・PK SHA-256 を除外する一方、証明後の別位相で新しい
  `Vec` を確保する。したがって **split total を prepare の加算分解として扱わない**。
  deserialize と check の比率は同一 split 内の比較として使う。

### 4.3 実測（PRF）

| mode | n | G1 / G2 点数 | deserialize p50 / p95 | batch check p50 / p95 | split total p50 / p95 | total / prepare p50 |
|---|---:|---:|---:|---:|---:|---:|
| PRF serial | 20 | 972 / 241 | 71.264 / 91.566 | 129.587 / 153.239 | 197.517 / 238.917 | 1.076 |
| PRF parallel | 20 | 972 / 241 | 62.062 / 86.995 | 32.622 / 40.941 | 95.552 / 126.772 | 0.950 |

- PRF でも parallel は check を **129.6 → 32.6 ms（約 4.0 倍短縮）** する。
  deserialize は 62–71 ms で、parallel 後の split total の約 65% を占める。
- PRF serial の split total が prepare より 7.6% 大きいのは、T10 serial と同様に
  別位相・別割当の影響である。比率の解釈は §4.2 と同じに限定する。

## 5. synthesis / FFT / MSM / serialize の評価

個別分離は **NOT MEASURED**。既存 `groth16_bls12381_opt_bench`（R11 §3.3 /
§3.5）の prepared 系列が、decode を除いた **synthesis + FFT + MSM +
serialize + 埋め込み verify** の合計である。

| case | prepared prove p50 (serial) | prepared prove p50 (parallel) | parallel 倍率 |
|---|---:|---:|---:|
| PRF | 92.149 ms（R11 opt） | 59.775 ms（R11 opt） | 1.54x |
| T10 | 3,679.700 ms（R11 opt） | 1,241.623 ms（R11 opt） | 2.96x |

- T10 prepared の serial / parallel 差は主に MSM（および FFT）の並列化と解釈
  できるが、synthesis / FFT / MSM / serialize の個別時間は測っていない。
- proof は 276 B 固定、constraints は 21,212 で不変。serialize の寄与は proof
  276 B と VK 676 B の生成であり、T10 の秒オーダーに対して支配的でない。
- synthesis allocation は R09 の最適化（`slots` 事前確保、direction の
  `Vec<bool>` 化、引数 clone の廃止、固定長配列）で既に削減済みで、制約数不変
  （235 / 21,212）を test と bench で assert している。追加の A/B は
  **NOT MEASURED**。

## 6. Browser / WASM の copy・linear memory・SIMD / Worker / threads

R10 の実測を再掲し、判断を維持する（本作業で Browser の再実行はしない）。

| 項目 | T10（R10 n=3） |
|---|---:|
| `prepare`（checked decode 1 回目） p50 | 66,695.375 ms |
| `prepare` 2 回目 p50 | 64,118.267 ms |
| `prepared_prove` first p50 | 13,473.565 ms |
| `prepared_prove` cached p50 | **12,885.672 ms** |
| WASM linear memory（cap 2） | 86,835,200 B |
| WASM linear memory（cached prove 後） | 103,284,736 B |
| process peak RSS | 172,088 KiB |
| 1 sample の JS→WASM copy 合計 | 6,215,624 B |

- T10 の最大コピーは `prepare` の PK 6,203,284 B。1 回約 60 s の decode に対して
  6.2 MB の memcpy は支配要因ではなく、copy 時間そのものも **NOT MEASURED**。
- cache 済み prove は 12.9 s で 5 s 目標を満たさない。decode を毎回払う経路
  （約 66.7 s + 13.5 s）より大幅に良いが、**prepared でも目標未達**である。
- SIMD / Worker 並列 / WASM threads は R10 §4 のとおり **不採用を維持**する。
  target feature・COOP/COEP・単一スレッド前提の cap 会計・entropy・zeroize を
  同時に変える必要があり、「性能だけ」の変更では安全性境界を動かす。
- cap（Browser 2 handle / 16 MiB envelope / 64 MiB estimated memory）と
  canonical / subgroup / infinity / size 検証は不変。

## 7. 改善候補の評価と採否

### 7.1 採用したもの

| 候補 | 採否 | 内容 |
|---|---|---|
| `--split` 計測（example のみ） | **採用** | 既存 API を変えず、unchecked deserialize と `batch_check` を別位相で測る。`prove`/`prepare` の前に走らせず、証明 sample を汚さない。`--split` を付けない既存出力は不変 |

production の `groth16_bls12381_prover.rs` への変更は **なし**。したがって
「最適化後の before/after」は存在しない。§3.2 は同一 source の再測定である。

### 7.2 採用しなかったもの

| 候補 | 判定 | 理由 |
|---|---|---|
| serial の chunked `batch_check` | 不採用 | check の総数は不変。parallel build は既に全 iterator を並列化。chunk 境界でエラー順序・一時保持・R05 予算の再設計が必要。T10 parallel では check が split total の約 31% に過ぎず、serial でも parallel opt-in の方が有効 |
| `Reader` の点を最終 key へ move して二重保持を削減 | 不採用 | `load_key` の構造変更と R05 `decode_scratch_bytes` の再計算が必要。T10 は G1 90,634 + G2 19,291 点で、重複は主にメモリ（予約 33,077,284 B の約 41% が scratch）。時間への寄与は deserialize/check より小さく、A/B は **NOT MEASURED** |
| checked deserialize へ戻す / unchecked→check の順序変更 | 不採用 | 現行は既に unchecked + 一括 check。R09 の既存 evidence では checked 経路は PRF serial で約 9% 遅く、順序変更は不正入力の status を変え得る |
| VK 再検証の追加削除 | 不採用 | `encode_vk` → `parse_vk` のラウンドトリップは削除済み。VK の infinity 拒否は読み取り時の明示チェックで維持しており、削除できる再検証は残っていない |
| `ark-serialize/parallel` の変更 | 不採用（維持） | 既存の native opt-in を維持。split で check の約 4.0–4.3 倍短縮を確認。wasm は serial のまま |
| MSM / FFT の追加並列化 | 不採用（既存で有効） | `ark-ec/parallel` / `ark-groth16/parallel` は native opt-in で既に有効。prepared T10 の serial/parallel 差（約 3 倍）がその効果を含む。追加の安全な変更はない |
| synthesis allocation の追加変更 | 不採用 | R09 で制約不変の割当削減を実装済み。追加の isolated A/B は未測定で、有効性の根拠がない |
| Browser の copy 削減 / zero-copy API | 不採用 | 6.2 MB の copy は 60 s decode に対して支配的でない。API/所有権契約を変える根拠がない |
| Browser SIMD / Worker 並列 / WASM threads | 不採用（R10 維持） | R10 §4.1 の再開条件を満たさない。COOP/COEP・単一スレッド前提の cap 会計・entropy・zeroize を変える必要がある |
| cap / canonical / subgroup / infinity / digest binding の緩和 | 不採用 | セキュリティ要件。性能根拠にしない |

## 8. 目標判定と prepared 推奨

5 s / 10 s は **最適化目標であり絶対 SLA ではない**（§0 / G3）。本測定は
単一 native host・fixed seed・development fixture の記述値である。

| 目標 | 判定 | 根拠 |
|---|---|---|
| desktop warm prove p95 <= 5 s（BLS T10 prepared serial） | **MET** | R11 n=20 p95 3,812.157 ms。本作業 n=3 p95 3,936.857 ms |
| desktop warm prove p95 <= 5 s（BLS T10 prepared parallel） | **MET** | R11 n=20 p95 1,248.079 ms。本作業 n=3 p95 1,833.487 ms |
| desktop warm prove p95 <= 5 s（BLS T10 canonical serial） | **NOT MET** | R11 n=20 p95 20,714.652 ms（約 4.1 倍）。decode share ratio 0.817 |
| desktop warm prove p95 <= 5 s（BLS T10 canonical parallel） | **NOT MET** | R11 n=20 p95 9,510.615 ms（約 1.9 倍）。decode share ratio 0.872。本作業 n=3 p95 10,782.729 ms |
| desktop warm prove p95 <= 5 s（BLS PRF） | **MET**（prepared） | R11 prepared p95 104.323 ms serial / 61.228 ms parallel。canonical は decode 込みで 291.806 / 200.837 ms |
| Browser T10 cached prove p50 <= 5 s | **NOT MET** | R10 n=3 p50 12,885.672 ms（p95 は NOT MEASURED） |
| Browser T10 prepare（cache なしの初回）<= 5 s | **NOT MET** | R10 p50 66,695.375 ms |
| mobile <= 10 s | **NOT MEASURED** | 実端末なし |
| IC verify <= 5B instructions | **MET（local PocketIC、単発、R11 引用）** | square 0.261B / T10 0.327B。mainnet は NOT MEASURED |

### 8.1 採否判断

- **native desktop の推奨経路は prepared key**（`prepare` を 1 回、以後
  `prove_prepared`）。T10 は prepared で 5 s 目標内、canonical は decode が
  8 割前後を占めて未達。初回 decode 16.8 s serial / 7.84 s parallel を
  1 回だけ支払う。回路・鍵が変わるたびに prepare し直す必要があり、cache の
  `pk_digest` / circuit digest binding は既存のまま。
- **Browser の推奨経路も prepared cache**。R10 の cache は 2 handle を前提に、
  cached prove 12.9 s まで短縮する。ただし 5 s 目標は未達であり、
  canonical（毎回 decode）の約 80 s より良いという判断であって、目標達成では
  ない。Worker / SIMD / threads は R10 の不採用を維持する。
- canonical 経路は削除しない。単発 proof・鍵の使い捨て・cache を持てない
  呼び出しでは必要であり、制約・canonical/subgroup/infinity 検査・status・
  digest binding を維持したまま後続改善の対象とする。
- **安全性を弱める改善は行わない**。deserialize の省略、subgroup check の
  削除、canonical 検査の緩和、VK/PK binding の省略、cap の引上げは不採用。

## 9. 後続改善（Issue 候補）

1. **deserialize / point recovery の高速化評価**（native、opt-in）:
   `blst` など既存依存の decompression と arkworks `G1Affine` の相互運用を、
   canonical / infinity / subgroup 検査と error status を維持したまま評価する。
   KAT・負例・全点一致を必須にし、性能だけで採用しない。
2. **native deserialize の並列化可能性調査**: 点ごとの unchecked deserialize を
   rayon で並列化できるか。失敗点の順序に依存しない同一 status（any failure →
   `INVALID_CURVE_POINT`）を定義できる場合に限る。production フックではなく
   library 内の安全な実装変更として ADR 判断を要する。
3. **`Reader` の二重保持削減 A/B**: 33 MB 予約のうち scratch 約 41% を下げる
   候補。R05 の `estimate_prepared_memory` と S07 stress を同時に更新し、時間・
   RSS・linear memory を測る。
4. **production の profiling feature**: default / CI / 配布に含めない
   `profiling` cargo feature で `load_key` の構造検査・digest・SHA-256 を分離
   する案。公開 API と status を変えないことを ADR で承認できた場合のみ。
   本作業では**追加していない**。
5. **Browser の再開条件**: R10 §4.1 の SIMD / threads / Worker 条件を満たす
   deployment・engine・共有メモリ設計が揃ったときに再評価する。copy 削減は
   decode が改善した後の二次要因として測る。
6. **S08 への引き継ぎ**: T10 の 20 sample、Browser の統計的 p95、cold 分布、
   WASM/WASI/ICP の分離、Nim の prepare/prove/verify 分離を S08 で採取する。
   本稿の n=3 を p95 の根拠にしない。

## 10. 検証

### 10.1 必須 bench（本作業で実行）

```sh
cd /application/rustcrypto-ffi
CARGO_TARGET_DIR=/tmp/opencode/target-s06 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover \
  --example groth16_bls12381_pk_decode_bench -- \
  --case prf --runs 20 --warmup 2
CARGO_TARGET_DIR=/tmp/opencode/target-s06 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover,groth16-bls12381-parallel \
  --example groth16_bls12381_pk_decode_bench -- \
  --case t10 --runs 3 --warmup 1
```

追加の split 計測（参考）:

```sh
CARGO_TARGET_DIR=/tmp/opencode/target-s06 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover \
  --example groth16_bls12381_pk_decode_bench -- \
  --case prf --runs 20 --warmup 2 --split
CARGO_TARGET_DIR=/tmp/opencode/target-s06 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover,groth16-bls12381-parallel \
  --example groth16_bls12381_pk_decode_bench -- \
  --case prf --runs 20 --warmup 2 --split
CARGO_TARGET_DIR=/tmp/opencode/target-s06 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover \
  --example groth16_bls12381_pk_decode_bench -- \
  --case t10 --runs 3 --warmup 1 --split
CARGO_TARGET_DIR=/tmp/opencode/target-s06 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover,groth16-bls12381-parallel \
  --example groth16_bls12381_pk_decode_bench -- \
  --case t10 --runs 3 --warmup 1 --split
```

### 10.2 回帰

`--split` は example のみの変更であるが、production 経路に触れていないことを
確認するため次を実行した（`CARGO_TARGET_DIR=/tmp/opencode/target-s06`、
`--release --no-default-features --features groth16-bls12381-prover`）。

| コマンド | 結果 |
|---|---|
| `cargo test --test groth16_bls12381_ffi` | **18 passed / 1 ignored** |
| `cargo test --test groth16_bls12381_pk_decode_negative` | **4 passed / 0 failed** |
| `cargo test --test groth16_bls12381_prepared_memory` | **5 passed / 0 failed** |
| `cargo test --test groth16_bls12381_prepared_stress -- --test-threads=1` | **5 passed / 0 failed**（49.04 s、T10 予約 33,077,284 B/key、8 handle 317,836,952 B） |
| `cd /application && git diff --check` | **PASS** |

bench は 6 実行すべて exit 0、`actual constraints` 235 / 21,212、全 sample の
暗号学的 verify、canonical/prepared の proof bytes 一致を確認した。

保存先（一時領域、リポジトリ未 commit）: `/tmp/opencode/s06/` の
`pk_decode_{prf_serial,prf_serial_split,prf_parallel_split,t10_parallel,t10_parallel_split,t10_serial_split}.json`
と `.stdout.json` / `.stderr.log`、`test_*.log`。

## 11. NOT MEASURED

- **production `load_key` 内の deserialize と batch check の個別時間**。
  `--split` は同じ arkworks 呼び出しの example 鏡写しであり、production の
  構造検査・digest・PK SHA-256・Reader 割当を含まない。
- **deserialize / batch check の内訳のうち、点復元（平方根）と canonical `x`
  検査の更なる分解**。
- **synthesis / FFT / MSM / serialize / 埋め込み verify の個別時間**。既存
  opt bench の prepared 合計（R11）からの推論のみ。
- **synthesis allocation 変更の isolated A/B**。
- **chunked batch check / Reader 二重保持削減の実装時性能・RSS / linear memory**。
- **cold start の分布**（cold は 1 sample）。
- **T10 の 20 sample / Browser の統計的 p95 / warmup 分布**（S08）。
- **Browser の per-sample cryptographic verify、copy 時間、zero-copy gain、
  SIMD / WASM threads / 並列 Worker、実 Chromium Worker / WASI / PocketIC の
  S06 再測定**。
- **mobile 実端末 / macOS arm64 / mainnet ICP**。
- **BLS T10 / PRF の invalid-proof rejection cost**（既存 test の拒否確認は
  あるが、S06 のコスト測定はしていない）。
- **A/B 用の production 変更**（採用していないため、before/after は存在しない）。
- **第三者 KAT / 独立 cryptanalysis / ceremony / key provenance / Gate D**。

## 12. 非主張

- 本稿は production の性能・安全性承認ではない。fixed seed の development
  setup であり、本番鍵・ceremony・第三者 KAT の証拠ではない。
- 単一 host・単一 working tree・少数 sample の記述値であり、desktop / mobile /
  Browser / ICP の目標達成を保証しない。T10 は n=3、cold は 1 sample。
- **serial decode の高速化は主張しない。production の改善は採用していない。**
- `--split` の deserialize / check 比率は同一 split 内の比較であり、
  `prepare` の加算分解ではない。split total / prepare は 0.925–1.144 で、
  位相・割当・host 変動を含む。
- 暗号パラメータ、制約、Merkle depth、range、canonical / subgroup / infinity
  検査、PK/VK binding、cap、status、digest binding を性能のために弱めていない。
- 単一 `Fr` digest を strict 128-bit と表示しない。
- `git add` / `git commit` は実行していない。
