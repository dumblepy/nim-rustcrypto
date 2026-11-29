# Halo2 IPA Range Lookup: range-count sweep と大規模複合回路（R3 補完）

branch 88 §9 R3 の残項目（§9.6 の range 個数 sweep、§9.8 R3 の大規模 composite）を
埋めるための application-independent benchmark。opt-in の `RangeLookupChip`
（4-bit / 8-bit）と既存の bit-decomposition range check を **同一 statement** で比較する。
資産・台帳・Note/Nullifier は含まない。

- 対象 branch rule: `88-性能最適化-halo2-ipaのicp検証コスト削減公開params事前生成poseidon2-chipの列行最適化.mdc`
  §9.2, §9.6–9.8（R3 補完）
- 追加ファイル（本タスクの所有範囲）:
  - `rustcrypto-ffi/examples/halo2_range_lookup_sweep.rs`
  - `ci/benchmarks_halo2_range_lookup_sweep.sh`
  - この文書
- 変更していないもの: `rustcrypto-ffi/src/*.rs`、`Cargo.toml`、既存 example、
  composite canister、fixture、他 docs、branch rule。新しい依存クレートも追加していない。
- `RangeLookupChip` 本体（R1/R2）と Packed Poseidon2 Chip は既存実装を利用するだけで、
  本タスクでは変更していない。ICP canister への統合は別エージェントの範囲であり、
  本タスクでは実行していない。

## 1. 結論（要約）

| 項目 | 結果 |
|---|---|
| range 個数 sweep | `u64` / `u128` とも count `1,3,8,16` で最小 k が変化した。**別 count の k を外挿しない**。bit/4-bit は count とともに k が増え、8-bit は 256 行 table のため count 16 まで k=9 に固定された |
| 4-bit lookup | 全 count・全 width で bit より最小 k が 1〜2 低い。count 16 では bit k=11/12 に対し k=9/10 |
| 8-bit lookup | table が k>=9 を強制する。小 count では bit より k が大きいが、`u128` count 16 では 4-bit の k=10 に対し k=9 となり、行余裕が効く |
| 同一 k の lookup 費用 | range-only sweep では bit が 16 advice の `GadgetConfig` を必要とするため、lookup は同一 k で PK/proof とも約 −62%。複合回路では両者が `GadgetConfig` を構成するため lookup は純増（PK +15.1%、proof +2.7%） |
| 大規模 composite | 2×depth-32 packed Merkle（2,432 hash 行）+ 7 range + add/select。hash 行が支配し **全 variant k=12**。lookup で k は下がらない |
| 負例 | 範囲外 witness は 15 proof ですべて拒否。全 35 行で wrong instance / tampered proof を拒否 |
| 未計測 | ICP instructions/cycles、Browser Worker、Nim staticlink ICP、12/16-bit table。数値は捏造しない |

## 2. 手法

### 2.1 比較する variant

| variant | 実装 | 固定 table | u64 行 | u128 行 |
|---|---|---:|---:|---:|
| `bit` | `GadgetConfig::range_check_u64/u128`（1-bit decomposition） | 0 | 65 | 129 |
| `lookup4` | `RangeLookupChip<4>` | 16 | 17 | 33 |
| `lookup8` | `RangeLookupChip<8>` | 256 | 9 | 17 |

- `RangeLookupChip::load_table` は回路ごとに **1 回だけ**呼ぶ。同じ幅の全 range 呼出しが
  1 個の table と `digit`/`acc` 列を共有する。
- 呼出し区間は `rows_u64()` / `rows_u128()` を使った非重複区間
  `base ..= base + digits`。終端 accumulator 行を含む。
- bit baseline は `GadgetConfig` の `bit` 列を decomposition と boolean/select で共有する。
  先行ベンチマークで direction bit と range bit の行衝突が実際に起きたため、大規模
  composite では range 呼出しを hash span（2,432 行）の後ろに置き、列グループごとの
  行区間を分離した。

### 2.2 Circuit A: range-count sweep

`bits ∈ {64,128}`、`count ∈ {1,3,8,16}` について、count 個の独立な秘密値を同じ幅で
range check する。公開 instance は **range check 済みの count 個の値** とし、各 range
chip の終端 accumulator を入力 Cell に copy したうえで instance へ copy する。
したがって全 range check が proof の受理条件と公開出力 binding に関与する。

- 1 回路 1 region。入力値は固定。count ごとに別 circuit として keygen/prove する。
- count を変えても論理 statement は「これらの count 個の値が `< 2^bits`」で同じ。
- bit variant だけ `GadgetConfig` を configure する。lookup variant は range 以外の
  gadget を必要としない。
- RNG は fixture 専用の固定 seed `StdRng`。本番 C ABI の `OsRng` は変更していない。

### 2.3 Circuit B: 大規模 composite（2-path packed Merkle + ranges + add/select）

公開 statement は

```text
[root_a, root_b, leaf_a + leaf_b, cond ? leaf_a : leaf_b]
```

- `leaf_a`, `leaf_b`: 各 path の leaf。`u128` range check。
- 各 path の level 0 と level 1 の sibling: `u64` range check（合計 4 個）。
- 各 level で boolean direction と 2 個の conditional select。depth 32 × 2 path。
- `sum = leaf_a + leaf_b` を `GadgetConfig::add` で計算し、`u128` range check。
  両 leaf と sum が `< 2^128` なので、field 加算が整数の checked addition になる。
- `cond` を boolean 拘束し、`cond ? leaf_a : leaf_b` を select。`cond = 1`。
- packed Poseidon2 は `Poseidon2PackedChip`（`packed_hash_circuit_rows(2) = 38` 行/block、
  32 × 38 × 2 = 2,432 行）を使用する。
- range check は合計 7 個（u128 × 3 + u64 × 4）。全 range 値は Merkle root または
  公開 sum/selected に binding される。

### 2.4 指標と最小 k

各 `(case, variant, k)` について JSON に以下を記録する。

- `rows`、`table_rows`、`n`、`usable_rows`、`rows_used_fraction`
- `minimum_k_derived`、`n_at_min_k`、`usable_rows_at_min_k`、`blinding_factors`、`minimum_rows`
- `advice_columns`、`fixed_columns`、`equality_columns`、`instance_columns`、
  `selectors`、`lookup_arguments`、`gate_degree`
- `vk_bytes` / `vk_envelope_bytes`、`pk_bytes` / `pk_envelope_bytes`、
  `proof_bytes` / `proof_envelope_bytes`
- `params_ms`（`ParamsIPA::new(k)` の初回生成。cache hit は同じ値）、
  `keygen_ms`（VK+PK）、`prove_ms`、`verify_ms`
- `verified`、`wrong_instance_rejected`、`tampered_proof_rejected`、
  `out_of_range`（同一 shape の範囲外 witness を同じ PK で prove し、その witness 自身の
  instance に対して verify が拒否するか）
- `mock_prover_checked` / `mock_prover_verified`（native 最小 k のみ）
- `peak_rss_kib`（`/proc/self/status` の `VmHWM`。プロセス全体の high-water mark）

最小 k は次を満たす最小値（k<=15）として count ごとに独立に導出した。

```text
k = min { k | 2^k >= minimum_rows
             && rows       <= 2^k - (blinding_factors + 1)
             && table_rows <= 2^k - (blinding_factors + 1) }
```

table 行も usable rows に収まることを要求するため、8-bit の 256 行 table は k>=9 を
強制する。導出 k で native は `MockProver` を通し、`mock_prover_verified=true` を確認した。

同一 k 比較は、range sweep では count 1 と count 16 を代表として再測定した。count 3/8 は
最小 k のみ。大規模 composite は全 variant の最小 k が一致するため、その k が
同一 k 比較を兼ねる。

## 3. Range-count sweep の実測（native release）

環境: Linux x86_64、`rustc 1.99.1` / `cargo 1.99.1`、8 vCPU、`halo2-axiom 0.5.3`
（vendored）、BN254 `Fr`/`G1Affine`、IPA(BGH19)、Blake2b、`SingleStrategy`。
native 実行は wall 94.362 s、peak RSS 90,888 KiB（プロセス全体）。
数値は **1 run** であり median/p95 ではない。prove 時間は単発ノイズが大きいため、
variant の優劣を時間だけで判断しない。

### 3.1 形状と最小 k（count ごとに独立導出）

| width | count | variant | rows | table | min k | advice | fixed | equality | instance | selectors | lookups | degree |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| u64 | 1 | bit | 65 | 0 | 7 | 17 | 2 | 19 | 1 | 5 | 0 | 3 |
| u64 | 1 | lookup4 | 17 | 16 | 5 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u64 | 1 | lookup8 | 9 | 256 | 9 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u64 | 3 | bit | 195 | 0 | 8 | 17 | 2 | 19 | 1 | 5 | 0 | 3 |
| u64 | 3 | lookup4 | 51 | 16 | 6 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u64 | 3 | lookup8 | 27 | 256 | 9 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u64 | 8 | bit | 520 | 0 | 10 | 17 | 2 | 19 | 1 | 5 | 0 | 3 |
| u64 | 8 | lookup4 | 136 | 16 | 8 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u64 | 8 | lookup8 | 72 | 256 | 9 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u64 | 16 | bit | 1,040 | 0 | 11 | 17 | 2 | 19 | 1 | 5 | 0 | 3 |
| u64 | 16 | lookup4 | 272 | 16 | 9 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u64 | 16 | lookup8 | 144 | 256 | 9 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u128 | 1 | bit | 129 | 0 | 8 | 17 | 2 | 19 | 1 | 5 | 0 | 3 |
| u128 | 1 | lookup4 | 33 | 16 | 6 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u128 | 1 | lookup8 | 17 | 256 | 9 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u128 | 3 | bit | 387 | 0 | 9 | 17 | 2 | 19 | 1 | 5 | 0 | 3 |
| u128 | 3 | lookup4 | 99 | 16 | 7 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u128 | 3 | lookup8 | 51 | 256 | 9 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u128 | 8 | bit | 1,032 | 0 | 11 | 17 | 2 | 19 | 1 | 5 | 0 | 3 |
| u128 | 8 | lookup4 | 264 | 16 | 9 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u128 | 8 | lookup8 | 136 | 256 | 9 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u128 | 16 | bit | 2,064 | 0 | 12 | 17 | 2 | 19 | 1 | 5 | 0 | 3 |
| u128 | 16 | lookup4 | 528 | 16 | 10 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u128 | 16 | lookup8 | 272 | 256 | 9 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |

### 3.2 range-count scaling（最小 k の変化）

| width | variant | count 1 | count 3 | count 8 | count 16 | 備考 |
|---|---|---:|---:|---:|---:|---|
| u64 | bit | 7 | 8 | 10 | 11 | 65 行/check が線形に増える |
| u64 | lookup4 | 5 | 6 | 8 | 9 | 17 行/check |
| u64 | lookup8 | 9 | 9 | 9 | 9 | 256 行 table が下限 |
| u128 | bit | 8 | 9 | 11 | 12 | 129 行/check |
| u128 | lookup4 | 6 | 7 | 9 | 10 | 33 行/check |
| u128 | lookup8 | 9 | 9 | 9 | 9 | 256 行 table が下限 |

- **k は count とともに変化する。** count 1 の k を count 8/16 に外挿してはならない。
- bit と 4-bit は count 増加で階段状に k が上がる。4-bit は count 16 でも bit より
  u64 で −2、u128 で −2〜−3 k 小さい。
- 8-bit は table 256 行のため count 16 まで k=9 に固定される。小 count では bit より
  k が大きいが、`u128` count 16 では 4-bit の k=10 に対して k=9 となり、行数削減が
  table の下限を逆転する唯一の測定点になった。

### 3.3 最小 k での実測

`VK/PK/proof` は envelope bytes。raw はそれぞれ −20 / −20 / −12 B。

#### u64

| count | variant | k | rows | VK B | PK B | proof B | keygen ms | prove ms | verify ms |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | bit | 7 | 65 | 862 | 226,378 | 5,196 | 105.1 | 402.1 | 7.9 |
| 1 | lookup4 | 5 | 17 | 318 | 21,922 | 1,804 | 18.1 | 83.3 | 11.4 |
| 1 | lookup8 | 9 | 9 | 318 | 344,482 | 2,060 | 92.2 | 478.2 | 16.2 |
| 3 | bit | 8 | 195 | 862 | 451,658 | 5,260 | 224.7 | 454.3 | 13.2 |
| 3 | lookup4 | 6 | 51 | 318 | 43,426 | 1,868 | 23.8 | 345.1 | 10.0 |
| 3 | lookup8 | 9 | 27 | 318 | 344,482 | 2,060 | 108.6 | 594.6 | 13.2 |
| 8 | bit | 10 | 520 | 862 | 1,803,338 | 5,388 | 400.1 | 1,205.9 | 32.2 |
| 8 | lookup4 | 8 | 136 | 318 | 172,450 | 1,996 | 47.6 | 341.4 | 13.4 |
| 8 | lookup8 | 9 | 72 | 318 | 344,482 | 2,060 | 89.3 | 394.7 | 18.3 |
| 16 | bit | 11 | 1,040 | 862 | 3,605,578 | 5,452 | 734.8 | 1,947.3 | 44.1 |
| 16 | lookup4 | 9 | 272 | 318 | 344,482 | 2,060 | 96.3 | 499.7 | 21.9 |
| 16 | lookup8 | 9 | 144 | 318 | 344,482 | 2,060 | 97.6 | 442.5 | 19.6 |

#### u128

| count | variant | k | rows | VK B | PK B | proof B | keygen ms | prove ms | verify ms |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | bit | 8 | 129 | 862 | 451,658 | 5,260 | 210.4 | 583.8 | 19.4 |
| 1 | lookup4 | 6 | 33 | 318 | 43,426 | 1,868 | 22.5 | 149.8 | 5.7 |
| 1 | lookup8 | 9 | 17 | 318 | 344,482 | 2,060 | 73.3 | 423.3 | 22.6 |
| 3 | bit | 9 | 387 | 862 | 902,218 | 5,324 | 274.9 | 769.4 | 22.6 |
| 3 | lookup4 | 7 | 99 | 318 | 86,434 | 1,932 | 46.8 | 234.1 | 5.4 |
| 3 | lookup8 | 9 | 51 | 318 | 344,482 | 2,060 | 109.6 | 413.7 | 17.3 |
| 8 | bit | 11 | 1,032 | 862 | 3,605,578 | 5,452 | 943.9 | 2,063.9 | 75.1 |
| 8 | lookup4 | 9 | 264 | 318 | 344,482 | 2,060 | 76.1 | 465.8 | 19.4 |
| 8 | lookup8 | 9 | 136 | 318 | 344,482 | 2,060 | 129.7 | 535.0 | 20.1 |
| 16 | bit | 12 | 2,064 | 862 | 7,210,058 | 5,516 | 1,702.3 | 3,541.5 | 134.1 |
| 16 | lookup4 | 10 | 528 | 318 | 688,546 | 2,124 | 116.1 | 934.0 | 44.6 |
| 16 | lookup8 | 9 | 272 | 318 | 344,482 | 2,060 | 111.2 | 563.2 | 27.2 |

### 3.4 同一 k での実測（代表 count）

共通 k はその case の 3 variant の最小 k の最大値。lookup variant は `GadgetConfig` を
構成しないため、同一 k でも bit より列数・PK/proof が小さい。

| width | count | k | variant | PK B | proof B | keygen ms | prove ms | verify ms |
|---|---:|---:|---|---:|---:|---:|---:|---:|
| u64 | 1 | 9 | bit | 902,218 | 5,324 | 245.1 | 531.1 | 12.0 |
| u64 | 1 | 9 | lookup4 | 344,482 | 2,060 | 91.8 | 541.5 | 41.2 |
| u64 | 1 | 9 | lookup8 | 344,482 | 2,060 | 92.2 | 478.2 | 16.2 |
| u64 | 16 | 11 | bit | 3,605,578 | 5,452 | 734.8 | 1,947.3 | 44.1 |
| u64 | 16 | 11 | lookup4 | 1,376,674 | 2,188 | 202.2 | 1,204.2 | 47.7 |
| u64 | 16 | 11 | lookup8 | 1,376,674 | 2,188 | 129.2 | 962.6 | 51.9 |
| u128 | 1 | 9 | bit | 902,218 | 5,324 | 296.9 | 621.7 | 14.8 |
| u128 | 1 | 9 | lookup4 | 344,482 | 2,060 | 57.5 | 419.2 | 18.4 |
| u128 | 1 | 9 | lookup8 | 344,482 | 2,060 | 73.3 | 423.3 | 22.6 |
| u128 | 16 | 12 | bit | 7,210,058 | 5,516 | 1,702.3 | 3,541.5 | 134.1 |
| u128 | 16 | 12 | lookup4 | 2,752,930 | 2,252 | 465.7 | 2,038.3 | 82.4 |
| u128 | 16 | 12 | lookup8 | 2,752,930 | 2,252 | 348.9 | 2,042.0 | 60.6 |

同一 k の lookup vs bit:

| case | PK | proof |
|---|---:|---:|
| u64 count 1 k=9 | −61.8% | −61.3% |
| u64 count 16 k=11 | −61.8% | −59.9% |
| u128 count 1 k=9 | −61.8% | −61.3% |
| u128 count 16 k=12 | −61.8% | −59.2% |

これは「lookup argument が無料」という意味ではない。range-only 回路では bit baseline が
16 advice の `GadgetConfig` を必要とするのに対し、lookup variant は 3 advice + table で
済むため、同一 k の差には不要な gadget 列を構成しない効果が含まれる。lookup 自体の
追加費用は複合回路（両者が `GadgetConfig` を構成）で評価する。

### 3.5 最小 k での削減（lookup vs bit）

| case | bit k | lookup4 k | lookup8 k | lookup4 PK 削減 | lookup8 PK 削減 |
|---|---:|---:|---:|---:|---:|
| u64 count 1 | 7 | 5 | 9 | −90.3% | +52.2% |
| u64 count 3 | 8 | 6 | 9 | −90.4% | −23.7% |
| u64 count 8 | 10 | 8 | 9 | −90.4% | −80.9% |
| u64 count 16 | 11 | 9 | 9 | −90.4% | −90.4% |
| u128 count 1 | 8 | 6 | 9 | −90.4% | −23.7% |
| u128 count 3 | 9 | 7 | 9 | −90.4% | −61.8% |
| u128 count 8 | 11 | 9 | 9 | −90.4% | −90.4% |
| u128 count 16 | 12 | 10 | 9 | −90.4% | −95.2% |

8-bit の「PK 削減」は k が同じでも table 256 行を含む回路の PK であり、小 count では
bit より k が大きいためマイナス（PK 増）になる点に注意する。

## 4. 大規模 composite の実測

### 4.1 形状

| variant | k | rows | table | advice | fixed | equality | instance | selectors | lookups | degree | VK B | PK B | proof B |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| bit | 12 | 3,082 | 0 | 37 | 7 | 28 | 1 | 10 | 0 | 4 | 1,470 | 12,191,554 | 7,084 |
| lookup4 | 12 | 2,602 | 16 | 39 | 10 | 30 | 1 | 12 | 1 | 5 | 1,694 | 14,026,842 | 7,276 |
| lookup8 | 12 | 2,522 | 256 | 39 | 10 | 30 | 1 | 12 | 1 | 5 | 1,694 | 14,026,842 | 7,276 |

内訳: packed hash `2 × 32 × 38 = 2,432` 行、range は `3 × u128 + 4 × u64`、
その後 add・sum range・boolean cond・select。bit の range は hash span の後ろに置き、
direction bit との列内行衝突を避けている。

| variant | keygen ms | prove ms | verify ms |
|---|---:|---:|---:|
| bit | 2,147.5 | 4,961.7 | 121.6 |
| lookup4 | 2,061.6 | 5,054.7 | 102.2 |
| lookup8 | 2,063.3 | 4,700.6 | 87.0 |

### 4.2 同一 k / 最小 k の結果

全 variant の最小 k が k=12 で一致したため、最小 k 比較と同一 k 比較は同じ測定である
（`comparison="min_k=same_k"`）。

- **lookup は k を下げない。** hash 2,432 行が支配し、range 行を 480 行削減しても
  k=12 の usable 4,090 行に余裕がある。k=11（2,048 行）には hash だけで収まらない。
- 同一 k=12 で lookup4/8 は bit より rows −15.6% / −18.2% だが、PK +15.1%、
  proof +2.7%、VK +15.2%。lookup argument の追加 commitment/開点・table/selector が
  純増する。
- verify 時間は single run で bit 121.6 ms、lookup4 102.2 ms、lookup8 87.0 ms。
  ノイズを含むため、lookup が verify を速くすると断定しない。
- prove 時間も single run で 4.7〜5.1 s 程度。差は測定ノイズの範囲を超えるとは言えない。

## 5. 負例

35 結果行のすべてで `verified=true`、`wrong_instance_rejected=true`、
`tampered_proof_rejected=true`。範囲外 witness は同一 PK で proof を生成し、その
witness 自身の instance に対して verify が拒否されることを確認した（instance だけを
差し替えた拒否ではない）。

| case | 範囲外 witness | 確認した variant | 結果 |
|---|---|---|---|
| u64 count 1 / 16 | 最後の値を `2^64` | bit / lookup4 / lookup8 | `proof_generated=true`, `rejected=true` |
| u128 count 1 / 16 | 最後の値を `2^128` | bit / lookup4 / lookup8 | `proof_generated=true`, `rejected=true` |
| large composite | `leaf_a = 2^128` | bit / lookup4 / lookup8 | `proof_generated=true`, `rejected=true` |

範囲外 proof は合計 15 個。すべて拒否された。大規模 composite では leaf が Merkle root
に吸収され、sum の `u128` range check にも影響するため、range 制約が公開 statement の
受理条件に入っていることを確認できる。

## 6. wasm32-wasip1 smoke

native の全 sweep に対し、wasm32-wasip1 は `u64` count=3 の 3 variant のみを実行する
縮小版。Node 24 の `node:wasi`（preview1）で実行し、import と shared memory を検査する。

| variant | k | rows | table | VK B | PK B | proof B | keygen ms | prove ms | verify ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| bit | 8 | 195 | 0 | 862 | 451,658 | 5,260 | 1,027.2 | 2,519.3 | 117.8 |
| lookup4 | 6 | 51 | 16 | 318 | 43,426 | 1,868 | 63.3 | 395.0 | 42.9 |
| lookup8 | 9 | 27 | 256 | 318 | 344,482 | 2,060 | 306.8 | 2,126.8 | 74.7 |

- shape（k/rows/columns）と proof/PK/envelope は native と一致した。
- 3 variant すべて `verified=true`、wrong instance / tampered proof を拒否。
- wasm bytes 10,113,411、SHA-256
  `5719a0542c0c864f4786dc518addffc91d4a6c172714a182083083d4ab967e71`。
- import 10 個はすべて `wasi_snapshot_preview1`。`env`/`js` import なし、
  shared memory なし。`random_get` の呼出しは 2 回（std runtime 由来。prove の RNG は
  固定 seed `StdRng`）。Node `v24.22.1`、wasm 実行 wall 13,172 ms。
- これは Browser / ICP の測定ではない。

## 7. 採用推奨と trade-off

| variant | 推奨 | 理由・条件 |
|---|---|---|
| **4-bit lookup** | **range 主体の小〜中規模回路の第一候補** | count 1〜16 の全測定点で bit より k が 1〜2 低い。count 16 でも bit k=11/12 に対し k=9/10。ただし k=5〜7 は strict Params artifact（k=8..15）に未収録 |
| **8-bit lookup** | 条件付き。k>=9 が確定し、range 行が多い回路 | 256 行 table が k>=9 を強制するため小 count では不利。`u128` count 16 のように 4-bit が k=10 になる行数では 8-bit の k=9 が有効。大規模 hash 支配回路では k を下げない |
| **bit（既存）** | hash 支配回路の既定 | 2-path packed Merkle は hash 2,432 行で全 variant k=12。lookup は PK +15.1%、proof +2.7% で k は不変。range 行の余裕が不要なら現行 bit を維持 |

補足:

- **8-bit large composite は k を下げなかった。** §9.1 は 8-bit を第一候補としているが、
  本測定の大規模 composite では hash 行が支配し、table 256 行を持つ 8-bit の利点は
  出ない。8-bit の採用判断は、k>=9 が確定した実回路で range 行の余裕が必要か、
  および ICP warm verify の実測（別エージェント）を含めて行う。
- 最小 k が同じなら、複合回路では lookup の PK/proof 増を許容できるかを基準にする。
- range-only の同一 k 比較で見える −62% は、bit baseline が不要な gadget 列を構成する
  ことの効果を含む。lookup argument 単体の費用として一般化しない。

## 8. 未計測・制約

- **ICP instructions/cycles は未計測。** PocketIC、cold/warm、upgrade 後、cache miss、
  異なる k/VK の交互操作、失敗 proof の instructions は本タスクの範囲外（別エージェント）。
  本 doc に ICP 数値は載せない。native ms から ICP を換算しない。
- **Browser Worker（wasm32-unknown-unknown）は未計測。** wasm32-wasip1 の
  u64 count=3 smoke のみ。
- **Nim staticlink ICP は未計測。**
- **12-bit / 16-bit lookup table は core に未実装**であり、本タスクでも追加していない。
  16-bit table の 65,536 要素は domain size に与える影響が大きく、今回の目的に反する。
- strict Params artifact: ICP の strict mode は k=8..15 を前提とする。本 example の
  k=5/6/7 は `ParamsIPA::new(k)` の runtime 生成であり、そのまま strict 配布には使えない。
  本 example は artifact load を使っていない。
- 時間は 1 run。warmup 2 回以上・10 回以上の median/p95 は未実施。
- peak RSS はプロセス全体の `VmHWM` で、回路単体の peak ではない。
- timeout / OOM は発生していない。k<=15 に制限している。k>15 や、count>16、
  より深い Merkle、複数 width の同時 table は実行していない。
- 外部監査は未実施。
- 本 example の回路は circuit id 登録・VK pin・承認済み artifact の対象ではない。
  既存の s-token / Groth16 / KZG / Poseidon1 / 17 列版 / Packed 版の非回帰は
  本タスクでは変更していない（既存テストは別途実行）。

## 9. 再現手順と artifact

```bash
cd /application/rustcrypto-ffi
cargo check --locked --example halo2_range_lookup_sweep
cargo run --locked --release --example halo2_range_lookup_sweep
cargo build --locked --release --example halo2_range_lookup_sweep --target wasm32-wasip1
rustfmt --edition 2024 --check examples/halo2_range_lookup_sweep.rs
cargo test --locked --lib halo2_range_lookup

cd /application
bash -n ci/benchmarks_halo2_range_lookup_sweep.sh
bash ci/benchmarks_halo2_range_lookup_sweep.sh /tmp/opencode/bench-range-sweep
```

`ci/benchmarks_halo2_range_lookup_sweep.sh` は native を build/run し、`/usr/bin/time -v`
（無ければ `/proc/<pid>/status` の `VmHWM` をプロセスツリーからサンプリング）で
wall/peak RSS を記録する。native は `timeout`（既定 1800 s）で包み、timeout/OOM は
失敗として記録する。JSON は python3 で検証する。Node と `wasm32-wasip1` が利用可能なら
u64 count=3 の wasm smoke も build/run し、import/shared memory を検査する。
ICP の数値は生成しない。

artifact（本 doc の数値の取得元）: `/tmp/opencode/bench-range-sweep/`

- `environment.txt`: date / rustc / cargo / uname / nproc / artifact dir / timeout
- `range-lookup-sweep.json`: native の全 35 結果行（schema
  `branch88/halo2-range-lookup-sweep-v1`）
- `range-lookup-sweep.stderr.txt`: 人間向け table と進捗
- `range-lookup-sweep.time.txt`, `rss.txt`: wall time / peak RSS
- `range-lookup-sweep-wasm.json`, `range-lookup-sweep-wasm.stderr.txt`:
  wasm32-wasip1 の 3 結果行
- `wasm-imports.json`, `wasm-environment.txt`: wasm import audit / size / SHA-256
- `run-wasi.mjs`: Node WASI wrapper

native 実行: wall 94.362 s、peak RSS 90,888 KiB（プロセス全体）。wasm 実行: wall
13,172 ms。環境は `rustc 1.99.1` / `cargo 1.99.1`、Linux x86_64、8 vCPU、Node
`v24.22.1`。単一 run のため、時間の再現性は保証しない。

## 10. R3 補完チェックリスト

- [x] u64 / u128 の count `1,3,8,16` を bit / lookup4 / lookup8 で比較し、count ごとに
      最小 k を独立導出
- [x] 全 range check を公開 instance に binding し、同一論理 statement を維持
- [x] 1 幅 1 table を `load_table` で一度だけロードし、非重複行区間で配置
- [x] 大規模 composite（2×depth-32 packed Merkle + 7 range + add/select）を
      min k / 同一 k で比較
- [x] 同一 k 比較と最小 k 比較の両方、hash 支配で k が下がらないケースを記録
- [x] 範囲外 witness、wrong instance、tampered proof の負例
- [x] native release と wasm32-wasip1 subset の CI script、python3 JSON 検証、artifact 保存
- [ ] ICP（verify-only Rust canister / Nim staticlink）の instructions・cycles・
      cold/warm/upgrade/交互操作
- [ ] Browser Worker / wasm32-unknown-unknown
- [ ] 12/16-bit table、count>16、反復測定の median/p95、回路単体 peak memory
- [ ] 外部監査

Browser / ICP / Nim は本タスクの ownership 外であり、未計測を未計測として残す。
