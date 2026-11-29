# Halo2 IPA Range Lookup Chip ベンチマーク（R3）

branch 88 §9 R3 の成果物。opt-in の `RangeLookupChip`（4-bit / 8-bit）と、既存の
bit-decomposition range check を **同一 statement** で比較する。対象は
アプリケーション非依存の合成回路のみで、資産・台帳・Note/Nullifier は含まない。

- 対象 branch rule: `88-性能最適化-halo2-ipaのicp検証コスト削減公開params事前生成poseidon2-chipの列行最適化.mdc`
  §9.1–9.7, §9.8 R3
- 追加ファイル（本タスクの所有範囲）:
  - `rustcrypto-ffi/examples/halo2_range_lookup_bench.rs`
  - `ci/benchmarks_halo2_range_lookup.sh`
  - この文書
- 変更していないもの: `rustcrypto-ffi/src/*.rs`、`Cargo.toml`、fixture、既存 example、
  既存 composite canister、他 docs。新しい依存クレートも追加していない。
- `RangeLookupChip` 本体（R1/R2）は同じ branch の実装を利用するだけで、本タスクでは
  変更していない。ICP canister への統合は別エージェントの範囲であり、本タスクでは
  実行していない。

## 1. 結論（要約）

| 項目 | 結果 |
|---|---|
| 4-bit lookup の最小 k | 5 回路すべてで bit 以下。u64 −2、u128 −2、u128 add/select −2、preimage −1、2-path は同じ |
| 8-bit lookup の最小 k | **どの回路でも bit より下がらない**。256 行の固定 table が原因で最低 k=9。u64/u128/preimage では bit より k が大きい |
| 同一 k での lookup 追加費用 | range 単独回路では lookup の方が PK/proof とも小さい（bit は 16 advice の GadgetConfig を必要とするため）。複合回路では PK +15〜26%、proof は −13〜+3% |
| 2-path packed Merkle | hash が 2,432 行を占め、全 variant で k=12。lookup で range 行は減るが k は不変。PK は +15% |
| 採用候補 | **4-bit を opt-in の第一候補**。8-bit は「既に k>=9 で range 行の余裕が必要な回路」に限定。hash 支配の 2-path は既存 bit を維持 |
| 未計測 | ICP instructions/cycles、Browser Worker、Nim staticlink ICP、wasm32-unknown-unknown、12/16-bit table。数値は捏造しない |

## 2. Chip の API・制約・行数（実装の要約）

`rustcrypto-ffi/src/halo2_range_lookup.rs` の実装を読んだ要約。詳細な契約は同モジュールの
doc comment を正とする。

### 2.1 構成

| 要素 | 内容 |
|---|---|
| `RangeLookupConfig<W>` | private field のみ。`digit`(Advice)、`acc`(Advice, equality)、`coeff`(Fixed)、`constants`(Fixed, constant-enabled)、`table`(TableColumn)、`q_range`(complex Selector)、`s_acc`(Selector) |
| `RangeLookupChip<W>` | `configure(meta)` → `new(config)`。`load_table(layouter)`、`rows_u64()`、`rows_u128()`、`range_check_u64/u128(region, base, input)` |
| 承認幅 | `W = 4`（table `0..=15`）と `W = 8`（table `0..=255`）のみ。それ以外は `configure` で panic |
| `GadgetValue` | `Cell` + `Value<Fr>`。入力 Cell は equality-enabled な advice 列にあることが必須 |

### 2.2 制約式

`B = 2^W`、`m = bits / W`（`bits ∈ {64, 128}`）、LE digit `d_i`、running accumulator
`a_i` とする。行 `base ..= base + m` を使う。

```text
a_0     = 0                                  (assign_advice_from_constant)
a_{i+1} = a_i + d_i * B^i                    (custom gate s_acc*(acc_next-acc_cur-digit*coeff))
a_m     = input                              (region.constrain_equal で入力 Cell へ copy)
d_i     ∈ {0, ..., B-1}                      (lookup: q_range * d_i ∈ table)
```

- `B^i` は **fixed column** の係数で、witness ではない。
- `q_range` は digit 行だけで有効な complex selector。それ以外の行は lookup 入力が
  0 になり、table row 0 の 0 が受理する。
- custom gate の degree は 3。ConstraintSystem 全体の degree は 5
  （vendored lookup argument の `2 + input_degree(2) + table_degree(1)`）。
- `2^128 < p` なので、全 digit の range と再構成が成立すれば、それは整数範囲の証明になる。

### 2.3 行数と table

| 方式 | table 行 | u64 行 (`64/W+1`) | u128 行 (`128/W+1`) |
|---|---:|---:|---:|
| bit（既存 `GadgetConfig`） | 0 | 65 | 129 |
| lookup4 | 16 | 17 | 33 |
| lookup8 | 256 | 9 | 17 |

table は `Layouter::assign_table` で **回路ごとに一度だけ** ロードする。row 0 は 0、
table 長を超える行は layouter が row 0 の値（0）で埋める。`load_table` を 2 回呼ぶと
vendored table layouter が拒否する。

### 2.4 レイアウト契約（重要）

- 同じ chip の複数呼出しは `digit`/`acc` 列の行区間を重ねてはならない。次の呼出しは
  `base + rows_u64()` / `base + rows_u128()` から始める。終端 accumulator 行を含む。
- 別の列群（Poseidon2、GadgetConfig の add/select など）とは同じ行を使ってよい。
- bit 方式は `GadgetConfig` の `bit` 列を decomposition と boolean gadget で共有する。
  本ベンチマークの 2-path 回路では、direction bit と range bit が同じ行に重なると
  witness を上書きして honest proof が壊れた（開発中に実際に発生）。そのため
  range 呼出しを hash span の後ろ（行 2,432 以降）に置いている。§6.2 を参照。

## 3. ベンチマーク設計

### 3.1 比較する 5 回路

| # | case 名 | 内容 | 公開 instance |
|---|---|---|---|
| 1 | `u64_range` | 秘密 `u64` の range check と公開 copy | `[x]` |
| 2 | `u128_range` | 秘密 `u128` の range check と公開 copy | `[x]` |
| 3 | `u128_add_select` | `Poseidon2U128ExampleCircuit` と同形: `a`,`b` を u128 range、`sum=a+b` を u128 range（overflow 拒否）、boolean `cond`、`cond ? a : b`、equality | `[a+b, cond?a:b]` |
| 4 | `secret_preimage_echo` | 秘密 preimage（2 lane）を packed Poseidon2 sponge で hash、`preimage[0]` を u128 range、digest と limb を公開 | `[digest, preimage[0]]` |
| 5 | `two_path_packed_merkle` | depth-32 packed Merkle path ×2。各 path の leaf を u128 range、level-0 sibling を u64 range、各 level で boolean direction と 2 個の select、root を公開 | `[root_a, root_b]` |

- すべて `halo2_axiom` の `SimpleFloorPlanner`。`RangeLookupChip` は回路ごとに
  `load_table` を 1 回だけ呼ぶ。
- 入力は固定値。prove の RNG は fixture 専用の固定 seed `StdRng`。本番 C ABI の
  `OsRng` は変更していない。
- range check は公開値への binding に実際に関与する。たとえば #1 は range chip の
  終端 accumulator を入力 Cell に copy し、その Cell を instance に copy する。
  #5 は range 済み leaf を Merkle hash に吸収し、root を instance に出す。
- bit baseline は `GadgetConfig::range_check_u64/u128`。host 側の事前検査で代用しない。
- #3 は library の 418 行 fixture と同じ statement だが、gap を詰めた compact layout を
  使う（bit 393 行）。overflow 意味論は同じ。

### 3.2 指標

各 (case, variant, k) について JSON に以下を記録する。

- `rows`、`table_rows`、`n`、`usable_rows`、`rows_used_fraction`
- `minimum_k_derived`、`n_at_min_k`、`usable_rows_at_min_k`
- `blinding_factors`、`minimum_rows`
- `advice_columns`、`fixed_columns`、`equality_columns`（permutation 列。constant fixed 列と
  instance 列を含む）、`instance_columns`、`selectors`、`lookup_arguments`、`gate_degree`
- `vk_bytes` / `vk_envelope_bytes`、`pk_bytes` / `pk_envelope_bytes`、
  `proof_bytes` / `proof_envelope_bytes`
- `params_ms`（`ParamsIPA::new(k)` の初回生成。cache hit は同じ値）、
  `keygen_ms`（VK+PK）、`prove_ms`、`verify_ms`
- `verified`、`wrong_instance_rejected`、`tampered_proof_rejected`、
  `out_of_range`（同一 shape の範囲外 witness を同じ PK で prove し、その witness 自身の
  instance に対して verify が拒否するか）
- `mock_prover_checked` / `mock_prover_verified`（native の最小 k のみ）
- `peak_rss_kib`（native は `/proc/self/status` の `VmHWM`。プロセス全体の high-water
  mark であり回路単体の値ではない。wasm は `null`）

envelope は key（`RCH2IPV2`/`RCH2IPP2`）が raw + 20 B、proof（`RCH2IPF1`）が raw + 12 B。
これらの example 回路は circuit id 登録・VK pin の対象ではない。

### 3.3 最小 k の決め方

`ConstraintSystem::minimum_rows()`、`blinding_factors()` と実際の割当行数から、

```text
最小 k = min { k | 2^k >= minimum_rows
                 && rows          <= 2^k - (blinding_factors + 1)
                 && table_rows    <= 2^k - (blinding_factors + 1) }
```

を満たす最小の k（k<=15）とした。table 行も usable rows に収まることを要求するため、
256 行の 8-bit table は k>=9 を強制する。導出した k で native は `MockProver` を通し、
`mock_prover_verified=true` を確認している。

### 3.4 同一 k と最小 k

- **最小 k 比較**: 各 variant の導出最小 k で keygen/prove/verify。
- **同一 k 比較**: 同じ case の 3 variant の最小 k の最大値を共通 k とし、そこで再測定。
  最小 k が共通 k と一致する variant は 1 回だけ実行し `comparison="min_k=same_k"` とする。

## 4. 実測（native release）

環境: Linux x86_64、`rustc 1.99.1` / `cargo 1.99.1`、8 vCPU、`halo2-axiom 0.5.3`
（vendored）、BN254 `Fr`/`G1Affine`、IPA(BGH19)、Blake2b、`SingleStrategy`。
native 実行は wall 43.355 s、peak RSS 84,072 KiB（プロセス全体）。
数値は **1 run** であり median/p95 ではない。prove 時間は単発ノイズが大きいため、
variant の優劣を時間だけで判断しない。

### 4.1 形状と最小 k

| case | variant | rows | table | min k | advice | fixed | equality | instance | selectors | lookups | degree |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| u64_range | bit | 65 | 0 | 7 | 17 | 2 | 19 | 1 | 5 | 0 | 3 |
| u64_range | lookup4 | 17 | 16 | 5 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u64_range | lookup8 | 9 | 256 | 9 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u128_range | bit | 129 | 0 | 8 | 17 | 2 | 19 | 1 | 5 | 0 | 3 |
| u128_range | lookup4 | 33 | 16 | 6 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u128_range | lookup8 | 17 | 256 | 9 | 3 | 3 | 4 | 1 | 2 | 1 | 5 |
| u128_add_select | bit | 393 | 0 | 9 | 16 | 2 | 18 | 1 | 5 | 0 | 3 |
| u128_add_select | lookup4 | 105 | 16 | 7 | 18 | 5 | 20 | 1 | 7 | 1 | 5 |
| u128_add_select | lookup8 | 57 | 256 | 9 | 18 | 5 | 20 | 1 | 7 | 1 | 5 |
| secret_preimage_echo | bit | 167 | 0 | 8 | 38 | 7 | 29 | 1 | 10 | 0 | 4 |
| secret_preimage_echo | lookup4 | 71 | 16 | 7 | 40 | 10 | 31 | 1 | 12 | 1 | 5 |
| secret_preimage_echo | lookup8 | 55 | 256 | 9 | 40 | 10 | 31 | 1 | 12 | 1 | 5 |
| two_path_packed_merkle | bit | 2,820 | 0 | 12 | 37 | 7 | 28 | 1 | 10 | 0 | 4 |
| two_path_packed_merkle | lookup4 | 2,532 | 16 | 12 | 39 | 10 | 30 | 1 | 12 | 1 | 5 |
| two_path_packed_merkle | lookup8 | 2,484 | 256 | 12 | 39 | 10 | 30 | 1 | 12 | 1 | 5 |

補足:

- range 単独回路の lookup variant は `GadgetConfig` を configure しない（lookup は
  arithmetic gadget を必要としない）。これが bit baseline との列数差の実体。
- 複合回路は add/select/hash のために `GadgetConfig` を両 variant で configure するため、
  lookup 由来の列・selector・lookup argument が加算される。
- `equality` は `ConstraintSystem::permutation()` の列数で、constant-enabled fixed 列と
  instance 列を含む。
- 2-path は hash が `2 × 32 × 38 = 2,432` 行。range 行を hash の後に置くため合計は
  2,820 / 2,532 / 2,484 行。いずれも k=12 の usable 4,090 行に収まる（k=11 は 2,048 行で
  hash だけで超過）。

### 4.2 最小 k での実測

`VK/PK/proof` は envelope bytes。raw はそれぞれ −20 / −20 / −12 B。

| case | variant | k | rows | VK B | PK B | proof B | params ms | keygen ms | prove ms | verify ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| u64_range | bit | 7 | 65 | 862 | 226,378 | 5,196 | 54.1 | 84.9 | 237.7 | 7.9 |
| u64_range | lookup4 | 5 | 17 | 318 | 21,922 | 1,804 | 37.6 | 15.2 | 98.2 | 5.2 |
| u64_range | lookup8 | 9 | 9 | 318 | 344,482 | 2,060 | 281.5 | 52.6 | 367.3 | 10.5 |
| u128_range | bit | 8 | 129 | 862 | 451,658 | 5,260 | 210.8 | 154.1 | 516.5 | 13.1 |
| u128_range | lookup4 | 6 | 33 | 318 | 43,426 | 1,868 | 36.3 | 17.4 | 274.0 | 9.6 |
| u128_range | lookup8 | 9 | 17 | 318 | 344,482 | 2,060 | 281.5 | 76.7 | 465.6 | 18.5 |
| u128_add_select | bit | 9 | 393 | 830 | 869,410 | 5,100 | 281.5 | 191.6 | 535.0 | 16.6 |
| u128_add_select | lookup4 | 7 | 105 | 1,054 | 275,770 | 4,300 | 54.1 | 91.1 | 425.0 | 9.5 |
| u128_add_select | lookup8 | 9 | 57 | 1,054 | 1,099,066 | 4,428 | 281.5 | 237.5 | 624.8 | 16.8 |
| secret_preimage_echo | bit | 8 | 167 | 1,502 | 780,138 | 7,052 | 210.8 | 162.0 | 660.5 | 10.0 |
| secret_preimage_echo | lookup4 | 7 | 71 | 1,726 | 448,642 | 7,180 | 54.1 | 222.2 | 740.1 | 14.8 |
| secret_preimage_echo | lookup8 | 9 | 55 | 1,726 | 1,788,034 | 7,308 | 281.5 | 335.4 | 1,022.2 | 20.5 |
| two_path_packed_merkle | bit | 12 | 2,820 | 1,470 | 12,191,554 | 7,084 | 2,276.5 | 1,411.4 | 3,231.2 | 35.5 |
| two_path_packed_merkle | lookup4 | 12 | 2,532 | 1,694 | 14,026,842 | 7,276 | 2,276.5 | 1,333.1 | 3,389.4 | 31.0 |
| two_path_packed_merkle | lookup8 | 12 | 2,484 | 1,694 | 14,026,842 | 7,276 | 2,276.5 | 1,364.9 | 3,115.9 | 42.4 |

bit の `u128_add_select` は raw proof 5,088 B / PK 869,390 B で、既存 branch 88 の
418 行 fixture（raw proof 5,088 B / PK 869,390 B）と一致した。2-path bit も raw proof
7,072 B / PK 12,191,534 B で、既存 packed 2-path の記録値と一致した。これは本
ベンチマークの計測経路が既存値と整合していることの確認であり、lookup の効果を既存値との
差分だけで主張するものではない。

### 4.3 同一 k での実測

共通 k は各 case の variant 最小 k の最大値。`two_path` は全 variant が k=12。

| case | k | variant | rows | VK B | PK B | proof B | keygen ms | prove ms | verify ms |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| u64_range | 9 | bit | 65 | 862 | 902,218 | 5,324 | 247.7 | 863.9 | 15.2 |
| u64_range | 9 | lookup4 | 17 | 318 | 344,482 | 2,060 | 64.1 | 474.6 | 25.1 |
| u64_range | 9 | lookup8 | 9 | 318 | 344,482 | 2,060 | 52.6 | 367.3 | 10.5 |
| u128_range | 9 | bit | 129 | 862 | 902,218 | 5,324 | 313.5 | 580.1 | 18.8 |
| u128_range | 9 | lookup4 | 33 | 318 | 344,482 | 2,060 | 51.6 | 452.3 | 13.6 |
| u128_range | 9 | lookup8 | 17 | 318 | 344,482 | 2,060 | 76.7 | 465.6 | 18.5 |
| u128_add_select | 9 | bit | 393 | 830 | 869,410 | 5,100 | 191.6 | 535.0 | 16.6 |
| u128_add_select | 9 | lookup4 | 105 | 1,054 | 1,099,066 | 4,428 | 245.3 | 788.3 | 11.2 |
| u128_add_select | 9 | lookup8 | 57 | 1,054 | 1,099,066 | 4,428 | 237.5 | 624.8 | 16.8 |
| secret_preimage_echo | 9 | bit | 167 | 1,502 | 1,558,378 | 7,116 | 661.8 | 1,411.5 | 17.4 |
| secret_preimage_echo | 9 | lookup4 | 71 | 1,726 | 1,788,034 | 7,308 | 352.4 | 854.2 | 14.7 |
| secret_preimage_echo | 9 | lookup8 | 55 | 1,726 | 1,788,034 | 7,308 | 335.4 | 1,022.2 | 20.5 |
| two_path_packed_merkle | 12 | bit | 2,820 | 1,470 | 12,191,554 | 7,084 | 1,411.4 | 3,231.2 | 35.5 |
| two_path_packed_merkle | 12 | lookup4 | 2,532 | 1,694 | 14,026,842 | 7,276 | 1,333.1 | 3,389.4 | 31.0 |
| two_path_packed_merkle | 12 | lookup8 | 2,484 | 1,694 | 14,026,842 | 7,276 | 1,364.9 | 3,115.9 | 42.4 |

### 4.4 正負チェック

22 結果行のすべてで `verified=true`、`wrong_instance_rejected=true`、
`tampered_proof_rejected=true`。さらに最小 k の各 variant で、同じ PK を使って
範囲外 witness の proof を生成し、その witness 自身の instance に対して verify が
拒否されることを確認した。

| case | 範囲外 witness | 結果 |
|---|---|---|
| u64_range | `x = 2^64` | bit / lookup4 / lookup8 すべて `proof_generated=true`, `rejected=true` |
| u128_range | `x = 2^128` | 3 variant すべて rejected |
| u128_add_select | `a = b = 2^127`, `sum = 2^128` | 3 variant すべて rejected |
| secret_preimage_echo | `limb = 2^128` | 3 variant すべて rejected |
| two_path_packed_merkle | `leaf = 2^128` | lookup8 で rejected（1 variant の代表例） |

範囲外 proof を「instance だけ差し替えて拒否」したのではなく、witness と instance を
一致させたまま verify が失敗することを確認している。したがって range 制約が proof の
受理条件に入っている。

## 5. 同一 k と最小 k の trade-off

### 5.1 最小 k の差

| case | bit | lookup4 | lookup8 | 所見 |
|---|---:|---:|---:|---|
| u64_range | 7 | 5 (−2) | 9 (+2) | 4-bit は table 16 行で k を下げられる。8-bit は 256 行 table で k=9 に上がる |
| u128_range | 8 | 6 (−2) | 9 (+1) | 同上 |
| u128_add_select | 9 | 7 (−2) | 9 (±0) | 8-bit は bit と同じ k。4-bit は 2 段下がる |
| secret_preimage_echo | 8 | 7 (−1) | 9 (+1) | packed hash 38 行 + range 行。8-bit は table で k=9 |
| two_path_packed_merkle | 12 | 12 | 12 | hash 2,432 行が支配。range 行の差は k に影響しない |

### 5.2 table overhead

- lookup4 の固定 table は 16 行。k=5 の 32 行 domain でも blinding/予約行を除いた
  usable 26 行に収まる。
- lookup8 の固定 table は 256 行。k=8 の usable 行は `256 - (blinding+1)` で 256 未満に
  なるため、**必ず k>=9** になる。行数だけを見ると lookup8 が最小（u64 9 行、
  u128 17 行）だが、table が k を押し上げる。
- このため「range 専用行数が最小」であることは、回路全体の最小 k が最小であることを
  意味しない。§9.2 の設計上の注意が実測でも確認された。

### 5.3 同一 k での純粋な lookup 費用

- **range 単独回路（u64/u128）**: 同一 k=9 で lookup4/8 は bit より VK −544 B、
  PK −61.8%、proof −61.3%。bit baseline が 16 advice の `GadgetConfig` を必要とする
  のに対し、lookup variant は 2 advice + table で済むため。lookup argument 自体の
  追加費用より、不要な gadget 列を構成しない効果が大きい。
- **複合回路（add/select/hash を含む）**: 両 variant が `GadgetConfig` を構成するため、
  lookup の追加列・selector・lookup argument が純増する。同一 k で
  `u128_add_select` は PK +26.4%、proof −13.2%、`secret_preimage_echo` は PK +14.8%、
  proof +2.7%、2-path は PK +15.1%、proof +2.7%。verify 時間は single run の範囲で
  明確な差がない。
- prove 時間は variant 間で ±20〜40% 程度ばらつく（単発 run）。lookup が常に遅い/
  速いとは判断しない。

### 5.4 最小 k での PK/proof 削減（lookup4 vs bit）

| case | PK 削減 | proof 削減 |
|---|---:|---:|
| u64_range | 226,378 → 21,922 B（−90.3%） | 5,196 → 1,804 B（−65.3%） |
| u128_range | 451,658 → 43,426 B（−90.4%） | 5,260 → 1,868 B（−64.5%） |
| u128_add_select | 869,410 → 275,770 B（−68.3%） | 5,100 → 4,300 B（−15.7%） |
| secret_preimage_echo | 780,138 → 448,642 B（−42.5%） | 7,052 → 7,180 B（+1.8%） |
| two_path_packed_merkle | 12,191,554 → 14,026,842 B（+15.1%） | 7,084 → 7,276 B（+2.7%） |

8-bit の最小 k は 9 で、そのときの PK/proof は lookup4 の k=9 と同一になる。
u64/u128 では 344,482 B / 2,060 B、複合では 1,099,066 B / 4,428 B、preimage では
1,788,034 B / 7,308 B、2-path では 14,026,842 B / 7,276 B。

## 6. 採用推奨

### 6.1 variant 別

| variant | 推奨 | 理由・条件 |
|---|---|---|
| **4-bit lookup** | **opt-in の第一候補** | range が主要な小規模回路で最小 k を 1〜2 下げ、PK を 42〜90% 削減。u64/u128 単独、u128 add/select、preimage で有効。k=5〜7 を使う場合は strict Params artifact（k=8..15）に未収録である点を運用側で解消する必要がある |
| **8-bit lookup** | 条件付き | 256 行 table のため、どの測定回路でも bit より k を下げられない。既に k>=9 が確定している回路で、range 行を減らして他の制約（select/hash）の余裕を作る用途に限定。同一 k の複合回路では PK が +15〜26% になる |
| **bit（既存）** | hash 支配回路の既定 | 2-path packed Merkle は hash 2,432 行で k=12。lookup で k は下がらず PK が +15%。range 行の余裕が不要なら現行 bit を維持 |

§9.1 は「8-bit を第一候補」としているが、本測定の範囲では **最小 k の観点で 8-bit が
4-bit に勝つ回路は無かった**。8-bit の採用判断は、ICP warm verify の実測（別エージェント）
と、k>=9 が確定した実回路での行余裕の価値を含めて行うべきである。本タスクの結果だけを
もって 8-bit を既定にしない。

### 6.2 レイアウト上の注意（実装で踏んだ問題）

- bit range と `GadgetConfig` の boolean/select は同じ `bit` advice 列を使う。2-path の
  ように direction bit と range bit が同じ行に来る配置では、後から書いた witness が
  先の decomposition bit を上書きし、honest proof が verify に失敗する。対策として
  range 呼出しを hash span の後ろに置き、列グループごとの行区間を分離した。
- lookup chip は列グループが独立しているため、同じ行を hash/gadget と共有しても
  問題ない。ただし同一 chip の呼出し同士は重ねない。
- `load_table` は回路ごとに 1 回だけ。2 回呼ぶと table layouter が拒否する。

## 7. セキュリティ上の注意

- **固定 table**: table は `assign_table` で定数から一度だけロードする。witness や
  caller から table 内容を受け取る API は無い。row 0 は 0 で、table 長を超える行は
  layouter が 0 で埋める。したがって inactive lookup 行の入力 0 は必ず table 内にある。
- **0 を table に含む**: この性質が無いと selector 無効行の lookup が失敗する。
  `bad_table`（0 を含まない table）はテストで拒否される。
- **selector は witness で制御できない**: `q_range` は complex selector で、chip が
  digit 行だけを enable する。witness が selector を有効/無効にすることはできない。
  lookup selector を無効化したテスト専用回路では範囲外値が受理されることも確認済み
  （production API には存在しない）。
- **入力 Cell binding**: 終端 accumulator は入力 Cell に `constrain_equal` され、
  入力 Cell は公開 instance へ copy される。range 後の値の差し替えは permutation
  argument が拒否する。入力 Cell は equality-enabled な advice 列にあること。
- **digit の再構成**: digit は lookup で `{0..B-1}` に拘束され、`B^i` は fixed column、
  `a_0=0` は constant、`a_m=input` は copy。途中 accumulator・係数・digit 順序の
  改変は gate または copy が拒否する（R2 のテストで確認済み）。
- **Trusted Setup 不要**: BN254 Fr / IPA(BGH19) / Blake2b の既存 profile のままで、
  KZG や新しい trusted setup を導入しない。lookup argument は vendored
  `halo2-axiom 0.5.3` の既存実装を使う。
- **未監査**: 本 chip および本ベンチマークは独立監査を受けていない。上流 lookup
  argument の安全性を弱めない範囲で利用するが、資産用途の安全性保証ではない。
- **本番 RNG**: ベンチマークは固定 seed の `StdRng`。本番 C ABI の `OsRng` は不変。
- **行重複の検出なし**: chip は同一列の呼出し重複を検出しない。呼出し側が
  `rows_u64/u128` で非重複区間を管理する契約である。

## 8. 未計測・制約

- **ICP instructions/cycles は未計測**。PocketIC、cold/warm、upgrade 後、cache miss、
  異なる k/VK の交互操作、失敗 proof の instructions は本タスクの範囲外（別エージェント）。
  本 doc に ICP 数値は載せない。native ms から ICP を換算しない。
- **Browser Worker（wasm32-unknown-unknown）は未計測**。wasm32-wasip1 の u64 smoke のみ。
- **Nim staticlink ICP は未計測**。
- **strict Params artifact**: ICP の strict mode は k=8..15 を前提とする。本ベンチマークの
  k=5/6/7 は `ParamsIPA::new(k)` の runtime 生成であり、そのまま strict 配布には使えない。
  k=9/12 も本 example は runtime 生成で、artifact load は使っていない。
- 12/16-bit table、range 個数 8/16 の sweep、u80 などの任意幅は未計測。
- 時間は 1 run。warmup 2 回以上・10 回以上の median/p95 は未実施。
- peak RSS はプロセス全体の `VmHWM` で、回路単体の peak ではない。
- timeout / OOM は発生していない。k<=15 に制限している。k>15、2-path の k=13 以上、
  cap を外した大規模 sweep は実行していない。
- 外部監査は未実施。
- 本 example の回路は circuit id 登録・VK pin・承認済み artifact の対象ではない。
  既存の s-token / Groth16 / KZG / Poseidon1 / 17 列版 / Packed 版の非回帰は
  本タスクでは変更していない（既存テストは別途実行）。

## 9. wasm32-wasip1 smoke

native の全 5 回路に対し、wasm32-wasip1 は u64 の 3 variant のみを実行する縮小版。
Node 24 の `node:wasi`（preview1）で実行し、import と shared memory を検査する。

| variant | k | rows | table | VK B | PK B | proof B | keygen ms | prove ms | verify ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| bit | 7 | 65 | 0 | 862 | 226,378 | 5,196 | 554.1 | 1,108.5 | 76.3 |
| lookup4 | 5 | 17 | 16 | 318 | 21,922 | 1,804 | 53.4 | 216.9 | 19.9 |
| lookup8 | 9 | 9 | 256 | 318 | 344,482 | 2,060 | 358.8 | 1,789.5 | 74.1 |

- shape（k/rows/columns）と proof/PK/envelope は native と一致した。
- 3 variant すべて `verified=true`、wrong instance / tampered proof / 範囲外 witness を拒否。
- wasm bytes 10,101,527、SHA-256
  `ca44e96d207d25ad1ad989c72dcff5c706d015eb0dba3972b977a2c7a52e9d2b`。
- import 10 個はすべて `wasi_snapshot_preview1`。`env`/`js` import なし、
  shared memory なし。`random_get` の呼出しは 3 回（std runtime 由来。prove の RNG は
  固定 seed `StdRng`）。Node `v24.22.1`、wasm 実行 wall 12,577 ms。
- これは Browser / ICP の測定ではない。

## 10. 再現手順と artifact

```bash
cd /application/rustcrypto-ffi
cargo check --locked --example halo2_range_lookup_bench
cargo run --locked --release --example halo2_range_lookup_bench
cargo build --locked --release --example halo2_range_lookup_bench --target wasm32-wasip1
rustfmt --edition 2024 --check examples/halo2_range_lookup_bench.rs
cargo test --locked --lib halo2_range_lookup

cd /application
bash -n ci/benchmarks_halo2_range_lookup.sh
bash ci/benchmarks_halo2_range_lookup.sh /tmp/opencode/bench-range-lookup
```

`ci/benchmarks_halo2_range_lookup.sh` は native を build/run し、`/usr/bin/time -v`
（無ければ `/proc/<pid>/status` の `VmHWM` サンプリング）で wall/peak RSS を記録する。
JSON は python3 で検証する。Node と `wasm32-wasip1` が利用可能なら wasm smoke も
build/run し、import/shared memory を検査する。ICP の数値は生成しない。

artifact（本 doc の数値の取得元）: `/tmp/opencode/bench-range-lookup/`

- `environment.txt`: date / rustc / cargo / uname / nproc / target dir
- `range-lookup-bench.json`: native の全 22 結果行（schema
  `branch88/halo2-range-lookup-bench-v1`）
- `range-lookup-bench.stderr.txt`: 人間向け table と進捗
- `range-lookup-bench.time.txt`, `rss.txt`: wall time / peak RSS
- `range-lookup-bench-wasm.json`, `range-lookup-bench-wasm.stderr.txt`:
  wasm32-wasip1 の 3 結果行
- `wasm-imports.json`, `wasm-environment.txt`: wasm import audit / size / SHA-256
- `run-wasi.mjs`: Node WASI wrapper

native 実行: wall 43.355 s、peak RSS 84,072 KiB（プロセス全体）。wasm 実行: wall
12,577 ms。環境は `rustc 1.99.1` / `cargo 1.99.1`、Linux x86_64、8 vCPU、Node
`v24.22.1`。単一 run のため、時間の再現性は保証しない。

## 11. R3 の完了状況

- [x] 同一 statement の bit / lookup4 / lookup8 回路を 5 種類用意
- [x] 最小 k と同一 k の両方で rows / table / 列 / selector / lookup / degree /
  VK / PK / proof / keygen / prove / verify を測定
- [x] 正例、wrong instance、tampered proof、範囲外 witness の負例
- [x] native release と wasm32-wasip1 smoke の CI script、JSON 検証、artifact 保存
- [ ] Browser Worker / wasm32-unknown-unknown
- [ ] ICP（verify-only Rust canister / Nim staticlink）の instructions・cycles・
  cold/warm/upgrade/交互操作
- [ ] 12/16-bit table、range 個数 sweep、任意 bit 幅
- [ ] 反復測定の median/p95、回路単体 peak memory
- [ ] 外部監査

Browser / ICP / Nim は本タスクの ownership 外であり、未計測を未計測として残す。
