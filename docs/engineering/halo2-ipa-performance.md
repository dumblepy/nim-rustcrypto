# Halo2 IPA / Poseidon2 最終性能結果

branch 88 の最適化後における Halo2 IPA/BN254 の最終計測と考察。
対象 profile は `halo2-axiom 0.5.3 (vendored) / BN254 G1 / Fr /
IPA(BGH19) / Blake2b`。Trusted Setup は不要で、SRS ceremony・秘密 trapdoor は
導入していない。

数値は同一ホスト上の release 計測（主に単発）である。native 時間、Browser 時間、
WASM 時間、ICP instructions は相互換算できない。ICP の詳細は
[`ic-performance.md`](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/ic-performance.md) を参照。

## 1. 採用済みの最適化

- Poseidon2 Halo2 Chip を **25 → 17 advice 列**へ削減
  - `input` / `prev` 列を廃止
  - 前 block の state を `Rotation::prev()` で直接参照
  - `pow2` / `pow5` の不要な equality を削除（permutation 列 26 → 10）
  - hash は sponge の長さ IV 行を追加し 65 → 66 rows
- 公開 `ParamsIPA` artifact（k=8..15、`g_lagrange` 保持）と
  複数 k `Rc` キャッシュ（4 entries / 64 MiB、LRU）
- 検証成功後だけ挿入する prepared-VK キャッシュ
  （4 entries / 8 MiB、complete VK SHA-256 + TypeId + circuit_id + k）
- `halo2-ipa-params-artifact-required` による fail-closed params
- verify-only 専用 artifact 埋込で wasm を削減
- opt-in の Poseidon2 packed variant / RangeLookupChip

## 2. Poseidon2 17 列化（k=10、3 入力）

| 項目 | 旧 25 列 | 17 列 |
|---|---:|---:|
| advice columns | 25 | **17** |
| equality / permutation columns | 26 | **10** |
| arity 3 rows | 65 | 66 |
| VK | 1,194 B | **682 B** |
| PK | 2,524,654 B | **1,475,438 B** |
| proof | 5,728 B | **3,840 B** |

行数は +1 だが、列・permutation argument・PK/proof の削減効果が上回る。
Poseidon1 比較（同一 k=10）では VK 682 B、PK 1,475,438 B、proof 3,488 B で、
Poseidon2 は proof のみ +352 B。

## 3. Poseidon2 packed variant（opt-in）

partial round を 2個/row に配置。既存 17 列版は default のまま。

| case | rows | min k | PK | proof |
|---|---:|---:|---:|---:|
| arity 3 default | 66 | 7 | 185,198 | 3,648 |
| arity 3 packed | **38** | **6** | **93,038** | 3,840 |
| hash12 default | 261 | 9 | 738,158 | 3,776 |
| hash12 packed | **149** | **8** | **369,518** | 3,968 |
| 2×depth-32 default | 4,224 | 13 | 24,381,230 | 6,880 |
| 2×depth-32 packed | **2,432** | **12** | **12,191,534** | 7,072 |

- 2-path Merkle で k=13 → 12、PK 約半減。
- proof は約 +3〜5%。
- default 採用には VK/PK/fixture/artifact の全面更新が必要なため、
  現状は opt-in。

## 4. 公開 Params artifact（native、k=8..15）

| k | `ParamsIPA::new(k)` | artifact load | artifact B |
|---:|---:|---:|---:|
| 8 | 269.3 ms | 15.7 ms | 16,516 |
| 12 | 2,689.2 ms | 255.5 ms | 262,276 |
| 13 | 5,550.5 ms | 320.1 ms | 524,420 |
| 14 | 9,691.9 ms | 674.7 ms | 1,048,708 |
| 15 | 23,998.3 ms | 1,636.5 ms | 2,097,284 |

- artifact は **git 管理外の生成物**。承認済み payload SHA-256 は Rust 定数に固定し、
  生成時に照合する。
- k が大きいほど runtime 生成の削減効果が大きい。
- artifact は cold を下げるが、warm の MSM/transcript は下げない。

## 5. Range Lookup Chip（opt-in）

`RangeLookupChip<4/8>`。固定 table、`q_range * digit ∈ T_W`、
`acc_{i+1}=acc_i+digit_i*B^i`、最終 acc を入力 Cell に copy。
W=4: table 16、u64 17 rows / u128 33 rows。W=8: table 256、u64 9 / u128 17 rows。

### 5.1 最小 k 比較

| case | bit k / PK / proof | lookup4 | lookup8 |
|---|---|---|---|
| u64_range | 7 / 226,378 / 5,196 | **5 / 21,922 / 1,804** | 9 / 344,482 / 2,060 |
| u128_range | 8 / 451,658 / 5,260 | **6 / 43,426 / 1,868** | 9 / 344,482 / 2,060 |
| u128_add_select | 9 / 869,410 / 5,100 | **7 / 275,770 / 4,300** | 9 / 1,099,066 / 4,428 |
| secret_preimage_echo | 8 / 780,138 / 7,052 | **7 / 448,642 / 7,180** | 9 / 1,788,034 / 7,308 |
| two_path_packed_merkle | 12 / 12,191,554 / 7,084 | 12 / 14,026,842 / 7,276 | 12 / 14,026,842 / 7,276 |

- 4-bit は k を 1〜2 下げ、最小 k 比較で PK 約 42〜90% 削減。
- 8-bit は 256 行 table のため k を下げられず、u64/u128 では不利。
- hash 支配の 2-path は全 variant k=12。lookup は PK +15% なので bit 維持。

### 5.2 range-count sweep（最小 k）

| width | variant | count1 | count3 | count8 | count16 |
|---|---|---:|---:|---:|---:|
| u64 | bit | 7 | 8 | 10 | 11 |
| u64 | lookup4 | 5 | 6 | 8 | 9 |
| u64 | lookup8 | 9 | 9 | 9 | 9 |
| u128 | bit | 8 | 9 | 11 | 12 |
| u128 | lookup4 | 6 | 7 | 9 | 10 |
| u128 | lookup8 | 9 | 9 | 9 | 9 |

- u128 count16 では 4-bit k=10 / 8-bit k=9 と table 下限が逆転。
- u128 count16 同一 k=12: bit PK 7,210,058 / proof 5,516、
  lookup PK 2,752,930 / proof 2,252（PK −61.8% / proof −59.2%）。

### 5.3 8-bit 大規模 composite

2×depth-32 packed Merkle + 7 ranges + add/select:

| variant | k | rows | PK | proof | prove | verify |
|---|---:|---:|---:|---:|---:|---:|
| bit | 12 | 3,082 | 12,191,554 | 7,084 | 4,961.7 ms | 121.6 ms |
| lookup4 | 12 | 2,602 | 14,026,842 | 7,276 | 5,054.7 ms | 102.2 ms |
| lookup8 | 12 | 2,522 | 14,026,842 | 7,276 | 4,700.6 ms | 87.0 ms |

hash 2,432 行が支配し全 variant k=12。lookup は PK +15.1% / proof +2.7%。

### 5.4 採否

- **4-bit Lookup を opt-in 第一候補**。
- 8-bit は「既に k>=9 の大規模回路で行余裕が必要な場合」に限定。
- hash 支配の 2-path は既存 bit を維持。

## 6. Browser / WASM

Poseidon2 arity 3 k=8 Browser Worker（VK 702 B / PK 369,538 B / proof
3,724 B。canonical fixture も同じ回路・k）:

| 項目 | 値 |
|---|---:|
| prepare | 810.0 ms |
| prove | 2,386.5 ms |
| verify | **109.8 ms** |
| VK | 702 B |
| PK | 369,538 B |
| proof | 3,724 B |
| wasm | 3,989,370 B |

verify-only canister/wasm サイズ:

| 用途 | wasm |
|---|---:|
| arity 3 params artifact | 2,845,275 B |
| composite 6 回路 | 7,056,640 B |
| Range Lookup 追加 composite | 7,101,867 B |
| Range sweep subset | 10,113,411 B |
| MSM profile | 9,340,086 B |

## 7. IPA 最終 MSM / 算術（full-width scalar）

| k | 点数 | native full | wasm full |
|---:|---:|---:|---:|
| 8 | 256 | 3.844 ms | 37.532 ms |
| 10 | 1,024 | 12.084 ms | 157.733 ms |
| 12 | 4,096 | 39.071 ms | 429.490 ms |
| 13 | 8,192 | 36.853 ms | 580.404 ms |
| 14 | 16,384 | 69.384 ms | 853.816 ms |

full verify k=8: native cold 148.885 / warm 6.331 ms、wasm cold 1,964.385 /
warm 94.976 ms。

- 旧「k=12 wasm MSM 95 ms」は small scalar の値。full-width では約 429 ms。
- 実 IPA の最終 MSM は full-width 分布で評価する必要がある。
- MSM 省略・未検証 accumulator 受理・独自 window 変更は採用していない。

## 8. 考察

- **cold の最大改善は params artifact**。arity 3 の ICP cold は 18.5B →
  1.5B instructions。一方 warm は 866M → 718M 程度で、MSM/transcript が残る。
- **17 列化は PK/proof に効く**。VK/PK/proof を大きく削減し、arity 3 の
  3-input でも Poseidon1 と同程度の PK まで下がった。
- **packed variant は k と PK に効く**が proof は微増。default 採用は
  artifact 更新コストとの trade-off。
- **Range Lookup は 4-bit が有効**。小〜中規模の range 集約では k を下げ、
  PK/proof も削減する。8-bit は table 256 行のため、k を下げる用途では不利。
- **hash 支配の 2-path Merkle は range 最適化では k が変わらない**。
  次の改善対象は hash の行数（packed）と最終 MSM。
- **PK 配布サイズが実用上の制約**。k=13 の 2-path PK は約 24.4 MB、
  k=15 級では 64 MiB 上限に近づく。
- **ICP 目標には未達**。詳細は [`ic-performance.md`](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/ic-performance.md)。

## 9. 未計測・制約

- Browser Worker の複合回路/Range Lookup は未計測。
- Nim staticlink ICP は未計測。
- k=14/15 の ICP、8-bit 大規模 composite の ICP は未計測。
- 12/16-bit Range Lookup table、u80 など任意幅は未実装。
- 時間は single run が多く、median/p95 は限定的。
- 外部監査は未実施。本記録を資産用途の安全性保証として扱わない。
