# Poseidon2 partial round packing（2 partial rounds / row）

branch 88 追加最適化フェーズ §6.5 / §8 A3 の実装・評価記録。対象は
Halo2 custom gate の**行レイアウトだけ**で、Poseidon2 の profile
（幅 4、rate 3、`R_F = 8`、`R_P = 56`、`x^5`、BN254 `Fr`、Noir/Barretenberg
sponge framing、既存 round 定数・内部行列）は変更していない。

## 1. 結論

- **安全な packed variant を追加した**。既存の 17 advice 列回路
  （`Poseidon2HashCircuit` / `Poseidon2Chip` / `Poseidon2Halo2Config`）は
  **一切変更していない**。fixture、VK、PK、artifact、protocol revision も
  変更していない。
- 1 permutation は **65 行 → 37 行**。sponge hash は
  `37 * permutations + 1` 行。
- 2 × depth-32 binary Merkle は **4,224 行 (k=13) → 2,432 行 (k=12)**。
  §6.5 の比較目標だった「k=12 以下」を満たした。
- 単体 hash でも hash3 は **k=7 → k=6**、hash12 は **k=9 → k=8**。
- PK は domain size にほぼ比例して **約 1/2**（2-path で 24.38 MB → 12.19 MB）。
- proof は advice 列が 17 → 21 に増えるため **約 5% 増**。
- prove/verify の wall time は単発測定ではばらつきが大きく、packed が常に
  速いとは主張しない。**構造的に確定する rows / min k / PK / proof bytes** を
  主な採用判断材料とする。
- 推奨: **既存 17 列版を default として維持し、行数・k が支配する複合回路
  （Merkle 等）向けの opt-in variant として packed 版を採用する**。default
  回路を置き換える場合は VK/PK/fixture/artifact/revision の全面更新が必要で、
  本タスクの範囲外。

## 2. 行レイアウト

packed permutation は 37 行。full round は 1 round / row、partial round は
2 rounds / row とする。

```text
row  0      : s_init / s_sponge_init + full round 0
row  1..3   : full rounds 1..3
row  4..31  : partial pairs。row 4 + j が rounds (4 + 2j, 5 + 2j) を処理
row 32..35  : full rounds 60..63
row 36      : 最終 state（row 35 の gate が拘束）
```

- `PACKED_PERMUTATION_ROWS = 8 (full) + 28 (partial pairs) + 1 (final) = 37`
- sponge は先頭に長さ IV 行を 1 行置くため
  `packed_hash_circuit_rows(n) = hash_permutation_count(n) * 37 + 1`
- hash3: 38 行（既存 66 行）
- hash12: 149 行（既存 261 行）
- 2 × depth-32 Merkle: `2 * 32 * 38 = 2,432` 行（既存 `2 * 32 * 66 = 4,224`）

行の割り当ては witness に依存しない固定 offset で、1 region 内で重複しない。
`SimpleFloorPlanner` の region 開始 row 固定という制約は既存回路と同じ扱い。

### 2.1 列

| 列 | 数 | 用途 |
|---|---:|---|
| `state[4]` | 4 | 各 packed row の開始 state。`Rotation::next()` で遷移先 |
| `absorb[4]` | 4 | permutation 入力 / sponge 吸収 lane |
| `pow2[4]` | 4 | full round は 4 lane。partial pair は lane 0 = 1 round 目、lane 1 = 2 round 目 |
| `pow5[4]` | 4 | 同上 |
| `temp[4]` | 4 | partial pair 1 round 目の内部行列出力 |
| `raw` | 1 | hash 回路の生入力 |
| 合計 advice | **21** | 既存 17 列 + `temp[4]` |

fixed は round 定数 4 列 + constant 用 1 列（既存と同じ 5 列）。selector は
`s_init` / `s_sponge_init` / `s_full_sbox` / `s_full` / `s_partial_pair` の 5 個。
equality は `state` / `absorb` / `raw` / `instance` のみに有効で、補助列は
copy constraint を持たない（既存方針と同じ）。

## 3. Gate と次数

partial pair row の拘束は次の 6 群。round 定数は fixed 列
（column 0 = round a、column 1 = round b）から読む。

1. `pow2[0] = (state[0] + RC_a)^2`
2. `pow5[0] = pow2[0]^2 * (state[0] + RC_a)`
3. `b = [pow5[0], state[1], state[2], state[3]]` として
   `temp[i] = diag_i * b[i] + Σb`（4 lane すべて明示）
4. `pow2[1] = (temp[0] + RC_b)^2`
5. `pow5[1] = pow2[1]^2 * (temp[0] + RC_b)`
6. `c = [pow5[1], temp[1], temp[2], temp[3]]` として
   `state_next[i] = diag_i * c[i] + Σc`（`Rotation::next()`、4 lane すべて明示）

S-box は `pow2` / `pow5` の補助列で分解するため、最大 custom-gate degree は
**4**（測定値。selector 乗算を含む。vendored の上限 5 以下）。2 round を
1 つの多項式に展開して degree を上げる設計は採らない。`temp` は 4 lane とも
拘束し、未拘束の補助セルは存在しない。

full round は既存と同じ `pow2`/`pow5` 4 lane 分解と external matrix。
partial pair の 2 round は full round の row を共有しない。

## 4. 健全性の維持

packed variant は次をすべて維持する。

- 全 64 round（8 full + 56 partial）を gate で拘束。round の omit なし。
- 長さ IV を state 列の定数に束縛（`assign_advice_from_constant`）。
- sponge の未使用 rate lane と capacity lane（index 3）の吸収 addend を
  ゼロに拘束。capacity **state** は拘束しない（既存と同じ意味）。
- 生入力 cell を absorb lane に copy constraint。
- digest を instance column に束縛。秘密入力を公開しない回路では digest のみ
  公開する。
- 既存の丸め・定数・行列・sponge framing・digest を変更しない。KAT は
  既存 `hash_output` / vendored `poseidon2_bn254_hash_impl` と一致。
- test-only の tamper/skip フラグは private で、production の
  `PackedOptions::strict()` では常に全 gate を有効化する。

## 5. KAT と負例

追加テスト（`poseidon2_halo2::packed_tests`）:

- `packed_hash_kat_matches_native_for_all_arities`: 全 arity 0..=12 で
  vendored 実装と一致し、MockProver が充足。
- `packed_permutation_matches_standalone`: permutation 入力 0 / 連番で一致。
- `packed_every_row_transition_is_constrained`: 各 row の開始 state を
  改変して下流を再計算した malicious witness を拒否。該当 boundary gate を
  無効化した場合だけ充足することを確認。
- `packed_every_partial_pair_auxiliary_is_constrained`: partial pair 全 28 行で
  `temp` / `pow2` / `pow5` の改変を拒否。
- `packed_full_round_sbox_is_constrained`: full round 全 8 行の `pow5` 改変を拒否。
- `packed_unused_absorb_lane_is_constrained_to_zero`: arity 0/1/3/4/6/9/12 の
  全 block・未使用 lane で非ゼロ吸収を拒否。ゼロ拘束を外すと充足することも確認。
- `packed_length_iv_cannot_be_altered`: IV 改変を拒否。IV binding を外すと充足。
- `packed_inter_block_state_cannot_be_altered`: 前 block 最終 state 改変を拒否。
  前 block の最終 full round gate を外すと充足。
- `packed_digest_and_secret_input_binding`: 誤 digest、秘密入力のみ変更して
  digest を据え置く witness を拒否。digest も変更した witness は充足。
- `packed_layout_report_and_minimum_k`: advice 21 / selector 5 / degree ≤ 5、
  rows と最小 k の非悪化、2-path が k=12 以下であることを確認。

KAT の対象は arity 0..=12 全体で、特に 0 / 3 / 6 / 9 / 12 の sponge 最終
block（rate 倍数と端数）を含む。

## 6. 実測

環境: `/application/rustcrypto-ffi`、native release、固定 seed
`StdRng::from_seed([42u8; 32])`（測定用。production は `OsRng`）。

```text
cargo run --locked --release --example poseidon2_packed_ipa
```

単発測定。wall time は並行作業や CPU 状態の影響を受けるため、下の
「構造値」（rows / k / bytes）を主指標とし、時間は参考値として扱う。

| case | rows | min k | advice | VK B | PK B | proof B | keygen ms | prove ms | verify ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| default hash3 | 66 | 7 | 17 | 682 | 185,198 | 3,648 | 214.5 | 490.2 | 14.3 |
| packed hash3 | 38 | **6** | 21 | 682 | **93,038** | 3,840 | 135.9 | 326.9 | 21.1 |
| default hash12 | 261 | 9 | 17 | 682 | 738,158 | 3,776 | 683.9 | 740.4 | 20.9 |
| packed hash12 | 149 | **8** | 21 | 682 | **369,518** | 3,968 | 359.8 | 527.3 | 11.4 |
| default 2×depth-32 Merkle | 4,224 | 13 | 33 | 1,450 | 24,381,230 | 6,880 | 6,925.7 | 4,831.0 | 70.6 |
| packed 2×depth-32 Merkle | 2,432 | **12** | 37 | 1,450 | **12,191,534** | 7,072 | 4,323.1 | 3,423.7 | 51.9 |

- VK bytes は hash で 682 B、Merkle で 1,450 B。fixed/selector 構成は
  default と同一で、VK 長は変わらない。
- 2-path の digest（root A 公開値）は default / packed で一致:
  `28f245a1146dac0ff194c915eff883370beb4a3d05259e24fcd024b55ff2c06e`。
- 負例は全ケースで `wrong_instance_rejected = true`、
  `tampered_proof_rejected = true`。

2 回の native release 実行では packed 2-path の prove が 3.42 s / 7.77 s、
default が 4.83 s / 6.51 s とばらついた。**prove 時間の優劣は主張しない**。
一方、rows・min k・PK bytes・proof bytes は再現する。

## 7. コスト比較と推奨

| 指標 | packed の変化 | コメント |
|---|---|---|
| rows / permutation | 65 → 37（-43%） | 固定 layout |
| hash3 / hash12 rows | 66→38 / 261→149 | 構造値 |
| min k | hash3 7→6、hash12 9→8、2-path 13→12 | 目標 k=12 を達成 |
| advice columns | 17 → 21 | `temp[4]` の追加 |
| gate degree | 4（default と同じ） | 上限 5 以下 |
| PK | k 低下に伴い約 1/2 | 2-path 24.38 MB → 12.19 MB |
| proof | +約 5% | 開点/列増加。2-path 6,880 → 7,072 B |
| VK | 変化なし（同長） | fixed/selector 構成が同じ |
| verify wall time | 実行ごとに上下 | 主指標は ICP 実測が必要 |
| prove wall time | 実行ごとに上下 | 優劣を主張しない |

**推奨（adopt as opt-in）**: packed variant を追加ライブラリ API として採用する。
行数・最小 k・PK が支配する複合回路（2-path Merkle 等）では k=13→12 と PK
半減の効果が大きく、proof +5% は許容範囲と判断できる。一方、単体 hash3 では
k=7→6 の効果はあるが proof が約 5% 増えるため、既存 artifact をそのまま使う
用途では default 17 列版を維持する。

**default は変更しない**。置き換えると VK/PK/fixture/artifact/protocol revision
の全面更新が必要で、既存 ICP/Browser の計測値・承認済み artifact と混在でき
ない。採用する場合は新 circuit revision と digest を発行し、ICP warm verify /
Browser prove / PK 配布を別途実測する必要がある。本ドキュメントの結果は
native のみで、ICP instructions や Browser 時間への換算は行わない。

## 8. 変更ファイル

- `rustcrypto-ffi/src/poseidon2_halo2.rs`
  - 追加: `Poseidon2PackedHalo2Config`、`Poseidon2PackedChip`、
    `Poseidon2PackedHashCircuit`、`Poseidon2PackedPermutationCircuit`、
    `packed_hash_circuit_rows`、`packed_permutation_circuit_rows`、
    packed trace/gate/assignment、`packed_tests`。
  - 既存の `Poseidon2Halo2Config` / `Poseidon2Chip` / `Poseidon2HashCircuit` は
    変更しない。
- 追加: `rustcrypto-ffi/examples/poseidon2_packed_ipa.rs`
- 追加: `docs/poseidon2-round-packing.md`（本ファイル）

実行したテスト:

```text
cargo test --locked --lib poseidon2_halo2
cargo test --locked --lib poseidon2_chip
cargo test --locked --lib halo2_ipa
cargo check --locked --example poseidon2_packed_ipa
cargo run --locked --release --example poseidon2_packed_ipa
rustfmt --check src/poseidon2_halo2.rs examples/poseidon2_packed_ipa.rs
```
