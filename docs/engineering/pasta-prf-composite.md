# Pasta/Zakura composite: Merkle32×2 + u128 + PRF×2（experimental）

状態: **experimental 実装・MockProver/実 proof 往復まで。** P2 の external
consumer として、既存の 2-path Merkle32 + u128 range + 2-in/2-out
conservation に、field-native keyed-sponge PRF を 2 本統合した **単一 proof**
回路を追加した。

- 日付: 2026-12-12
- 対象: `examples/zakura-external-circuit/src/two_path_u128_prf.rs`
- テスト: `examples/zakura-external-circuit/tests/two_path_u128_prf.rs`
- 関連: [Pasta PRF](pasta-prf.md) / [H3 BLS PRF](h3-poseidon-prf.md)
- 上位方針: `.agent/rules/branch/124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後.mdc`
  の R03

## 1. 位置づけと非再解釈

新回路 `TwoPathU128PrfCircuit` は既存
`two_path_u128::TwoPathU128Circuit`（`0x2_0002`）とは別の circuit であり、
既存回路の semantics / circuit digest / VK を再解釈・変更しない。

| 項目 | 既存 2-path/u128 | 新 composite |
|---|---|---|
| circuit id | `0x2_0002` | `0x2_0003` |
| version | `1` | `1` |
| instance | 1 column × 4 | 1 column × 6 |
| witness | 2256 bytes | 2320 bytes（base + key×2） |
| digest | `[0x7c; 32]` | `[0x9e; 32]`（fresh setup pin） |
| PRF | なし | 2 本を同一 proof に統合 |

`CIRCUIT_DIGEST` は新回路用に固定した **fresh setup 用の pin** であり、
wire envelope には含めない。実 deployment では out-of-band で固定する。

## 2. Statement

公開 instance（1 column、6 values）:

```text
[root, total_in, total_out, fee, prf0, prf1]
```

index: `root=0`, `total_in=1`, `total_out=2`, `fee=3`, `prf0=4`, `prf1=5`。

private witness（正確な長さ `2320` bytes）:

```text
path0 || path1 || in0 || in1 || out0 || out1
      || sum_in_carries[8] || sum_out_carries[8]
      || key0[32] || key1[32]
path_i = leaf_i[32] || sibling_i[32][32] || direction_i[32]
```

- base 部分は既存 `two_path_u128::WITNESS_LEN`（2256 bytes）と同一。
- `leaf_i` / `sibling_i` は canonical big-endian `Fp`。
- `direction_i` は `0`（current が左）または `1`（current が右）。
- `amount` は little-endian `u128`。
- `carry` は 8 bytes ずつ（`sum_in` は `0..=1`、`sum_out` は `0..=2`）。
- `key_i` は canonical **little-endian** `Fp`（32 bytes、Pasta `Repr` 順）。

この example は note preimage を追加しない。`leaf_i` は base witness が
供給する leaf であり、既存回路と同じく note commitment そのものではない。
新回路は **Merkle path に入る leaf cell をそのまま PRF の context に
copy して等値拘束**する。したがって context は host-only 値ではなく、
root に到達する leaf と同一である。note fields から leaf を計算する
application は、その leaf を本 witness の `leaf_i` に渡す責任を持つ。

## 3. 制約

base の制約をすべて保持する。

- 2 本の Merkle32 path が同一 public root に到達する。
- direction は boolean で、`left`/`right` の順序に使う。
- 各 u128 を 8 × 16-bit limb に分解し、range check と amount への束縛を行う。
- `in0+in1` と `out0+out1+fee` を carry 付きで計算し、u128 overflow を
  最終 carry で拒否する。
- 両者の 128-bit 結果を limb ごとに一致させ、`total_in` / `total_out` を
  public instance に束縛する。`fee` も instance 束縛かつ limb range check。

追加の PRF×2:

```text
state = [0, 0, key_i + CAPACITY_TAG]
state[0] += PRF_DOMAIN
state[1] += leaf_i
state = P128Pow5T3::permute(state)
prf_i = state[0]
```

- permutation は `pasta-prf.md` / `src/prf.rs` と同じ upstream
  `P128Pow5T3`（width 3, rate 2, capacity lane `state[2]`, `R_F=8`,
  `R_P=56`, `x^5`, upstream constants/MDS）。
- `CAPACITY_TAG` は `src/prf.rs` の固定値をそのまま再利用する
  （`src/prf.rs` は変更しない）。
- `PRF_DOMAIN` は新回路の固定 public 定数。ASCII
  `"RCG-PASTA-T10-PRF-DOMAIN/v1"`（27 bytes）を little-endian 整数として
  32 bytes に zero-pad した値。テスト
  `prf_domain_matches_ascii_derivation_and_is_separated` が再導出し、
  `CAPACITY_TAG` と upstream `ConstantLength<2>` の Merkle capacity の
  どちらとも異なることを確認する。
- capacity lane は selector gate `capacity = key + CAPACITY_TAG` で key に
  束縛する。key を無視した witness は通らない。
- `prf_i` は permutation 出力 `state[0]` を直接 public instance
  `PRF0_INDEX` / `PRF1_INDEX` に `constrain_instance` する。
- context は Merkle path の leaf cell を `copy_advice` して吸収する。
  したがって key / domain / context / output の全要素が回路内で拘束される。

## 4. 実測 metadata

`halo2_proofs::dev::CircuitGates` による実測（捏造なし）:

```text
TwoPathU128PrfCircuit: k=14 custom_constraints=42 gates=17
```

- `k = 14`（profile は `14..=15`）。66 Poseidon permutations
  （Merkle 64 + PRF 2）と limb region を含む。
- `custom_constraints` は `CircuitGates` が列挙する custom constraint
  polynomial 数であり、Poseidon の round 展開後の総 row 数ではない。
- proof size / PK / VK bytes、peak RSS、prove/verify 時間は本タスクでは
  **NOT MEASURED**（R04/R11 の範囲）。

## 5. テスト結果

`cargo test --locked --test two_path_u128_prf`: **14 passed / 0 failed**。

内訳:

- profile: 新 circuit id `0x2_0003`、version 1、1 column × 6、witness 2320、
  digest が既存 `0x2_0002` と異なること、`k` 下限。
- `PRF_DOMAIN` の ASCII 再導出と domain 分離。
- honest witness の `MockProver::verify() == Ok(())`。
- native reference `prf_native` と 2 本の PRF 出力が一致すること
  （honest instance を与えた制約充足で確認）。
- public instance の `root` / `total_in` / `total_out` / `fee` / `prf0` /
  `prf1` を各 1 ずつ改変した実 proof verify の拒否。
- `key0` / `key1` 改変の拒否（capacity gate と instance 束縛）。
- 異なる domain で計算した `prf0` を instance に与えた拒否。
- leaf（context）改変:
  - PRF を再計算しても root が古い場合は拒否、
  - root を再計算しても PRF が古い場合は拒否。
- Merkle sibling 改変、direction flip、非 boolean direction の拒否。
- amount 改変、carry 改変、u128 overflow / underflow の拒否。
- 短い/長い witness、旧 base `WITNESS_LEN`（2256 bytes）の拒否。
- 非canonical key（`0xff...`）の `decode_two_path_u128_prf` /
  `from_witness` 拒否。
- 実 `prepare_external` → `prove_external` → `registry::verify` の往復、
  tampered proof 拒否、stale handle 拒否。

既存回帰:

- `cargo test --locked --test two_path_u128`: 10 passed。
- `cargo test --locked --test prf`: 8 passed / 1 ignored（手動 KAT 再生成）。
- `cargo check --locked --lib`: 成功。

## 6. 安全性上の限界・残課題

- **未監査**。第三者 KAT、独立 cryptanalysis、外部監査はない（Gate D 未了）。
- 単一 `Fp` PRF 出力の generic bound は約 `2^-127.5` であり、
  **strict 128-bit ではない**。multi-element digest は本 P2 profile では
  採用していない。必要なら別 ADR で設計する。
- keyed-sponge の PRF 仮定は Merkle hash の collision/preimage 監査に
  よってカバーされない。`src/prf.rs` と同じ仮定クラスである。
- 本回路は note の所有権・nullifier uniqueness・note encryption を扱わない。
  `leaf_i` を note commitment に束縛するのは application の責任。
- R04 が求める P1/P2 全体の実 keygen/setup/prove/verify matrix、独立
  fixture、cross-runtime、proof/key/trace 指標の evidence は未了。
  本タスクのテストは k=14 で 1 件の実 prepare/prove/verify 往復と負例を
  実行するが、R04 の完了を意味しない。
- production / 実資産利用は不可。
