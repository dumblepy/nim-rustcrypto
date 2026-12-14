# S10c T-A03/T-A04 制約レベル負例（u128 range/carry/conservation・Merkle direction/wire）

対象: #124 S10c T-A03 / T-A04。実装欠陥の修正ではなく、既存実装の制約が
「他の不整合」「ホスト事前検査」「公開値の改変」に依存せずに負例を拒否できる
ことを確認するテスト追加と evidence。

- 基準 HEAD（本作業開始時）: `907f693`（ブランチ
  `124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後`）
- 変更したテスト:
  - `rustcrypto-ffi/tests/groth16_bls12381_prover.rs`
  - `rustcrypto-ffi/tests/groth16_bls12381_hash.rs`
  - `examples/plonky3-external-air/tests/spend_u128_prf_matrix.rs`
  - `examples/zakura-external-circuit/tests/two_path_u128_prf_matrix.rs`
- `src/*` の変更なし。仕様・制約・security check の弱体化なし。
- `git add` / `git commit` は未実行。

## 1. 判定の区分

| 区分 | 意味 | 本 doc の扱い |
|---|---|---|
| normal | 正常系。実 proof/verify または実 R1CS/AIR が satisfied | PASS |
| limited negative | 対象制約を単独で壊す限定負例 | PASS（対象 gate を明記） |
| real proof/verify | Groth16/P1/P2 の実 setup/prove/verify | 実経路の拒否 |
| constraint-level | `Assigned` / `MockProver` / `check_all_constraints` による制約検査 | 実装由来の制約のみを対象 |
| not measured | 実行不能・到達不能・未検証 | 明記（PASS と表示しない） |

手書きの独立数式だけ、assignment error だけ、constraint count の変化だけを
soundness PASS の根拠にしていない。

## 2. T-A03 — u128 range / overflow / carry / conservation

### 2.1 BLS12-381 Groth16（`groth16_bls12381_prover.rs`）

追加/拡張したテスト:

1. `t_a03_bounded_sum_u128_range_and_conservation_boundaries`
   - 対象: `Circuit::bounded_sum(&[a,b], 128)` が生成する
     `range(value,128)`、`add`、`range(sum,128)`、および public total への
     `equal`。実 `Assigned::generate_constraints` と実 `setup/prove/verify`。
   - normal:
     - `0 + 0 = 0`
     - `u128::MAX + 0 = u128::MAX`
     - `0 + u128::MAX = u128::MAX`
     - `(u128::MAX - 1) + 1 = u128::MAX`
     - 上記は実 R1CS が satisfied。`u128::MAX` 境界は実 proof を作成し verify 成功。
   - limited negative:
     - **sum range のみ**: `2^127 + 2^127 = 2^128`。両 summand は u128 内、
       public total も同じ field 値 `2^128` なので field 上の保存則は成立する。
       実行 sum の 128-bit range が拒否する。`prove` は
       `RUSTCRYPTO_ERR_VERIFICATION_FAILED`。
     - **summand range のみ**: `1 + (-1) = 0`。第 1 summand、各 running sum、
       保存則はすべて成立する。第 2 summand (`p-1`) の 128-bit range だけが
       拒否する。`prove` は `RUSTCRYPTO_ERR_VERIFICATION_FAILED`。
     - **conservation のみ**: `3 + 4` に対し public total を `u128::MAX + 1`
       にして field 和と公開値を不一致にする。両 summand/和は範囲内。
       `prove` は `RUSTCRYPTO_ERR_VERIFICATION_FAILED`。

2. `t10_two_merkle_two_prf_u128_conservation_single_proof` の拡張
   - 対象: 2 real Merkle32 + 2 PRF + 2 `bounded_sum(2 x u128)` + 6 `equal` の
     T10 全体（estimated 21,808 / actual 21,212）。
   - **conservation 整合の overflow**: 入出力の 4 amount をすべて `2^127`、
     public total を `2^128` にする。`a0 + a1 = b0 + b1 = public total` が
     field 上で成立し、Merkle/PRF 条件は未変更。実 T10 は sum range により
     `prove` が `VERIFICATION_FAILED`。
   - **range 欠落の切り分け**: 同じ T10 fixture から `bounded_sum` だけを
     `add` に置き換えた test-only variant を作り、同じ public/witness が
     satisfied になることを確認。これにより、T10 の拒否が Merkle/PRF/
     conservation ではなく `bounded_sum` の range に由来することを示す。
   - **summand range のみ**: `1 + (-1) = 0` を T10 の入力に使い、
     出力を同じ total に整合。すべての running sum と保存則は成立し、
     summand の range だけが拒否する。Merkle/PRF は未変更で、実 `prove` が
     拒否。同じ witness は range なし variant では satisfied。
   - normal boundary: `0/0 = 0`、`u128::MAX/0 = u128::MAX`、
     `0/u128::MAX = u128::MAX` が実 R1CS で satisfied。`u128::MAX` 境界は
     実 proof/verify も成功。
   - 既存の「public total 3000 のまま入力だけ `2^127`」負例は残し、
     conservation と range の両方が壊れるケースとして区別した（削除なし）。

### 2.2 P1 `SpendU128Prf` AIR（`spend_u128_prf_matrix.rs`）

追加:
`t_a03_trace_range_carry_and_conservation_are_independent`、
`t_a03_wrapping_final_carry_is_isolated_from_hash_and_conservation`。

- 対象: 実 AIR trace の
  - 8-limb checked add の最終 carry（`checked_add_carries` の
    `carries[0] == 0`, `carries[8] == 0`）
  - range row の `assert_range_16`（16-bit bit decomposition と
    limb == weighted sum）
  - `total_output + fee = total_input` を含む 3 本の checked add と
    amount の note/public への binding
- 有限負例（direct trace mutation。他の関係は honest のまま）:
  1. **final carry cell**: 入力和の final carry cell を 1 に変更。
     AIR が unsatisfied。ただしこの変更は同じ row の carry chain 式も
     壊すため、`carries[8] == 0` 単独の検出には下の wrapping fixture を
     使う。
  2. **range limb のみ**: OUT0 の range row の limb cell を +1。
     `limb == Σ bit_i 2^i` と `selected amount` の両方が崩れる。
     AIR が unsatisfied。
  3. **range bit のみ**: 同じ range row の bit を 2 に変更。
     16-bit decomposition の booleanity が崩れる。AIR が unsatisfied。
  4. **conservation（hash 非依存）**: OUT0 の amount cell を全 row と
     range row で整合的に +1 し、range bits も更新。leaf/PRF/root の cell は
     honest と同一であることを assert した上で AIR が unsatisfied。
     output amount は leaf preimage に含まれないため、leaf/root/PRF の
     不整合とは分離できる。ただしこの変更は out carry chain も同時に壊す。
     P1 には独立した conservation gate はなく、3 本の checked add と
     result/total binding が conservation を冗長に拘束する。このため
     §4 #8 では `TOTAL_OUT + FEE = TOTAL_IN` の除去を変異対象にする。
  5. **witness 経由の output amount 変更**: `build_trace` は成功し、leaf cell
     は honest と同一、AIR は conservation 系で unsatisfied。実
     `application::prove` は `InvalidWitness`。
  6. **witness 経由の input amount 変更**: leaf cell が変化する
     （leaf/root/PRF の複合不整合）。実 `prove` は `InvalidWitness`。
     上の 4/5 と failure class を区別する。
- **wrapping final carry fixture**:
  - 入力を `in0 = u128::MAX, in1 = 1`、出力/fee を 0 にし、P1 の
    leaf hash、2 本の Merkle path、shared root、2 PRF、public total を
    すべて再計算した完全整合 witness を作る。
  - `fill_checked_add` は overflow 時に wrap した result limbs と
    `carry[8] = 1` を埋めるため、carry chain・range・conservation・
    Merkle/PRF はすべて成立し、最終 carry の zero assertion だけが
    違反する。`check_all_constraints` の失敗数が 1 であることも assert。
  - 実 `application::prove` は `InvalidWitness`。
  - これにより、最終 carry zero 制約を除去する mutation が survived
    しない（§4 #6）。
- 既存の Merkle direction trace mutation（`2`）を維持し、Goldilocks の
  `p-1` も AIR が拒否することを追加。
- range/carry の列位置は public な `MERKLE_DIRECTION_COLUMN`、`LEAF_COLUMN`、
  `TRACE_WIDTH` と固定 layout から導出。`TRACE_WIDTH`/layout を変更した場合は
  テスト側の導出も更新が必要。

### 2.3 P2 `TwoPathU128PrfCircuit`（`two_path_u128_prf_matrix.rs`）

追加: `t_a03_wrapping_carry_conservation_and_fee_range_are_independent`。

- 対象: `s_carry_in_*` / `s_carry_out_*`、`s_last_carry`、`s_conserve`、
  `s_amount`（u128 binding）。`MockProver` で実 circuit の gate を検査。
- finite negative:
  1. **final carry のみ**: `in0 = u128::MAX, in1 = 1`、wrapping result と
     public total を整合。leaves/siblings/keys/PRF instance は honest のまま。
     `MockProver` の失敗数 1、内容は `final carries vanish`。
  2. **conservation のみ**: `in = 0`、`out = 1`、fee 0。carry chain と
     public total binding は整合。失敗数 1、内容は
     `value conservation limbs`。
  3. **u128 amount binding（range 系）**: `fee` instance を `2^192` にし、
     in/out を 3000 で一致、fee の低 128 bit を 0 にした witness/carry を
     用意。失敗数 1、内容は `u128 amount binding`。
- 正常系: honest statement は `MockProver::verify() == Ok(())`。
  `0` と `u128::MAX`（`MAX+0`、`0+MAX`）の amounts/fee=0/totals も
  P2 circuit で satisfied。
- 注意: P2 の 16-bit **limb** range gate (`s_range`) は、typed witness
  (`u128` + host の 16-bit 分解) からは範囲外 limb を作れないため、公式
  synthesize 経由の動的負例では直接 kill できない。上記 3 は
  final carry / conservation / public u128 binding を個別に検査する。
  `s_range` 自体の mutation は §4 の T-A06 mapping を参照し、P1/BLS の
  同一 16-bit range パターンで補完する。P2 の `s_range` 単独変異が
  survived する場合は T-A03 の未完了項目として扱う（PASS と表示しない）。

## 3. T-A04 — Merkle32 direction / wire binding

### 3.1 BLS12-381 hash gadget（`groth16_bls12381_hash.rs`）

既存の `non_boolean_direction_is_rejected_by_boolean_constraints` は残し、
テスト内二次式だけに依存しない実装由来の検証を追加した。

1. `t_a04_real_assigned_direction_booleanity_is_enforced`
   - 対象: 実 `Assigned::generate_constraints` の
     `direction_slots` → `Boolean::new_witness`（booleanity）、
     `merkle_root32_var`、root への `equal`。
   - normal: all-left / all-right / mixed の 0/1 方向が実 R1CS で satisfied。
   - booleanity 単独: root binding を外した circuit で、正常合成後の
     `witness_assignment` の direction slot を `2` / `p-1` に変更。
     Merkle/Poseidon の式は満たしたまま booleanity だけが unsatisfied。
   - sibling negative: 正常合成後に path 0/1 の sibling level 0 と level 31 を
     変更 → root binding が unsatisfied。
   - public root negative: 誤った public root で再合成 → equality binding が
     unsatisfied。
   - 通常 synthesis は非 boolean 入力 (`2`) を assignment error で先に拒否する
     ことも確認したが、これは soundness の根拠ではなく precondition として
     記録。
2. `t_a04_computed_direction_wire_binding_is_enforced`
   - 対象: 演算結果 wire を direction に使う場合の
     `SlotVar::as_boolean` → `field_to_boolean` の
     `Boolean::new_witness` + `value.enforce_equal(boolean)`。
   - normal: selector を `mul(selector, 1)` で作った computed field direction
     の 0/1 が satisfied。
   - binding 単独: 正常合成後、field direction wire（selector 由来の入力）だけを
     `1` または `p-1` に変更。Boolean lane と Poseidon/root は変更しないため、
     `enforce_equal(field, boolean)` だけが unsatisfied。

### 3.2 P1 AIR

既存の `direct_trace_mutations_are_rejected_by_the_air` を維持し、
`MERKLE_DIRECTION_COLUMN` の direction を `2` と `p-1` にして
`check_all_constraints` が拒否することを追加。実 AIR の boolean gate と
Merkle compression の方向選択を対象とする。

### 3.3 P2 circuit

追加: `t_a04_non_boolean_direction_is_rejected_by_the_real_merkle_gate`。

- `decode_two_path_u128_prf` は direction byte `2` を
  `ZakuraError::InvalidWitness` で拒否する（decoder 層。既存のまま）。
- decoder だけの試験にしないため、`TwoPathU128PrfCircuit::new` に
  `Fp::from(2)` / `-Fp::ONE` を直接渡して decoder を迂回し、
  `MockProver` で実 circuit を検査。
- 対象 gate: `two-path merkle ordered pair` の `bit * (1 - bit)`。
- 専用 fixture では両 path の level 0 sibling を current leaf と等しくする。
  このとき `2` / `p-1` は left/right select 式と shared root を壊さず、
  boolean gate のみが失敗する（`MockProver` の失敗数 1 を assert）。
  path 0/1 の両方で確認する。

## 4. T-A06 mutation mapping

T-A06 は本ブランチ外の一時コピーで 1 箇所ずつ無効化し、以下が FAIL することを
確認する。変異実装・生成物は正規ブランチに混入させない。

| # | 変異対象 | 期待する kill テスト |
|---|---|---|
| 1 | `groth16_circuit.rs::bounded_sum` の `self.range(value, bits)`（summand range）除去 | `t_a03_bounded_sum_u128_range_and_conservation_boundaries` の summand-only ケース、T10 の summand range ケース |
| 2 | `groth16_circuit.rs::bounded_sum` の `self.range(sum, bits)`（running sum range）除去 | `t_a03_bounded_sum...` の `2^127+2^127`、T10 の conservation 整合 overflow（bounded variant は拒否、unbounded variant は satisfied） |
| 3 | `groth16_bls12381_prover.rs::direction_slots` を全 false にし、input direction を Field として割当（booleanity 除去相当） | `t_a04_real_assigned_direction_booleanity_is_enforced`（unbound circuit の 2 / p-1 mutation） |
| 4 | `groth16_bls12381_prover.rs::field_to_boolean` の `value.enforce_equal(...)` 除去 | `t_a04_computed_direction_wire_binding_is_enforced`（field wire 1 / p-1 mutation） |
| 5 | `groth16_bls12381_hash.rs::merkle_root32_var` の `direction.select(...)` を固定 left/right に置換、または `Assigned` の root `equal` 除去 | hash `merkle32_gadget_rejects_wrong_sibling_direction_and_root`、T-A04 の sibling/public-root negative、T10 root mutation |
| 6 | P1 `checked_add_carries` の `carries[AMOUNT_LIMBS]` zero assertion 除去 | `t_a03_wrapping_final_carry_is_isolated_from_hash_and_conservation`（carry chain は成立し、失敗数 1） |
| 7 | P1 `assert_range_16` 呼び出し除去、または range row の limb/bits binding 除去 | `t_a03_trace_range_carry_and_conservation_are_independent` の range limb / range bit mutation |
| 8 | P1 `checked_add_carries` の 3 本の add のうち `TOTAL_OUT + FEE = TOTAL_IN` 除去 | 同テストの conservation mutation / output amount prove。P1 には独立した conservation gate はなく、この add が conservation を冗長に拘束する。 |
| 9 | P2 `s_last_carry` gate 除去 | `t_a03_wrapping_carry_conservation_and_fee_range_are_independent` の overflow（`final carries vanish`） |
| 10 | P2 `s_conserve` gate 除去 | 同テストの underflow（`value conservation limbs`） |
| 11 | P2 `s_amount` gate 除去 | 同テストの fee `2^192`（`u128 amount binding`） |
| 12 | P2 merkle gate の `bit * (1 - bit)` 除去 | `t_a04_non_boolean_direction_is_rejected_by_the_real_merkle_gate` |
| 13 | P2 `s_range` gate 除去 | **現状 kill 不能（未測定）**。typed u128 witness から範囲外 limb を作れないため。P1/BLS の #1/#7 と同一パターンで補完し、P2 用の test-only witness 注入は未実装。survived の場合は T-A03 再開。 |
| 14 | P2 `s_carry_in_bool` / `s_carry_out_range` 除去 | **現状 kill 不能（未測定）**。公式 synthesize の carry は 0/1/2 の範囲内で、chain と同時に範囲外 carry を作れない。source mapping と chain 側の検査で補完。 |

## 5. 実行コマンドと結果

以下を本作業で実行し、すべて成功した（2026-12-14、作業ディレクトリは各
crate root）。

```text
cd /application/rustcrypto-ffi
cargo test --locked --release --no-default-features --features groth16-bls12381-prover --test groth16_bls12381_prover
# 20 passed; 0 failed
# T10 actual constraints: 21212（既存の frozen value と一致）

cargo test --locked --release --no-default-features --features groth16-bls12381-prover --test groth16_bls12381_hash
# 11 passed; 0 failed

cd /application/examples/plonky3-external-air
cargo test --locked --test spend_u128_prf_matrix
# 10 passed; 0 failed

cd /application/examples/zakura-external-circuit
cargo test --locked --test two_path_u128_prf_matrix
# 9 passed; 0 failed

cd /application
git diff --check
# 出力なし
```

補足:

- BLS prover suite の実行時間は約 192–304 秒、P1 matrix は約 85 秒、P2 matrix は
  約 310–338 秒（この環境の実測。並列実行の影響を受けるため参考値）。
- `t_a03_bounded_sum...` 単体は約 7 秒、T10 単体は約 194 秒。
- P1/P2 の新規テストは debug build で実行（指定コマンドどおり）。

## 6. 実装欠陥の有無

本作業で追加した負例・mutation 相当の制御変更により、上記の対象制約は
期待どおり拒否した。新たな実装欠陥は発見されておらず、`src/*` の修正は
行っていない。

未検出・未測定:

- P2 `s_range`、`s_carry_in_bool`、`s_carry_out_range` の単独 mutation は
  公式 witness では到達不能（§4 #13/#14）。T-A06 で survived した場合は
  T-A03 の残課題として扱い、PASS と表示しない。
- P2 の 16-bit limb range は host の `u128_limb` 分解が常に範囲内のため、
  decoder 迂回以外の test-only 注入は未実装。
- 本 doc の evidence はローカル実装・ローカル test のみ。第三者 KAT・外部監査・
  実資産利用は Gate D のままで、本作業の対象外。
- 性能・資源（proof size、time、memory）は本作業の対象外で再測定していない。

## 7. T-A06 追加（M02/M06/M09/M19 の補強と M05/M08 fail-closed）

本節は T-A03/T-A04 の元 evidence への追記。§1–6 の「`src/*` の変更なし」は
T-A03/T-A04 の作業時点を指す。T-A06 の補強では production の制約・security check を
弱めず、次の test-only 追加だけを行った。

### 7.1 M02 — P1 Merkle direction booleanity の単独負例

追加: `t_a06_direction_booleanity_is_isolated_when_sibling_equals_current`
（`examples/plonky3-external-air/tests/spend_u128_prf_matrix.rs`）。

- fixture `sibling_equal_fixture` は lane 0 level 0 の sibling を current leaf と
  等しくする。direction を `2` / `p−1` にしても left/right select の両辺が同じ
  current node になり、Merkle hash witness、次行 state、public root は honest と同一。
- AIR の失敗は `MERKLE_DIRECTION_COLUMN` の booleanity 1 件だけであること、
  失敗 row が当該 Merkle row であること、hash block が byte 一致であることを assert。
- 実 trace は `check_all_constraints`（honest は satisfied）、public は
  `encode_public_values` の canonical envelope を使用。既存の direction 2 / p−1
  test と hash/root/Merkle 回帰は削除・変更していない。
- baseline 12 tests PASS。mutation で `assert_bool` を外すと本 test が
  `failures.len() == 0` で FAIL（`s10c-mutation-testing.md` M02）。

### 7.2 M06/M09 — P2 wrong instance での実 prove 負例

追加: `t_a06_wrong_instance_is_rejected_by_real_proving`
（`examples/zakura-external-circuit/tests/two_path_u128_prf_matrix.rs`）。

- honest witness のまま instance だけを変更し、`prove_external` を呼ぶ。
  - wrong root のみ（totals/fee/PRF は正しい）
  - wrong `prf0` のみ（root/totals/fee/prf1 は正しい）
- 各ケースで `Err` または `Ok` かつ `registry::verify` false を要求する。
  既存の honest/verify-only 負例は維持。
- baseline 10 tests PASS。`constrain_instance(root*)` を外すと wrong root が
  prove + verify 成功、`constrain_instance(prf*)` を外すと wrong prf0 が
  prove + verify 成功して本 test が FAIL（M06/M09）。

### 7.3 M19 — Prepared Key memory budget の独立負例

追加: `t_a06_memory_budget_rejects_a_second_prepare_below_the_handle_cap`
（`rustcrypto-ffi/tests/groth16_bls12381_prepared_memory.rs`）。

- production の `MAX_PREPARED_MEMORY_BYTES = 384 MiB` は不変。
  test-only feature `groth16-bls12381-test-hooks` の
  `set_prepared_memory_limit_for_tests` で limit を 1 reservation 超 2 reservation 未満
  （square circuit の 6,220 B reservation で 9,330 B）に下げる。RAII guard で test 終了時に既定値へ戻す。
- 1 key は成功、2 個目は count cap (8) / envelope cap (64 MiB) に達せず
  `RUSTCRYPTO_ERR_RESOURCE_LIMIT`。失敗分の rollback 後も 1 key 分だけが
  memory/count/bytes に計上され、release 後に 0/0/0。
- hooks なし build は 5 tests PASS（新 test は cfg で除外）、hooks あり build は
  6 tests PASS。mutation で memory budget を無効化すると 2 個目が
  `RUSTCRYPTO_OK` になり FAIL（M19）。

### 7.4 M05/M08 — registration の fail-closed を明示 test 化

追加: `t_a06_registration_rejects_an_unused_public_column`
（`examples/plonky3-external-air/tests/spend_u128_prf_matrix.rs`）。

- `application::inspect` は未使用 public column を持つ AIR を
  `P3Error::InvalidParameter` で拒否する。
- 同一 shape で両 public を参照する対照 AIR は登録に成功する。
- これは P1 の root/PRF binding 除去が「対象 assertion の FAIL」ではなく
  framework の fail-closed で止まることの明示 evidence。M05/M08 は killed に
  数えない（`s10c-mutation-testing.md` §3/§6）。

### 7.5 T-A06 補強後の実行結果

```text
cd /application/examples/plonky3-external-air
cargo test --locked --test spend_u128_prf_matrix
# 12 passed; 0 failed

cd /application/examples/zakura-external-circuit
cargo test --locked --test two_path_u128_prf_matrix
# 10 passed; 0 failed

cd /application/rustcrypto-ffi
cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover,groth16-bls12381-test-hooks \
  --test groth16_bls12381_prepared_memory
# 6 passed; 0 failed
cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_prepared_memory
# 5 passed; 0 failed
```

新たな実装欠陥は検出されていない。mutation baseline/mutant/restore と
SHA-256 は `docs/engineering/s10c-mutation-testing.md` §2–§5 に記録した。
