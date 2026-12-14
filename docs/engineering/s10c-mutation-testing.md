# S10c T-A06 — #124 主要不変条件の限定 mutation testing

状態: **experimental test evidence（S10c T-A06）**。production の安全性承認ではない。
本作業は通常ブランチのソースを変更せず、`/tmp/opencode/t06-work2` の一時コピーだけで
mutation を適用した。`/application` の source/CI は変更していない（本 doc と
T-A06 の test/doc 追加のみ）。test-only の memory limit hook は
`groth16-bls12381-test-hooks` feature 配下に限定し、production 既定値は変えていない。
`git add` / `git commit` は未実行。

- 日付: 2026-12-14（survived 補強後の再測定）
- 基準: `907f693bcc5b2b286be6d3941ca56799de968562` + T-A01–A06 の未コミット変更
  （測定時の working tree は dirty。内容は作業開始時の `/application` と同一）
- 一時コピー: `/tmp/opencode/t06-work2`（`target` / `node_modules` / `dist` / `.git` を除外）
- ツールチェーン: `rustc 1.99.1 (58cf8f9c3 2026-10-13)` /
  `cargo 1.99.1 (5f94df478 2026-08-27)` / native `x86_64-unknown-linux-gnu`
- 共有 target（記録）:
  - `CARGO_TARGET_DIR=/application/rustcrypto-ffi/target`
  - `CARGO_TARGET_DIR=/application/examples/plonky3-external-air/target`
  - `CARGO_TARGET_DIR=/application/examples/zakura-external-circuit/target`
  - target を共有したため、一時コピーの package を再ビルドした artifact が
    `/application/*/target` に置かれた。source は変更していない。最終ビルドは
    すべて復元後の source に対して行われた。`/application` で再実行する場合は
    path が異なるため Cargo が当該 package を再ビルドする。
- mutation patch: `/tmp/opencode/t06b/patches/`、実行ログ: `/tmp/opencode/t06b/logs/`、
  baseline/復元 SHA-256: `/tmp/opencode/t06b/baseline-sha256.txt`

## 1. 方法と evidence の採否

1. `/application` を作業ツリーごと `/tmp/opencode/t06-work2` にコピーした。
2. 各ファイルを `/tmp/opencode/t06b/backup/` に保存し SHA-256 を記録した。
3. baseline の指定 test を一時コピーで PASS させた。
4. 1 箇所だけ制約・検査を無効化する compilable な最小差分を適用した。
5. 対象 test を実行し、FAIL した assertion が意図した負例であることを確認した。
6. backup から復元し、SHA-256 の一致と test PASS を確認した。

採否は次に従った。

| 区分 | 本 doc の扱い |
|---|---|
| **KILLED** | 変異で対象 test が FAIL し、失敗 assertion が対象制約の負例そのもの |
| **SURVIVED** | 変異を入れても対象 test が PASS。テスト不足として記録し PASS と表示しない |
| **NOT-COUNTED** | 変異は test を FAIL させるが、失敗が対象 assertion ではなく host/framework の fail-closed（例: AIR registration の未使用 public 検出）。killed の根拠にしない |
| **INVALID** | 失敗 assertion が対象制約と無関係（honest 出力の変化、constraint count など）。killed の根拠にしない |
| **EQUIVALENT / N/A** | 変異が意味的に等価、または対象経路が存在しない。理由を記録 |

「test が FAIL した」だけでは killed としない。constraint count、decoder/先行検査、
別の不整合、honest 側の不一致で落ちたものは killed から除外した。

## 2. baseline

test 数と結果は実行ログの実測（B1–B8 は `/application` または前回測定、
B9–B11 は一時コピー）。

| # | 対象 | コマンド（crate root で実行） | 結果 |
|---|---|---|---|
| B1 | BLS hash suite | `cargo test --locked --release --no-default-features --features groth16-bls12381-prover --test groth16_bls12381_hash` | 11 passed / 0 failed / 0 ignored（0.62 s、前回測定） |
| B2 | BLS prover（T-A03 bounded sum 単体） | 同 feature で `--test groth16_bls12381_prover t_a03_bounded_sum_u128_range_and_conservation_boundaries -- --exact` | 1 passed（7.39 s、前回測定） |
| B3 | BLS prover（prepared key 単体） | 同 feature で `--test groth16_bls12381_prover prepared_key_roundtrip_matches_prove_and_binds_circuit -- --exact` | 1 passed（0.80 s、前回測定） |
| B4 | BLS prover（Merkle32 単体） | 同 feature で `--test groth16_bls12381_prover merkle32_canonical_all_left_all_right_mixed_and_negative_paths -- --exact` | 1 passed（53.21 s、前回測定） |
| B5 | BLS PK decode | 同 feature で `--test groth16_bls12381_pk_decode_negative` | 5 passed / 0 failed（0.31 s、前回測定） |
| B6 | BLS prepared memory（hooks なし） | 同 feature で `--test groth16_bls12381_prepared_memory` | **5 passed** / 0 failed（0.27 s） |
| B6h | BLS prepared memory（hooks あり） | `--features groth16-bls12381-prover,groth16-bls12381-test-hooks` で同 test | **6 passed** / 0 failed（0.32 s） |
| B7 | P1 matrix（全体） | `cargo test --locked --test spend_u128_prf_matrix` | **12 passed** / 0 failed（70.08 s） |
| B8 | P2 matrix（全体） | `cargo test --locked --test two_path_u128_prf_matrix` | **10 passed** / 0 failed（369.92 s） |
| B9 | P1 新規 M02 test | `--test spend_u128_prf_matrix t_a06_direction_booleanity_is_isolated_when_sibling_equals_current -- --exact` | 1 passed（0.29 s、一時コピー） |
| B10 | P2 新規 M06/M09 test | `--test two_path_u128_prf_matrix t_a06_wrong_instance_is_rejected_by_real_proving -- --exact` | 1 passed（99.88 s、一時コピー） |
| B11 | BLS 新規 M19 test | hooks ありで `--test groth16_bls12381_prepared_memory t_a06_memory_budget_rejects_a_second_prepare_below_the_handle_cap -- --exact` | 1 passed（0.03 s、一時コピー） |

`B1`/`B2`/`B3`/`B4` は同じ test binary を使う。`B4` は前回の mutation 直前に単体で
再取得した値で、今回 source を変更していないため流用した。`B6`/`B6h`/`B7`/`B8` は
`/application` の最終 source で取得した。`B9`–`B11` は一時コピーの baseline。
`M06-restore` / `M09-restore` の P2 単体（98.00 s / 97.03 s）と `M02-restore` の
P1 単体（0.31 s）、`M19-restore` の BLS 単体（0.03 s）も baseline の再確認として扱う。

### 2.1 baseline SHA-256（変異対象）

```text
8733c21d2d9b40a0cde89246e2d4e9c9465cd5443417751eb298a6dc114e94d1  rustcrypto-ffi/src/groth16_bls12381_hash.rs
e6df86d80abfca2bdd44f0017328ca273add75e3f846d90a657c2befdbef7a18  rustcrypto-ffi/src/groth16_bls12381_prover.rs
319f6aa5dc893e33a55c1fd8af2ad39985c512ec3a831e83d4919ea89ac2e2e5  rustcrypto-ffi/src/groth16_circuit.rs
91ee76ff69c7ba86b005c132f0c336c11f17a5a3912bd48bfd1b6d3825642143  rustcrypto-ffi/src/zakura/registry.rs
8bf9153ff960aa7070c41945e38f9fca366009f1af10a09cd3506a774cc957a2  examples/plonky3-external-air/src/spend_u128_prf.rs
de67df589ec2b9850616bc52bee8224b359582a1f862e99a07b7957edc98907d  examples/zakura-external-circuit/src/two_path_u128_prf.rs
```

今回の mutation 対象は `groth16_bls12381_prover.rs`、`spend_u128_prf.rs`、
`two_path_u128_prf.rs` の 3 ファイル。prover は test-only hook 追加後の値。
他 3 ファイルは今回変更していないため前回測定値を維持する。
復元後も 3 ファイルすべて byte 一致（`/tmp/opencode/t06b/baseline-sha256.txt` で
`sha256sum -c` が OK）。

## 3. 不変条件ごとの結果（要約）

| # | 不変条件 | killed の evidence | killed にしない変異 |
|---|---|---|---|
| 1 | Merkle direction boolean + wire/select binding | **M01**（BLS `field_to_boolean`）、**M02**（P1 booleanity 単独）、**M03**（P2 boolean gate） | なし |
| 2 | Merkle root binding | **M04**（BLS `equal`）、**M06**（P2 wrong-root prove） | M05（P1 は registration が fail-closed。NOT-COUNTED） |
| 3 | PRF key/domain/context/output binding | **M07b**（BLS KAT）、**M09**（P2 wrong-PRF prove） | M08（P1 は registration が fail-closed。NOT-COUNTED）、M07（INVALID） |
| 4 | u128 range / 合計上限 / final carry / 保存則 | **M10**・**M11**（BLS）、**M12**（P1）、**M13**（P2） | なし |
| 5 | G1/G2 subgroup check | **M14**（G2）、**M15**（G1） | なし |
| 6 | circuit/profile/VK digest pin | **M16**（BLS `prove_prepared`）、**M17**（P2 `verify_pinned`） | なし |
| 7 | Prepared Key in-flight reservation/rollback/cap | **M18**（drop の返却）、**M19**（memory budget） | なし |

7 不変条件すべてに killed の evidence があり、**survived は 0**。
M05/M08 は framework の fail-closed（対象 assertion の FAIL ではない）、M07 は
honest 出力が先に変わる INVALID として killed に数えない。M05/M08 の fail-closed
自体は `t_a06_registration_rejects_an_unused_public_column` で明示的に固定した。

## 4. mutation 明細

`対象 test` は次を省略表記する。

- `HASH(x)` = `rustcrypto-ffi` で `--release --no-default-features --features groth16-bls12381-prover --test groth16_bls12381_hash x -- --exact`
- `PROVER(x)` = 同 feature で `--test groth16_bls12381_prover x -- --exact`
- `PK(x)` = 同 feature で `--test groth16_bls12381_pk_decode_negative x -- --exact`
- `MEM(x)` = 同 feature で `--test groth16_bls12381_prepared_memory x -- --exact`
- `MEMH(x)` = `--features groth16-bls12381-prover,groth16-bls12381-test-hooks` で
  `--test groth16_bls12381_prepared_memory x -- --exact`
- `P1(x)` = `examples/plonky3-external-air` で `cargo test --locked --test spend_u128_prf_matrix x -- --exact`
- `P2(x)` = `examples/zakura-external-circuit` で `cargo test --locked --test two_path_u128_prf_matrix x -- --exact`

### M01 — Inv1 (BLS): `field_to_boolean` の field/Boolean equality 除去

- 変異: `rustcrypto-ffi/src/groth16_bls12381_prover.rs` の
  `value.enforce_equal(&FpVar::from(boolean.clone()))?;` を削除。
- 対象 test: `HASH(t_a04_computed_direction_wire_binding_is_enforced)`
- baseline: PASS（B1）
- mutant: **FAILED**。`tests/groth16_bls12381_hash.rs:441`
  「the Boolean direction witness must be equality-bound to the field wire」。
  selector 由来の field direction wire だけを 1 に変えた負例が検出されなくなった。
- restore: PASS、SHA-256 一致。
- 判定: **KILLED**。

### M02 — Inv1 (P1): Merkle direction の `assert_bool` 除去

- 変異: `examples/plonky3-external-air/src/spend_u128_prf.rs` の
  `builder.assert_bool(expr[MERKLE_DIRECTION].clone());` を削除。
- 対象 test: `P1(t_a06_direction_booleanity_is_isolated_when_sibling_equals_current)`
- baseline: PASS（B7 / B9）
- fixture: `sibling_equal_fixture` が lane 0 level 0 だけ sibling = current とする。
  direction を `2` / `p−1` にしても left/right はどちらも current になり、hash witness・
  next state・public root は honest と同一。`check_all_constraints` の失敗は
  booleanity の 1 件だけであることを assert する。
- mutant: **FAILED**。`tests/spend_u128_prf_matrix.rs`
  「direction 2 must violate only the booleanity gate: []」で
  `failures.len()` が 1 ではなく 0。`assert_bool` を外すとこの fixture が
  satisfied になる。
- restore: PASS（0.31 s）、SHA-256 一致。
- 判定: **KILLED**。direction の hash select への寄与を fixture で消しているため、
  booleanity の欠落だけを検出する。

### M03 — Inv1 (P2): Merkle gate の `bit * (1 - bit)` 除去

- 変異: `examples/zakura-external-circuit/src/two_path_u128_prf.rs` の
  `s * (bit.clone() * (one - bit)),` を削除。
- 対象 test: `P2(t_a04_non_boolean_direction_is_rejected_by_the_real_merkle_gate)`
- baseline: PASS（B8）
- mutant: **FAILED**。`prover.verify().expect_err("non-boolean direction must fail")` が
  `Ok(())` を返し panic（`tests/two_path_u128_prf_matrix.rs:788`）。
- restore: PASS、SHA-256 一致。
- 判定: **KILLED**。fixture は level 0 の sibling を current と等しくしており、
  boolean gate だけが失敗する。

### M04 — Inv2 (BLS): `equal`（最終 root binding）除去

- 変異: `rustcrypto-ffi/src/groth16_bls12381_prover.rs` の `Assigned` tag 3 から
  `left.enforce_equal(&right)?;` を削除（`right` は `let _ = right;` で保持）。
- 対象 test: `PROVER(merkle32_canonical_all_left_all_right_mixed_and_negative_paths)`
- baseline: PASS（B4）
- mutant: **FAILED**。`tests/groth16_bls12381_prover.rs:280`。
  wrong sibling に対する `prove` が `Err(8)` ではなく proof（`Ok(...)`）を返した。
  これは「root と public の equality が無いと wrong sibling/direction/root が
  受理される」ことの直接の失敗。
- restore: PASS、SHA-256 一致。
- 判定: **KILLED**。
- 注意: BLS gadget 内に root equality は無く、root binding は `equal` op が担う。
  tag 3 の除去は他の equal ベース binding も同時に弱めるが、本 test の最初の失敗は
  Merkle root の負例であり、root binding の欠落に帰属できる。より狭い変異は
  §6 #5 に記録する。

### M05 — Inv2 (P1): terminal root `assert_eq` 除去

- 変異: `examples/plonky3-external-air/src/spend_u128_prf.rs` の
  `when(terminal).assert_eq(digest[limb], root[limb])` ループを削除。
- 対象 test: `P1(every_public_field_mutation_is_rejected_by_real_verification)`
- baseline: PASS（B7）
- mutant: **NOT-COUNTED**。test は FAIL するが、失敗は対象 assertion ではなく
  `fixture()` の `encode_public_values(...).unwrap()` が `InvalidParameter`
  （`src/spend_u128_prf.rs:1143`）。
- 原因: `application::registration` は AIR の全 public column が制約から参照されることを
  要求し（`public_used.contains(&false)` で拒否）、root binding を外すと ROOT public が
  未使用になるため registration が fail closed する。
- restore: PASS（前回測定、source 未変更）。
- 判定: **NOT-COUNTED / fail-closed**。フレームワークが欠落を検出するため
  「root binding が無くても proof が通る」変異にはならない。この fail-closed は
  `P1(t_a06_registration_rejects_an_unused_public_column)` で明示 test 化した
  （未使用 public column を持つ AIR は `application::inspect` が
  `InvalidParameter`、両方参照する対照 AIR は登録成功）。§6 #2。

### M06 — Inv2 (P2): 両 Merkle path の `constrain_instance(root)` 除去

- 変異: `examples/zakura-external-circuit/src/two_path_u128_prf.rs` の
  `constrain_instance(root0, ROOT_INDEX)` と `root1` を削除。
- 対象 test: `P2(t_a06_wrong_instance_is_rejected_by_real_proving)`
- baseline: PASS（B8 / B10）
- fixture: honest witness をそのまま使い、instance だけを wrong root に差し替えて
  `prove_external` を呼ぶ。`Err` または「`Ok` でも `registry::verify` が false」を
  要求する。他の instance（totals/fee/PRF）は正しい。
- mutant: **FAILED**。`tests/two_path_u128_prf_matrix.rs:331`
  「honest witness with a wrong root instance: an invalid statement was accepted by
  real verification」。constrain_instance が無いと proof が生成され、wrong root
  でも verify が true になる。
- restore: PASS（98.00 s）、SHA-256 一致。
- 判定: **KILLED**。verify-only の負例ではなく、wrong instance での **prove** が
  対象 assertion を踏む。

### M07 — Inv3 (BLS) 試行: capacity から key を除去（INVALID）

- 変異: `prf_keyed_sponge_var` の capacity を `&key + cap_tag()` から
  `FpVar::constant(cap_tag())` に変更。
- 対象 test: `HASH(prf_gadget_rejects_key_domain_context_and_output_mutation)`
- 結果: FAIL するが `tests/groth16_bls12381_hash.rs:653` の
  「honest gadget が native と一致する」assertion。key を除くと honest 出力自体が
  変わるため、key mutation の負例より先に honest 不一致で落ちる。
- 判定: **INVALID（killed にしない）**。key の capacity binding は
  「key を変えたときの負例」ではなく、「key/domain/context の関数としての出力 KAT」で
  検査する必要がある（M07b）。

### M07b — Inv3 (BLS): context wire を domain wire に置換

- 変異: `rustcrypto-ffi/src/groth16_bls12381_hash.rs` の
  `[&key + cap_tag(), domain, context]` を
  `[&key + cap_tag(), domain.clone(), domain]` に変更。
- 対象 test: `HASH(prf_gadget_matches_native_kat_and_constraints)`
- baseline: PASS（B1）
- mutant: **FAILED**。`tests/groth16_bls12381_hash.rs:608`
  「gadget != native for small_key_domain_context」。
  constraint count は 237 のままで、失敗は出力 KAT の不一致。
- restore: PASS、SHA-256 一致。
- 判定: **KILLED**。key/domain/context の framing と出力 binding を KAT が拘束する。

### M08 — Inv3 (P1): PRF output/public binding 除去

- 変異: `prf_digest[limb] == expected_prf[limb]` の 4 limb binding を削除。
- 対象 test: `P1(t_a06_registration_rejects_an_unused_public_column)`
  （既存の `every_public_field_mutation_is_rejected_by_real_verification` も維持）
- baseline: PASS（B7）
- mutant: **NOT-COUNTED**。M05 と同じく `encode_public_values` が `InvalidParameter`
  （`src/spend_u128_prf.rs:1143`）。PRF public columns が未使用になるため
  registration が fail closed する。
- restore: PASS。
- 判定: **NOT-COUNTED / fail-closed**。この fail-closed は
  `t_a06_registration_rejects_an_unused_public_column` で明示的に固定した。§6 #2。

### M09 — Inv3 (P2): 両 PRF の `constrain_instance` 除去

- 変異: `constrain_instance(prf0, PRF0_INDEX)` と `prf1` を削除。
- 対象 test: `P2(t_a06_wrong_instance_is_rejected_by_real_proving)`
- baseline: PASS（B8 / B10）
- fixture: honest witness のまま instance の `prf0` だけを変更して `prove_external`。
  他 instance は正しい。`Err` または `Ok + registry::verify false` を要求する。
- mutant: **FAILED**。`tests/two_path_u128_prf_matrix.rs:331`
  「honest witness with a wrong prf0 instance: an invalid statement was accepted by
  real verification」。
- restore: PASS（97.03 s）、SHA-256 一致。
- 判定: **KILLED**。root 側の instance binding は維持されるため、root では落ちず
  PRF の constrain_instance 欠落だけを検出する。

### M10 — Inv4 (BLS): summand range 除去

- 変異: `rustcrypto-ffi/src/groth16_circuit.rs::bounded_sum` の
  `self.range(value, bits)?;` を削除。
- 対象 test: `PROVER(t_a03_bounded_sum_u128_range_and_conservation_boundaries)`
- baseline: PASS（B2）
- mutant: **FAILED**。`tests/groth16_bls12381_prover.rs:1083`。
  `1 + (-1) = 0`（summand のみ範囲外、保存則と running sum は成立）が satisfied になった。
- restore: PASS、SHA-256 一致。
- 判定: **KILLED**。

### M11 — Inv4 (BLS): running-sum range 除去

- 変異: 同 `bounded_sum` の `self.range(sum, bits)?;` を削除。
- 対象 test: 同上
- baseline: PASS（B2）
- mutant: **FAILED**。`tests/groth16_bls12381_prover.rs:1073`。
  `2^127 + 2^127 = 2^128`（field 上の保存則は成立、sum range のみ違反）が
  satisfied になった。
- restore: PASS。
- 判定: **KILLED**。

### M12 — Inv4 (P1): final carry zero assertion 除去

- 変異: `spend_u128_prf.rs::checked_add_carries` の
  `builder.assert_zero(carries[AMOUNT_LIMBS].clone());` を削除。
- 対象 test: `P1(t_a03_wrapping_final_carry_is_isolated_from_hash_and_conservation)`
- baseline: PASS（B7）
- mutant: **FAILED**。`tests/spend_u128_prf_matrix.rs:643`
  「the wrapping final carry must be rejected by the AIR」。
  `in0=u128::MAX, in1=1` の完全整合 fixture が satisfied になった。
- restore: PASS、SHA-256 一致。
- 判定: **KILLED**。

### M13 — Inv4 (P2): `s_last_carry` gate の無効化

- 変異: `two_path_u128_prf.rs::configure` の
  `vec![s * (carry_in + carry_out)]` を
  `vec![s * (carry_in + carry_out) * Expression::Constant(Fp::ZERO)]` に変更。
- 対象 test: `P2(t_a03_wrapping_carry_conservation_and_fee_range_are_independent)`
- baseline: PASS（B8）
- mutant: **FAILED**。`mock_failure` が `verify()` の `Ok(())` で panic
  （`tests/two_path_u128_prf_matrix.rs:243`、最初の overflow fixture）。
- restore: PASS、SHA-256 一致。
- 判定: **KILLED**。

### M14 — Inv5 (BLS): G2 `batch_check` 除去

- 変異: `Reader::finish` の `G2Affine::batch_check(...)` を削除。
- 対象 test: `PK(non_subgroup_g2_points_are_rejected_in_query_and_vk_slots)`
- baseline: PASS（B5）
- mutant: **FAILED**。`tests/groth16_bls12381_pk_decode_negative.rs:494`。
  `b_g2_query` の非subgroup G2 が status 0（OK）になり、期待 21 と不一致。
- restore: PASS、SHA-256 一致。
- 判定: **KILLED**。

### M15 — Inv5 (BLS): G1 `batch_check` 除去

- 変異: `Reader::finish` の `G1Affine::batch_check(...)` を削除。
- 対象 test: `PK(non_canonical_and_non_subgroup_query_points_are_rejected)`
- baseline: PASS（B5）
- mutant: **FAILED**。`tests/groth16_bls12381_pk_decode_negative.rs:134`。
  非subgroup G1 が status 0 になり、期待 21 と不一致。
- restore: PASS。
- 判定: **KILLED**。

### M16 — Inv6 (BLS): `prove_prepared` の circuit digest check 除去

- 変異: `prepared.circuit_digest != circuit.digest()` の VERSION_MISMATCH 検査を削除。
- 対象 test: `PROVER(prepared_key_roundtrip_matches_prove_and_binds_circuit)`
- baseline: PASS（B3）
- mutant: **FAILED**。`tests/groth16_bls12381_prover.rs:1590`。
  wrong circuit の `prove_prepared` が `Err(32)` ではなく `Err(25)` になった。
- restore: PASS、SHA-256 一致。
- 判定: **KILLED（status contract）**。
- 注意: digest pin を外しても、後段の query 長検査が `INVALID` (25) で拒否する。
  受理には至らない。本 test は「pin が返す status 32」を固定しているため、
  status レベルの kill として記録する。proof 受理の kill ではない。

### M17 — Inv6 (P2): `verify_pinned` の VK digest 比較除去

- 変異: `rustcrypto-ffi/src/zakura/registry.rs` の
  `digest_eq(&prepared.vk_digest, expected_vk_digest)` 検査を削除。
- 対象 test: `P2(tampered_proof_wrong_vk_handle_and_descriptor_are_rejected)`
- baseline: PASS（B8）
- mutant: **FAILED**。`tests/two_path_u128_prf_matrix.rs:698`。
  wrong VK digest が `Err(VerifyingKeyMismatch)` ではなく `Ok(true)` になった。
- restore: PASS、SHA-256 一致。
- 判定: **KILLED**。

### M18 — Inv7: `PreparedEntryInner::drop` の reservation 返却除去

- 変異: `PreparedEntryInner::drop` の
  `state.memory_bytes = state.memory_bytes.saturating_sub(self.reservation_bytes);`
  を削除。
- 対象 test: `MEM(prepare_charges_memory_and_release_or_clear_returns_to_zero)`
- baseline: PASS（B6）
- mutant: **FAILED**。`tests/groth16_bls12381_prepared_memory.rs:239`。
  release 後の `prepared_memory_bytes()` が 0 ではなく 6220。
- restore: PASS、SHA-256 一致。
- 判定: **KILLED**。

### M19 — Inv7: prepared memory budget の除去

- 変異: `rustcrypto-ffi/src/groth16_bls12381_prover.rs` の memory 予算判定を
  2 箇所とも除去する。
  - `reserve_prepared_memory` の
    `state.memory_bytes.saturating_add(reservation) > prepared_memory_limit_bytes()`
  - `prepare` の decode 後 re-check の
    `state.memory_bytes > prepared_memory_limit_bytes()`
- 対象 test: `BLS(t_a06_memory_budget_rejects_a_second_prepare_below_the_handle_cap)`
- 前提: production の `MAX_PREPARED_MEMORY_BYTES = 384 MiB` は変更しない。
  test-only feature `groth16-bls12381-test-hooks` の
  `set_prepared_memory_limit_for_tests` で limit を
  `reservation_bytes * 1.5`（square circuit の 6,220 B reservation で 9,330 B）に下げる。
  square circuit の 1 key は通り、2 個目は count cap (8) と envelope cap (64 MiB) に
  達する前に memory budget だけを超える。
- baseline: PASS（B6h / B11）。1 個目 OK、2 個目 `RESOURCE_LIMIT` (28)、
  失敗分の rollback 後も count 1 / bytes 1 envelope / memory 1 reservation、
  release 後 0/0/0。
- mutant: **FAILED**。2 個目の `prepare` が `RUSTCRYPTO_OK` (0) を返し、
  期待 `RUSTCRYPTO_ERR_RESOURCE_LIMIT` (28) と不一致。
- restore: PASS（0.03 s）、SHA-256 一致。
- 判定: **KILLED**。
- 注意: memory 予算は「decode 前の予約」と「decode 後の競合 re-check」の 2 箇所に
  同じ budget として実装されている。予約側だけを外す変異は後段 re-check が同じ
  累積値を見るため単独では RESOURCE_LIMIT のままになる。本 evidence は
  budget 全体（両箇所）を無効化した変異を対象にし、test が memory budget の
  有無そのものを区別できることを示す。これは security check の弱体化ではなく、
  同一不変条件の 2 実装点をまとめた変異である。

## 5. 復元と混入検査

- 復元は `/tmp/opencode/t06b/backup/` から `cp -p` し、`touch` 後に SHA-256 を比較した。
  mutation 対象 3 ファイルすべて baseline と一致（§2.1、
  `/tmp/opencode/t06b/baseline-sha256.txt` の `sha256sum -c` が OK）。
- 各 mutation の restore 後に同一 test を再実行し PASS を確認した（§4 の restore 行）。
- `/application` の source/test は mutation 中も変更していない。一時コピー側だけを
  書き換え、復元後に共有 target の artifact も baseline source で再ビルドした。
- `/application` では `git diff --check` が出力なし（exit 0）。
- `/application` の source/test/CI への mutation 混入はない。test-only hook は
  `groth16-bls12381-test-hooks` feature 配下で、production の既定値
  `MAX_PREPARED_MEMORY_BYTES = 384 MiB` と feature なしビルドの挙動を変えない。
- mutation patch・変異 source・生成鍵・弱体化 fixture は `/application` に
  置いていない。patch は `/tmp/opencode/t06b/patches/` のみ。
- `git add` / `git commit` は実行していない。

## 6. 残課題（not-counted / 未測定）

**survived は 0**。以下は killed に数えない項目と、未測定・対象外の記録。

1. ~~P1 Merkle direction booleanity の分離不足~~ — **解消（M02 killed）**。
   `t_a06_direction_booleanity_is_isolated_when_sibling_equals_current` が
   sibling == current の fixture で booleanity だけを違反させる。
2. **P1 root/PRF public binding は registration が fail-closed（M05/M08 not-counted）**
   - `application::registration` が未使用 public column を拒否するため、binding 除去は
     `InvalidParameter` で止まる。対象 assertion の FAIL ではないので killed にしない。
   - この fail-closed は `t_a06_registration_rejects_an_unused_public_column` で固定した
     （未使用 public の AIR は `InvalidParameter`、両方参照する対照 AIR は登録成功）。
3. ~~P2 instance binding の負例が verify-only~~ — **解消（M06/M09 killed）**。
   `t_a06_wrong_instance_is_rejected_by_real_proving` が wrong root / wrong prf0 で
   実 `prove_external` を呼び、`Err` または `Ok + verify false` を要求する。
4. ~~BLS prepared memory cap の独立負例が無い~~ — **解消（M19 killed）**。
   `groth16-bls12381-test-hooks` の small limit で count cap に依存せず
   memory budget だけを超える。Browser 側の 64 MiB cap は引き続き未測定（native 代表）。
5. **M04 の変異は `equal` op 全体（root binding 以外も弱める）**
   - BLS gadget 内に root equality が無いための代用。より狭い変異としては、
     `merkle_root32_var` の最終レベルを固定順序にする、または root 専用の wrapper
     binding を test 内で検査する方法が考えられる。本作業では M04 の失敗が
     Merkle root の最初の負例であることを確認して killed とした。
6. **BLS key binding の負例は KAT 依存（M07 INVALID / M07b killed）**
   - key を capacity から外すと honest 出力も変わるため、key mutation の負例だけでは
     killed にできない。KAT が key/domain/context の関数を固定している。
7. **未測定**
   - Prepared Key の Browser（WASM linear memory）側は native 代表のみ。
     S07 の Browser 2 Workers × 120 cycles の既存 evidence を流用せず、T-A06 の
     mutation は native で実施した。
   - 乱数 seed・並列度・cold cache の統制はしていない。単一マシン・単一 run の
     機能 evidence であり、性能値ではない。
   - 上流 crate 内部（arkworks / plonky3 / halo2 の permutation 等）は変更していない。
     対象は本 repo の wrapper/gadget/AIR/circuit/registry の binding に限定した。
   - 一般化した mutation framework の新規開発は行っていない（非目標）。

## 7. 実行コマンド一覧（再現用）

```sh
# 一時コピー
mkdir -p /tmp/opencode/t06-work2
cd /application
tar --exclude=./rustcrypto-ffi/target \
    --exclude=./examples/plonky3-external-air/target \
    --exclude=./examples/zakura-external-circuit/target \
    --exclude='./**/node_modules' --exclude='./dist' --exclude=./.git \
    -cf - . | tar -xf - -C /tmp/opencode/t06-work2

# BLS
cd /tmp/opencode/t06-work2/rustcrypto-ffi
CARGO_TARGET_DIR=/application/rustcrypto-ffi/target \
  cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_hash
CARGO_TARGET_DIR=/application/rustcrypto-ffi/target \
  cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_prover <test> -- --exact
CARGO_TARGET_DIR=/application/rustcrypto-ffi/target \
  cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_pk_decode_negative
# production 既定値（hooks なし）
CARGO_TARGET_DIR=/application/rustcrypto-ffi/target \
  cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_prepared_memory
# T-A06 M19（hooks あり）
CARGO_TARGET_DIR=/application/rustcrypto-ffi/target \
  cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover,groth16-bls12381-test-hooks \
  --test groth16_bls12381_prepared_memory \
  t_a06_memory_budget_rejects_a_second_prepare_below_the_handle_cap -- --exact

# P1
cd /tmp/opencode/t06-work2/examples/plonky3-external-air
CARGO_TARGET_DIR=/application/examples/plonky3-external-air/target \
  cargo test --locked --test spend_u128_prf_matrix
CARGO_TARGET_DIR=/application/examples/plonky3-external-air/target \
  cargo test --locked --test spend_u128_prf_matrix \
  t_a06_direction_booleanity_is_isolated_when_sibling_equals_current -- --exact

# P2
cd /tmp/opencode/t06-work2/examples/zakura-external-circuit
CARGO_TARGET_DIR=/application/examples/zakura-external-circuit/target \
  cargo test --locked --test two_path_u128_prf_matrix

# mutation 適用 / 復元（M02/M06/M09/M19）
python3 /tmp/opencode/t06b/mutate.py M02   # 一時コピーの P1 source を変異
cp -p /tmp/opencode/t06b/backup/spend_u128_prf.rs \
  /tmp/opencode/t06-work2/examples/plonky3-external-air/src/spend_u128_prf.rs
```

mutation の適用は `/tmp/opencode/t06b/mutate.py`、patch は
`/tmp/opencode/t06b/patches/*.patch`、ログは `/tmp/opencode/t06b/logs/*.log`、
baseline/復元 SHA-256 は `/tmp/opencode/t06b/baseline-sha256.txt` に保存した。
M06/M09 の restore は `backup/two_path_u128_prf.rs`、M19 は
`backup/groth16_bls12381_prover.rs` を同じ方法で戻す。
