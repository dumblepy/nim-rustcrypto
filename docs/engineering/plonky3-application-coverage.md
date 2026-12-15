# Plonky3 application AIR 制約カバレッジ（profile `0x50330003` revision 1）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


- 日付: 2026-12-04
- 対象 profile: `0x5033_0003` revision 1（[application spec](plonky3-application-spec.md)）
- 旧 application identity（`0x5033_0002` / 1、`0x5033_0002` / 2、
  `0x5033_0003` / 3）は retired であり、body decode 前に拒否する。本表の
  制約・shape は現行 identity に適用される。以下のテスト関数・測定・fixture の
  記述には cutover 前の作業時点（旧 `0x5033_0002` / 2）の履歴を含む。
- 対象コード: `rustcrypto-ffi/src/plonky3/{application,engine,application_ffi,application_hash,application_merkle,application_uint,codec,descriptor}.rs`、`examples/plonky3-external-air/src/{lib,deposit,merkle_pair,spend,ffi}.rs`
- 位置づけ: **experimental 実装の内部記録**。監査済み・本番保証の資料ではない。
- 本表はソースとテスト関数の記載に基づく。全テストを再実行して結果を取得した
  記録ではない。
- 旧 profile `0x50330001` の 9 AIR は
  [plonky3-constraint-coverage](plonky3-constraint-coverage.md) を参照する。本表は
  新 application AIR（DepositLike / Spend）と共通 gadget のみを扱う。

> **責務境界（Branch 107 / [ADR-0108](../adr/ADR-0108-plonky3-air-framework-boundary.md) /
> [ADR-0109](../adr/ADR-0109-plonky3-air-framework-ownership.md)）:**
> 本表の DepositLike / SpendLike と、その fixture・registry・C ABI・Nim adapter
> は **example / consumer 所有**の参照実装である。library の通常 `plonky3`
> build は固定 AIR を含まない。固定 v1 の 9 AIR は独立した
> `examples/plonky3-legacy-air` package が所有する。したがって本表の制約
> coverage は「library 標準 AIR の保証」ではなく、example 実装と再利用 gadget
> の回帰記録として読む。
>
> Branch 107 P3 で library の旧 Nim application 互換 API は完全削除した。
> 固定 C ABI の raw 宣言は
> `examples/plonky3-external-air/nim/plonky3_app_raw.nim`、archive link と
> provider hook は `plonky3_app_example_provider.nim`、固定 marker / schema は
> `plonky3_app_example.nim` が所有する。library 側に compat module / type /
> alias / 旧 define は無い。
> 別 AIR ID / revision / schema を持つ独立 consumer の coverage は F4 の
> real WASM / Git consumer gate で補完し、library 標準 AIR の保証とはしない。

凡例:

| 記号 | 意味 |
|---|---|
| ◎ | honest trace の通過と、対象を改変した trace/proof の拒否をテストが直接確認 |
| ○ | 制約対象の値・再計算・長さをテストが直接検査（負例ではない） |
| △ | honest 通過、prove/verify、witness 生成時の拒否などを経由した間接確認 |
| × | 対象を狙ったテストがない |
| — | その AIR/gadget に該当する制約がない |

**重要な前提**

1. `application::validate_proof` / `validate_public` は envelope・shape・canonical
   encoding の構造検査であり、**verify ではない**
   （`application.rs:295`–`315`）。`validate_proof` が `OK` でも暗号検証成功を
   意味しない。
2. `application::prove` の `check_all_constraints`（`application.rs:358`）は
   prover ホスト側の事前検査である。悪意ある prover はこれを迂回できるため、
   **ホスト側検査だけでは不十分**で、最終的な受理は AIR 制約 + upstream verifier
   で決まる。`recomputed_wrong_capacity_cannot_verify` は、制約違反 trace から
   release prover で proof を作っても verify が拒否することを確認している。
3. 負例の多くは `check_all_constraints` の panic/Err を確認する。最初に発火した
   制約を単離したとは限らないため、◎ は「その改変が最終的に拒否される」ことの
   確認として読む。

---

## 1. Gadget 別マトリクス

### 1.1 Boolean / select / zero / distinct / equality

実装: `application_uint.rs`

| 機能 | 実装 | honest 確認 | 単離負例・検査 |
|---|---|---|---|
| boolean（bit/flag） | `assert_range_16`（`88`–`102`）、`assert_bool`（各所） | `canonical_byte_and_full_integer_boundaries`、`select_and_distinct_constrain_flags_inverses_and_all_outputs` | `altered_range_carry_borrow_and_public_limbs_are_rejected` が operand の bit を `2` にして拒否。`select_and_distinct...` が flag 列を改変して拒否 |
| select | `assert_select`（`181`–`196`）、`out = left + flag*(right-left)` を全 limb | `select_and_distinct_constrain_flags_inverses_and_all_outputs`（flag=0/1、cancel する 2 limb） | 同テストが `out` 列 4/5 と flag 列 6 を +1 して拒否。flag=2 は boolean 制約 |
| zero test | `assert_zero_test`（`198`–`209`）: `z` boolean、`x*z=0`、`x*inv=1-z`、`z*inv=0` | 同上、`fill_all_zero`（`211`–`228`） | 同テストが zero flag（7/8）、inverse（9/10）、prefix（11–13）を改変して拒否。zero でない値に inverse を入れる非 canonical も拒否（`603`–`604`） |
| distinct / all-zero | `assert_all_zero`（`230`–`259`）: limb ごとの差の zero flag を prefix AND | `select_and_distinct...` が `[1, -1]` の cancel する差を「非ゼロ」と判定 | 同テストが `left == right` の場合を拒否。limb 和ではなく limb ごとの差を使うため field cancellation で誤判定しない |
| equality | `assert_equal`（`161`–`166`）、`assert_equal_if`（`168`–`179`） | `select_and_distinct...`（flag=1 で right==out）、`ArithmeticAir` の public 束縛 | 同テストが `out`/flag を改変して拒否。単独 equality AIR は未提供（helper のみ） |

- これらは単一 row の gadget helper で、AIR としての合成は DepositLike / Spend が行う。
- `assert_all_zero` の prefix 連鎖は degree を入力幅に依存させない。

### 1.2 uint16 range / checked add / checked sub / multi-term

実装: `application_uint.rs`

| 機能 | 実装 | honest 確認 | 単離負例・検査 |
|---|---|---|---|
| 16-bit range | `assert_range_16`（`88`–`102`）、`decode_limbs`/`encode_limbs`（`23`–`42`） | `canonical_byte_and_full_integer_boundaries` が u64/u80/u128/u160/bytes32 の各幅と `0,1,65535,65536,p−1,p,u64::MAX` を確認。`p_boundary_proof_uses_full_width_public_limbs` が `p−1+1` を prove/verify | 同テストが bit 列を `2` にして拒否。witness 型が `u16` のため「65536 の limb」は生成できない |
| checked add | `assert_checked_add`（`140`–`148`）、`fill_checked_add`（`71`–`77`） | `canonical_byte_and_full_integer_boundaries`、`p_boundary_proof_uses_full_width_public_limbs` | `altered_range_carry_borrow_and_public_limbs_are_rejected` が中間 carry を 0、終端 carry を 1 にして拒否。`recomputed_wrapping_traces_violate_only_terminal_flag` が各幅の最大値 + 1（N=4,5,8,10）の wrapping trace で失敗が終端 flag のみであることを確認 |
| checked sub | `assert_checked_sub`（`151`–`159`）、`fill_checked_sub`（`80`–`86`） | `ArithmeticAir` の `sum − c = partial`、`canonical_byte...` | `altered...` が borrow を改変。`recomputed_wrapping...` が `0 − 1` の underflow を終端 flag のみで拒否 |
| multi-term sum | `ArithmeticAir`（`289`–`332`）: `a+b=partial`、`partial+c=sum`、`sum−c=partial` | `arithmetic_row` + `passes` を各テストが使用 | `altered...` が public `sum` の各 limb を +1 して拒否。`p_boundary...` が誤 public で verify 拒否 |
| wraparound / alias | 全 limb を整数として拘束し field へ reduction しない | `canonical_byte...` が `p` と `u64::MAX` を別整数として round-trip | `altered...` が `p` の limb 列を public に置いた zero row を拒否（`p ≡ 0` の alias 拒否） |
| native 等価性 | `fill_checked_*` | `native_limb_arithmetic_agrees_with_checked_u128`（512 random pair で `checked_add/sub` と一致） | — |

- 加算の両辺は `2*65536−1 < p` なので field alias はない。borrow 版も同様。
- 3 項以上は pairwise checked add を連鎖させ、途中値も range 拘束する。
- `recomputed_wrapping_traces_violate_only_terminal_flag` は「range と limb 等式は
  満たすが終端 flag だけが違反する」trace を作るため、carry/borrow の単離負例として
  最も強い。

### 1.3 Poseidon2 multi-block sponge

実装: `application_hash.rs`（`SpongeLayout`、`air.rs` の round 評価）

| 対象 | 実装 | honest 確認 | 単離負例・検査 |
|---|---|---|---|
| KAT / padding 長 | `SpongeLayout::new`（`50`–`59`）、`blocks = len/8 + 1`（`69`–`75`） | `canonical_vectors_match_native_bytes_and_air` が長さ 0/1/7/8/9/16/17 の 7 ベクトルを native/byte/AIR で一致 | `domain_and_length_are_bound_and_byte_transport_is_canonical` が rate の message に 0 を 1 個追加すると digest が変わることを確認（native） |
| 終端・padding | 位置 `message_len` に 1、以降 0（`94`–`101`） | 上記 KAT（empty も full terminal block） | `fully_recomputed_wrong_inputs_and_round_outputs_fail_constraints` が block 1 の terminal bit（`1,0,0`）と padding rate lane（`1,0,7`）を改変し、後続 round と digest を再計算しても拒否 |
| capacity / IV | `iv()`（`86`–`92`）: tag、domain、length、0 | `canonical_vectors...`、`sponge_stark_verifies_against_independent_expected_digest` | `fully_recomputed...` が block 0 の tag（`RATE`）、domain（`RATE+1`）、length（`RATE+2`）、capacity tail（`RATE+3`）を個別に改変して拒否。`recomputed_wrong_capacity_cannot_verify` は release で wrong capacity の proof が verify 拒否されることを確認 |
| domain / length binding | tag + domain + message_len を capacity に置く | `domain_and_length_are_bound...`（domain 変更・長さ変更で digest 変化） | 上記 AIR 負例（`RATE+1`、`RATE+2`） |
| 全 round | `eval_hash_core` を各 block で呼ぶ（`164`） | `canonical_vectors...`、`sponge_stark...` | `fully_recomputed...` が round 1 の lane 5 を改変し、以降の round を再計算しても拒否 |
| block link / state copy | `previous = cols[HASH_COLS−12..]`（`165`）、吸収（`150`–`163`） | 複数 block の KAT（16/17） | `fully_recomputed...` が block 1 の state lane 0（`1,0,0`）と capacity copy（`1,0,RATE+3`）を改変して拒否 |
| 未使用 lane | absorb は rate の該当 lane のみ、capacity は IV 固定 | capacity tail 負例 | capacity tail 以外の「使われない rate lane」専用の負例はない（padding lane 負例が近い） |
| 入力 binding | `message` を `AB::Expr` で受け、`expected += value`（`154`–`161`） | `canonical_vectors...` | `fully_recomputed...` が block 0 lane 0 の message を改変して拒否 |
| digest 全 limb | `digest_offset()` の 4 列 | `sponge_stark...` が 4 limb を public に束縛 | `fully_recomputed...` が expected の 4 limb を 1 つずつ +1 して拒否 |
| byte transport | `sponge_bytes`（`178`–`186`）、`merkle_compress_bytes`（`197`–`202`） | `canonical_vectors...`、`domain_and_length...` | `domain_and_length...` が `p`、7-byte 部分要素、8,193 fields、非 canonical digest limb を拒否 |

- `witness[..]` の noncanonical は `sponge_bytes` / `merkle_compress_bytes` が
  `None` を返す。C ABI では sponge が `INVALID_LENGTH`、merkle が
  `INVALID_FIELD_ELEMENT` になる（status の不一致は spec §10）。
- `recomputed_wrong_capacity_cannot_verify` は
  `#[cfg(all(not(feature = "plonky3-verify-only"), not(debug_assertions)))]` のため、
  debug test では実行されない。

### 1.4 Merkle depth32 / 独立 2-path / dummy / direction

実装: `application_merkle.rs`（単一路径 core `MerklePathLayout` / `MerkleSchedule<DEPTH>`）と `examples/plonky3-external-air/src/merkle_pair.rs`（2 path・共有 root・dummy policy）

| 対象 | 実装 | honest 確認 | 単離負例・検査 |
|---|---|---|---|
| depth 32 固定 | core の `MerkleSchedule<MERKLE_DEPTH>` と policy `write`/`eval` | `Spend` の `independent_paths_and_amount_conservation` が 128-row trace 全体を `check_all_constraints` で通過 | `merkle_early_terminal_and_shortened_step_violate_fixed_depth` が早期 ACTIVE/TERMINAL 変更、STEP 再ラベルによる短縮、post-terminal sibling 非ゼロを `check_all_constraints` で拒否 |
| 2 本の独立 path | core lane を policy が 2 本合成（current/sibling/direction/policy 列） | `independent_paths_and_amount_conservation`（level 31 で合流する 2 path、別 sibling/方向） | `altered_paths_with_recomputed_hashes_fail_at_each_level` が lane 0/1 の各 level の sibling byte（`level*32+8`）を改変し、hash を再計算しても拒否 |
| direction | core `eval_lane` の boolean + ordered select | 上記 honest trace（両方向を含む） | `altered_paths_with_recomputed_hashes_fail_at_each_level` が各 level の direction byte（`1024+level`）を反転して拒否。`direction=2` は witness の `decode_witness` が `InvalidWitness`（`spend.rs:412`–`416`）で拒否し、`direction_byte_two_is_rejected_by_witness_and_trace_boolean` が trace の direction 列を直接 2 に改変しても boolean 制約で拒否することを確認 |
| leaf 束縛 | Spend が note commitment を leaf に束縛（`spend.rs:344`–`358`） | `every_private_note_word_is_bound_after_hash_recomputation` が 4 note × key/rho/amount を改変して拒否 | 同テスト。level 0 の leaf 単独改変ではないが、leaf 由来の root 不一致として拒否 |
| root | terminal row で digest = public root。core は per-path root を受け、policy が共有 root を渡す | `independent_paths...` | `independent_paths...` が `root` の 4 limb を含む全 27 public を +1 して verify/constraints 両方で拒否 |
| dummy = 1（honest） | policy が dummy 時は current/sibling/direction と note を 0 に固定（`merkle_pair.rs`、`spend.rs:292`–`303`） | `honest_dummy_input_lane_proves_with_recomputed_root` が valid lane から root を再計算し、dummy lane を AIR のゼロ入力経路として `prove`→`verify` する | `dummy_lane_with_nonzero_note_word_or_amount_is_rejected` が dummy の key/amount を非ゼロにし、tag hash row も再計算したうえで拒否。dummy は資産の membership claim を持たず、ゼロ鎖に固定されるため実資産消費へ転用できない（`Spend` は dummy lane の terminal digest を public root に束縛しない） |
| dummy の transition | policy が dummy を次行へ copy | 上記 honest dummy が 32 段のゼロ鎖を通す | 同テスト（boolean と入力ゼロ条件） |
| padding row | core は `when(1-active)` で lane の core 列を 0、policy は残りの lane 列も 0 | honest trace に padding を含む | `merkle_padding_row_lane_cells_are_constrained` が row 33/100 の current/sibling/hash を各1セル変更して拒否 |
| 未使用列 | core の inactive lane zero と policy の dummy zero | 同上 | `merkle_unused_lane_selector_and_zero_cells_are_constrained` が lane 内 `DUMMY` セレクタと dummy lane のゼロ sibling を変更して拒否 |

- `application_merkle.rs` 自身のテストは core の
  `schedule_requires_a_terminal_row_and_valid_steps` と
  `writes_only_core_columns_and_rejects_short_lanes` で、depth/steps、short lane、
  ordered hash を確認する。2 path・共有 root・dummy の honest/negative は
  example policy `merkle_pair.rs` と Spend 経由で確認する。
- Spend の fixture は 2 本の path を level 31 で合流させる合成 tree であり、
  「隣接 leaf の共有 path」ではない。実 tree の leaf index を主張しない。

### 1.5 DepositLike（air 3/1）

実装: `examples/plonky3-external-air/src/deposit.rs`

| 対象 | 実装 | honest 確認 | 単離負例・検査 |
|---|---|---|---|
| 全体 | 3 active rows（0 range、1 commitment、127 receipt） | `deposit_proves_full_width_amount_and_binds_every_public_limb`（prove/validate/verify）、`modified_rows_cannot_bypass_copy_range_or_padding_constraints`（`check_all_constraints`） | — |
| public 全 17 field | `bind`（`141`–`151`）と public 参照 | 同上 | 同テストが 17 field を 1 つずつ改変し、すべて `VerificationFailed`。amount limb は 0 にして limb 上限を維持 |
| private range | row 0 の 24 limb × 16 bit（`180`–`188`） | fixture は全 amount byte 0xff | range 単独負例はない（witness 型が `u16`） |
| private 非ゼロ | 3 群の limb 和 × inverse（`183`–`189`） | fixture | `zero_amount_rejected_after_recomputing_hashes` が amount を 0 にし、public を再計算しても constraints 拒否 + `prove` が `InvalidWitness` |
| commitment | domain 0x1001、25-field sponge（`216`–`221`） | 上記 honest | `modified_rows_cannot_bypass...` が `PAYLOAD` 列（`deposit.rs:388`–`391`）を改変して拒否 |
| receipt | domain 0x1002、13-field sponge（`226`–`229`） | 上記 honest | `last_row_receipt_digest_limb_is_bound` が row 127、`row_one_commitment_digest_limbs_are_bound_individually` が row 1 の commitment 4 limb を各1セル変更して拒否 |
| row 0→1 copy | 全 private 列を `next[col]` と比較（`195`–`197`） | 上記 honest | `modified_rows...` が別 witness で作った row 1 に row 0 だけ戻した mixed trace を拒否（copy 制約） |
| padding 0 | `when(1-first-last-commit)` で `LIMB_COLUMNS..` を 0（`239`–`242`） | 上記 | 同テストの row 2 PAYLOAD 改変が padding 負例 |
| amount overflow | 概念なし（合計しない） | — | — |

### 1.6 Spend（air 4/1）

実装: `examples/plonky3-external-air/src/spend.rs`

| 対象 | 実装 | honest 確認 | 単離負例・検査 |
|---|---|---|---|
| 全体 | 6 hash rows + 32 Merkle rows + padding | `independent_paths_and_amount_conservation`（constraints + prove/verify） | — |
| public 全 27 field | public 参照（`CONTEXT`…`EXPIRY`） | 上記 | 同テストが 27 field を 1 つずつ +1 し、verify と constraints の両方で拒否 |
| note commitment（4 note） | `COMMIT`（7 fields、domain 0x1010） | 上記 | `every_private_note_word_is_bound_after_hash_recomputation` が 4 note × key/rho/amount の各先頭 byte を改変し、全 hash を再構築しても拒否 |
| spend tag（2 tag） | `TAG`（7 fields、domain 0x1011） | 上記 | 上記の key/rho 改変が tag にも波及 |
| tag の distinct | `assert_all_zero` + `assert_zero`（`331`–`341`） | honest fixture は tag が異なる | `equal_spend_tags_fail_distinctness_with_recomputed_hash_rows` が note0/note1 を同一にし、tag digest と tag hash row を整合させたまま `tag_0 == tag_1` を構築し、distinctness 制約のみで拒否することを確認 |
| 2 path | `MerklePairLayout`（§1.4） | 上記 | `altered_paths_with_recomputed_hashes_fail_at_each_level` が各 level |
| 金額保存 | 3 つの checked add（`314`–`330`） | 上記（100+30 = 77+50+3） | `amount_overflow_and_underflow_are_rejected` が入力合計 > `u64::MAX` で `build_trace` が `InvalidWitness`、出力合計 > 入力合計で constraints 失敗・`prove` 拒否を確認 |
| fee public | `public[FEE..FEE+4]` を 5 番目の amount operand に（`303`–`313`） | 上記 | 27 public 改変ループに含まれる |
| recipient / expiry | tag message に含める（`235`–`246`） | 上記 | 27 public 改変ループに含まれる |
| dummy | §1.4 | `honest_dummy_input_lane_proves_with_recomputed_root` | `dummy_lane_with_nonzero_note_word_or_amount_is_rejected`（§1.4） |
| padding 0 | `when(1-hash_active)` で private/hash 列 0、`when(1-first)` で amount 列 0（`270`–`288`） | honest trace | `spend_padding_row_private_hash_and_amount_cells_are_constrained` が row 100 の private/hash/amount/range bit を各1セル変更して拒否 |

---

## 2. 負例カテゴリ別マトリクス

| カテゴリ | 状態 | 実際のテスト / 備考 |
|---|---|---|
| carry 改変 | ◎ | `altered_range_carry_borrow_and_public_limbs_are_rejected`（add chain の中間/終端） |
| borrow 改変 | ◎ | 同テスト（sub chain の終端 borrow） |
| 加算 overflow | ◎ | `recomputed_wrapping_traces_violate_only_terminal_flag` |
| 減算 underflow | ◎ | 同テスト |
| field wraparound / alias | ◎ | `altered...` の `p` alias 拒否、`canonical_byte...` の全域整数 |
| range bit 非 boolean | ◎ | `altered...` の bit=2 |
| public limb 改変 | ◎ | `altered...` が全 public limb、Deposit が全 17、Spend が全 27 |
| select flag 改変 | ◎ | `select_and_distinct_constrain_flags_inverses_and_all_outputs` |
| zero flag / inverse 改変 | ◎ | 同テスト（7–13 列） |
| distinct（cancel する差） | ◎ | 同テスト（`[1,−1]`、`left==right` 拒否） |
| sponge padding（terminal / rate） | ◎ | `fully_recomputed_wrong_inputs_and_round_outputs_fail_constraints`（`1,0,0` は terminal bit かつ block 1 の先頭 state、`1,0,7` は padding rate lane） |
| sponge capacity / IV / domain / length | ◎ | 同テスト（`RATE`、`RATE+1`、`RATE+2`、`RATE+3`）+ `recomputed_wrong_capacity_cannot_verify` |
| sponge round output 再計算 | ◎ | 同テスト（`0,1,5`） |
| sponge block link / copy | ◎ | 同テスト（`1,0,0`、`1,0,RATE+3`） |
| sponge digest 全 limb | ◎ | 同テスト（4 limb を each +1） |
| sponge 未使用 rate lane | △ | padding lane（`1,0,7`）のみ。明示的な未使用 lane 負例はない |
| Merkle 別 leaf | △ | `every_private_note_word...`（note 改変 → leaf/root 不一致）。level 0 leaf 単独改変ではない |
| Merkle 別 path（各 level） | ◎ | `altered_paths_with_recomputed_hashes_fail_at_each_level`（両 lane × 32 level の sibling） |
| Merkle 別 direction（各 level） | ◎ | 同テスト（両 lane × 32 level の direction byte） |
| Merkle 別 root | ◎ | `independent_paths_and_amount_conservation`（root 4 limb を含む） |
| Merkle direction=2 | ◎ | `direction_byte_two_is_rejected_by_witness_and_trace_boolean`（witness decode と trace 直接の boolean 制約の両方） |
| Merkle dummy nonzero | ◎ | `dummy_lane_with_nonzero_note_word_or_amount_is_rejected`。honest dummy は `honest_dummy_input_lane_proves_with_recomputed_root` |
| Merkle padding row | ◎ | `merkle_padding_row_lane_cells_are_constrained` |
| Deposit amount 非ゼロ | ◎ | `zero_amount_rejected_after_recomputing_hashes` |
| Deposit copy 制約 | ◎ | `modified_rows_cannot_bypass_copy_range_or_padding_constraints` |
| Deposit padding row | ◎ | 同テスト（row 2 の PAYLOAD 改変） |
| Deposit 全 public | ◎ | `deposit_proves_full_width_amount_and_binds_every_public_limb`、`row_one_commitment_digest_limbs_are_bound_individually` |
| Spend 金額保存 | ◎ | `amount_overflow_and_underflow_are_rejected`（overflow と sum 不一致を単離） |
| Spend tag distinct | ◎ | `equal_spend_tags_fail_distinctness_with_recomputed_hash_rows` |
| Spend 全 public | ◎ | `independent_paths_and_amount_conservation`、`spend_padding_row_private_hash_and_amount_cells_are_constrained` |
| envelope / descriptor / cross AIR | ◎ | `descriptor.rs` の 5 テスト、`codec.rs` の 4 テスト、`lib.rs` の relabel テスト、`ffi.rs` の unknown AIR テスト |
| FFI null / short / overlap / overflow | ◎ | `application_ffi.rs` の 4 テスト、`examples/.../ffi.rs` の 3 テスト |

---

## 3. 構造検査と暗号検証の区別（証跡）

- `validate_proof` は `envelope_body` + `decode_body` のみ
  （`application.rs:301`–`315`）。`validate_public` は public body の decode のみ
  （`295`–`299`）。
- `external_statement_is_bound_to_its_identity_and_expected_values`
  （`examples/plonky3-external-air/src/lib.rs:132`）は、別 AIR の header と digest に
  relabel した proof が `validate_proof::<OtherSquare>` を通過するが、
  `verify::<OtherSquare>` は `VerificationFailed` になることを確認する。
  これが「構造 validate ≠ verify」の直接証跡である。
- `sponge_stark_verifies_against_independent_expected_digest` は、正しい proof が
  独立 expected digest で verify され、digest 1 limb 改変で拒否されることを確認。
- `recomputed_wrong_capacity_cannot_verify` は、prover ホストの constraint check を
  迂回した（release の）proof でも upstream verifier が拒否することを確認。
  host-only の検査が最終保証にならない根拠。
- `p_boundary_proof_uses_full_width_public_limbs` は、u64 の `p−1 + 1` を
  全幅 public limb で prove/verify し、誤 public を拒否する。

---

## 4. テスト一覧（この profile の追加分）

| ファイル | テスト |
|---|---|
| `application.rs` | `valid_registration_is_cached_and_digest_is_stable`, `registration_rejects_shape_mismatches`, `encoded_public_values_use_the_registered_digest` |
| `descriptor.rs` | `canonical_manifest_golden_digest`, `exact_public_body_and_encoding_bounds`, `schema_supports_128_public_fields_and_rejects_129`, `compact_witness_distinguishes_arbitrary_bytes_and_field_digest`, `shape_schema_and_registration_validation` |
| `application_ffi.rs` | `inspect_requires_a_sufficient_buffer_and_does_not_run_the_prover`, `verify_rejects_null_and_nonzero_length_before_verification`, `overlapping_and_overflowing_buffers_are_rejected`, `sponge_and_merkle_report_canonical_digests`, `macro_routes_known_pairs_and_rejects_unknown_pairs`, `max_proof_bytes_comes_from_the_descriptor`, `macro_prove_arm_is_usable_in_prover_builds` |
| `application_hash.rs` | `canonical_vectors_match_native_bytes_and_air`, `domain_and_length_are_bound_and_byte_transport_is_canonical`, `fully_recomputed_wrong_inputs_and_round_outputs_fail_constraints`, `sponge_stark_verifies_against_independent_expected_digest`, `recomputed_wrong_capacity_cannot_verify` |
| `application_merkle.rs` | `schedule_requires_a_terminal_row_and_valid_steps`, `writes_only_core_columns_and_rejects_short_lanes` |
| `application_uint.rs` | `canonical_byte_and_full_integer_boundaries`, `altered_range_carry_borrow_and_public_limbs_are_rejected`, `native_limb_arithmetic_agrees_with_checked_u128`, `recomputed_wrapping_traces_violate_only_terminal_flag`, `select_and_distinct_constrain_flags_inverses_and_all_outputs`, `p_boundary_proof_uses_full_width_public_limbs` |
| `codec.rs` | `pinned_upstream_wire_roundtrips_byte_for_byte`, `malformed_lengths_canonicality_and_budget_are_rejected`, `malformed_nested_length_and_late_invalid_fields_are_rejected`, `bounded_decoder_handles_arbitrary_and_truncated_inputs` |
| `examples/plonky3-external-air/src/lib.rs` | `external_statement_is_bound_to_its_identity_and_expected_values` |
| `examples/plonky3-external-air/src/deposit.rs` | `deposit_proves_full_width_amount_and_binds_every_public_limb`, `modified_rows_cannot_bypass_copy_range_or_padding_constraints`, `last_row_receipt_digest_limb_is_bound`, `row_one_commitment_digest_limbs_are_bound_individually`, `zero_amount_rejected_after_recomputing_hashes` |
| `examples/plonky3-external-air/src/spend.rs` | `independent_paths_and_amount_conservation`, `every_private_note_word_is_bound_after_hash_recomputation`, `altered_paths_with_recomputed_hashes_fail_at_each_level`, `honest_dummy_input_lane_proves_with_recomputed_root`, `dummy_lane_with_nonzero_note_word_or_amount_is_rejected`, `direction_byte_two_is_rejected_by_witness_and_trace_boolean`, `equal_spend_tags_fail_distinctness_with_recomputed_hash_rows`, `amount_overflow_and_underflow_are_rejected`, `merkle_padding_row_lane_cells_are_constrained`, `merkle_unused_lane_selector_and_zero_cells_are_constrained`, `merkle_early_terminal_and_shortened_step_violate_fixed_depth`, `spend_padding_row_private_hash_and_amount_cells_are_constrained` |
| `examples/plonky3-external-air/src/ffi.rs` | `unknown_air_and_revision_are_rejected_before_decoding`, `max_proof_len_is_derived_from_the_registered_descriptors`, `deposit_fixture_round_trips_through_the_c_abi`, `sponge_and_merkle_exports_are_canonical_and_length_checked`, `verify_only_exports_dispatch_without_a_prover` |

`application.rs` は `valid_registration_is_cached_and_digest_is_stable`、`registration_rejects_shape_mismatches`（width/public count/degree/next columns/quotient）、`encoded_public_values_use_the_registered_digest` を持つ。`config.rs` には単体テストがない。`application_ffi.rs` の macro test は local AIR で registry dispatch の既知/未知ペアを検証する。registration は descriptor 単位の thread-local cache を持ち、witness/proof/secret は保持しない。

---

## 5. 未検証・追加すべき負例（未完了タスクではない）

1. Merkle の core は単体テストを持つが、2 path・共有 root・dummy の
   honest/negative は example policy `merkle_pair.rs` と Spend の合成 trace に
   依存する。core/policy の境界を変える場合は Spend の回帰を必須にする。
2. 実 Chromium / PocketIC / benchmark の性能記録は coverage の対象外
   （[ADR-0101](../adr/ADR-0101-plonky3-application.md)）。ただし F4 の
   `ci/test_plonky3_fresh_consumer_web.sh` は real WASM の prove/verify と負例を
   実行 gate として検査する。
3. 独立 consumer（別 AIR ID / revision / schema）は
   `ci/test_plonky3_fresh_air_consumer.sh` の native / Nim verify-only と、
   `ci/test_plonky3_fresh_consumer_web.sh` の real WASM / 負例で検証する。
   実行結果は ADR-0109 の Verification status に記録する。
4. `plonky3` の通常 build に固定 AIR / fixture が含まれないこと、および
   独立 legacy package の固定 v1 回帰が別 build で成立することは
   `ci/test_plonky3_framework_boundary.sh` と `ci/test_plonky3.sh` で検査する。
   Nim install tree の旧 application API / example import / 旧 define は
   `ci/test_plonky3_framework_boundary.sh` が、旧 module / 3 型 / verify-only
   prove hook / missing archive fail-closed は
   `ci/test_plonky3_removed_nim_api.sh` が compile-negative/positive で検査する。
5. 公開 Git commit からの consumer 再現性は
   `ci/test_plonky3_external_git_consumer.sh <full-sha>` で検査する。path 依存の
   成功を Git source の実証とみなさない。

## 6. 更新ルール

- gadget の制約・列・domain・schema を変えたら、§1 と [application spec](plonky3-application-spec.md)
  の両方を更新する。
- 負例を追加したら §1–§2 の記号を実態に合わせる。単離していない負例を ◎ にしない。
- 新しい AIR を登録したら §1.5/§1.6 と registry の shape 表を追加し、fixture と
  C ABI table の更新を確認する。ただし固定 AIR を library の `src/` や Nim の
  case 分岐へ追加しない。新しい AIR は consumer / example crate に置く。
- library の汎用 gadget を変更した場合は、example AIR の descriptor digest が
  変わり得る。consumer の承認済み digest と fixture を再生成し、変更を
  [application spec](plonky3-application-spec.md) §5 と release docs に記録する。
- 固定 v1 の coverage / fixture を変更した場合は、library ではなく
  `examples/plonky3-legacy-air` の test と bundle を更新する。標準
  `rustcrypto-ffi/tools/archives.json` に legacy entry を戻さない。
- 本表の coverage は example / consumer の証跡であり、library 標準配布物の
  security 保証ではない。ADR-0108 / ADR-0109 の境界と矛盾する記述を追加しない。

---

## 7. AIR revision 2 compact AIR の被覆

AIR revision 1 と同じ public/witness schema・hash/domain・関係式を、幅を削減した
layout（DepositV2 width 488、SpendV2 width 570）で実装する。descriptor の
`air_revision=2` と digest で v1 と区別する。

| ファイル | テスト |
|---|---|
| `examples/plonky3-external-air/src/deposit_v2.rs` | `honest_fixture_proves_and_every_public_field_is_bound`, `range_and_limb_copy_rows_reject_mutations`, `zero_key_nonce_and_amount_groups_are_rejected`, `single_hash_round_block_link_and_digest_mutations_are_rejected`, `padding_control_range_link_and_copied_cells_are_constrained` |
| `examples/plonky3-external-air/src/spend_v2.rs` | `honest_fixture_proves_and_every_public_field_is_bound`, `every_private_note_word_is_bound_after_hash_recomputation`, `dummy_input_lane_proves_and_nonzero_dummy_is_rejected`, `every_merkle_level_mutation_with_recomputed_hashes_is_rejected`, `equal_spend_tags_fail_distinctness_with_recomputed_hash_rows`, `amount_overflow_and_underflow_are_rejected`, `range_rows_bind_each_amount_limb_to_its_range_bits`, `padding_control_hash_range_and_copied_cells_are_constrained` |

- v2 は v1 の fixture を入力に、v2 descriptor で expected public を再エンコードして
  prove/verify する。v1/v2 の相互 relabel/revision 不一致は envelope で拒否する。
- 未実施: v2 の独立した新規 witness 生成・Wallet 実回路での再測定。
