# ADR 0101 — 外部 AIR の Plonky3 プロファイルと採用条件

状態 **実験用途のみ。本番採用は保留**

日付 2026-12-01

関連 [ADR 0091](ADR-0091-plonky3.md)、[既存プロファイルの測定](../engineering/benchmarks-plonky3.md)

## 選定

外部 AIR の実験では Goldilocks、5 次拡大体、単一 AIR の `p3-uni-stark`、`HidingFriPcs`、hiding MMCS を用いる。比較基準は ADR 0091 と同じ Poseidon2 width 12、rate 8、capacity 4、digest 4、FRI の blowup 32、48 queries、2 分木。外部 AIR 用の wire と transcript には専用のプロファイル識別子を割り当てる。比較時に hiding、grinding、完全検証を維持する。公開 fixture と合成 witness による評価を対象とする。

検証者は承認済みの記述子と独立に構築した expected public values を信頼する。証明、envelope、witness、呼び出し引数、繰り返し観測される応答は非信頼とする。AIR と transcript を同時に識別するため、プロファイルとアプリケーションを含む記述子の SHA-256 を 16 個の little-endian u16 limbs とし、固定 prefix `RCP3AIR2` に続けて challenger に観測させる。p3 0.8.0 の prover/verifier はこの challenger を clone して typed transcript を初期化し、公開入力も constraint challenge に先立って観測する。記述子 digest はアプリ側の承認済み artifact と照合する。Wallet の転送・二重消費・期限の検査は台帳側で実施する。 [固定版の uni-STARK transcript](https://github.com/Plonky3/Plonky3/blob/a21e3ed42905040ad49c519e402f018381c12d0c/uni-stark/src/transcript.rs)

## 依存関係と上流確認

`cargo metadata --offline --locked --format-version 1 --features plonky3` で p3 系 18 crate が crates.io の 0.8.0 に固定され、MIT OR Apache-2.0 であることを確認した。p3 のローカル patch はない。主要な周辺依存は rand 0.10.1、getrandom 0.4.2、bincode 1.3.3。bincode は MIT、rand/getrandom は MIT OR Apache-2.0。同期更新時は lock、ライセンス、既存 fixture と wire の互換性を再確認する。Cargo 配布物の `.cargo_vcs_info.json` が示す upstream SHA は `a21e3ed42905040ad49c519e402f018381c12d0c`。下表の祖先関係は GitHub 比較 API の `behind_by=0` と merge-base で確認した。 [p3 固定版のソース](https://github.com/Plonky3/Plonky3/tree/a21e3ed42905040ad49c519e402f018381c12d0c)

| 項目 | 固定版への適用と確認 |
|---|---|
| FRI の final polynomial degree | 修正 `e784f44924e12a5a6799f3b03c18d1fa6b1a111e` は固定版の祖先。現行 verifier は `final_poly.len()==params.final_poly_len()` を要求し、回帰テスト `final_poly_length_mismatch` がある。 [GHSA-f69f-5fx9-w9r9](https://github.com/Plonky3/Plonky3/security/advisories/GHSA-f69f-5fx9-w9r9) |
| FRI の shape | 修正 `367f76133c3e614f65e856ef21c4963237d6907d` と後続 #2125 `f3ddc2aa4497e1456f6bebaeb61fda523dbadc68` は固定版の祖先。現行 verifier は期待する fold schedule から round 数を導出し、proof の count と照合する。回帰テスト `commit_phase_openings_count_mismatch` がある。 [GHSA-m23j-cj9m-ppg9](https://github.com/Plonky3/Plonky3/security/advisories/GHSA-m23j-cj9m-ppg9)、[PR #2125](https://github.com/Plonky3/Plonky3/pull/2125) |
| Fiat–Shamir の opening claims | 修正 `b5ec4d96bc752e78990db0707f6b60c4f3d9930a` と typed uni-STARK transcript #2090 `3823086b63ca8796bfd354949e591a23a2c276d5` は固定版の祖先。opening claims を batching challenge より前に吸収する。 [GHSA-vrmm-4mm5-38vm](https://github.com/Plonky3/Plonky3/security/advisories/GHSA-vrmm-4mm5-38vm)、[PR #2090](https://github.com/Plonky3/Plonky3/pull/2090) |
| Grinding | #2048 `1adeb872d122ada103cbf6ec8a00b11d56facffc` と #2106 `07c4c99d5435de43a6146e6297eca4c5a6373ca3` は固定版の祖先。現行 FRI は難易度 0 の witness の正規性を検査する。回帰テスト `noncanonical_pow_witnesses_at_zero_difficulty_are_rejected` がある。 [PR #2048](https://github.com/Plonky3/Plonky3/pull/2048)、[PR #2106](https://github.com/Plonky3/Plonky3/pull/2106) |
| Challenger の異種体 packing | 修正版として 0.4.3 と 0.5.3 が公表されている。固定版では単一体の `DuplexChallenger` を使用し、対象の `MultiField32Challenger` を経由しない。 [GHSA-vj64-rjf3-w3v7](https://github.com/Plonky3/Plonky3/security/advisories/GHSA-vj64-rjf3-w3v7) |
| 可変長 sponge | 0.6 以降に `Pad10Sponge` が追加された。0.8.0 の `PaddingFreeSponge` も固定長専用。MMCS では verifier 側で row 長を固定する。アプリの可変長 hash では domain と length を拘束し、一意な終端と padding を仕様化する。 [GHSA-3g92-f9ch-qjcm](https://github.com/Plonky3/Plonky3/security/advisories/GHSA-3g92-f9ch-qjcm) |
| 秘密依存 LogUp terminal | batch-stark はそのままでは秘密依存値を公開し得る。確認時点で #2591 は未マージ。実験範囲を lookup のない単一 AIR に限定する。 [Issue #2590](https://github.com/Plonky3/Plonky3/issues/2590)、[PR #2591](https://github.com/Plonky3/Plonky3/pull/2591) |

上流回帰テストの記載は固定版ソースの確認。全依存の継続的な advisory 照会とアプリ固有の検証はリリース時に実施する。

## Hiding と漏洩の評価

| 対象 | 評価と追加検証 |
|---|---|
| Trace と quotient | PCS は trace の行数を倍化して列を mask し、quotient chunk にも独立 mask を使う。各行列について実際の opening points 数 `s` と query 数 `q` に対し `N ≥ 2(q + 5s)` を検査する。48 queries、2 点なら最小 116 行。固定 128 行を使う場合も point count を変える変更は再評価する。 [Hiding PCS の固定版](https://github.com/Plonky3/Plonky3/blob/a21e3ed42905040ad49c519e402f018381c12d0c/fri/src/hiding_pcs.rs) |
| Opening、random polynomial、FRI | 5 個の random codewords と STARK の randomization polynomial を使用。hiding MMCS は leaf を salt する。公開する query evaluation、salt、paths、final polynomial を合わせた分布について、採用した AIR/パラメータで独立評価する。 [Lagrange quotient masking の分析 §4.2](https://eprint.iacr.org/2024/1037) |
| CSPRNG | prover ごとに OS/Web Crypto から PCS と MMCS を独立に seed し、失敗はエラーにする。MMCS の clone は元 RNG から seed を取得して stream を分ける。commitment/private prover data は 1 回だけ open し再利用しない。固定 seed は再現試験のみに閉じ込め、verifier の RNG 消費と release の prover symbol は個別に検証する。 [固定版の hiding MMCS](https://github.com/Plonky3/Plonky3/blob/a21e3ed42905040ad49c519e402f018381c12d0c/merkle-tree/src/hiding_mmcs.rs) |
| Public、preprocessing、metadata | 初期実験は preprocessing を持たず、公開値、trace の列幅・行数、selector とアクティブ行を固定する。宣言された公開値はすべて AIR で拘束する。FRI path の共有等で生じる proof 長・実行時間の分布、witness 条件で変わるエラーや Worker のログ、メモリ破棄を確認する。 |
| リソース | 全 envelope、exact shape、allocation、decode work をそれぞれ計測・制限する。witness、trace、prover cache は request の寿命に限定する。Rust の drop や Worker の終了だけでは全中間バッファのゼロ化を確認できないため、キャンセル・失敗時の cleanup を別途評価する。 |

Hiding の各機構は確認できた。アプリ固有の副経路、proof 分布、メモリの取り扱いを含む full-ZK は未確認。端末の侵害や公開された送受信関連情報からの推論は別の脅威モデルに属する。

## 128-bit 目標と代替候補

Goldilocks の素数を `p = 2^64 − 2^32 + 1` とすると、現在の digest と容量の一般的な誕生日上限は各 `2 log2(p) < 128`。出力 `p^4` の space は 32 bytes のエンコーディング空間より小さい。単一の理想化された collision 項でも厳密な目標に余裕がなく、AIR、proof 数、commitment、開口、複数対象を含む総合保証は未成立。拡大体サイズは `5 log2(p) < 320`。整数 bit 引数を取る既存分析で 320/128 を入力して得る結果は比較値に限る。 [固定版の security 分析](https://github.com/Plonky3/Plonky3/blob/a21e3ed42905040ad49c519e402f018381c12d0c/uni-stark/src/security.rs)

各実 AIR で symbolic の constraint 数と degree、public count、next column set、論理 trace rows、hiding 後の degree bits、quotient chunks、開口のバッチ幅と point 数、FRI の fold schedule/grinding を記録する。p3 の proven report と conjectured report を区別する。p3 で既に合成した項の二重計上を避け、モデル外の hash、Fiat–Shamir、hiding 誤差を確認してから、独立を仮定しない和の上界で最大 proof/commitment 数を評価する。全 AIR への外挿には実際の最大形状が必要であり、旧 9 AIR の 1024 constraints、degree 7、128 行の報告値は外部 AIR に流用しない。

| 候補 | 採用条件 |
|---|---|
| Width 12 / rate 8 / capacity 4 / digest 4 | 旧構成との性能比較に採用。厳密な 128-bit 目標に対する本番利用は保留。 |
| 上流 Poseidon2 width 16 / rate 8 / capacity 8、digest 5 以上 | 理想化された誕生日上限は digest 5 で約 160 bits、capacity 8 で約 256 bits。二分木の ordered compression と MMCS の domain separation、Fiat–Shamir、hiding を再評価し、descriptor/KAT/wire を新規版管理する。追加列と proof bytes を実測する。 [上流の width 16 パラメータ](https://github.com/Plonky3/Plonky3/blob/a21e3ed42905040ad49c519e402f018381c12d0c/goldilocks/src/poseidon2.rs) |
| 同一 hash のまま FRI だけを変更 | round-by-round soundness と性能の改善候補。digest と capacity の上限は残る。性能比較は同等以上の proven bound を確認した構成間で行う。 |

本番採用を再評価するには、新 profile の総合安全性、full-ZK と実装の独立監査、ブラウザと ICP の実測、Wallet の実 6 AIR と台帳 E2E の証跡が必要。実際の SHA、descriptor、制約数、resource limits と計測は各成果物と対応させる。

## 実装状況（追補）

追補日 2026-12-01。以降は実装とテストの対応記録であり、採否判断を変更しない。
本追補はソースとテスト関数の記載を照合したもので、テスト実行結果の記録ではない。
参照する仕様は [application spec](../engineering/plonky3-application-spec.md)、
制約被覆は [application coverage](../engineering/plonky3-application-coverage.md)。

### 判定サマリ

| Phase | 状態 | 根拠 |
|---|---|---|
| B（descriptor / typed engine / codec） | コード + test 証跡あり（未完了サブ項目あり） | `descriptor.rs`, `application.rs`, `codec_v2.rs` と各 unit test |
| C（gadget / 外部 AIR / coverage） | コード + test 証跡あり（負例に穴あり） | `application_{hash,merkle,uint}.rs`, `examples/plonky3-external-air` |
| D（C ABI / Browser / ICP / 配布） | harness 実装済み。実測・実リンク記録は未取得 | `application_ffi.rs`, `web/`, `examples/*-verifier`, `ci/` |
| E（性能最適化・採否） | 未完了（数値未取得） | `examples/plonky3-external-air/examples/bench.rs` のみ |
| A（profile/security/advisory 採否） | review 記述あり。本追補では再評価しない | 本文 §依存関係・§128-bit 目標 |
| 本番採用 | **blocked** | 独立監査・実測・Wallet E2E なし |

### B: 実装済みの証拠

- B1（descriptor / canonical manifest）:
  `rustcrypto-ffi/src/plonky3/descriptor.rs`。profile `0x50330002` revision 1、
  manifest magic `RCP3AIR2`、62-byte envelope。テスト:
  `canonical_manifest_golden_digest`（273-byte golden と SHA-256）、
  `exact_public_body_and_encoding_bounds`（exact public 長・型別境界）、
  `schema_supports_128_public_fields_and_rejects_129`、
  `compact_witness_distinguishes_arbitrary_bytes_and_field_digest`、
  `shape_schema_and_registration_validation`。
- B2（typed engine / shape / transcript）:
  `rustcrypto-ffi/src/plonky3/application.rs` の `registration` が実 AIR の width、
  public count、next-row、preprocessing/periodic 不在、constraint 数/degree、
  quotient chunks、public 参照漏れを照合し、`ProvenSecurity` の 127-bit floor を
  強制する。descriptor digest は `config.rs` で `RCP3AIR2` + 16 u16 limbs として
  challenger に observe される。cross-AIR relabel の証拠:
  `examples/plonky3-external-air/src/lib.rs` の
  `external_statement_is_bound_to_its_identity_and_expected_values`
  （構造 validate は通過、verify は `VerificationFailed`）。
  `application.rs` は descriptor digest / shape / security bits を
  thread-local cache に保持し（witness/proof/secret は保持しない）、
  `valid_registration_is_cached_and_digest_is_stable`、
  `registration_rejects_shape_mismatches`、
  `encoded_public_values_use_the_registered_digest` で検証する。
- B3（bounded codec / FFI）:
  `rustcrypto-ffi/src/plonky3/codec_v2.rs` が descriptor 由来の exact shape と
  allocation budget で proof body を decode する。テスト:
  `pinned_upstream_wire_roundtrips_byte_for_byte`、
  `malformed_lengths_canonicality_and_budget_are_rejected`、
  `malformed_nested_length_and_late_invalid_fields_are_rejected`、
  `bounded_decoder_handles_arbitrary_and_truncated_inputs`。
  FFI 境界は `application_ffi.rs` の
  `inspect_requires_a_sufficient_buffer_and_does_not_run_the_prover`、
  `verify_rejects_null_and_nonzero_length_before_verification`、
  `overlapping_and_overflowing_buffers_are_rejected`、
  `sponge_and_merkle_report_canonical_digests`。

### C: 実装済みの証拠

- C1/C2（field・整数・boolean/select/zero/distinct）:
  `rustcrypto-ffi/src/plonky3/application_uint.rs`。u64/u80/u128/u160/bytes32 を
  16-bit limb で全域表現し、range/checked add/sub/multi-term を拘束する。
  テスト: `canonical_byte_and_full_integer_boundaries`、
  `altered_range_carry_borrow_and_public_limbs_are_rejected`、
  `native_limb_arithmetic_agrees_with_checked_u128`、
  `recomputed_wrapping_traces_violate_only_terminal_flag`、
  `select_and_distinct_constrain_flags_inverses_and_all_outputs`、
  `p_boundary_proof_uses_full_width_public_limbs`。
- C3（multi-block Poseidon2 sponge / Merkle compression）:
  `rustcrypto-ffi/src/plonky3/application_hash.rs`。domain/length/IV/padding/
  capacity/round/block copy を拘束する。テスト:
  `canonical_vectors_match_native_bytes_and_air`、
  `domain_and_length_are_bound_and_byte_transport_is_canonical`、
  `fully_recomputed_wrong_inputs_and_round_outputs_fail_constraints`、
  `sponge_stark_verifies_against_independent_expected_digest`、
  `recomputed_wrong_capacity_cannot_verify`（release のみ）。
- C4（depth32・独立 2-path・dummy）:
  `rustcrypto-ffi/src/plonky3/application_merkle.rs`。単体テストは
  `invalid_trace_shapes_leave_output_unchanged` のみで、honest/negative は
  Spend 経由。`independent_paths_and_amount_conservation`、
  `altered_paths_with_recomputed_hashes_fail_at_each_level` に加え、
  `honest_dummy_input_lane_proves_with_recomputed_root`、
  `dummy_lane_with_nonzero_note_word_or_amount_is_rejected`、
  `direction_byte_two_is_rejected_by_witness_and_trace_boolean` が
  dummy 正例・非ゼロ dummy 拒否・direction=2 の boolean 拒否を確認する。
- C5（外部 DepositLike / SpendLike）:
  `examples/plonky3-external-air/src/{deposit,spend}.rs`。テスト:
  `deposit_proves_full_width_amount_and_binds_every_public_limb`、
  `modified_rows_cannot_bypass_copy_range_or_padding_constraints`、
  `last_row_receipt_digest_limb_is_bound`、
  `zero_amount_rejected_after_recomputing_hashes`、
  `every_private_note_word_is_bound_after_hash_recomputation`、
  `equal_spend_tags_fail_distinctness_with_recomputed_hash_rows`、
  `amount_overflow_and_underflow_are_rejected`。
  AIR 3/1 の public 17（context 1 + amount u128 8 + commitment 4 + receipt 4）、
  AIR 4/1 の public 27（context 1 + root 4 + tag 2×4 + output 2×4 + fee 4 +
  recipient 1 + expiry 1）は spec §5 に固定した。

### D: 実行結果

- D1（C ABI / Nim）: `examples/plonky3-external-air/src/ffi.rs` が
  `rustcrypto_plonky3_app_{inspect,verify,prove,proof_validate,public_values_validate,sponge,merkle,max_proof_len}`
  を export し、`application_ffi.rs` の共通 helper が NULL/長さ/overlap/overflow
  を Rust slice 生成前に検査する。`application_air_dispatch!` で固定 registry の
  match を再利用でき、`max_proof_len` は descriptor から導出する。外部 crate の
  prover 35 tests、library `application_ffi` 7 tests、Nim
  `tests/algorithm/test_plonky3_app.nim`（18 checks）が PASS。
  `-d:rustcryptoPlonky3App` + `-d:rustCryptoProfile=plonky3-app` で実 archive を
  link 済み。`ci/test_plonky3_fresh_consumer.sh` がリポジトリ外 consumer を
  manifest 解決のみでビルドし、Deposit/Spend verify・改ざん拒否・inspect・
  sponge・SHA-256 併用を PASS。
- D2（Browser）: 実 Chromium 158.0.8127.18 の Worker で KAT、Deposit/Spend の
  prove/verify、改変 public、短縮 proof、manifest digest、cancel/再生成、
  Web Crypto 失敗（`RandomFailed`）を確認。測定は
  [benchmarks-plonky3-application](../engineering/benchmarks-plonky3-application.md)
  に記録。Browser の proof は native verifier でも同じ public に対して成功。
- D3（ICP）: Rust と Nim の verify-only canister を PocketIC 16.0.0 で実行。
  同一 fixture の正例・負例 status が一致し、verifier instructions も一致。
  module は約 1.06 MB、export は verify/sha256/memory のみ、import は ic0 の
  5 関数のみで prover/JS symbol を含まない。install/upgrade/cold/warm/
  cross-AIR/invalid/late-invalid を測定（数値は benchmark doc）。
- D4（配布）: `plonky3_app` を含む prover/verify-only bundle が linux と
  wasm32 で構築・検証に成功（34 archives、manifest/checksum/symbolOwners）。
  verify-only は `rustcrypto_plonky3_app_prove` を omit し、legacy
  `plonky3` の verify roots は保持する。Nim resolver はリンク前に各 archive の
  `size` / `sha256` を検証し、欠落・不一致は `ResolveError` で fail closed。
  `ci/test_plonky3_bundle_tamper.sh` が改ざん→失敗、復元→成功を確認。
  `ci/test_plonky3_fresh_consumer.sh` がリポジトリ外 consumer を manifest 解決
  のみでビルド・実行する。release staging の実証記録は未取得。

### E: 測定済み・性能はベストエフォート

- `examples/plonky3-external-air/examples/bench.rs`（warmup 2 / 10 回）と
  `web/plonky3-external-air/smoke.mjs`、`web/plonky3-ic/smoke.cjs` で
  native / Browser / ICP を実測した。数値と再現 command は
  [benchmarks-plonky3-application](../engineering/benchmarks-plonky3-application.md)。
- 結果: native prove 6.36 s / 7.10 s、Browser prove 9.9–10.9 s、
  ICP verify 1.162–1.284B instructions、proof 922–998 KiB（2 run の範囲）。
- **ユーザー方針（2026-12-01）により、性能・proof サイズ・ICP instructions は
  ベストエフォート**であり、機能採用の gate にしない。Branch #91 の数値目標は
  未達として記録するが、ライブラリ機能の採否はこれと分離する。
- V1–V5 sweep は任意の改善項目として残す。E2 の fuzz/negative/late-invalid は
  既存 suite で確認済み。
- V5 の FRI sweep と proof 内訳を実測した。`log_blowup=6, queries=40` は同じ
  127 proven bits で proof を約 12–14% 削減できるが prove が約 2 倍になる。
  `4/48`（111 bits）と `5/40`（115 bits）は 127-bit floor 未満で不採用。
  proof の約 72% は FRI query の trace 行評価であり、本質的な削減は
  V1/V3/V4 の trace 幅・行数削減が必要。現 profile は変更しない（新 ID/
  revision と全 fixture 更新が必要なため）。数値は benchmark doc §6。
- V1/V4/V3 を revision 2 として実装した。DepositV2 は width 1,518→488、
  SpendV2 は 1,684→570、proof は約 52% 削減（443/482 KiB）、native prove は
  deposit 3.0 s / spend 3.5 s、verify 28/37 ms。Browser も 4.44/5.32 s、
  58/78 ms。v1 API/wire は維持し、revision で区別する。
- Browser wasm は `minimal` feature と section 除去で 10.77 MB→2.88 MB
  （-73.2%）。full 既定は non-regression のため維持する。
- full 専用依存 40 個を optional 化し `full` に集約した。minimal は
  62 packages / 193 lines（full+plonky3 比 -153 packages）、heavy crate は
  直接・間接とも不在。クリーン wasm build は 38.6 s（full 2 m 44.3 s）で約 4.3 倍。
  `ci/test_plonky3_minimal_deps.sh` が tree/wasm/Node smoke を監査する。

### 未解決（本番 gate）

- V1–V5 の最適化（row 分割、hash row schedule、limb row、共有列 packing、
  FRI/MMCS/codec profile）と、実回路幅での再測定（性能はベストエフォート）。
  FRI sweep では `6/40` が同 127 bits で proof 約 -12–14%（prove 約2倍）だが、
  新 profile ID/revision が必要なため未採用。
- Wallet の正式な cycles/ingress 予算（性能は機能 gate ではない）。
- 独立監査、full-ZK の評価、128-bit の union bound / multi-target 評価。
- Wallet 実 6 AIR・台帳 E2E・二重消費/replay/settlement の検証。
- release staging、extension/mobile WebView、mainnet 相当 subnet の測定。
  fresh consumer（`ci/test_plonky3_fresh_consumer.sh`）と checksum tamper
  （`ci/test_plonky3_bundle_tamper.sh`）は PASS。

### 決定

- 本 profile は **experimental** のまま **機能的に採用可能**とする。性能・
  proof サイズ・ICP instructions はベストエフォートであり、機能採用の gate に
  しない（2026-12-01 ユーザー方針）。
- production / mainnet 資産用途は、独立監査・full-ZK/union bound 評価・
  Wallet 実 6 AIR と台帳 E2E が揃うまで **blocked**。性能とは別 gate。
- 自動 fallback（非 hiding / Groth16 / IPA 等）は行わない。
- V1–V5 の最適化は任意の改善項目。目標緩和や別 profile の採用は Wallet 側
  承認と独立レビューを要する。

## 追補（2026-12-04）— application identity の cutover

> **本追補は履歴を書き換えない。** 本文および「実装状況（追補）」に現れる
> application profile の旧値（`0x5033_0002` / revision 1 または revision 2、
> `0x5033_0003` / revision 3）は、それぞれの時点の**歴史的記録**である。
> これらは現行の受理対象ではない。

- 現行 application identity は **`0x5033_0003` / revision 1** である。
- 旧 application identity（`0x5033_0002` / 1、`0x5033_0002` / 2、
  `0x5033_0003` / 3）は retired であり、body decode 前に fail-closed で
  拒否する。互換 fallback、migration、multi-profile registry を持たない。
- 固定 legacy `0x5033_0001` / revision 1 は変更しない。
- 決定・consumer 契約・release gate の詳細は
  [ADR-0107](ADR-0107-plonky3-application-profile-r1-cutover.md) を参照する。

## 追補（2026-12-04）— AIR framework boundary

> **本追補は履歴を書き換えない。** 本文および「実装状況（追補）」の AIR、
> fixture、example の記述は、それぞれの記述時点の記録である。

- 本 ADR の profile 選定と security の非主張は維持する。
- 本文の B/C 節に現れる完成 AIR、固定 registry、fixture、DepositLike /
  SpendLike の証跡は、今後は **example / consumer 所有**として読む。
  library の通常ビルドは固定 AIR を含まない。
- 通常の `plonky3` は汎用 AIR framework であり、固定 v1 は opt-in の
  `plonky3-legacy` に置く。application profile `0x5033_0003` / 1 は現行のまま。
- example bundle（`librust_crypto_ffi_plonky3_app.a`）は標準配布物ではない。
- 境界、移行、独立 consumer の要件は
  [ADR-0108](ADR-0108-plonky3-air-framework-boundary.md) を参照する。


