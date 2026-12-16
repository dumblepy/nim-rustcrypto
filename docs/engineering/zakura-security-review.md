# Zakura / Pasta IPA ローカルセキュリティレビュー（#122）

- 対象: Zakura/Pasta IPA namespace（profile id 1 / codec 1、upstream 4.0.0）と
  #122 で追加された params artifact / capability / 外部回路 / verify-only 境界。
- 日付: 2026-12-16
- **重要: これはローカルレビューであり、第三者監査ではない。** 独立暗号レビュー、
  第三者 KAT、formal verification、外部監査は実施していない。Zakura / Pasta IPA と
  wrapper は experimental / 未監査であり、実資産・mainnet 用途は承認しない。
- 本レビューはコードと既存テストの静的確認をまとめたものであり、本文中のテスト
  項目は「テストが存在する場所」を示す。未実行のテスト結果を PASS と記載しない。
  実行状況は [zakura-evidence-122.md](zakura-evidence-122.md) を参照する。

## 1. 結論サマリ

- canonical `Fp` codec、evidence envelope binding、handle lifecycle、params
  artifact strict load、VK pin 照合順序、entropy fail-closed、verify-only archive
  閉包のローカル検査は設計・コード上で確認できる。
- **VK/PK の永続 artifact は blocked**。`vk_digest` は `Debug(vk.pinned())` に
  依存する framed identity で、同一 pinned upstream 4.0.0・同一ビルド/feature/target の
  fresh process 間で再現することを `ci/test_zakura_identity.sh` で確認するが、
  canonical VK identity / 永続 VK/PK artifact ではない。
- **circuit id 4 の `domain_tag` は in-circuit で拘束されていない**。認可境界や
  domain separation に使ってはならない。
- **witness zeroization は Rust 側一時コピーに限られる**。Nim / caller / OS /
  allocator / crash dump のコピーは保証しない。built-in prover の decode 失敗・
  prove 失敗経路でも zeroize されるよう本ブランチで修正した（panic unwind 経路は
  別途保証しない）。
- 外部回路の circuit descriptor / digest は consumer の source / revision / build
  provenance で固定する必要があり、caller の自己申告を信頼しない。
- side-channel 耐性は保証しない。upstream の field/curve/MSM/FFT は variable-time
  を含み得る。
- 残 blocker: canonical VK/PK artifact、第三者監査、cross-implementation
  differential/independent KAT、FRI 等の別 profile 評価。

## 2. 入力検証順序と canonical `Fp`

### 2.1 境界での基本検査

C ABI 入口（`rustcrypto-ffi/src/zakura/ffi.rs`、`external.rs`）は
`catch_unwind` で panic を ABI 外へ出さない。ポインタ・長さは
`read_input` → `write_output` の順で検査する。

1. 長さ上限超過を先に拒否する（length 前に allocation しない）。
2. 長さ 0 は NULL ポインタを許容する（ゼロ長 contract）。
3. 長さ > 0 で NULL ポインタは `NULL_INPUT_WITH_DATA` (3)。
4. 出力は caller-owned buffer。`out_len` NULL は `NULL_OUTPUT` (1)、
   容量不足は必要長を `*out_len` に書いて `OUTPUT_TOO_SHORT` (2)。
5. 失敗時に部分的な鍵・proof・params を返さない。

### 2.2 外部 field の canonical encoding

`zakura/codec.rs` の `decode_field` は 32 byte 固定の big-endian `Fp` を
little-endian `Repr` に反転して `Fp::from_repr` に渡し、`None` を
`INVALID_FIELD_ELEMENT` (20) とする。modulus 以上・32 byte 以外・非canonical
encoding は拒否される。u64/u128 witness は文書化された little-endian 固定長
（8 / 16 byte）で、長さ不一致は `INVALID_LENGTH` / `INVALID_WITNESS`。

### 2.3 Envelope 検証順序

proof（`RCZKURPF`）/ instances（`RCZKURIN`）の decoder は概ね次の順で検査する。

1. 全体長・magic（8 byte）。
2. version（=1）→ profile（=1）→ circuit id / version / `k`（20-byte header）。
3. proof: `proof_len` 上限・truncation・trailing bytes。
   instances: `column_count` 上限 8、各 `value_count`、checked add した総数
   上限 4096、各値の canonical `Fp`、truncation・trailing bytes。
4. handle / profile に対する header binding（`check_header`）と instance shape
   （`validate_instance_shape`）。
5. proof transcript 検証。

`verify` は malformed envelope / 未知回路 / 不正 handle を `ZakuraError` として
raise / status 返却し、構造は正しいが proof が不正な場合だけ `VERIFICATION_FAILED`
(8) / Nim `false` を返す。`validateProof` / `validateInstances` は handle を
持たないため envelope と組み込み profile の shape だけを検査し、handle との
binding は `prove` / `verify` が行う。

### 2.4 入力検証の残課題

- `parse_proof` の `proof_len` の `u32 as usize` 変換は 64-bit では安全だが、
  32-bit target での checked conversion は今後の hardening 対象。
- 組み込み `prove` の `decode_*` 失敗経路は本ブランチで修正し、decode 成否・
  prove 成否の通常エラー経路で `witness_copy.zeroize()` を必ず通す（§6 参照）。

## 3. envelope binding と cross-profile 拒否

- proof / instances は 20-byte 共通ヘッダ `(version, profile, circuit_id,
  circuit_version, k)` を持ち、`prove` / `verify` / `verify_pinned` は handle の
  `(profile, circuit_id, circuit_version, k)` と完全一致を要求する。不一致は
  `VERSION_MISMATCH` (32)。
- profile id 1 は Vesta/IPA 専用で、BN254 Halo2 IPA の `RCH2IP*`、BN254
  Poseidon2、Plonky3、BLS12-381 とは magic も profile も異なる。誤った profile の
  proof / instances は decode 前に拒否される。
- 旧 BN254 proof / VK / PK / root を cast・reduce・再解釈する API は存在しない。
  proof 検証成功を旧 profile の新規認可へ流用してはならない（consumer 責任）。
- 未登録の組み込み ID は `INVALID_CIRCUIT_DATA` (25)、`>= 0x1_0000` の
  `rustcrypto_zakura_prepare` は `UNSUPPORTED_PROFILE` (27)。外部回路は
  compile-time adapter の専用 API / macro 経由でのみ扱う。

## 4. handle lifecycle / stale / release / 同時実行

- handle は process-local の `u64`。`0` は無効。`prepare` は最大 64 個
  （65 個目は `RESOURCE_LIMIT` (28)）。
- `handles()` は `Mutex<HashMap<u64, Arc<PreparedKeys>>>`。lookup は `Arc` を
  clone して lock を解放するため、暗号処理中に global mutex を保持しない。
- `release` は map から 1 回だけ remove する。二重 release・未知 handle・
  release 後の prove/verify/digest は `INVALID_PARAMETER` (15)。
- release 時点で実行中の別呼び出しが `Arc` を保持している場合、その呼び出しは
  Arc が生存する間だけ処理を継続できる。新しい呼び出しは解決できないため失敗する。
- lock poison は `PANIC` (-1) として fail closed する。
- `PreparedKeys` は秘密 witness を保持しない。params / VK /（prover のみ）PK /
  digest のみ。
- extern 回路 profile cache は `(id, version, digest)` ごとに `&'static
  CircuitProfile` を最大 64 件まで `Box::leak` する（§10 の限界参照）。

## 5. 公開 params artifact の信頼と pin

本ブランチの公開 params artifact schema（magic `RCZKURPS`、format/profile/derivation/
upstream encoding version、`k`、`body_len`、`sha256(body)`、body）について、
ローカルレビュー上の必須条件は次である。

- strict load は header（magic / version / profile / `k` 範囲 / `body_len` =
  `4 + (((1 << k) * 2) + 2) * 32`）を decode / 点展開より前に検査し、
  `sha256(body)` 一致、truncation・trailing bytes・noncanonical encoding 不在を
  確認する。不一致は fail closed で、部分 params を返さず cache にも入れない。
- pinned load は独立に信頼した承認済み `params_digest =
  SHA256("RCZKURPA" || k_be(4) || body)` と照合する。artifact が形式的に正しい
  だけでは承認とみなさない。
- 任意の点列や caller が自己申告した params を受理する API を作らない。
- params は trusted SRS ではなく、`k` から決定的に再生成できる公開値である。
  不正 artifact の load 失敗を、検証済み params として扱わない。非 strict の
  再生成経路がある場合も、不正 artifact を silent に受け入れる fallback を作らない。
- cache は count 4 + 16 MiB の bounded LRU。eviction は認可判断を変えない。
- capability bit `ZAKURA_CAP_PARAMS_ARTIFACT = 1 << 5` を公開し、永続 VK/PK
  artifact 用の `ZAKURA_CAP_KEY_ARTIFACTS = 1 << 4`（常に 0）と混同しない。
- 実装確認: `rustcrypto-ffi/src/zakura/codec.rs`（`parse_params_artifact_header`）と
  `registry.rs`（`parse_validated_params_artifact` / `validate_params_artifact` /
  `load_params_artifact`）で、上記順序（長さ・magic・各 version・profile・`k`・
  `body_len`・`sha256(body)`・embedded `k`、その後 catch_unwind 付き
  `Params::read`・再 serialize 完全一致）をコード上で確認した。Rust unit tests
  （`params_artifact_roundtrip_and_strict_corruptions`,
  `params_cache_evicts_by_count_and_lru`, `params_cache_evicts_by_byte_cap`,
  `params_cache_stats_and_arc_sharing`, `concurrent_prepare_release_and_params_sharing`,
  C ABI `params_artifact_c_abi_roundtrip_and_negative_paths`）が存在する。
  本レビューではこれらを実行していないため、実行結果は evidence の未測定表示に従う。

## 6. witness zeroization 境界

- 組み込み `registry::prove` は `witness_copy = witness.to_vec()` を作り、
  `create_proof` 後に `zeroize()` する。秘密 witness を `PreparedKeys` や
  cache に保持しない。
- 外部回路 `prove_external` は witness 長・handle・instance を検査後、
  `C::from_witness` が失敗した場合も `witness_copy.zeroize()` してからエラーを
  返す。
- **限界**:
  - zeroize 対象は Rust 側の一時コピーのみ。Nim の `seq` / `array`、caller の
    バッファ、OS / allocator / GC のコピー、スワップ、crash dump までは保証しない。
  - **修正済み（本ブランチ）**: 組み込み `registry::prove` の `decode_*` 失敗は
    `macro_rules! prove_decoded` で `Result` に畳み込み、decode 成功・失敗・
    `create_proof` 失敗のいずれでも `witness_copy.zeroize()` の後にエラーを返す。
    panic unwind 中の zeroize は保証しない。
  - `prove` の C ABI sizing 呼び出し（`proof_out == NULL`）は prover を実行せず
    固定上限 `MAX_PROOF_LEN + 64` を返す。witness を保持する prover cache はない。
  - witness / secret をログ・例外メッセージ・fixture・provenance に書かない
    運用契約はテスト / script が検査する範囲を超えるため consumer 責任も残る。
- 旧 Halo2 IPA には thread-local one-shot prover cache（`CachedProof` の `Drop`
  で witness/instances/PK bytes を zeroize）があるが、Zakura はこの cache を持たない。

## 7. entropy fail-closed

- 組み込み / 外部 prover は `rand10::rngs::SysRng` から
  `StdRng::try_from_rng(&mut sys)` で seed し、失敗を `RANDOM_FAILED` (19) とする。
  固定 seed・時刻・`Math.random` への fallback はない。
- verify は `SingleVerifier` を使い RNG を要求しない。
- WASI では `__wasi_random_get` 経由、Native では OS CSPRNG 経由。Bare
  `wasm32-unknown-unknown` は CSPRNG 不在のため prover の実行保証対象外であり、
  S3 は build/link のみ。
- テスト専用の決定的 seed / fixture を本番 export に含めない契約を維持する。
  既存の entropy failure 実測記録は historical（旧 runtime）であり、現行の
  失敗経路テストは evidence の記録に従う。

## 8. verify-only symbol closure と capability

- `zakura-verify-only` は `keygen_pk` / `create_proof` のコードパスを
  compile せず、`prepare` は VK のみを保持する。`prove` は ABI 互換のため root を
  残すが常に `UNSUPPORTED_PROFILE` (27) を返し、`profile_info` の
  capabilities から `ZAKURA_CAP_PROVE` (bit 1) を落とす。
- `ci/test_zakura_verifyonly.sh` は `full,zakura-verify-only` の staging を分割し、
  manifest の必須 root（verify / prove(27 stub) / verify_pinned 等）と、
  defined global symbol に `create_proof` / `keygen_pk` / `Prover` / `prover` が
  残らないことを `nm`（可能なら demangle）で検査する。さらに
  `ci/wasm/verify_only_policy.py --profile zakura-verify-only` を実
  manifest/archive に適用し、`ci/test_wasi.sh` / `ci/build_wasm.sh` が policy
  ID/hash を report に記録する。
- upstream `keygen_vk` は共有 `SynthesisBackend` の都合で
  `halo2_proofs::plonk::prover::WitnessCollection` / `AdviceWitness` の generic
  helper monomorphization を final wasm に引き込む場合がある。これらは
  `create_proof` / `keygen_pk` / `Prover` root / PK / prover RNG ではない。
  `verify_only_policy.py` は broad `prover` module token を scheme archive のみに
  適用し、final wasm では high-confidence root（`create_proof` / `keygen_pk` 等）と
  required verifier roots を検査する。本ブランチの WASI verify-only final wasm は
  `rustcrypto_zakura_verify` / `rustcrypto_zakura_verify_pinned` を保持し、
  `create_proof` / `keygen_pk` を含まないことを policy/report で確認した。
- これは **ローカル CI の policy / symbol closure 検査**であり、第三者による
  バイナリ監査や、あらゆる間接依存・将来のコンパイラ最適化に対する完全性の
  証明ではない。以前の「未検証」という記述は現行 gate の追加により解消したが、
  外部監査済みとは主張しない。
- `ZAKURA_CAP_KEY_ARTIFACTS` (1<<4) は 0 のまま。`ZAKURA_CAP_PARAMS_ARTIFACT`
  (1<<5) は公開 params artifact の契約であり、VK/PK artifact ではない。

## 9. `domain_tag` が in-circuit 拘束されていない警告（重要）

組み込み circuit id 4（`value-conservation-2x2`）の公開 instance は
`[total_out, domain_tag]` の 2 値であるが、現在の回路が拘束するのは
`total_out` と u64 range / value conservation のみで、**`domain_tag` は canonical
field として decode・shape 検査されるだけで、ゲートに constrain されていない**。

- `domain_tag` を認可境界、domain separation、asset id、network id として使う前に、
  consumer の外部回路で in-circuit に束縛しなければならない。
- 公開入力に値が載っているだけでは証明対象の statement に含まれたことにならない。
- この点は [docs/zakura.md](../zakura.md) と ADR-0105 / ADR-0127 にも明記する。

## 10. 外部回路 descriptor / circuit digest の信頼境界

`zakura/external.rs` は次を検査する。

- `ExternalCircuitProfile::validate`: circuit id `>= 0x1_0000`、`k` 範囲が
  global 8..=15 内、witness 長上限、instance 列数 1..=8、各列 1..=4096 値、
  総値数 checked add で 4096 以下。
- `validate_binding(k)`: 上記 + `circuit_version == 1` + profile の `validate_k`。
- `static_profile::<C>`: 上記を再検査し、`(circuit_id, circuit_version,
  circuit_digest)` を key に最大 64 件の `&'static CircuitProfile` cache。
- `checked_external_handle::<C>`: handle 解決後、handle の circuit id / version が
  `C::PROFILE` と一致することを要求。
- `prove_external`: witness 長が `PROFILE.witness_len` と完全一致、handle と
  profile shape の一致、instance envelope の canonical decode と shape 検査、
  `C::from_witness` の strict decode を要求。
- C ABI macro 入口も `catch_unwind` と buffer 上限検査を行う。

信頼境界上の限界:

- `circuit_digest` は wire envelope に含まれず、VK の暗号学的 identity でもない。
  consumer は回路 source / revision / descriptor / build provenance の digest を
  独立に管理し、out-of-band で固定しなければならない。caller が自己申告した
  descriptor を承認根拠にしてはならない。
- 独立 crate 間の circuit id / version 衝突は runtime では検出できない。
  アプリケーションが一意性を保証する。
- adapter が検査できるのは instance 列の **形状** であり、回路の意味的健全性、
  witness と公開 instance の正しい束縛、`without_witnesses()` が全 witnessed
  layout と一致することは回路実装の責務である。負例テストで確認する。
- `from_witness` は panic せず、長さ・canonical field を検査してエラーを返す契約。
- `static_profile` cache の key は digest を含むが、`CircuitProfile` へ変換すると
  digest を落とす。同じ id/version/shape で digest だけ異なる外部回路を同時に
  扱う場合、handle 側の shape 比較だけでは digest を区別できない。digest の
  運用上の pin は consumer の registry / descriptor provenance 側で行う必要がある。

## 11. side-channel と暗号学的仮定の注意

- upstream `zakura-halo2-proofs` / `zakura-pasta-curves` 等の field / curve / MSM /
  FFT は variable-time を含み得る。prover の witness / blinding に対する
  constant-time 実行や side-channel 耐性は保証しない。timing / cache / power /
  fault の観測者モデルはアプリ側で定義する。
- Pasta IPA は pairing 固有のリスクを避けるが、一般 ECDLP / 量子攻撃に耐性保証は
  ない。耐量子・AI 耐性を主張しない。
- Poseidon `P128Pow5T3` の単一 field digest は約 255-bit で、generic collision
  bound は約 127.5-bit。P2 PRF の単一 `Fp` 出力も約 `2^-127.5` であり strict
  128-bit ではない。
- 本プロジェクトの独自暗号・permutation・PCS は設計していない（upstream-first）。
  ただし upstream 3 crate と wrapper の監査は存在しない。

## 12. negative / lifecycle / 改ざんテストの所在（チェックリスト）

以下はファイル上のテスト所在であり、実行結果は
[zakura-evidence-122.md](zakura-evidence-122.md) の記録・未測定表示に従う。

- [x] **Envelope codec / malformed / fuzz 的入力**
  - `rustcrypto-ffi/tests/zakura_codec_props.rs`
    - `random_bytes_never_panic_and_accepted_headers_are_consistent`
    - `canonical_field_helpers_and_digest_eq`
    - `valid_envelopes_stay_within_bounds_under_mutation`
    - `truncated_envelopes_are_rejected_at_every_boundary`
- [x] **組み込み 11 回路（基準時点の履歴。現行 12 回路と T13–T19 は §16）/ tamper / pin / handle / binding（Rust）**
  - `rustcrypto-ffi/src/zakura/registry.rs` tests:
    `cubic_roundtrip`, `poseidon_preimage_roundtrip`, `range_u64_roundtrip`,
    `value_conservation_roundtrip`, `range_u128_roundtrip`,
    `conditional_select_roundtrip`, `equality_nonzero_roundtrip`,
    `note_commitment_and_nullifier_roundtrip`,
    `arbitrary_depth_merkle_roundtrip`, `merkle_membership_roundtrip`,
    `tampered_instance_is_rejected`, `tampered_proof_is_rejected`,
    `vk_digest_is_stable_and_pin_is_enforced`,
    `prepared_zero_check_is_a_bounded_capability_probe`,
    `stale_and_invalid_handles_are_rejected`,
    `wrong_circuit_metadata_is_rejected`
- [x] **application-like deposit / spend / withdraw fixture**
  - `rustcrypto-ffi/tests/zakura_application.rs`（`deposit_spend_withdraw_fixture`）
- [x] **C ABI roundtrip / 負例 / verify-only capability**
  - `rustcrypto-ffi/src/zakura/ffi.rs` tests:
    `c_abi_cubic_roundtrip_and_negative_paths`,
    `verify_only_capabilities_and_prove_rejection`,
    `unsupported_circuit_and_bad_arguments_are_rejected`
  - `tests/ffi/zakura_smoke.c`（`ci/test_zakura_c_header.sh`）
- [x] **Nim 公開 API 正負 / lifecycle / k 範囲**
  - `tests/algorithm/test_zakura.nim`（全12 回路 roundtrip。当時記録は 11 回路。
    tamper proof / wrong instance、pinned digest 不一致、release 後 handle、
    二重 release、`k=7` 拒否）
  - `tests/wasi/zakura_suite.nim`（Native と同一 suite を WASI で実行）
- [x] **Native↔WASI fresh proof 相互検証と negative**
  - `tests/interop/zakura_interop.nim`（cubic / Poseidon2 preimage /
    value conservation。tamper、truncated、wrong instances、wrong pinned VK
    digest、別 circuit/k handle 拒否。witness は exchange に書かない）
  - `ci/test_proof_interop.sh --profile zakura`
- [x] **外部回路 compile-time adapter / C ABI / PRF 正負**
  - `examples/zakura-external-circuit/tests/external_circuit.rs`
    （roundtrip、wrong public/witness、noncanonical、tampered proof、stale handle）
  - `examples/zakura-external-circuit/tests/ffi.rs`
    （C ABI caller buffers、wrong public/proof/VK/circuit、profile pin）
  - `examples/zakura-external-circuit/tests/prf.rs` /
    `prf_independent_kat.rs` / `prf_real.rs`
  - `examples/zakura-external-circuit/tests/two_path_u128.rs`
    （wrong root/total/fee、u128 overflow/underflow、non-boolean direction、
    tampered proof、stale handle）
  - `examples/zakura-external-circuit/tests/two_path_u128_prf.rs` /
    `two_path_u128_prf_matrix.rs`
- [x] **verify-only closure / isolation / archive / release contract**
  - `ci/test_zakura_verifyonly.sh`（capability unit test + manifest roots +
    defined prover symbol 不在の `nm` 検査）
  - `ci/test_zakura_isolation.sh`（minimal zakura-only archive と foreign C ABI
    symbol 不在）
  - `ci/test_zakura.sh`、`ci/test_zakura_consumer.sh`、
    `ci/test_zakura_c_header.sh`、`ci/test_zakura_release_tarball.sh`
  - `ci/wasm/verify_only_policy.py` / `ci/wasm/verify_report.py`
- [x] **params artifact strict / pinned / corruption**
  - `rustcrypto-ffi/src/zakura/codec.rs` / `registry.rs` tests:
    `params_artifact_roundtrip_and_strict_corruptions`（magic/version/profile/
    derivation/encoding version/`k`/`body_len`/hash mismatch、truncation、
    trailing bytes、noncanonical、embedded `k` 不一致、pinned digest 不一致）、
    `params_cache_evicts_by_count_and_lru`, `params_cache_evicts_by_byte_cap`,
    `params_cache_stats_and_arc_sharing`, `concurrent_prepare_release_and_params_sharing`
  - `rustcrypto-ffi/src/zakura/ffi.rs` test:
    `params_artifact_c_abi_roundtrip_and_negative_paths`
  - 実行結果は evidence の未測定/別途更新表示に従い、本レビューでは未確認の
    pass を主張しない。
- [x] **entropy fail-closed**
  - `new_rng` の `SysRng` → `StdRng::try_from_rng` 失敗は `RandomFailed`。
    Rust / Nim の既存 failure-contract と historical runtime 記録は evidence 参照。
- [x] **zeroization**
  - `registry.rs` / `external.rs` の `zeroize` 呼び出しをコード審査。
    上記 §6 の decode 失敗経路を修正し、通常の成功・エラー経路で zeroize される。

## 13. 残 blocker と非主張

1. **canonical VK/PK artifact**: upstream に安全な checked serialization がない。
   永続 VK/PK、cross-version の canonical key identity、prepared VK/PK cache は
   production-blocked。`vk_digest` は同一 pinned upstream/build/target の fresh process
   間では再現する（`ci/test_zakura_identity.sh`）が Debug 依存であり、永続 VK/PK
   artifact ではない。
2. **独立監査・第三者 KAT・cross-impl**: 未実施。自己生成 vector を第三者 KAT と
   しない。
3. **FRI / Plonky3 等の別 profile**: 別の暗号仮定・hash・profile を持ち、
   Zakura IPA の代替監査ではない。長期用途は別評価。
4. **ICP / Browser / JS / mobile runtime**: #128 以降の受入範囲外。既存の実行記録は
   historical であり、Bare Wasm は Build-only、WASI 成功を Browser/ICP の保証と
   しない。`0x2_0003` ICP は k=14 init 時間による blocker（ADR-0125）。
5. **性能**: Native の既存値は小サンプル・単一プロセスの履歴値。WASI の正式
   p50/p95 / peak memory は未測定項目を evidence に明示する。
6. **外部回路の意味的健全性**: wrapper は shape と codec を検査するが、回路の
   制約健全性、`domain_tag` 束縛、note ownership / nullifier 一意性 / replay 防止は
   consumer と独立レビューの責務。

## 14. 関連文書

- [ADR-0127](../adr/ADR-0127-zakura-pasta-migration.md)
- [docs/zakura.md](../zakura.md)
- [docs/engineering/zakura-capability-audit.md](zakura-capability-audit.md)
- [docs/engineering/zakura-migration-guide.md](zakura-migration-guide.md)
- [docs/engineering/zakura-evidence-122.md](zakura-evidence-122.md)
- [docs/engineering/security-and-regression.md](security-and-regression.md)（旧 Halo2 IPA の historical レビュー）
- [docs/engineering/pasta-prf.md](pasta-prf.md)


## 15. T01–T12 追加実装のローカルレビュー追補（2026-12-16）

- **外部回路 descriptor binding（T01）**: `PreparedKeys` が compile-time `C::PROFILE` 由来の
  `CircuitDescriptor`（origin/id/version/circuit_digest/shape/実 k）を保持し、typed/FFI の
  prove/verify/verifyPinned/digest/validate を共通照合へ集約。解決済み `Arc` snapshot を処理まで
  保持して handle 再解決 TOCTOU を排除した。同一 process の同一 id/version で digest または shape が
  異なる登録は `VersionMismatch` (32) で拒否し、built-in shadow (15)・profile 64 上限 (28)・
  poisoned lock (`PANIC=-1`) を維持する。既存 vk/params digest framing は不変であり、承認済み
  identity は **(descriptor pin + params pin + VK digest)** の組であって descriptor は canonical VK
  identity の代替ではない。別バイナリ/別 process の ID 衝突は引き続き consumer の provenance 責務。
- **params artifact 真正性（T02）**: `Params::new(k)` 由来の canonical digest を `k=8..=15` で pin し、
  header/size/hash/expected digest 長を curve decode 前に検査後、checked `Params::read`・canonical
  再 serialize・canonical pinned digest 一致を確認する。構文的に正しい点並べ替え等の非生成 artifact は
  `InvalidCircuitData` (25) で拒否する。cache key に profile/derivation/encoding/k/canonical digest を
  含め、同一 slot の別 digest 拒否・返却 Arc の digest 一致・失敗 load の非変更・concurrent insert・
  on-miss single-flight を検証した。
- **handle 予約 / concurrency（T03）**: keygen 前に RAII `HandleReservation` を取得し
  live+pending <= 64 を常時保証、成功時のみ公開、error/unwind/早期 return で解放。同時 keygen は
  `MAX_CONCURRENT_KEYGEN=1` の bounded admission（Mutex+Condvar+RAII）で、失敗時に waiter を起こし
  crypto 中に global mutex を保持しない。lock poison は fail closed。`16 MiB` は serialized params
  body の cache 上限であり RSS/PK/VK/Arc/一時 allocation の実メモリ上限ではない。checked arithmetic /
  `try_reserve` 可能箇所は既存 status に写像するが allocator abort/OS OOM は捕捉不能。
- **witness zeroization / entropy（T04）**: Rust-owned witness copy を `Zeroizing` ベースの
  `SecretWitness` RAII に統一し、decode error / proof error / 成功 / panic unwind の drop で zeroize
  することを test-only drop observer / unwinding fixture で確認した。caller/Nim/OS、decode 後回路、
  upstream 内部コピー、allocator abort / `panic=abort` は別境界として保証しない。built-in/external の
  `SysRng -> StdRng` を共通化し、test-only failure injection で `RandomFailed` (19) と proof 非成功・
  fallback 不在を確認。hook は `cfg(test)` のみで製品 archive/export に含まれない。verify-only は
  entropy 不要。
- **circuit 12 & domain binding（T05）**: ID12 `u128-conservation-2x2-domain` は 4 金額＋両合計を
  128-bit 範囲拘束し、field 上の合計等式・`total_in==total_out`・`>=2^128` overflow 拒否を
  constraint level で検証する。domain は固定 `DOMAIN_TAG` と承認済み arity-2 Pasta Poseidon chain で
  `domain,total_in,total_out,in0,in1,out0,out1` を in-circuit 束縛し、commitment を public instance 3 に
  載せる。witness encoding reject だけに依存しない adversarial MockProver と実 proof 負例を追加した。
  既存 ID4 の `domain_tag` 非拘束警告は維持する。
- **interop / external consumer（T06）**: 全 12 built-in の Native↔WASI 各 12 cases で、consumer は
  pinned `interop_expected.json` の VK/params digest/instances hash/params artifact hash を proof 検証前に
  照合し、params artifact を validate/load pinned する。tamper/truncate/trailing/malformed/wrong
  instances/wrong digest/wrong handle/envelope header mutation を拒否し、witness は交換しない。
  external 3 profile の Nim consumer は Native/WASI 同一 source で 15 C ABI roots・fixture 独立 pin・
  core archive 非混入・witness 非保存を確認した。
- **codec / raw FFI hardening（T07）**: `usize::try_from`、checked add/mul、cap-before-allocation/decode、
  exact EOF を統一し、proof/instances/params の境界 corpus と raw FFI の NULL+len/0-length/size query/
  short/exact/out_len/canary/error-output を検証した。`EnvelopeHeader` の `k` 範囲検査を追加し、
  `field_to_u64` の valid input + NULL output を `NULL_OUTPUT` (1) に統一。既存 wire/status/false vs
  exception 契約は不変。無効 pointer は dereference しない。
- **性能・memory 証跡（T08/T09）**: 全 12 built-in + external 3 profile の Native/WASI p50/p95、
  Wasmer 実 subprocess peak RSS（`wait4`）、WASI sampled `memory.size` pages（capacity であり allocator
  使用量ではない）、multi-handle/release/cache eviction lifecycle を記録した。external k=14 は 5s
  warm p95 参考目標を超過し、性能非保証・experimental / production-blocked を維持する。Native 既定は
  upstream multicore で、`RAYON_NUM_THREADS=1` を single-thread control とする（T11）。
- **lookup / optimization / Poseidon（T10–T12）**: lookup prototype は同一 k で prove が遅く proof も
  大きいため既定不採用、boolean decomposition を維持。orbits は既定不採用、Udon/Bento は PoC 隔離。
  Pasta Poseidon arity-2 は独立ローカル参照 KAT を追加したが第三者 KAT/監査ではなく、未承認
  sponge/PRF/arity は unsupported のまま。
- **残 blocker**: canonical VK/PK 永続 artifact（upstream 4.0.0 に serialization なし）、第三者監査・
  第三者 KAT・cross-implementation、production 承認、公開 release、Browser/JS/ICP/mobile 実行は
  引き続き blocked / 対象外。既存の security review §13 の制限は維持される。

## 16. T13–T19 追加実装のローカルレビュー追補（2026-12-16）

本節は §1–§15（基準時点の履歴）に追加された T13–T19 のローカルレビューである。第三者監査では
なく、未監査・experimental / production-blocked は不変。T20 の文書整合は evidence §10 を参照する。

- **Proof transcript trailing fail-closed（T14）:** built-in / external / verify-only の共通
  snapshot verifier が `CountingReader` で upstream transcript payload の全消費を確認する。
  envelope の長さと `proof_len` を正しく更新した内部 trailing payload でも、暗号学的 verify は
  成功とみなされず `verify` / `verifyPinned` は false、raw FFI は status 8
  `VERIFICATION_FAILED` を返す。`validateProof` は envelope 構造のみを検査するため成功し得る
  ことを文書化し、malformed envelope の個別 status と区別する。既存 proof wire/framing、
  VK/params pin、独立 public inputs、codec version は変更しない。
- **WASI entropy failure execution（T15）:** `ci/test_zakura_entropy_fault.sh` は Native と
  wasm32-wasip1（Wasmer 7.6.0）で cfg(test) の seed 取得失敗 seam から 3 entropy failure
  tests を実行し、`RANDOM_FAILED` (19)、proof 非生成、output/out_len 不変、固定 seed/時刻
  fallback 不在、正常復旧を確認する。verify-only 3 tests は entropy 非要求と `prove` の
  `UNSUPPORTED_PROFILE` (27) を確認する。3 target の製品 / verify-only archive に test-only
  hook symbol が含まれないことを nm/llvm-nm で確認した。注入は WASI host syscall 自体の
  障害ではなく seed 取得 seam の失敗であり、production FFI/環境変数 backdoor は追加しない。
- **verify-only all12 / external policy 非拡大（T16）:** 全12 built-in の public fixture
  （60 files + manifest、witness/PK/secret なし）を独立 pin し、Native/WASI 共通 suite 9 cases で
  manifest identity、prepare、pinned verify、wrong instance/VK/params、tamper、T14 trailing、
  stale handle、prove 拒否、release、wrong-profile を検査する。external 3 profile は専用
  consumer で Native/WASI 各 63 checks（15 ABI roots、prove 3 は status 27 stub）を確認し、
  core archive に consumer-owned root を混入させない。Bare は built-in 19 roots / 1,819,567 bytes
  と external 3 profile の final link のみ（実行しない）。verify-only policy の既存 allowlist は
  緩和せず、forbidden token（`SecretWitness` / `new_prover_rng` / `prover_rng` / `random_cb`、
  uppercase `Prover`）を追加し、scoped `prover` 規則を final wasm に整合させた。upstream
  `keygen_vk` helper と compiler drop-glue 1 symbol は PK 生成/prover root ではないものとして
  区別し、`create_proof` / `keygen_pk` / PK / secret RNG 不在を確認する。
- **Native thread modes（T17）:** Native default は upstream multicore / rayon global pool を
  維持し、single-worker control は `RAYON_NUM_THREADS=1`（観測 OS threads 2/3/5/9 for
  1/2/4/default）。strict serial Native は CLI 選択不可で、一時 manifest 検証（復元済み）の
  compile/build/threads 1 を製品機能にしない。新 feature/profile 分離、Cargo.toml/Cargo.lock の
  変更、upstream fork/unsafe patch、JS threads は導入しない。WASI は serial、Bare は
  build/link-only。cross-mode interop 両方向と tamper reject、digest/proof bytes 一致を確認した。
- **weighted budget と poison / RAII / lock order（T19）:** `DEFAULT_RESOURCE_BUDGET_UNITS =
  1024` units、`k_weight=1<<(k-8)`、prepared prover 4x / verify-only 1x、transient params 1x、
  in-flight prove 2x / verify 1x。checked overflow / 超過は `RESOURCE_LIMIT` (28) で高価な処理
  （params decode/validate/load/serialize、keygen、prove/verify）の前に拒否する。64-handle
  上限と params cache count 4 / 16 MiB serialized-body cap は別上限のまま。permit は keygen 前に
  取得して `PreparedKeys` 最後の `Arc` まで保持し、release は lookup のみ無効化、error/unwind/
  panic は RAII 解放、in-flight prove/verify permit も Drop で解放する。budget mutex は crypto 中
  に保持せず固定 lock order で取得し、poison は fail closed、満杯時は待機しない。before/after
  lifecycle は Native 49,044 KiB / Wasmer 191,108 KiB / 629 pages（68 records exit 0）を記録したが、
  scope 差があり、直近 k=14 budget 拒否が高価な処理を起動しないこと・k=13 built-in / k=14 external
  単発が既定 budget で成功することを確認した。budget units は RSS 保証ではなく allocator abort /
  OS OOM / guest grow trap を捕捉しない。
- **heavy k=14 opt-in / 残 blocker（T18）:** k=14 external 2 profile は重い opt-in profile と
  位置付け、T18 phase / CircuitCost / MockProver / orbits / formal candidate 結果と 5s 参考値超過理由を
  ADR-0129 に記録した。既存 `min_k=14` 契約・ID/version/digest/fixture・WASI serial・orbits 既定
  不採用・Udon/Bento PoC 隔離は不変。canonical VK/PK 永続 artifact（upstream blocker）、第三者監査・
  KAT・cross-implementation、production 承認、Browser/JS/ICP/mobile 実行（Bare は build/link-only）、
  T12 KAT の承認範囲が Pasta Poseidon arity 2 のみで note/nullifier 別 arity と外部 PRF を承認しない
  こと、既存 §13 の制限は引き続き不変である。
