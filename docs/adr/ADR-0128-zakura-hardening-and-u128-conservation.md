# ADR-0128: Zakura T01–T12 追加実装（信頼境界・lifecycle・u128 conservation・計測）

- Status: Accepted（ローカル実装・検証完了、experimental / production-blocked 継続）
- Date: 2026-12-16
- Related: Issue #122 追加実装指示書 T01–T12 / TF、[ADR-0105](ADR-0105-zakura.md)、
  [ADR-0127](ADR-0127-zakura-pasta-migration.md)、
  [zakura-evidence-122.md](../engineering/zakura-evidence-122.md)

## Context

ADR-0127 の Z0–Z5 ローカル完了後、ソースレビューで次の追加作業が特定された。

1. 外部回路の `circuit_digest` が `CircuitProfile` 変換で落ち、typed handle 検査が
   id/version のみだった（shape が同じ別 descriptor を区別できない）。
2. params artifact は自己整合性のみで、deterministic `Params::new(k)` 由来の
   正規性を単独で保証せず、cache が `k` のみをキーにしていた。
3. handle 上限が keygen 後の挿入時のみで、同時 keygen の admission・予約・
   memory budget の境界が未定義だった。
4. witness の手動 zeroize は panic unwind で drop されない経路があった。
5. u128 2-in/2-out の汎用 built-in circuit と domain 束縛が無く、既存 ID4 の
   `domain_tag` は in-circuit 拘束されていなかった。
6. interop が 3 回路のみ、codec/fuzz corpus と raw FFI 負例が限定的だった。
7. Native/WASI 性能・memory 証跡が 4 回路・未計測項目付きだった。
8. range lookup gadget、Native parallel / orbits / Udon / Bento、Pasta Poseidon の
   独立ローカル検証が未評価だった。

## Decision

### T01 外部回路 descriptor / handle binding

- `PreparedKeys` は built-in / external の `CircuitDescriptor`（origin、id、version、
  `circuit_digest`、`k` 範囲、instance shape、witness len、実 `k`）を保持する。
- external descriptor は compile-time `C::PROFILE` からのみ設定し、proof や caller の
  自己申告から採用しない。typed adapter の prove / verify / verifyPinned / digest /
  validate 経路は共通照合へ集約し、解決済み `Arc` snapshot を処理まで保持する
  （handle 再解決 TOCTOU を排除）。
- 同一 process で同一 id/version に異なる digest または shape を登録した場合は
  `VersionMismatch` (32) で fail closed。同一契約の重複登録は共有する。built-in
  shadow は `InvalidParameter` (15)、profile 64 超過は `ResourceLimit` (28)。
- 既存 `vk_digest` framing は変更しない。承認済み identity は
  **(external descriptor pin + params pin + VK digest)** の組であり、descriptor は
  canonical VK identity の代替ではない。

### T02 公開 params artifact の真正性・cache 一貫性

- 正本は pinned upstream `Params::new(k)` と derivation/encoding revision とし、
  `k=8..=15` の canonical `params_digest` を `tests/fixtures/zakura/params_digests.txt`
  と実装定数で pin する。TOFU で untrusted artifact の digest を正本にしない。
- `validate_params_artifact` / `load_params_artifact` は、サイズ cap・header・
  各 version/profile/`k`・body_len・checked length・body hash・期待 digest 長/
  pinned expected digest を curve decode より前に検査し、その後 `Params::read` と
  canonical 再 serialize、canonical pinned digest 一致を確認する。構文的に正しい
  点列並べ替え等の非生成 artifact は拒否する（wire `RCZKURPS` は不変）。
- cache key は `(profile, derivation_revision, encoding_version, k, canonical_digest)`
  とし、entry の実 digest と返却 `Arc` の一致を検証する。同一 slot の別 digest は
  拒否し、失敗した load は cache/handle を変更しない。cache miss は single-flight で
  重複生成を抑え、WASI single-thread でも deadlock しない。

### T03 handle 予約・同時実行・resource limit

- RAII `HandleReservation` を導入し、軽量な入力/descriptor 検証後、params generation /
  keygen 前に slot を予約する。live + pending <= `MAX_HANDLES = 64` を常時保証し、
  成功時のみ handle を公開、エラー/unwind/早期 return で予約を解放する。
- 同時 keygen/params generation は `MAX_CONCURRENT_KEYGEN = 1` の bounded admission
  （Mutex + Condvar + RAII guard）とし、失敗時に waiter を wakeup する。crypto 処理中に
  global mutex を保持しない。lock poison は `InternalError` (`PANIC = -1`) で fail closed。
- `MAX_PARAMS_CACHE_BYTES = 16 MiB` は **serialized params body bytes** の cache 上限であり、
  RSS/PK/VK/Arc/処理中 allocation の実メモリ上限ではない。Rust 側は checked arithmetic と
  `try_reserve` 可能箇所で既存 status へ写像するが、upstream allocator abort / OS OOM は
  捕捉しないと明記する。

### T04 witness zeroization / entropy

- built-in / external prover の Rust-owned witness copy は
  `zeroize::Zeroizing<Vec<u8>>` ベースの `SecretWitness` RAII に統一し、正常成功・
  decode error・proof error・panic unwind の drop で zeroize する。caller/Nim/OS/
  allocator/abort、decode 後回路、upstream 内部コピーは別境界として保証外。
- built-in / external の `SysRng -> StdRng` seed 経路を共通化し、失敗は
  `RandomFailed` (19) で fail closed（固定 seed/時刻 fallback なし）。test-only 注入は
  `cfg(test)` に限定し製品 archive / export に含めない。verify-only は entropy 不要。

### T05 新 built-in circuit ID 12（u128 2-in/2-out + domain-bound commitment）

- **新 ID**: `CIRCUIT_U128_CONSERVATION = 12`、version 1、
  name `u128-conservation-2x2-domain`、`k = 11..=15`、witness 96 bytes、
  public instance 1 列 4 値 `[total_in, total_out, domain, statement_commitment]`。
- witness schema: `in0(16B LE u128) || in1(16B LE u128) || out0(16B LE u128) ||
  out1(16B LE u128) || domain(32B canonical BE Fp)`。
- 制約: 4 金額と両合計を各 128-bit boolean decomposition で範囲拘束し、
  field 上で `total_in = in0+in1`、`total_out = out0+out1`、`total_in == total_out`、
  `domain` を public instance 2 に拘束、`total_in/out` を instance 0/1 に拘束する。
  合計が `2^128` 以上になる場合は 128-bit 再構成一致が満たせず **constraint level で
  拒否**する（witness encoding reject のみに依存しない）。u128 上限超過は拒否仕様。
- domain 束縛: 承認済み Pasta Poseidon arity-2 契約（`P128Pow5T3` width 3 / rate 2 /
  `ConstantLength<2>`）を固定 chain で適用する。
  `DOMAIN_TAG = Fp::from_u128(u128::from_be_bytes(*b"RCZP-U128-CONSV1"))`
  とし、
  `h0=P(DOMAIN_TAG, domain), h1=P(h0,total_in), h2=P(h1,total_out), h3=P(h2,in0),
  h4=P(h3,in1), h5=P(h4,out0), h6=P(h5,out1)` を public instance 3 に拘束する。
  新しい sponge/PRF/arity は導入しない。caller は期待 public instance を独立に渡す。
- 既存 circuit ID 1–11 の意味・wire は不変。ID4 の `domain_tag` 非拘束警告は維持する。

### T06 interop / 外部 consumer

- Native↔WASI fresh proof interop を全 12 built-in に拡張し、pin 済み
  `tests/fixtures/zakura/interop_expected.json` の circuit/k/VK/params/instances/
  params artifact hash を consumer が proof 検証前に照合する。params artifact も交換・
  validate/load pinned する。各回路で tamper/truncate/trailing/malformed/wrong
  instances/wrong digest/wrong handle/envelope header mutation を拒否する。
- `examples/zakura-external-circuit` の compile-time consumer に `0x2_0002` C ABI roots を
  追加し、`0x2_0002` / `0x2_0003` / `0x2_0004` を同一 Nim source で Native と
  wasm32-wasip1 (Wasmer) 実行する（`ci/test_zakura_external_nim.sh`）。fixture は
  witness を含めず公開 proof/instances/digest のみを独立 pin する。

### T07 codec / raw FFI hardening

- proof / instances / params の u32→usize 変換を `usize::try_from` に統一し、offset /
  count / total を checked arithmetic、allocation / decode 前に cap を検査する。
  `EnvelopeHeader` の `k` を `MIN_K..=MAX_K` で拒否する。既存 wire / status /
  false-vs-exception 契約は不変。
- 固定 seed の bounded structured corpus（20k random + 4k mutation + 2k boundary +
  params artifact 全境界）と raw FFI canary/sizing/short/exact/out_len/NULL 負例を追加。
  無効 pointer は dereference しない。`field_to_u64` の valid input + NULL output は
  `NULL_OUTPUT` (1) に統一する。

### T08/T09 性能・memory/lifecycle 計測

- 同一 Nim source benchmark を全 12 built-in と external 3 profile に拡張し、schema v2 /
  74 records (built-in/lifecycle/external) を
  [`zakura-benchmark-122-expanded.md`](../engineering/zakura-benchmark-122-expanded.md)
  に記録する。Native は `RAYON_NUM_THREADS=1` を single-thread control とし、Wasmer は
  実 subprocess の `wait4` peak RSS、WASI は sampled `memory.size` pages
  （capacity、allocator 使用量ではない）を別指標として記録する。
- 既存 `zakura-benchmark-122.md/.jsonl` は基準 revision の履歴として上書きしない。
- external k=14 composite は 5s warm p95 参考目標を超過した（Native 7.7–8.5 s、
  WASI 38.0–41.1 s）。安全性・制約・k を弱めず、原因分析と将来の profiling/最適化課題を
  expanded doc に記録する。この超過は production SLO の承認ではなく、experimental /
  production-blocked を維持する。

### T10 range lookup gadget

- upstream 4.0.0 の公開 lookup API を監査し、Pasta `Fp` 用 4/8-bit lookup range
  prototype を `zakura::range_lookup` に opt-in 実装した（MockProver 正負・adversarial
  witness・実 proof・k=9 比較）。
- 同一 statement/security/k=9 では lookup は boolean decomposition より prove が遅く
  proof も大きい（u64 W=4 77.1 vs 54.8 ms、1856 vs 1696 B 等）。**既定採用しない**。
  既存 boolean decomposition 回路を維持し、prototype は built-in/C ABI/Nim に接続しない。
  採用条件は同一 k での再現可能な性能・size 改善 + 新 ID/revision + 独立レビュー。

### T11 Native parallel / orbits / Udon / Bento

- 現行 native target は upstream `multicore`（rayon global pool）が既定有効であり、
  観測最大 OS threads は default 9（main + 8 workers）、`RAYON_NUM_THREADS=1` で 2。
  既定の再現基準は `RAYON_NUM_THREADS=1` の single-thread control とし、Native parallel の
  新機構・既定変更は追加しない。
- `zakura-orbits-experimental` は k=8 で一貫した速度改善がなく、prepared zero-check は
  k<=12 で arm / k>=13 で decline。opt-in experimental のまま維持し default 採用しない。
- `zakura-udon-experimental` / `zakura-bento-poc` は Native と wasm32-wasip1 で PoC 動作を
  確認したが E2E proof 速度向上ではないため proof engine へ統合せず PoC 隔離を維持する。

### T12 Pasta Poseidon 独立ローカル検証

- Pasta `Fp` modulus、`P128Pow5T3`（width 3 / rate 2 / capacity 1、R_F=8 / R_P=56、
  x^5、upstream constants/MDS、`ConstantLength<2>` framing）を固定し、
  pinned upstream source/constants hash を provenance として記録した。
- テスト内の独立 4×64-bit limb 参照実装/Python fixture と公開 wrapper・MockProver・
  実 proof を照合し、0/1/p-1/順序 swap/非canonical/arity 不正を検証した
  （[`zakura-poseidon-verification.md`](../engineering/zakura-poseidon-verification.md)）。
  **第三者 KAT / 第三者監査ではない。** arity 2 のみ承認済みで未承認 sponge/PRF/arity は
  unsupported のままとする。

## T13–T20 追加実装追補（2026-12-16）

本節は上記 T01–T12 の決定を変更せず、Issue #122 第二次追加実装（T13–T20）で
確定した契約と証跡を追補する。詳細は branch rule §16–27 および
[`zakura-evidence-122.md`](../engineering/zakura-evidence-122.md) §10 を正本とする。
experimental / production-blocked の位置付けは不変である。

### T13 正規 runner / parser 統合

- `ci/test_zakura.sh` に core prover 5 integration targets（`zakura_application` /
  `zakura_codec_props` / `zakura_ffi_hardening` / `zakura_poseidon_kat` /
  `zakura_range_lookup`）と verify-only 2 targets（`zakura_codec_props` /
  `zakura_ffi_hardening`）を明示接続し、external は crate 全 target を
  `ci/parse_zakura_external_log.py`（`external` / `core-prover` /
  `core-verify-only` の3 suite）で検証した。external 必須 target は
  `descriptor_binding` を含む9件。parser は missing / 0 tests / failed / filtered /
  想定外 ignore / summary 不一致 / 非0 exit を拒否し、exact 名 allowlist のみを
  許容する。parser 回帰21 tests、CI consolidation 13 tests、core/external
  integration と `nimble testZakura` 委譲を確認した。

### T14 proof transcript 完全消費 / canonical framing

- `registry.rs` の共通 snapshot verifier は `CountingReader` で upstream
  transcript の全 payload 消費を確認する。内部 payload 末尾に余剰 byte を付けて
  `proof_len` と全体長を正しく更新した envelope は `parseProof` /
  `validateProof` の構造検査を通るが、`verify` / `verifyPinned` / typed external /
  raw FFI は false / status 8 `VERIFICATION_FAILED` で拒否する。malformed envelope
  の既存エラー status、既存 proof wire/framing、VK/params pin、codec version は
  不変。built-in / external / verify-only / interop 両方向で同じ規則を確認した。

### T15 WASI entropy failure 実行検証と製品分離

- `ci/test_zakura_entropy_fault.sh` は Native と wasm32-wasip1（Wasmer 7.6.0）で
  cfg(test) の seed 取得失敗 seam から実際の prover RNG failure 経路を実行し、
  3 entropy failure tests で `RANDOM_FAILED` (19)、proof 非生成、output/out_len
  不変、固定 seed/時刻 fallback 不在、正常復旧を確認する。同じ環境で verify-only
  3 tests が VK prepare/fixture verify 成功と `prove` の `UNSUPPORTED_PROFILE` (27)、
  entropy 非要求を確認する。native / wasm32-wasip1 / wasm32-unknown-unknown の
  3 target について製品 archive と verify-only archive を fresh build/split し、
  test-only hook symbol 不在を nm/llvm-nm で検査した。注入は WASI host syscall
  自体の障害ではなく seed 取得 seam の失敗であり、production FFI/環境変数
  backdoor は持たない。

### T16 verify-only / Bare Wasm カバレッジ

- `tests/fixtures/zakura/verifyonly/` に全12 built-in の public fixture 60 files +
  `manifest.json`（witness/PK/secret なし）を整備し、generator と validator で独立 pin
  と proof 乱数差を確認した。verify-only Native/WASI 共通 suite は9 casesへ拡張し、
  全12回路の manifest identity、prepare、pinned verify、wrong instance/VK/params、
  tamper、T14 internal trailing、stale handle、prove拒否、release、wrong-profile を
  検査する。
- external 3 profile（`0x2_0002` / `0x2_0003` / `0x2_0004`）は専用 verify-only
  consumer を Native/WASI 同一 source で実行し 63 checks×2 target、15 ABI roots
  （prove 3 は status 27 stub）、core consumer-root 非混入・禁止 internal symbol 不在を
  確認した。Bare built-in probe は ID12 を含む19 roots / final wasm 1,819,567 bytes の
  link-only PASS、external 3 profile Bare と既存 IC canister も link-only で検査した。
  verify-only policy は allowlist を緩和せず、scoped `prover` 規則と forbidden token を
  final wasm に整合させた。prepare に伴う upstream keygen helper と compiler drop-glue
  1 symbol は PK 生成/prover root ではないものとして区別する。

### T17 Native multicore / serial baseline

- Native default は upstream multicore（rayon global pool）を維持し、single-worker
  control は `RAYON_NUM_THREADS=1`、2/4 worker control は同環境変数、WASI は serial
  build/Wasmer 実行、Bare は build/link-only とする。恒久 feature/profile 分離・
  Cargo.toml/Cargo.lock 変更・upstream fork/unsafe patch・JS threads は導入しない。
  strict serial Native は CLI 選択不可を確認し、一時 manifest 変更（終了後復元）で
  compile/build/実行可能・観測 thread 1 を検証記録したが製品経路にしない。
  1/2/4/default の観測 OS threads 2/3/5/9、p50/p95、digest/proof bytes 一致、
  tamper reject、cross-mode interop 両方向、verify-only closure を
  [`zakura-native-execution-modes.md`](../engineering/zakura-native-execution-modes.md)
  に記録した。

### T18 高負荷回路 profiling / 最適化評価

- k=14 external `0x2_0002` / `0x2_0003` の phase、gates 16/17、constraints 41/42、
  `max_rows` 2,624/2,706、MockProver min feasible k=12（既存 `min_k=14` 契約は不変）、
  orbits capability（k=11/12 armed、k=13/14 declined）と smoke 比較、Native default
  multicore formal candidate の prove p50/p95 1,396/1,849 ms・1,556/1,784 ms（T08
  1-worker baseline 7,122/7,713 ms・7,767/8,474 ms）を記録した。5s warm p95 は参考値で
  あり、k=14 external は重い opt-in profile として維持する。
- 採否・5s 超過理由・将来課題は新規
  [`ADR-0129-zakura-highload-optin-profile.md`](ADR-0129-zakura-highload-optin-profile.md)
  と [`zakura-profiling-optimization-122.md`](../engineering/zakura-profiling-optimization-122.md)
  に記録し、既存 benchmark/evidence JSONL は履歴として上書きしない。orbits / k 契約変更 /
  回路構造変更 / Udon/Bento 採用は不採用、WASI は serial のままとする。

### T19 Resource admission / weighted budget

- 既定 budget は `DEFAULT_RESOURCE_BUDGET_UNITS = 1024` units（process 単位の
  deterministic weighted budget）。`k_weight(k) = 1 << (k-8)`、prepared prover 4x /
  verify-only 1x、transient params 1x、in-flight prove 2x / verify 1x とし、checked
  overflow と超過は `RESOURCE_LIMIT` (28) で早期拒否する。既存 `MAX_HANDLES=64`
  （live+pending）と params cache count 4 / 16 MiB serialized-body cap は別上限として
  維持する。CAP は trusted build 定数で、Nim/C ABI/環境変数から変更できない。
- prepare/external の permit は params generation/keygen 前に取得し、`PreparedKeys`
  最後の `Arc` まで保持、release では lookup のみ無効化して実行中 snapshot の cost を
  維持、error/unwind/panic は RAII 解放し、in-flight prove/verify permit も同様に
  解放する。lock order を固定し crypto 中に global mutex を保持せず、poison は
  fail closed とする。cache hit は header/SHA-256/canonical pin 検査後に decode を
  省略する。
- before（T09）と after（T19）の lifecycle/RSS/pages を
  [`zakura-resource-admission.md`](../engineering/zakura-resource-admission.md) に記録した
  （after Native peak 49,044 KiB / Wasmer 191,108 KiB / 629 pages、68 records exit 0）。
  k=13 built-in / k=14 external の単発 prepare/prove/verify は既定 budget で成功した。
  budget units は RSS bytes の保証ではなく、allocator abort / OS OOM / guest grow 失敗を
  捕捉しない。before/after の scope 差を同一指標として差分主張しない。

### T20 文書・履歴・証跡の最終整合

- Z0–Z5 / T01–T12 / TF の記録は基準 revision の履歴として明示し、T13–T20 の現行仕様と
  証跡を `docs/zakura.md` / `docs/zakura.h` / README / external example README /
  本 ADR / 各 engineering docs / capability table / interop coverage / inventory /
  evidence §10 に統合した。TF2 の最終オーケストレータ実行は未実施であり、T20 は
  実施済みの個別タスク結果のみを記録し、架空の PASS を記載しない。

## Consequences

- external handle の別 descriptor 受理を fail closed にし、params artifact の TOFU・
  cache 不整合・handle 上限競合・witness unwind 時 zeroize 漏れを塞いだ。
- 新 circuit ID 12 により u128 2×2 conservation と domain-bound statement commitment を
  汎用 built-in として利用できる。既存 ID4 の意味・警告は変更しない。
- 全 12 built-in の Native/WASI interop と外部 3 profile の Native/WASI Nim consumer が
  ローカル gate で検証される。
- lookup gadget・orbits・Udon/Bento は既定採用しない根拠と再現データを残した。
- canonical VK/PK 永続 artifact、第三者監査、production 承認、公開 release、Browser/ICP/
  mobile 実行は引き続き blocked / 対象外である。

## References

- [zakura-evidence-122.md](../engineering/zakura-evidence-122.md)
- [zakura-security-review.md](../engineering/zakura-security-review.md)
- [zakura-capability-audit.md](../engineering/zakura-capability-audit.md)
- [zakura-migration-guide.md](../engineering/zakura-migration-guide.md)
- [zakura-benchmark-122-expanded.md](../engineering/zakura-benchmark-122-expanded.md)
- [zakura-memory-lifecycle-measurement.md](../engineering/zakura-memory-lifecycle-measurement.md)
- [zakura-range-lookup-evaluation.md](../engineering/zakura-range-lookup-evaluation.md)
- [zakura-optimization-evaluation.md](../engineering/zakura-optimization-evaluation.md)
- [zakura-poseidon-verification.md](../engineering/zakura-poseidon-verification.md)
- [zakura-external-consumer-evidence.md](../engineering/zakura-external-consumer-evidence.md)
- [zakura-codec-hardening.md](../engineering/zakura-codec-hardening.md)
- [ADR-0129: Zakura high-load opt-in profile](ADR-0129-zakura-highload-optin-profile.md)
- [zakura-resource-admission.md](../engineering/zakura-resource-admission.md)
- [zakura-verifyonly-coverage-122.md](../engineering/zakura-verifyonly-coverage-122.md)
- [zakura-native-execution-modes.md](../engineering/zakura-native-execution-modes.md)
- [zakura-profiling-optimization-122.md](../engineering/zakura-profiling-optimization-122.md)
