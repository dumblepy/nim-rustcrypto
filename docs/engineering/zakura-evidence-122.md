# Zakura / Pasta IPA migration evidence report（#122）

- 対象: #122 の Z0–Z5（docs / 実装 / Native・WASI・Bare build / 性能 / ローカルレビュー）。
- 日付: 2026-12-16
- 状態: **experimental / 未監査。production / 実資産用途は未承認。**
- 対象 revision: `b794225b27cd704cedef6c08872eba473486ffbf` + 本ブランチ作業ツリー。
- 本報告はローカルコンテナ内で実行した結果と、明示的な blocker / 未実施範囲を分離して
  記録する。未実行・未測定を PASS と扱わない。

## 1. ローカル環境と固定 toolchain

- 実行環境: 開発コンテナ内 Ubuntu Linux x86_64（`Linux 7.0.0-42-generic`、
  Ubuntu 26.04.1 LTS）。
- 観測バージョン: Nim 2.2.12、Rust/Cargo 1.99.1、WASI SDK 35（`35.0+m`、
  clang `23.1.6-wasi-sdk`）、Wasmer 7.6.0、Python 3.14.4。
- 本セッションでは Wasmer / WASI SDK が `/opt` ではなく
  `/tmp/opencode/wasmer-extract/bin/wasmer`・`/tmp/opencode/wasi-sdk`
  に配置されていたため、環境変数 `WASMER` / `WASI_SDK_PATH` で明示して実行した。
- 固定値の正本: [`ci/toolchain.env`](../../ci/toolchain.env)。

## 2. 実行した gate と結果（2026-12-16、本ブランチ）

| Gate / コマンド | 結果 |
|---|---|
| `bash ci/test_zakura.sh` | **PASS**。Rust lib 108 passed、Rust verify-only 67 passed、codec props 4 passed、application fixture 1 passed、external circuit 8 target 合計 61 passed / 1 allowed ignore（`dump_native_kat`）、Nim zakura 11 cases PASS、cross-process identity probe PASS、external runtime build（`0x2_0003` 1,438,721 B / `0x2_0004` 1,341,851 B verify-only canisters）PASS |
| `bash ci/test_zakura_identity.sh`（`ci/test_zakura.sh` 内からも実行） | **PASS**。process 1 `emit` → process 2 `verify` を分離し cubic / range-u64 の proof・instances・vkdigest・paramsdigest・params artifact を照合。witness 非出力、tampered proof / tampered params / wrong expected digest を拒否 |
| `bash ci/test_zakura_verifyonly.sh` | **PASS**。manifest 33 zakura roots、defined global に `create_proof`/`keygen_pk`/`Prover`/`prover` なし、`verify_only_policy --profile zakura-verify-only` PASS、Native verify-only suite 6 cases PASS、Bare Wasm verify-only final link/report PASS（exports `memory` + `nim_probe_zakura_verify_only`、policy `zakura-verify-only`、symbols=3、実行しない） |
| `bash ci/test_zakura_isolation.sh` | **PASS**。`minimal,zakura` の一時 bundle が zakura/common のみ、foreign ZK archive/symbol なし、manifest dependency/linkOrder 検査 PASS |
| `bash ci/test_zakura_c_header.sh` | **PASS**。header / manifest 33 symbols 一致、C ABI smoke 実行（profile=1、circuits=11、proof_bytes=1440、params artifact validate/load 負例含む） |
| `bash ci/test_zakura_consumer.sh` | **PASS**。隔離 consumer の cubic roundtrip / verifyPinned / 負例 PASS |
| `bash ci/test_zakura_release_tarball.sh` | **PASS**。`rustcrypto-ffi-v0.4.0-linux-x86_64.tar.gz` staging、tarball 内 `librust_crypto_ffi_zakura.a` / manifest 確認 |
| WASI prover suite: `WASI_SDK_PATH=... WASMER=... bash ci/test_wasi.sh --source tests/wasi/zakura_suite.nim --features full,zakura --profile-label zakura --policy any --nim-define rustcryptoZakura --no-prepare-archives` | **PASS**。`tests_executed=11 failures=0 wasmer_exit=0`、wasm 6,021,259 bytes |
| WASI verify-only suite: 同 `--source tests/wasi/zakura_verifyonly_suite.nim --features full,zakura-verify-only --profile-label zakura-verify-only --policy any --nim-define rustcryptoZakura --require-symbol rustcrypto_zakura_verify --require-symbol rustcrypto_zakura_verify_pinned --no-prepare-archives` | **PASS**。`tests_executed=6 failures=0 wasmer_exit=0`、wasm 4,346,312 bytes、verify-only policy PASS |
| `bash ci/test_proof_interop.sh --profile zakura` | **PASS**。`cases=3 native->wasi=3 wasi->native=3`（cubic / poseidon-preimage / value-conservation、negative 含む） |
| `bash ci/test_zakura_wasm_archive.sh` + `ZAKURA_WASM_TARGET=wasm32-wasip1` | **PASS**。両 target で split/verify、zakura 33 C ABI roots（archive build 検証であり実行しない） |
| `bash ci/bench_zakura_native_wasi.sh` | **PASS**。Native/WASI 各 4 circuits、runs=20 / warmup=2、8 JSONL records、statement/digest/size 一致（§3） |
| `bash ci/bench_zakura.sh` | **PASS**。Rust FFI probe 11 circuits、runs=20 / warmup=2（詳細は [`zakura-benchmark-122.md`](zakura-benchmark-122.md)） |
| `python3 ci/test_validate_test_cases.py` / `ci/test_audit_test_entrypoints.py` / `ci/audit_test_entrypoints.py` | **PASS**。validate 10 tests、audit tests 5、entrypoint audit `PASS modules=66 cases=500 entries=25` |
| `python3 ci/wasm/test_verify_only_policy.py` / `ci/wasm/test_verify_report.py` / `ci/test_ci_consolidation.py` | **PASS**。verify-only policy 45 tests、verify_report 12 tests、CI consolidation 12 tests |
| `cd examples/zakura-external-circuit && cargo test --locked` | `ci/test_zakura.sh` 内で全 target 実行。`external_circuit` 2、`ffi` 5、`prf` 8 / 1 allowed ignored、`prf_independent_kat` 6、`prf_real` 6、`two_path_u128` 10、`two_path_u128_prf` 14、`two_path_u128_prf_matrix` 10 = 61 passed / 1 ignored |

補足:

- verify-only の final wasm では upstream `keygen_vk` が共有 `SynthesisBackend` 経由で
  `plonk::prover::WitnessCollection` / `AdviceWitness` の generic helper を引き込む
  場合がある。これは `create_proof` / `keygen_pk` / `Prover` root / prover RNG ではなく、
  `verify_only_policy.py` は broad `prover` module token を scheme archive のみに適用し、
  final wasm では high-confidence な `create_proof` / `keygen_pk` 等を禁止する。
  WASI verify-only の final wasm は `rustcrypto_zakura_verify` /
  `rustcrypto_zakura_verify_pinned` を保持し、`create_proof` / `keygen_pk` を含まない
  ことを policy/report で確認した。
- 上記はすべてローカル staging / container の結果であり、外部監査・GitHub Actions
  実実行・公開 release の証跡ではない。

## 3. コンテナ内 Native / WASI 性能（同一 Nim source / 同一 statement）

- 生データ: [`zakura-benchmark-122.jsonl`](zakura-benchmark-122.jsonl)
- 方法・環境・制約: [`zakura-benchmark-122.md`](zakura-benchmark-122.md)
- 条件: 同一 `tests/wasi/zakura_bench.nim`、profile id 1 / codec 1、Vesta IPA /
  Pasta Fp / Blake2b、古典 128-bit 設計目標（transparent, not post-quantum）、
  runs=20、warmup=2、p50/p95 は nearest-rank、各 proof を毎回 verify、
  tampered proof は 20/20 回 `false`（例外なし）。CPU pinning なしの共有コンテナ。

| target | circuit | k | prepare ms | prove p50 / p95 ms | verify p50 / p95 ms | proof B | public B | params artifact B |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| native | cubic | 8 | 31.627 | 21.267 / 28.270 | 1.795 / 2.690 | 1440 | 68 | 16516 |
| native | poseidon-preimage | 8 | 13.755 | 26.246 / 30.800 | 2.055 / 2.997 | 2240 | 68 | 16516 |
| native | range-u64 | 8 | 6.101 | 25.323 / 44.084 | 2.108 / 4.428 | 1664 | 68 | 16516 |
| native | value-conservation | 9 | 51.626 | 48.761 / 56.491 | 2.890 / 3.823 | 2880 | 100 | 32900 |
| wasi | cubic | 8 | 392.839 | 326.917 / 362.977 | 24.648 / 29.063 | 1440 | 68 | 16516 |
| wasi | poseidon-preimage | 8 | 250.198 | 458.155 / 531.048 | 27.674 / 35.405 | 2240 | 68 | 16516 |
| wasi | range-u64 | 8 | 68.370 | 298.779 / 325.683 | 24.848 / 28.239 | 1664 | 68 | 16516 |
| wasi | value-conservation | 9 | 1038.019 | 721.863 / 772.492 | 37.738 / 50.278 | 2880 | 100 | 32900 |

- Native peak RSS: `16284` KiB（4 circuits 合計の単一 Native process、Python
  `resource.getrusage(RUSAGE_CHILDREN).ru_maxrss`）。WASI linear memory / Wasmer
  process RSS は未計測（JSONL では `null` + scope 明示）。Wasm bytes: `5,561,674`、
  Native benchmark binary: `10,758,552` bytes。
- invalid proof rejection の p50 / p95（ms）: native cubic 1.766 / 2.337、
  poseidon-preimage 1.840 / 2.651、range-u64 1.834 / 2.492、
  value-conservation 2.322 / 3.180。WASI は cubic 24.825 / 27.278、
  poseidon-preimage 26.050 / 29.887、range-u64 25.201 / 28.977、
  value-conservation 39.760 / 46.620。
- WASI warm prove p95 最大は 772.492 ms（value-conservation）で、branch rule の
  コンテナ内 warm p95 <=5s 参考値を下回る。これはローカル観測であり SLO ではない。
- prepare は fresh handle に対する deterministic keygen の時間であり、真の
  process cold は最初の k=8（cubic）と最初の k=9（value-conservation）である。
  params artifact は wrapper の strict `RCZKURPS`（k=8 16516 B / k=9 32900 B）。
- canonical VK/PK artifact のサイズは upstream 4.0.0 に wire format がないため
  `null`（捏造しない）。params/VK/PK digest は Native/WASI で一致した。

## 4. セキュリティ・negative・entropy・lifecycle・data provenance

- ローカル安全性レビュー: [`zakura-security-review.md`](zakura-security-review.md)
  （第三者監査ではない）。入力検証順序、canonical Fp、envelope binding、handle
  lifecycle、params artifact strict/pinned load、VK digest の限界、zeroization、
  entropy fail-closed、verify-only closure、`domain_tag` 非拘束警告、外部回路
  descriptor trust、side-channel caveat を記録。
- witness zeroization: built-in `prove` の decode/prove 通常エラー経路でも
  `witness_copy.zeroize()` を通すよう本ブランチで修正（panic unwind は保証しない）。
  Nim/caller/OS/allocator/crash dump のコピーは保証しない。
- params artifact: `RCZKURPS` strict load / sha256 / sha256 mismatch / truncation /
  trailing / noncanonical / pinned digest mismatch / cache count 4 + 16 MiB LRU /
  byte cap / concurrency を Rust unit と C ABI test で確認。C smoke と Nim test
  でも validate/load/負例を確認。
- constraint-level tests: `circuits.rs` 19 tests / `gadget_circuits.rs` 30 tests に
  より、range u64/u128 の境界値と non-boolean/inconsistent-step の constraint-level
  reject、Merkle32 left/right/wrong root/nonboolean、value conservation、
  conditional/equality/note/nullifier/arbitrary-depth Merkle の正負と秘密 witness
  非露出を確認。
- external example: compile-time `ApprovedCircuit` / C ABI / PRF / composite の
  61 passed（1 allowed ignore）を確認。circuit digest は out-of-band pin であり
  caller の自己申告を承認根拠にしない。
- provenance: upstream pin は `rustcrypto-ffi/Cargo.lock` と
  [`zakura-dependencies.md`](zakura-dependencies.md)（4.0.0、checksum、license）。
  第三者監査・第三者 KAT・independent cryptanalysis は存在しない。

## 5. 既知の制限・blocker・未実施範囲

1. **canonical VK/PK 永続 artifact（upstream blocker）**: upstream 4.0.0 に公開
   VK/PK serialization がなく、安全な checked codec / canonical key identity は
   存在しない。永続 VK/PK artifact、バージョン跨ぎの VK/PK 配布、prepared VK/PK
   cache、cold key load は **production-blocked**。非 upstream の Debug / memory
   dump / bincode を鍵 artifact にしない。代替として compile-time 回路 +
   deterministic keygen + 独立 pin した framed `vk_digest` を実装し、
   `ci/test_zakura_identity.sh` が同一 pinned upstream/build/target の fresh
   process 間で digest 再現・pinned 検証・改ざん拒否を確認する。ただし
   `vk_digest` は canonical VK wire ではなく、永続 VK/PK artifact ではない。
2. **独立監査・第三者 KAT・cross-implementation**: 未実施。ローカルレビューと
   self-generated regression / 既存 vector のみ。本番・実資産用途は承認しない。
3. **GitHub Actions / 外部環境**: Actions 実行・PR/merge・branch protection /
   ruleset・Docker build・macOS arm64 実機・公開 release/tag/asset upload・
   第三者 consumer 実環境は本環境の作業・完了条件外であり未実施。
4. **ICP / Browser / JS / mobile runtime**: #128 以降の受入範囲外。Bare Wasm は
   Build-only であり実行 PASS ではない。ICP verify-only は build/link closure
   のみ確認し、実行は保証しない。`0x2_0003` ICP は k=14 init 時間により blocked
   （代表経路は `0x2_0004`、ADR-0125）。
5. **性能の適用範囲**: §3 は 4 circuits の同一-source Native/WASI 計測。
   range-u128 / Merkle / arbitrary-depth / external composite の Native/WASI
   正式比較や、WASI linear memory / Wasmer RSS、MT/Udon/Bento ablation は未計測。
   Rust FFI probe は Native 11 circuits のみ。
6. **MT / Udon / Bento**: single-thread baseline を採用し、Native parallel/MT は
   既定にしない。Udon/Bento は PoC のままで proof engine に採用しない。
7. **非対応**: 汎用 lookup gadget は未提供（range は boolean decomposition）。
   Poseidon arity 0..12 は旧 profile と非同一起源で自動対応なし。
   circuit id 4 の `domain_tag` は in-circuit 拘束されず、認可境界に使わない。
8. **verify-only の内部 helper**: upstream `keygen_vk` の共有 `SynthesisBackend`
   により `plonk::prover::WitnessCollection` / `AdviceWitness` の generic helper
   が final wasm に残る場合がある。`create_proof` / `keygen_pk` / `Prover` root /
   PK / prover RNG は含まれないことを archive/final wasm policy と `nm` で確認する。

## 6. Z0–Z5 / 受入条件のチェックリスト

| Item | 証跡 | 状態 |
|---|---|---|
| Z0 capability audit | [`zakura-capability-audit.md`](zakura-capability-audit.md)、`ADR-0127` | 完了（文書化） |
| Z1 profile/key trust | `zakura/{external,codec,registry,profile,ffi}.rs`、`ADR-0127`、`zakura-security-review.md` §5/§10、params artifact tests、identity probe | 完了。永続 VK/PK artifact は upstream-blocked と明記 |
| Z2 cache lifecycle | `registry.rs` の params cache count 4 + 16MiB LRU / eviction / concurrency tests、handle lifecycle tests | 完了 |
| Z3 gadgets / constraints | `circuits.rs` / `gadget_circuits.rs` tests、external example tests、Nim tests | 完了。汎用 lookup 等の非対応は明記 |
| Z4 Native/WASI/Bare | Native/WASI prover 11 tests、WASI verify-only 6 tests、proof interop 3 cases 各方向、Bare prover/verify-only build/link、archive/consumer/isolation/release | ローカル完了。Bare は Build-only、ICP 実行は対象外 |
| Z5 local verification | 上記 §2 の各 gate、benchmark、安全性レビュー、移行ガイド、再現コマンド | ローカル完了。外部監査/Actions 等は未実施 |

受入条件（ローカル Gate A–D 完了）:

- capability parity 表・非対応理由/代替/production blocker: 文書化済み。
- 外部 circuit API / canonical Fp codec / params artifact・strict load/pin /
  cache / legacy BN254 混用拒否: 実装・テスト・文書化済み。
- field-specific hash / range-u128 / Merkle32 / composite の正負制約試験、
  secret witness 非露出: 実装・テスト済み。
- 共通 Nim Native/WASI の prover/verify-only 実行、Bare Wasm verify-only
  build/link、fresh consumer/archives/symbol closure: ローカル実行 PASS。
- コンテナ内 Native/WASI 性能、MT/Udon/Bento 採否、ローカル安全性レビュー、
  移行ガイド、FRI（Plonky3）代替経路の記載: 完了。
- experimental / production-blocked の表示を維持し、実装完了と本番承認を区別する。

## 7. 再現コマンド

```bash
cd /application
bash ci/test_zakura.sh
bash ci/test_zakura_verifyonly.sh
bash ci/test_zakura_isolation.sh
bash ci/test_zakura_c_header.sh
bash ci/test_zakura_consumer.sh
bash ci/test_zakura_release_tarball.sh

export WASI_SDK_PATH=/opt/wasi-sdk
export WASMER=/path/to/wasmer
bash ci/test_wasi.sh --source tests/wasi/zakura_verifyonly_suite.nim \
  --features full,zakura-verify-only --profile-label zakura-verify-only \
  --policy any --nim-define rustcryptoZakura \
  --require-symbol rustcrypto_zakura_verify \
  --require-symbol rustcrypto_zakura_verify_pinned
bash ci/test_wasi.sh --source tests/wasi/zakura_suite.nim \
  --features full,zakura --profile-label zakura \
  --policy any --nim-define rustcryptoZakura
bash ci/test_proof_interop.sh --profile zakura
bash ci/test_zakura_wasm_archive.sh
ZAKURA_WASM_TARGET=wasm32-wasip1 bash ci/test_zakura_wasm_archive.sh
bash ci/bench_zakura_native_wasi.sh
```

## 8. 関連文書

- [ADR-0127](../adr/ADR-0127-zakura-pasta-migration.md)
- [docs/zakura.md](../zakura.md)
- [zakura-capability-audit.md](zakura-capability-audit.md)
- [zakura-security-review.md](zakura-security-review.md)
- [zakura-migration-guide.md](zakura-migration-guide.md)
- [zakura-benchmark-122.md](zakura-benchmark-122.md)
- [zakura-dependencies.md](zakura-dependencies.md)
- [test-platform-runbook.md](test-platform-runbook.md)
- [wasi-capability-table.md](wasi-capability-table.md)
- [proof-interop-coverage.md](proof-interop-coverage.md)


## 9. T01–T12 / TF 追加実装の証跡（2026-12-16、追加指示書）

基準 revision `039d72c` の上に追加された T01–T12 / TF のローカル実装・検証結果。
§1–§8 の Z0–Z5 記録は基準 revision の履歴として保持し、本節の結果と混同しない。
**experimental / 未監査 / production-blocked は維持する。**

### 9.1 実装・タスク別結果

| Task | 実装・受入内容 | 検証結果 |
|---|---|---|
| T01 | `CircuitDescriptor` による built-in/external descriptor binding、typed/FFI 共通照合と `Arc` snapshot 保持、同一 id/version の digest/shape 衝突拒否、descriptor pin + params pin + VK digest の承認組を文書化（ADR-0128）。 | `examples/zakura-external-circuit/tests/descriptor_binding.rs` 2 passed、external example 合計 63 passed / 1 allowed ignore（required 8 target 61 + descriptor_binding 2）、Nim/WASI 回帰 PASS。 |
| T02 | `Params::new(k)` canonical digest を k=8..=15 で実装定数 + `tests/fixtures/zakura/params_digests.txt` に pin。curve decode 前に header/cap/hash/expected digest を検査し、非生成点列並べ替え等を `InvalidCircuitData` (25) で拒否。cache key を profile/derivation/encoding/k/canonical digest に拡張し single-flight/overwrite 拒否/失敗時非変更。 | Rust params/cache tests、C ABI `params_artifact_c_abi_rejects_non_generator_artifact`、Nim 共通 suite の non-generator artifact 拒否を含む既存 12 cases PASS。 |
| T03 | RAII `HandleReservation` で keygen 前に slot 予約し live+pending <= 64、成功時のみ公開。`MAX_CONCURRENT_KEYGEN=1` bounded admission + Condvar single-flight、失敗 wakeup、poison fail-closed。16 MiB は serialized params body cap であり RSS/PK/VK/Arc 上限ではないと明記。 | 予約/64 limit/early reject/失敗後再予約/digest 衝突/cache miss single-flight/eviction/poison 注入テスト PASS。 |
| T04 | `SecretWitness` を `Zeroizing` RAII 化し decode error/proof error/success/unwind drop で zeroize。built-in/external RNG を共通化し `RandomFailed` (19)、test-only hook は `cfg(test)` のみ。 | decode error/unwind/entropy failure tests、製品 `nm` に hook なし、verify-only は entropy 不要。Rust tests 102/79 PASS。 |
| T05 | 新 designed built-in ID12 `u128-conservation-2x2-domain`（k=11..=15、witness 96B、public `[total_in,total_out,domain,statement_commitment]`、row 774、proof 3936B）。4 金額+両合計の 128-bit range、field sum、`total_in==total_out`、`>=2^128` constraint-level reject。固定 `DOMAIN_TAG = Fp::from_u128(u128::from_be_bytes(*b"RCZP-U128-CONSV1"))` と承認済み arity-2 Pasta Poseidon chain（domain,total_in,total_out,in0,in1,out0,out1）を in-circuit 束縛。 | Rust lib 136 passed / 1 ignored、verify-only 88 passed、wasm target 4 種 check PASS、Nim 新 case `"u128 conservation with domain commitment roundtrip at k=11"` PASS、fixture `tests/fixtures/zakura/u128_conservation.*` pinned 検証 PASS。 |
| T06 | 全 12 built-in の Native↔WASI interop（各方向 12 cases）、pinned `interop_expected.json`、params artifact 交換/validate/load pinned、全 negative（tamper/truncate/trailing/malformed/wrong instances/digest/handle/envelope header）。external `0x2_0002` C ABI roots 追加と 3 profile Native/WASI 共通 Nim consumer（15 roots、fixture 独立 pin、witness 非保存、core isolation、双方向 proof 検証）。inventory 66 modules / 510 cases / entries=25。 | `ci/test_proof_interop.sh --profile zakura`: `PASS profile=zakura cases=12 native->wasi=12 wasi->native=12`。`ci/test_zakura_external_nim.sh`: Native 56 checks / WASI 59 checks / Native reverse 50 checks 全 FAILED=0、core isolation PASS。 |
| T07 | codec の u32→usize checked conversion、checked add/mul、cap-before-allocation/decode、exact EOF、header k 検査。ffi の blob cap checked const、try_reserve_exact、NULL/0/size/short/exact/out_len/canary/error 契約、`field_to_u64` valid+NULL output を `NULL_OUTPUT` (1) に統一。固定 seed corpus（20k random + 4k mutation + 2k structured boundary + params 全境界）。 | codec_props 7 passed、ffi_hardening 6 passed、lib 111 passed / 1 ignored、verify-only 88 passed、wasm32 check PASS、Native/WASI 共通 suite PASS。 |
| T08 | 同一 Nim source を全 12 built-in + external 3 profile に拡張、runs=20 / warmup=2 / nearest-rank p50/p95、cold/prepare/params cache state/warm/invalid、全 proof verify+verifyPinned、Native/WASI statement/digest/size 一致、schema v2。既存基準 docs/jsonl は履歴保持。 | `ci/bench_zakura_native_wasi.sh`: exit 0、68 built-in/lifecycle records + external 6 records = 74 records。Rust probe 12 records も `zakura-benchmark-122-rust-expanded.jsonl` に保存。 |
| T09 | Wasmer 実 subprocess の isolated `wait4` peak RSS、WASI `__builtin_wasm_memory_size(0)` hook（製品 ABI 外）による sampled linear memory max pages、Native `/proc/self/status`、4 handles/release/cache eviction (k=8..12 revisit) lifecycle。 | Built-in Native RSS 48,864 KiB / Wasmer RSS 194,408 KiB / WASI max 628 pages (41,156,608 B)。External Native RSS 555,056 KiB / Wasmer RSS 690,840 KiB / WASI max 8,465 pages (554,762,240 B)。詳細は `zakura-benchmark-122-expanded.md` / `zakura-memory-lifecycle-measurement.md`。 |
| T10 | Upstream 4.0.0 lookup API audit、`zakura::range_lookup` 4/8-bit opt-in prototype（u64/u128/remainder/running-sum/recomposition、table row0=zero、disabled-row zero、selector 契約）、MockProver adversarial と実 proof tests、k=9 比較。 | integration 12 passed / 1 ignored（比較 bench は ignored 実行）、lib 111 passed / 1 ignored、verify-only compile PASS。同一 k=9 で prove 遅延・proof 1856 vs 1696 B のため**既定不採用**、boolean decomposition 維持。 |
| T11 | feature graph/thread 実測（Native default rayon 9 threads / `RAYON_NUM_THREADS=1` single control）、orbits prepared zero-check capability k8..12 true / k13..15 false、orbits の速度改善なし、Udon/Bento Native/WASI PoC 検証、88 JSONL records。 | 88 JSONL records、baseline/orbits identity probe 相互 verify PASS、orbits verify-only closure PASS、Udon 539 checks / Bento PASS、WASI forced multicore build 失敗を確認。既定採用なし。 |
| T12 | Pasta Fp / P128Pow5T3 width3 rate2 capacity1 R_F8 R_P56 x^5 / ConstantLength<2> 仕様固定、upstream constants/MDS provenance SHA、独立 Python + Rust 4x64 limb 参照実装で 10 vectors KAT、MockProver/実 proof/非canonical/arity 拒否、Nim Native/WASI KAT。 | `zakura_poseidon_kat` 6 passed、circuits tests 19 passed、Nim 共通 suite 12 cases Native/WASI PASS。第三者 KAT / 監査ではない。 |

### 9.2 性能・memory の要点（追加実装）

- 全 12 built-in の Native/WASI 計測で statement/digest/size が target 間で一致し、全 positive proof
  検証・verifyPinned 成功・tampered proof 20/20 拒否を確認した。Built-in 最大 warm p95 は WASI
  `u128-conservation` prove 3,702.472 ms で 5s 参考値未満。
- Built-in Native は `RAYON_NUM_THREADS=1`、WASI は serial（threads なし）。
- External `0x2_0003` k=14 は 5s warm p95 参考目標を超過（Native 7.7–8.5 s、WASI 38.0–41.1 s）。
  原因分析と将来 profiling 方針を `zakura-benchmark-122-expanded.md` に記録し、安全性・制約・k を
  弱めず experimental / production-blocked を維持する。
- Native default は upstream multicore（実測 OS threads default 9 / `RAYON_NUM_THREADS=1` 2）。
  single-thread 再現 control は `RAYON_NUM_THREADS=1`。orbits / Udon / Bento は既定不採用。

### 9.3 最終ローカル統合ゲート（TF）結果

- Native S1: `bash ci/test_zakura.sh` PASS（Rust lib 136 passed / 1 ignored、verify-only 88 passed、
  codec props 7、ffi hardening 6、application 1、external 8 required targets 63 passed / 1 allowed ignore
  相当、Nim 12 cases、identity/runtime PASS）。`ci/test_zakura_identity.sh` PASS。
- `ci/test_zakura_verifyonly.sh` PASS（33 roots、prover symbol 不在、Native 6 cases、Bare verify-only
  link/report PASS）。`ci/test_zakura_isolation.sh`、`ci/test_zakura_c_header.sh`（33 symbols、
  circuits=12）、`ci/test_zakura_consumer.sh`、`ci/test_zakura_release_tarball.sh` すべて PASS。
- `ci/test_zakura_external_nim.sh`: Native 56 / WASI 59 / reverse 50 checks PASS（15 external roots）。
- WASI S2: `tests/wasi/zakura_suite.nim` 12 cases PASS、verify-only suite 6 cases PASS、
  `ci/test_proof_interop.sh --profile zakura` 12 cases 各方向 PASS。
- S3: `bash ci/test_zakura_verifyonly_wasm.sh` PASS、`ci/test_zakura_wasm_archive.sh`（unknown-unknown /
  wasip1）PASS（33 roots、実行しない）。
- Python contracts: validate 10 / audit 5（`PASS modules=66 cases=510 entries=25`）/ verify-only policy 45 /
  verify_report 12 / CI consolidation 12 テスト PASS。
- `nimble test -y` / `nimble testWasi -y` / `nimble buildWasm -y`: すべて PASS（Native test discovery、WASI algorithm+roots suite、Bare Wasm final link/probe validation-only）。
- narrow feature isolation: `cargo tree --locked --no-default-features --features minimal,zakura` と `full,zakura-verify-only` で `bn254` / `ark-bn254` / `halo2-axiom` / `grumpkin` の依存なしを確認。`git diff --check` PASS。
- 詳細な最終実行ログは branch rule の進捗表および各 T 別 docs に記載する。
