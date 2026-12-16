# Zakura / Pasta IPA migration evidence report（#122）

- 対象: #122 の Z0–Z5（docs / 実装 / Native・WASI・Bare build / 性能 / ローカルレビュー）。
- 日付: 2026-12-16
- 状態: **experimental / 未監査。production / 実資産用途は未承認。**
- 対象 revision: `b794225b27cd704cedef6c08872eba473486ffbf` + 本ブランチ作業ツリー。
- 本報告はローカルコンテナ内で実行した結果と、明示的な blocker / 未実施範囲を分離して
  記録する。未実行・未測定を PASS と扱わない。

> **履歴の範囲:** §1–§9 はそれぞれの基準 revision の作業ツリーで記録した
> ローカル証跡の履歴であり、現行の完了判定・件数・仕様としては扱わない
> （§1–§8 は Z0–Z5、§9 は T01–T12 / TF の基準時点）。T13–T20 の追加実装・検証の
> 現行記録は §10（2026-12-16）を参照する。Zakura / Pasta は引き続き
> experimental / 未監査 / production-blocked である。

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

## 10. T13–T20 追加実装の証跡（2026-12-16）

基準 HEAD `083dbc3ef1b578e58069dbac26b1cfa98ed4e794` に対する T13–T20 のローカル実装・
検証記録。既存 T01–T12 の決定・ID/wire/status/security contract は変更せず、Zakura/Pasta は
**experimental / 未監査 / production-blocked** を維持する。環境は開発コンテナ内
Ubuntu Linux x86_64（Nim 2.2.12、Rust/Cargo 1.99.1、WASI SDK 35、Wasmer 7.6.0）。
固定 toolchain は `ci/toolchain.env`、詳細な各タスク証跡は下記の個別 docs / branch rule §27 を
正本とする。T20 文書整合の時点では TF2 最終ローカル受入は未実施だったが、その後最終
オーケストレータが §26 のゲートを実走し、結果を §10.4 に記録した。T20 時点の記述と
最終 TF2 結果を混同せず、未実施ゲートを PASS として扱わない。

### 10.1 タスク別 実装・検証結果

| Task | 実装・検証結果 | 実行コマンド / 件数・exit | 生成 docs / JSONL |
|---|---|---|---|
| T13 | `ci/test_zakura.sh` に core prover 5 targets（`zakura_application` / `zakura_codec_props` / `zakura_ffi_hardening` / `zakura_poseidon_kat` / `zakura_range_lookup`）と verify-only 2 targets（`zakura_codec_props` / `zakura_ffi_hardening`）を明示接続。external は crate 全 target を parser で検査し、`descriptor_binding` を含む 9 required targets（`external_circuit` / `ffi` / `prf` / `prf_independent_kat` / `prf_real` / `two_path_u128` / `two_path_u128_prf` / `two_path_u128_prf_matrix` / `descriptor_binding`）を要求。parser suites は `external` / `core-prover` / `core-verify-only`、ANSI/OSC/CRLF 正規化・pipefail 伝播・missing/0/failed/filtered/duplicate/wrong summary/unexpected ignore/nonzero exit を fail closed。allowlist は exact 名の `prf::dump_native_kat` と `zakura_range_lookup::benchmark_range_lookup_vs_boolean` のみ。 | `python3 ci/test_parse_zakura_external_log.py`: 21 tests OK / exit 0。`python3 ci/test_ci_consolidation.py`: 13 tests OK / exit 0。`bash ci/test_zakura.sh`: exit 0（core prover 5 targets + verify-only 2 targets + external 9 targets 64 passed / 1 allowed ignore + Nim 13 cases + identity + external runtime + T15 gate）。`nimble testZakura` は同 script に委譲。 | `ci/test_zakura.sh`、`ci/parse_zakura_external_log.py`、`ci/test_parse_zakura_external_log.py`、`ci/test_ci_consolidation.py` |
| T14 | `registry.rs` の built-in / external / verify-only 共通 snapshot verifier に `CountingReader` を接続し、upstream cryptographic verify 成功後に transcript payload の完全消費を検査。正規 fixture の内部 transcript 末尾へ 1 byte を追加し `proof_len` と全体長を正しく更新した envelope は `validateProof` の構造検査を通るが、actual `verify` / `verifyPinned` / typed external / raw FFI は false / status 8 `VERIFICATION_FAILED` で拒否。未変更 proof は成功し、malformed envelope は既存別 status。既存 VK/params pin・independent public inputs・codec version・proof wire/framing は不変。 | Rust/Nim 回帰: prover suite 13 cases、verify-only suite 9 cases（T16 拡張後；T14 時点 7 cases から最終9）、`tests/interop/zakura_interop.nim` 12 cases 各方向、external `descriptor_binding` 3 passed、すべて exit 0。T20 時点の実測: `cargo test --locked --release --no-default-features --features zakura --lib` = 146 passed / 1 ignored / exit 0、verify-only `--lib` = 122 passed / exit 0。 | `rustcrypto-ffi/src/zakura/registry.rs`、`docs/engineering/zakura-codec-hardening.md` §7、`docs/engineering/proof-interop-coverage.md` 追補 |
| T15 | `ci/test_zakura_entropy_fault.sh` で Native と wasm32-wasip1（Wasmer 7.6.0）の実 prover RNG 失敗経路を cfg(test) seed 取得 seam から実行。Native/WASI 各 3 entropy failure tests（registry / external / FFI）で `RANDOM_FAILED` (19)、proof 非生成、output/out_len 不変、固定 seed/時刻 fallback 不在、正常復旧を確認。Native/WASI 各 3 verify-only tests で VK prepare/fixture verify 成功、`prove` の `UNSUPPORTED_PROFILE` (27)、entropy 非要求を確認。native / wasm32-wasip1 / wasm32-unknown-unknown の 3 target の製品 archive と verify-only archive を fresh build/split し、nm/llvm-nm で test-only hook symbol（`force_rng_failure_for_test` / `FORCE_RNG_FAILURE` / `force_proof_error_for_test` / `FORCE_PROOF_ERROR` 等）不在を確認。 | `bash ci/test_zakura_entropy_fault.sh`: exit 0（Native 3 entropy + 3 verify-only、WASI 3 entropy + 3 verify-only、3 target archive symbol 検査、toolchain/import/timeout fail closed）。`ci/test_zakura.sh` からも実行。T20 時点 Rust lib 146 passed / 1 ignored、verify-only lib 122 passed。 | `ci/test_zakura_entropy_fault.sh`、`docs/engineering/zakura-security-review.md` §16 |
| T16 | `tests/fixtures/zakura/verifyonly/` に全12 built-in の public fixture 60 files + `manifest.json`（fixture 608,216 bytes、proof 30,528 bytes、witness/PK/secret なし）を整備。`ci/generate_zakura_verifyonly_fixtures.sh` と `ci/validate_zakura_verifyonly_fixtures.py` で独立 pin と再生成時の proof sha256 変化を確認。verify-only 共通 suite を 9 cases に拡張し、Native/WASI で manifest identity、prepare、pinned verify、wrong instance/VK/params、tamper、T14 trailing、stale handle、prove拒否、release、wrong-profile を検証。external 3 profile は専用 consumer（Native/WASI 同一 source）で 63 checks×2 target、15 ABI roots（prove 3 は status 27 stub）、core consumer-root 非混入、禁止 internal symbol 不在、k=14 timeout 600s（実測 Native 4s / WASI 89s）を確認。Bare built-in probe は ID12 含む 19 roots / 1,819,567 bytes final link、external Bare 3 profile と既存 IC canister 2 種は link-only。policy は allowlist を緩和せず forbidden token 追加と scoped 規則を final に整合。 | `bash ci/generate_zakura_verifyonly_fixtures.sh --out tests/fixtures/zakura/verifyonly`: exit 0（12 circuits / 60 files、独立 pin 一致）。`python3 ci/validate_zakura_verifyonly_fixtures.py tests/fixtures/zakura/verifyonly`: exit 0、`circuits=12 files=60 bytes=608216 proof_bytes=30528`。`bash ci/test_zakura_verifyonly.sh`: exit 0（Native/WASI 9 cases、external 63×2、Bare 19 roots、policy/report、validate 10 / audit 5+1 / consolidation 13）。`bash ci/test_zakura_verifyonly_wasm.sh`: exit 0（19 symbols、analysis imports 0、実行しない）。 | `tests/fixtures/zakura/verifyonly/`、`docs/engineering/zakura-verifyonly-coverage-122.md`、`ci/generate_zakura_verifyonly_fixtures.sh`、`ci/validate_zakura_verifyonly_fixtures.py`、`ci/test_zakura_external_verifyonly.sh` |
| T17 | Native default の upstream multicore / rayon global pool を維持し、single-worker control は `RAYON_NUM_THREADS=1`、2/4-worker control は同環境変数、WASI は serial build / Wasmer 実行、Bare は build/link-only。新 feature/profile 分離・Cargo.toml/Cargo.lock 変更・upstream fork/unsafe patch・JS threads は導入せず固定 hash 一致。strict serial Native は CLI 選択不可を確認し、一時 manifest 変更（復元済み）で compile/build/実行可能・観測 threads 1 を記録したが製品経路にしない。 | `bash -n ci/bench_zakura_execution_modes.sh`: exit 0。`bash ci/bench_zakura_execution_modes.sh`: exit 0、34 records、runs=20/warmup=2、threads 2/3/5/9（1/2/4/default）、cubic prove p50 59.216/43.148/23.832/25.500 ms、range-u64 56.834/40.676/23.263/24.352 ms、digest/proof bytes 全 mode 一致、tamper 0/20 reject、cross-mode interop 1↔default 両方向 exit 0、resource probe MAX_HANDLES=64 / witness cap ResourceLimit。`bash ci/test_zakura_identity.sh`: exit 0。固定 env の `ci/test_zakura_verifyonly.sh`: exit 0。Rust lib 146 passed/1 ignored、verify-only lib 122 passed。 | `docs/engineering/zakura-native-execution-modes.md`、`docs/engineering/zakura-native-execution-modes.jsonl`（34 records、SHA-256 `87db66af58156f21142cca0fea13f9703ff178627f5d59de34be79974699bd20`）、`ci/bench_zakura_execution_modes.sh` |
| T18 | k=14 external 2 profile の phase 分解、CircuitGates/CircuitCost/MockProver 調査、orbits/worker control 比較、Native default multicore formal candidate 比較を実施。T18a Native single-worker phase: params generation 5,918/6,377 ms、artifact encode 3.438/4.055 ms、validate cold 246.747/345.343 ms、load cold 247.055/305.424 ms、cache hit ~1.5–2.0 ms、VK 4,240/5,412 ms + PK 2,597/3,335 ms、prepare_external cold 13,064/14,921 ms、proof 6,564/7,182 ms、verify 137.237/134.743 ms、invalid 126.464/122.920 ms。witness assignment と FFT/MSM/Poseidon は公開 seam なしのため `null` + 理由、WASI 新規 phase は未実施で T08 formal WASI を引用。T18b gates 16/17、constraints 41/42、max_rows 2,624/2,706、MockProver k=14/13/12 satisfied・k=11 `NotEnoughRowsAvailable`、観測 min feasible k=12 だが既存 `min_k=14` 契約は不変更、k=13 prepare は `InvalidParameter`。T18c orbits capability baseline k11–14 false / orbits k11,12 true・k13,14 false、k14 orbits は feature forwarding なし + k>=13 decline で対象外、orbits 既定不採用・Udon/Bento 隔離維持。T18d formal candidate Native default multicore runs=20/warmup=2: prove p50/p95 `two-path-u128` 1,396.341/1,848.713 ms、`two-path-u128-prf` 1,555.843/1,783.714 ms（T08 1-worker baseline 7,121.877/7,712.802、7,767.475/8,474.325 ms から短縮）、verify 38.703/53.159・37.816/47.184 ms、invalid 33.964/39.394・37.398/45.538 ms、20/20 verify+verifyPinned、tamper/wrong instance/wrong pin reject、digests/proof/public/params bytes baseline 一致、peak RSS 575,044/621,884 KiB（scope 差あり非比較）。T18e は ADR-0129 に重い opt-in 位置付け・5s 超過理由・採否・将来課題を記録。 | `bash -n ci/bench_zakura_highload_profiling.sh`: exit 0。`bash ci/bench_zakura_highload_profiling.sh`: exit 0、83 records。固定 env `bash ci/test_zakura_verifyonly.sh`: exit 0（Native/WASI 63 checks、Bare link-only closure）。`git diff --check`: exit 0。5s warm p95 は参考値で SLO ではなく、WASI/single-worker は超過。 | `docs/engineering/zakura-profiling-optimization-122.md`、`docs/engineering/zakura-highload-profiling-122.jsonl`（83 records、SHA-256 `b840b0879a68d942f060cec2b256a6cdcf81108ff61726e0ce001f8cda0350d5`）、`docs/adr/ADR-0129-zakura-highload-optin-profile.md`、`ci/bench_zakura_highload_profiling.sh`、`examples/zakura-external-circuit/examples/profile_highload.rs` |
| T19 | `DEFAULT_RESOURCE_BUDGET_UNITS=1024` の deterministic weighted budget（`k_weight=1<<(k-8)`、prepared prover 4x / verify-only 1x、transient params 1x、in-flight prove 2x / verify 1x、checked overflow→`ResourceLimit`/status 28）と RAII `BudgetPermit` を `registry.rs` / `external.rs` に実装。prepare/external は params/keygen 前に予約し `PreparedKeys` 最後の Arc まで保持、params generate/decode/validate/load/serialize を bounded admission、header/canonical pin 後の cache hit で decode 省略、prove/verify in-flight RAII、lock order 固定・poison fail-closed。64 handles と params cache count 4 / 16 MiB serialized-body cap は別上限として維持。local budget/cost tests・低 k concurrency・k=13 built-in 単発・k=14 external 単発・verify-only closure を検証。before（T09）/after の lifecycle 計測を既存 JSONL を上書きせず一時出力で実施し、after Native peak 49,044 KiB / Wasmer 191,108 KiB / 629 pages、68 records exit 0。意図的 OS OOM なし。 | after lifecycle 実行: `WASI_SDK_PATH=/tmp/opencode/wasi-sdk WASMER=/tmp/opencode/wasmer-extract/bin/wasmer NIM=/root/.nimble/bin/nim ZAKURA_BENCH_122_OUT=/tmp/opencode/t19-builtin-after.jsonl bash ci/bench_zakura_native_wasi.sh` exit 0、68 records。k=13 built-in 単発 test: 1 passed / exit 0（fresh process peak RSS 60,560 KiB）。k=14 external 単発 `two_path_u128 honest_prepare_prove_verify_roundtrip --exact`: 1 passed / exit 0（fresh process peak RSS 564,456 KiB、5.655 s）。Rust lib 146 passed/1 ignored、verify-only lib 122 passed、hardening 6 passed、external `descriptor_binding` 3 passed、external k14 1 passed。意図的 OOM なし。 | `docs/engineering/zakura-resource-admission.md`、`docs/engineering/zakura-memory-lifecycle-measurement.md` T19 ポインタ、`docs/engineering/zakura-security-review.md` §16 |
| T20 | 現行仕様・履歴・証跡の最終整合。branch rule §17–§27、`docs/zakura.md` / `docs/zakura.h`（コメントのみ）、README、external example README、ADR-0127 参照追記、ADR-0128 T13–T20 追補、本 evidence §10、security review / capability audit / migration guide / external consumer evidence / codec hardening / poseidon verification / optimization evaluation / benchmark expanded / memory lifecycle / wasi capability table / tests/wasi/inventory.nim（説明文字列のみ）/ proof interop coverage / test execution inventory / engineering README / docs README を同期。T20c の Poseidon arity 範囲・ID4 domain_tag・ID12 deterministic commitment 非hiding 警告を反映。 | T20d 検証は §10.2 のとおりすべて exit 0（markdown 相対リンク 644 件 / 33 files、broken 0、新規 docs/scripts/fixtures 20 名すべて実在、Python contracts validate 10 / audit 5 / audit PASS modules=66 cases=514 entries=25 / consolidation 13 / parse 21 tests、`tests/wasi/inventory.nim` `nim c --compileOnly` exit 0、`docs/zakura.h` C syntax check OK、`git diff --check` exit 0）。T20 時点では TF2 未実施、最終結果は §10.4。 | `docs/adr/ADR-0128-zakura-hardening-and-u128-conservation.md` T13–T20 追補、本 §10、branch rule §17/§27 |

### 10.2 T20d 検証コマンドと結果（未実施の TF2 は含まない）

2026-12-16、最終編集後に以下を実行した。

| 検証 | 結果 |
|---|---|
| Python markdown 相対リンク実在検査（変更 markdown + Zakura engineering docs + ADR-0127/0128/0129、33 files） | **PASS**。検査リンク 644 件、broken 0。新規 docs / scripts / fixtures 20 名（`ci/test_zakura_entropy_fault.sh` / `ci/test_parse_zakura_external_log.py` / `ci/test_zakura_external_verifyonly.sh` / `ci/generate_zakura_verifyonly_fixtures.sh` / `ci/validate_zakura_verifyonly_fixtures.py` / `ci/bench_zakura_execution_modes.sh` / `ci/bench_zakura_highload_profiling.sh` / ADR-0129 / 新 engineering docs・JSONL / `tests/fixtures/zakura/verifyonly/manifest.json`・`cubic.proof` / external verify-only consumer・Bare probe・profile example）すべて実在（missing 0）。 |
| 古い矛盾件数 grep 検査（「11 tests」「6 tests」「Nim 未対応」「旧10 roots」「11 回路」「75,210」等） | **整合確認**。current 文脈の矛盾を現行件数（prover 13 cases / verify-only 9 cases / 全12 circuits / 19 roots 1,819,567 bytes / 15 roots / parser 9 targets 等）へ更新し、残存言及は基準履歴・superseded・ADR-0127 の当時の記述・historical 明示節・T20d 説明文のみ。 |
| `python3 ci/test_validate_test_cases.py` | exit 0、10 tests OK |
| `python3 ci/test_audit_test_entrypoints.py` | exit 0、5 tests OK |
| `python3 ci/audit_test_entrypoints.py` | exit 0、`PASS modules=66 cases=514 entries=25` |
| `python3 ci/test_ci_consolidation.py` | exit 0、13 tests OK |
| `python3 ci/test_parse_zakura_external_log.py` | exit 0、21 tests OK |
| `python3 ci/validate_zakura_verifyonly_fixtures.py tests/fixtures/zakura/verifyonly` | exit 0、`circuits=12 files=60 bytes=608216 proof_bytes=30528` |
| `nim c --compileOnly --hints:off --warnings:off --path:src tests/wasi/test_inventory.nim` | exit 0（説明文字列変更後も compile 可、挙動不変） |
| `cc -fsyntax-only -x c docs/zakura.h` | exit 0（コメント追記のみで C header contract 不変） |
| `git diff --check` | exit 0 |
| Rust 最終件数確認（T20 時点再実行）: `cargo test --locked --release --no-default-features --features zakura --lib` / `--features zakura-verify-only --lib` | prover 146 passed / 1 ignored / exit 0、verify-only 122 passed / exit 0 |
| TF2 最終ローカル受入（§26） | **T20 時点では未実施**。T20 終了後に最終オーケストレータが実走し、結果を §10.4 に記録（PASS）。 |

過去の raw benchmark/evidence JSONL は削除・上書き・捏造しない。TF2 ゲートの未実行を PASS として
扱わない。

### 10.3 未解決 blocker / 非主張（T13–T20 後も不変）

1. **canonical VK/PK 永続 artifact（upstream blocker）**: upstream 4.0.0 は公開 VK/PK
   serialization を持たない。永続 VK/PK 配布・cross-version identity・prepared VK/PK
   cache・cold key load は production-blocked のまま。`vk_digest` は同一 pinned
   upstream/build/target の framed binding であり canonical VK/PK artifact ではない。
2. **第三者監査・第三者 KAT・cross-implementation**: 未実施。T12 の Pasta Poseidon
   KAT は independent local reference による自己生成 KAT であり、承認範囲は arity 2
   （`ConstantLength<2>`）のみ。note/nullifier の `ConstantLength<4>` / `<3>` と外部 PRF は
   別 profile/experimental であり、arity 2 検証で承認されない。
3. **production approval / release**: 未承認・未実施。experimental /
   production-blocked を維持し、性能値は SLO ではない。
4. **Browser / Node / JS / ICP / mobile**: #128 以降の受入範囲外。旧 JS/Browser/ICP
   runtime 記録は historical / superseded。Bare Wasm（built-in / external / IC canister）は
   build/link-only で実行 PASS ではない。`0x2_0003` ICP は k=14 init 時間により blocked
   （ADR-0125）。
5. **性能**: k=14 external 2 profile は重い opt-in profile（ADR-0129）で、5s warm p95 は
   参考値。Native default multicore formal candidate は T08 single-worker baseline より短縮したが、
   single-worker/WASI では 5s を超過する。WASI 新規 phase probe、witness assignment /
   upstream FFT/MSM/Poseidon の分離、k=12 real proof/新 revision closure は未実施であり
   `null` + 理由で記録する。T18c matrix は profiling smoke（runs=3/warmup=1）。
6. **resource admission**: T19 の weighted budget（1024 units、status 28）と 64-handle /
   16 MiB serialized params cache cap は相対的な admission 制御であり、RSS/PK/VK/
   allocator の実メモリ保証ではない。allocator abort / OS OOM / Wasm guest grow trap は
   捕捉を主張しない。before/after の RSS/pages は scope が異なり差分主張しない。
7. **entropy fault injection scope**: T15 は cfg(test) の seed 取得 seam を Native/WASI で
   実行したもので、WASI host syscall 自体への障害注入や production backdoor ではない。
8. **TF2**: T20 時点では未実施だったが、最終オーケストレータが §26 ゲートを実走し
   §10.4 に記録済み。残る blocker は上記 1–7 のとおり。

## 10.4 TF2 最終ローカル受入結果（2026-12-16、最終オーケストレータ実走）

作業ツリーは基準 HEAD `30c23ed` に T13–T20 の未コミット差分を加えた状態（`git add` /
`git commit` は AGENTS.md により未実行）。固定 toolchain は Rust/Cargo 1.99.1、
Nim 2.2.12、WASI SDK 35.0+m（LLVM/clang 23.1.6-wasi-sdk）、Wasmer 7.6.0、host
clang/LLVM 21.1.8、wasm linker 23.1.1。下表のゲートを `/application` から実行し、
すべて exit 0 を確認した。

| TF2項目 | コマンド / 検証 | 結果 |
|---|---|---|
| 差分・構文 | `git diff --check`、`bash -n`（追加・変更 `ci/` script） | **PASS**（exit 0、空白/構文エラーなし） |
| Python contracts | `ci/test_parse_zakura_external_log.py` / `ci/test_validate_test_cases.py` / `ci/test_audit_test_entrypoints.py` / `ci/audit_test_entrypoints.py` / `ci/wasm/test_verify_only_policy.py` / `ci/wasm/test_verify_report.py` / `ci/wasm/test_archive_coverage.py` / `ci/test_ci_consolidation.py` / `ci/validate_zakura_verifyonly_fixtures.py tests/fixtures/zakura/verifyonly` | **PASS**。21 / 10 / 5 / `PASS modules=66 cases=514 entries=25` / 45 / 12 / 17 / 13 tests OK、fixture validator `circuits=12 files=60 bytes=608216 proof_bytes=30528`。 |
| S1 Native 統合（TF2a） | `bash ci/test_zakura.sh` | **PASS**（exit 0）。Rust lib 146 passed / 1 ignored、verify-only lib filter 97 passed / 25 filtered（full verify-only lib 単体は 122 passed）、core prover 5/5 target 32 passed / 1 allowed ignore、core verify-only 2/2 target 13 passed、external 9/9 target 64 passed / 1 allowed ignore、Nim `zakura_suite` 13 cases PASS、identity gate PASS、external runtime PASS（canister 2種 link PASS）、T15 Native entropy 3 passed + Native verify-only 3 passed + WASI entropy 3 passed + WASI verify-only 3 passed（Wasmer、compiled inventory 147/122、0 failed）、3 target full/verify-only 製品 archive hook 0、umbrella smoke PASS。 |
| Verify-only (Native / external / Bare) | `bash ci/test_zakura_verifyonly.sh`、`bash ci/test_zakura_verifyonly_wasm.sh` | **PASS**（exit 0）。manifest zakura 33 roots、Native suite 9 cases PASS、Bare built-in final link 19 required symbols / imports 0 / 1,819,567 bytes / policy/report PASS（実行しない）、external verify-only 3 profile は Native 63 checks / WASI 63 checks / `prove=stub27`（timeout 600s、Native 約5s / WASI 約86s）、Bare external final link 12 non-prove roots / prove stub GC / link-only PASS、既存 IC canister 2種 link-only PASS。 |
| 配布・隔離・C ABI | `bash ci/test_zakura_isolation.sh`、`bash ci/test_zakura_c_header.sh`、`bash ci/test_zakura_consumer.sh`、`bash ci/test_zakura_release_tarball.sh` | **PASS**（exit 0）。minimal zakura 隔離（`librust_crypto_ffi_zakura.a`/`common.a` のみ、foreign root なし）、C header 33 zakura symbols match / circuits=12、standalone consumer PASS、release tarball 26 archives / 162 roots / checksum PASS。 |
| S2 WASI 実行 | `bash ci/test_wasi.sh --source tests/wasi/zakura_suite.nim --features full,zakura --profile-label zakura --policy any --nim-define rustcryptoZakura --timeout 600`、`bash ci/test_wasi.sh --source tests/wasi/zakura_verifyonly_suite.nim --features full,zakura-verify-only --profile-label zakura-verify-only --policy any --nim-define rustcryptoZakura --require-symbol rustcrypto_zakura_verify --require-symbol rustcrypto_zakura_verify_pinned --timeout 600` | **PASS**（exit 0）。prover 13 cases / wasm 6,193,251 bytes、verify-only 9 cases / wasm 4,834,634 bytes、verify-only policy fingerprint `d429bc0d...` PASS、Wasmer 実行で `tests_executed` と failures=0 を機械検証。 |
| Proof interop / external consumer | `PROOF_INTEROP_REUSE_PREPARED=0 bash ci/test_proof_interop.sh --profile zakura`、`bash ci/test_zakura_external_nim.sh` | **PASS**（exit 0）。interop 12 cases `native->wasi=12` / `wasi->native=12`（internal trailing 拒否含む）、external Native 56 checks / WASI 59 checks / Native reverse 50 checks、15 consumer roots、fixture manifest/regeneration、core isolation、双方向 proof 検証 PASS。 |
| S3 Bare archive | `bash ci/test_zakura_wasm_archive.sh`、`ZAKURA_WASM_TARGET=wasm32-wasip1 bash ci/test_zakura_wasm_archive.sh` | **PASS**（exit 0、compile/archive 検証のみ、実行しない）。両 target で 26 archives / 162 roots、zakura 33 roots、manifest/checksum/symbol owner 検証 PASS。 |
| 正規 Nimble entry | `nimble test -y`、`nimble testWasi -y`、`nimble buildWasm -y` | **PASS**（exit 0）。Native test discovery、WASI algorithm 220 + roots 20 cases（failures=0）、Bare default probe 145,382 bytes / imports 0 / final link validation PASS。 |
| TF2b feature / symbol 境界 | `cargo tree --locked --no-default-features --features minimal,zakura --edges normal,build`、`... full,zakura-verify-only --edges normal,build`、`... full,zakura --edges normal,build`、WASI verify-only の production edges | **PASS**。対象 production graph に `bn254` / `ark-bn254` / `halo2-axiom` / `grumpkin` なし。dev-dependency edge を含む default `cargo tree` では test-only dev-dependency `genshi-core` 経由で `ark-bn254` が表示されるが、製品 archive/root/feature graph には含まれない（以前の §9.3 の表現は production edges の意味として読む）。verify-only archive/final wasm に create_proof/keygen_pk/Prover/secret RNG/test entropy hook なし、許容済み upstream VK keygen helper のみ。 |
| TF2c 設計・証跡監査 | T17/T18/T19 raw JSONL・docs・ADR-0129、T20 文書整合、branch rule 全チェック再読、API/ABI/wire/status/security contract 差分確認 | **PASS**。formal 測定は同一変更につき重複実行せず既存 raw evidence を参照（T17 34 records、T18 83 records、T19 68 records 一時出力 + k13/k14 単発）。公開 C ABI/status（false vs error、27/28/19/8）、wire framing、既存 circuit/id/k/pin 互換を維持。残 blocker（canonical VK/PK 永続 artifact、第三者監査/KAT、production approval、Browser/ICP/mobile 対象外、Bare build-only、k=14 heavy opt-in / 5s 非保証、budget は RSS 保証でない）は §10.3 のまま記録する。 |

TF2 実行後も experimental / 未監査 / production-blocked を維持し、本番承認・公開 release・
第三者監査・Browser/ICP/mobile 実行を主張しない。
