# Engineering records

> **0.4.0 breaking cutover（#129、2026-12-18）:** `engineering/` 配下の BN254 legacy / field-only opt-in（`bn254-legacy` / `bn254-field-only` / `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly` / 旧 Poseidon/Halo2/Groth16/PLONK BN254）に関する記録は Historical / superseded である。現行は独立 BN254 standalone（Cargo `bn254` / Nim `-d:rustcryptoBn254` / `testBn254`）と非 BN254 正規 API。現行契約は [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md)、結果は [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md)。

実装時点の最終計測と考察のアーカイブ。公開 API の正規ドキュメントではない。

> **Historical / superseded 注記（2026-12-15、ADR-0126）:** このディレクトリの
> 各文書に記載された Node.js / Node WASI / Chromium Worker / Playwright /
> wasm-bindgen / PocketIC 実行のコマンド・結果・件数・性能値は、記録時点の
> 歴史的証跡である。現在のテスト実行経路は
> [ADR-0126](../adr/ADR-0126-nim-centered-test-platform.md) により Native Nim +
> Wasmer/WASI + Bare Wasm build/link 検証へ再設計され、JS 実行テストは廃止された。
> 旧コマンドを現在のテスト手順として再利用しない。測定値は改変せず残す。
> 現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は
> [wasi-capability-table.md](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。

> **0.4.0 breaking cutover（#129）注記:** 過去の記録にある「default `full` は BN254
> を含む」「34 archives」「327 passed（default full）」等は当時の履歴値である。0.4.0
> では BN254 proof/hash backend と退役 7 archive IDs・旧 features / defines / assets を
> 完全削除し、標準 bundle は 24 algorithm + `common`（25 archive、BN254 archive なし）、
> 独立 BN254 standalone（`-d:rustcryptoBn254` / `minimal,bn254` / `testBn254`）のみ
> opt-in で残る。旧 legacy / field-only opt-in は存在しない。現行契約は
> [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md)、実行結果は
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照する。

- 正規の暗号プリミティブ／プロトコルドキュメントは [`../README.md`](../README.md)
- Halo2 IPA / BN254 は 0.4.0 で REMOVED: [`../halo2-ipa.md`](../halo2-ipa.md)
- Halo2 KZG / BN254 は 0.4.0 で REMOVED: [`../halo2-kzg.md`](../halo2-kzg.md)
- 現行の正規 ZKP ドキュメント: [`../plonky3.md`](../plonky3.md)、
  [`../zakura.md`](../zakura.md)、[`../groth16-bls12381.md`](../groth16-bls12381.md)

## 読む順序

1. **性能の全体像**
   [`halo2-ipa-performance.md`](halo2-ipa-performance.md)
   Params artifact・Poseidon2 17列/packed・Range Lookup・Browser/WASM・MSM の
   最終結果と考察。

2. **ICP の実測**
   [`ic-performance.md`](ic-performance.md)
   PocketIC の cold/warm、複合回路、Range Lookup、k scaling、wasm、負例、
   目標未達の分析。

3. **安全性・非回帰**
   [`security-and-regression.md`](security-and-regression.md)
   内部レビュー、VK pinning、verify-only、既存方式の回帰、未監査範囲。

4. **Bulletproofs R1CS native/WASI**
   [`benchmarks-bulletproofs-r1cs.md`](benchmarks-bulletproofs-r1cs.md)
   single profile の gadget / u128 composite、capacity sweep、Node/Worker/WASI、
   ICP `not_run` の記録。

5. **Plonky3 native/WASI**
   [`benchmarks-plonky3.md`](benchmarks-plonky3.md)
   hiding FRI の全 AIR native 測定、WASI/Node wasm smoke、parameter sweep、
   目標未達の分析。
   [`plonky3-constraint-coverage.md`](plonky3-constraint-coverage.md)
   9 AIR の制約カバレッジと直接 `check_constraints` テスト。
   [`plonky3-adoption-review.md`](plonky3-adoption-review.md)
   experimental 判定、実測、制限、引き渡し条件。

6. **leanEthereum post-quantum**
   [`benchmarks-lean-pq-106.md`](benchmarks-lean-pq-106.md)
   leanSPHINCS / leanXMSS の keygen/sign/verify、leanVM aggregate 1/16/128/512、
   proof bytes、peak RSS、archive/executable サイズ。実験的・opt-in。
   [`lean-pq-review.md`](lean-pq-review.md)
   内部レビュー、状態安全性、既知の制約、第三者監査ではないことの明記。

7. **その他**
   [`misc/groth16-prover-validation.md`](misc/groth16-prover-validation.md)
   Groth16 prover の実装検証記録。

## #122 Zakura / Pasta 関連（2026-12-16 現行）

- 方式移行・追補 ADR:
  [`ADR-0127`](../adr/ADR-0127-zakura-pasta-migration.md)（Z0–Z5 基盤）、
  [`ADR-0128`](../adr/ADR-0128-zakura-hardening-and-u128-conservation.md)（T01–T12 と
  T13–T20 追補）、
  [`ADR-0129`](../adr/ADR-0129-zakura-highload-optin-profile.md)（T18 k=14 heavy opt-in）。
- 現行仕様 / 移行 / 安全性:
  [`docs/zakura.md`](../zakura.md)、[`docs/zakura.h`](../zakura.h)、
  [`zakura-capability-audit.md`](zakura-capability-audit.md)、
  [`zakura-security-review.md`](zakura-security-review.md)、
  [`zakura-migration-guide.md`](zakura-migration-guide.md)、
  [`zakura-evidence-122.md`](zakura-evidence-122.md)（§1–§9 は基準履歴、§10 が T13–T20）。
- T13–T19 の個別証跡:
  [`zakura-resource-admission.md`](zakura-resource-admission.md)（T19 weighted budget）、
  [`zakura-verifyonly-coverage-122.md`](zakura-verifyonly-coverage-122.md)（T16）、
  [`zakura-native-execution-modes.md`](zakura-native-execution-modes.md) /
  [`zakura-native-execution-modes.jsonl`](zakura-native-execution-modes.jsonl)（T17）、
  [`zakura-profiling-optimization-122.md`](zakura-profiling-optimization-122.md) /
  [`zakura-highload-profiling-122.jsonl`](zakura-highload-profiling-122.jsonl)（T18）、
  [`zakura-codec-hardening.md`](zakura-codec-hardening.md)（T07/T14）、
  [`zakura-poseidon-verification.md`](zakura-poseidon-verification.md)（T12/T20c）、
  [`zakura-external-consumer-evidence.md`](zakura-external-consumer-evidence.md)（T06/T16）、
  [`zakura-optimization-evaluation.md`](zakura-optimization-evaluation.md)（T11/T17/T18）、
  [`zakura-benchmark-122-expanded.md`](zakura-benchmark-122-expanded.md)（T08/T09/T18/T19）、
  [`zakura-memory-lifecycle-measurement.md`](zakura-memory-lifecycle-measurement.md)（T09/T19）。
- テスト入口 / 対応表:
  [`wasi-capability-table.md`](wasi-capability-table.md)、
  [`proof-interop-coverage.md`](proof-interop-coverage.md)、
  [`test-execution-inventory.md`](test-execution-inventory.md) §10、
  `ci/test_zakura.sh`、`ci/test_zakura_verifyonly.sh`、`ci/test_zakura_entropy_fault.sh`、
  `ci/test_parse_zakura_external_log.py`、`ci/test_zakura_external_verifyonly.sh`、
  `ci/bench_zakura_execution_modes.sh`、`ci/bench_zakura_highload_profiling.sh`。
- Zakura/Pasta は experimental / 未監査 / production-blocked。Browser/JS/ICP/mobile 実行は
  historical / superseded（ADR-0126）、Bare Wasm は build/link-only であり実行 PASS ではない。

## 注意

- 数値は記録時点のもので、現在の HEAD で再現する保証はない。
- native 時間、Browser 時間、WASM 時間、ICP instructions/cycles は
  相互換算できない。
- 単発 run の数値が多く、median/p95 は限定的。
- 監査記録は内部レビューであり、第三者監査ではない。
