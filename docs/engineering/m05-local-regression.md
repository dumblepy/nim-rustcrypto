# M05: ローカル回帰・T01–T14 matrix・性能 evidence 再利用判断

> **0.4.0 breaking cutover（#129、2026-12-18）追記 — Historical / superseded:**
> 本書は local regression 記録 である。本文中の BN254 `bn254-legacy` / `bn254-field-only`、
> `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly`、旧 modules / C ABI / archives /
> fixtures / test counts、"BN254 legacy remains" 等の記述は、0.4.0 で退役 backend が
> 完全削除されたため現行仕様ではない。現行契約・実行結果は
> [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md) /
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) と
> [v0.4.0 release notes](../releases/v0.4.0.md) を参照する。

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **ローカル実行完了（FAIL 0、承認済み例外と N/A を除く）。PR CI は M06 で別途必要。**
本ドキュメントは M01–M04 の修正候補に対するローカル検証の証跡であり、
PR #127 の GitHub Actions 結果、merge 承認、production/release 承認ではない。
`git add` / `git commit` は実行していない。

- 日付: 2026-12-14（UTC、開始 12:05:24Z / 最終 gate 15:10:03Z）
- ブランチ: `124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後`
- 関連: `.agent/rules/branch/124-...mdc` §3 M05 / §4 M05a–e / §6 G1–G4、
  [M01](m01-zakura-test-guard.md)、[M02/M03](m02-m03-feature-contracts.md)、
  [M04](m04-ci-contract.md)、[S10c](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s10c-final-verification.md)、
  [S10b](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s10-final-verification.md)、[S06](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s06-performance-convergence.md)、
  [S08](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s08-statistical-gaps.md)、[T01–T14](h6-t01-t14-evidence.md)

## 1. 検証対象の同一性

| 項目 | 値 |
|---|---|
| HEAD | `3a3599f9a0d0bd2c719b2a5ced64bce7a04c664b`（main の 29 commits ahead） |
| main | `0e21e66035b5c6fce11642516c94cf9d56a77ef8` |
| 未コミット tracked 差分 | `git diff` SHA-256 `134787f3677d39a3e7ec6dabede67ea3a4025d23760be79b982744f4b1b76692` |
| 未コミット untracked 集合 | 5 file の SHA-256 集約 `1ddcabfda799ec35ea97313a6b8fa3f561c3698346970af3271040982e8817fa`（本 doc 追加前） |
| lock | `rustcrypto-ffi/Cargo.lock` SHA-256 `b65c4249ff2bd8cc451b35bc957dacb1db844551e62c6a07741df9063a8b7234`（S06/S08/S10c と同一） |
| feature | 各 script が明示。default=`full`、`bn254-field-only`、`groth16-bls12381`、`groth16-bls12381-prover`（必要箇所 `+parallel` / `+test-hooks`）、`plonky3`、`zakura`、`zakura-verify-only`、`lean-sphincs,lean-xmss,lean-vm` |
| toolchain | rustc 1.99.1 (58cf8f9c3 2026-10-13) / cargo 1.99.1 (5f94df478 2026-08-27) / Nim 2.2.12 / nimble 0.24.1 / Node v24.22.1 / wasm-bindgen 0.2.129 / Python 3.14.4 |
| target | native `x86_64-unknown-linux-gnu`、`wasm32-unknown-unknown`、`wasm32-wasip1`、local PocketIC |
| browser / ICP | Chromium 158.0.8127.18（Playwright、single-thread、COOP/COEP なし）/ `@dfinity/pic` 0.25.0（local replica） |
| host | Linux 7.0.0-42-generic x86_64、AMD EPYC Processor (with IBPB)、8 vCPU、MemTotal 24,604,100 kB |
| 実行モード | strict。`ZAKURA_EXTERNAL_ALLOW_OPTIONAL=0`、`BLS12381_WEB_ALLOW_OPTIONAL=0`（既定）、`BLS12381_PRF_WEB_ALLOW_OPTIONAL=0` を明示 |
| raw log / artifacts | `/tmp/opencode/m05/`（`logs/`、`artifacts/`、`results.tsv`、`identity.txt`、`status-*.txt`） |

`docs/README.md` と branch rule は作業開始前に親セッションが更新しており、
本 M05 の tracked 差分 SHA には含まれるが、本サブエージェントは変更していない。
`rustcrypto-ffi/src`、`rustcrypto-ffi/tests`、`examples/**` の未コミット差分は 0 件
（`git diff --name-only HEAD -- rustcrypto-ffi/src rustcrypto-ffi/tests examples` が空）。
M01–M04 の変更は CI script、workflow、Cargo の example 宣言、example の Usage コメント、
nimble task、docs のみである。

## 2. 実行方針

- strict を既定とし、gate は逐次実行した（性能値の再利用判断に host 競合を持ち込まないため）。
- M01–M04 で変更した gate（Zakura guard、feature contract、strict contract、
  Poseidon1、BLS example/feature closure）は**新 candidate で実行**した。
- 変更のない重い test は source/lock/feature/toolchain/環境の同一性を確認して
  S10c/S06/S08 の evidence を再利用した（§7）。数値の捏造・別 candidate の流用はしない。
- FAIL は source/CI を修正せず記録した。今回の FAIL は 1 件のみで、
  gate 実行順による bundle 状態の衝突（§8.1）であり、CI と同じ順序で再実行して PASS を確認した。

## 3. gate 結果一覧

すべて repo root で実行（cwd を変える gate はコマンド内で移動）。
`exit` と秒数は `/tmp/opencode/m05/results.tsv` の実測。49 実行、合計 10,773 s
（静的検査と本 doc 作成を除く）。

| # | gate | コマンド（要約） | exit | 秒 | 判定 |
|---:|---|---|---:|---:|---|
| 1 | feature contract (full) | `bash ci/test_feature_contract.sh` | 0 | 1 | **PASS**（20 checks） |
| 2 | feature contract (static) | `bash ci/test_feature_contract.sh --static-only` | 0 | 0 | **PASS**（13 checks） |
| 3 | strict gate contract | `bash ci/test_strict_gate_contract.sh` | 0 | 13 | **PASS**（73 checks） |
| 4 | Zakura native/Nim + strict P2 | `bash ci/test_zakura.sh` | 0 | 609 | **PASS**（0x2_0003 のみ承認済み例外） |
| 5 | Poseidon1 native/WASI/plain wasm | `bash ci/test_poseidon1_wasm.sh` | 0 | 3 | **PASS** |
| 6 | default Rust tests | `cargo test --locked` | 0 | 324 | **PASS**（369 passed / 1 ignored） |
| 7 | default examples | `cargo check --locked --examples` | 0 | 1 | **PASS** |
| 8 | field-only check | `cargo check --locked --no-default-features --features bn254-field-only --lib --examples` | 0 | 0 | **PASS** |
| 9 | BLS verifier-only examples | `cargo check --locked --no-default-features --features groth16-bls12381 --examples` | 0 | 0 | **PASS** |
| 10 | BLS prover example | `cargo check --locked --no-default-features --features groth16-bls12381-prover --example groth16_bls12381_hash_bench` | 0 | 0 | **PASS** |
| 11 | BLS hash bench smoke | `RUNS=1 WARMUP=2 cargo run ... --example groth16_bls12381_hash_bench` | 0 | 0 | **PASS**（性能正式値ではない） |
| 12 | BLS core（18 検査） | `bash ci/test_groth16_bls12381.sh` | 0 | 3,454 | **PASS** |
| 13 | PK decode parallel spot | `cargo test ... --features groth16-bls12381-prover,groth16-bls12381-parallel --test groth16_bls12381_pk_decode_negative` | 0 | 44 | **PASS**（5） |
| 14 | prepared memory hooks spot | `cargo test ... --features groth16-bls12381-prover,groth16-bls12381-test-hooks --test groth16_bls12381_prepared_memory` | 0 | 11 | **PASS**（6） |
| 15 | BLS square web/WASI/Worker/ICP | `bash ci/test_groth16_bls12381_web.sh` | 0 | 21 | **PASS** |
| 16 | BLS T10/PRF web + matrix | `BLS12381_PRF_WEB_ALLOW_OPTIONAL=0 bash ci/test_groth16_bls12381_prf_web.sh` | 0 | 300 | **PASS**（9/9、notMeasured 0） |
| 17 | P1 application 総合 | `CARGO_TARGET_DIR=rustcrypto-ffi/target bash ci/test_plonky3_application.sh <dir>` | 0 | 1,477 | **PASS**（PASS 23 / SKIP 1 / FAIL 0） |
| 18 | P1 web/Worker | `bash ci/test_plonky3_application_web.sh <dir>` | 0 | 281 | **PASS** |
| 19 | P1 PocketIC | `bash ci/test_plonky3_application_ic.sh <dir>` | 0 | 89 | **PASS** |
| 20 | P2 external runtime strict | `ZAKURA_EXTERNAL_ALLOW_OPTIONAL=0 bash ci/test_zakura_external_runtime.sh` | 0 | 511 | **PASS** |
| 21 | Zakura verify-only | `bash ci/test_zakura_verifyonly.sh` | 0 | 16 | **PASS** |
| 22 | Zakura consumer | `bash ci/test_zakura_consumer.sh` | 0 | 20 | **PASS** |
| 23 | Zakura wasm archive | `bash ci/test_zakura_wasm_archive.sh` | 0 | 39 | **PASS** |
| 24 | Poseidon2 wasm | `bash ci/test_poseidon2_wasm.sh` | 0 | 66 | **PASS** |
| 25 | legacy Groth16/BN254 web | `bash ci/test_groth16_web.sh` | 0 | 15 | **PASS** |
| 26 | archive split / root ownership | `RUSTCRYPTO_ARCHIVE_SPLIT_REBUILD=1 bash ci/test_archive_split.sh` | 0 | 27 | **PASS**（34/34/34、各 159 roots） |
| 27 | migration priority + KAT | `RUN_PROFILE_TESTS=1 bash ci/test_migration_priority.sh` | 0 | 204 | **PASS**（KAT 59 / 49 / 32） |
| 28 | Halo2 KZG wasm | `bash ci/test_halo2_wasm.sh <dir>` | 0 | 159 | **PASS** |
| 29 | Halo2 IPA wasm | `bash ci/test_halo2_ipa_wasm.sh <dir>` | 0 | 92 | **PASS** |
| 30 | Poseidon2 Halo2 wasm | `bash ci/test_poseidon2_halo2_wasm.sh <dir>` | 0 | 38 | **PASS** |
| 31 | Bulletproofs R1CS | `bash ci/test_bulletproofs_r1cs.sh` | 0 | 660 | **PASS** |
| 32 | Plonky3 legacy | `bash ci/test_plonky3.sh <dir>` | 0 | 555 | **PASS**（web smoke 実行確認を含む） |
| 33 | Halo2 IPA browser Worker | `bash ci/test_halo2_ipa_web.sh <dir>` | 0 | 19 | **PASS** |
| 34 | ICP branch-85 canisters | `bash ci/test_ic_branch85.sh <dir>` | 0 | 115 | **PASS** |
| 35 | vendored halo2-axiom lint | `bash ci/check_halo2_axiom_warnings.sh` | 0 | 25 | **PASS** |
| 36 | lean PQ | `bash ci/test_lean.sh` | 0 | 340 | **PASS** |
| 37 | field profile separation | `bash ci/test_field_profiles.sh` | 0 | 6 | **PASS** |
| 38 | field profile C header | `bash ci/test_field_profiles_c_header.sh` | 0 | 1 | **PASS** |
| 39 | release archive staging | `RUSTCRYPTO_STAGE_REAL_TARGETS=linux-x86_64 RUSTCRYPTO_STAGE_REQUIRE_REAL=1 bash ci/test_release_archive_staging.sh` | 0 | 14 | **PASS**（19 case） |
| 40 | Zakura minimal isolation | `bash ci/test_zakura_isolation.sh` | 0 | 61 | **PASS** |
| 41 | Zakura C header（初回） | `bash ci/test_zakura_c_header.sh` | **1** | 0 | **順序依存の失敗**（§8.1） |
| 41a | Zakura bundle 復元 | `bash ci/test_zakura_consumer.sh` | 0 | 22 | **PASS** |
| 41b | Zakura C header（CI 順で再実行） | `bash ci/test_zakura_c_header.sh` | 0 | 1 | **PASS** |
| 42 | Zakura release tarball | `bash ci/test_zakura_release_tarball.sh` | 0 | 7 | **PASS** |
| 43 | Plonky3 framework boundary | `bash ci/test_plonky3_framework_boundary.sh` | 0 | 87 | **PASS**（pass 9 / fail 0 / skip 2） |
| 44 | Plonky3 boundary compat | `bash ci/test_plonky3_framework_boundary_compat.sh` | 0 | 1,023 | **PASS**（15 case） |
| 45 | Plonky3 removed Nim API | `bash ci/test_plonky3_removed_nim_api.sh <dir>` | 0 | 13 | **PASS**（15 checks） |
| 46 | H0d Neptune Poseidon PoC | `cd examples/bls12381-hash-poc && cargo test --locked` | 0 | 6 | **PASS**（7 + 4 + 3） |
| 47 | H3 HMAC-SHA-256 PoC | `cd examples/hmac-sha256-poc && cargo test --locked` | 0 | 3 | **PASS**（14 + 7） |
| 48 | 静的検査 | §4.5 | 0 | — | **PASS**（初回の closure grep 偽陽性は §4.5） |

## 4. 各 gate の実測 counts

### 4.1 M01–M04 の新規・変更 gate

| gate | 実測 |
|---|---|
| feature contract full | **20 checks / 0 failure**。C1–C10、manifest fixture 6、`cargo metadata` 48 example、実 `cargo check` 6 件（うち期待失敗 2 件） |
| feature contract static | **13 checks / 0 failure**（C1–C8 + fixture 6。cargo 不要） |
| strict gate contract | **73 checks / 0 failure**（既存 52 + M01 parser 20 + M04 static 1） |
| Zakura | core lib **74**、verify-only lib **33**（25 filtered）、codec **4**、application **1**、external **8/8 target / 61 passed / 0 failed / 1 ignored**（`prf::dump_native_kat` のみ許可）、Nim **11 `[OK]`** |
| Zakura strict runtime | `status=PASS`, `strict=true`, `chrome/node/wasi/nim/cAbi=PASS`, `icpPrfUnit(0x2_0004)=PASS`, `icp(0x2_0003)=BLOCKED_KNOWN_INIT_TIMEOUT`, `p2Bench=NOT_RUN_OPTIONAL`, `failures=[]` |
| Poseidon1 | native smoke、default WASI、field-only WASI、plain wasm の全経路 `ok`。KAT / all-ff 拒否を含む |
| default Rust tests | **369 passed / 0 failed / 1 ignored**（327 lib + 9 field_profile + 6 groth16_prover + 14 halo2 codec + 1 multi fixture + 12 halo2 robustness。ignored は doc test 1） |
| default examples | 47 example compile、hash bench は prover feature 不足で自動除外 |
| field-only check | lib + examples exit 0。`cargo tree` で proof backend 不検出（§4.5） |
| BLS verifier-only / prover example | 両方 exit 0。verify-only は `MAX_INPUTS` dead-code warning のみ |
| BLS hash bench smoke | exit 0。`RUNS=1 WARMUP=2` の単発値（poseidon 0.023 ms / prf 0.044 ms / Merkle 0.68–3.74 ms）。**p50/p95 の主張には使わない** |

### 4.2 BLS12-381 / Groth16

gate 12（3,454 s）の内訳:

| 検査 | 結果 |
|---|---|
| verifier-only graph / archive roots / default isolation | PASS（`ark-bn254` / `ark-r1cs-std` / prover root 不在） |
| wasm32-unknown / wasip1（verifier / full+prover / prover-only） | PASS |
| `--lib`（prover profile） | **23 passed**（137.71 s） |
| `--lib`（`full,groth16-bls12381-prover`） | **24 passed**（138.65 s） |
| `--test groth16_bls12381_hash` | **11 passed**（3.94 s） |
| `--test groth16_bls12381_prover` | **20 passed**（2,655.70 s。T10 を含む） |
| `--test groth16_bls12381_ffi` | **18 passed / 1 ignored**（115.53 s） |
| ignored Merkle32 C ABI（`--ignored --exact`, release） | **1 passed**（9.65 s） |
| prepared-key lifecycle / memory / stress | **6 / 5 / 5 passed**（126.40 / 4.35 / 51.53 s） |
| PK decode negative（serial） | **5 passed**（6.53 s） |
| v1 reject | **5 passed**（0.02 s） |
| fuzz/robustness | **7 passed**（54.22 s） |
| Nim verifier / prover / prepared | **15 / 17 / 4 `[OK]`**（合計 36） |
| prover bundle | 36 archives / 697 unique objects / 173 C ABI roots / 57,050,146 B |

T10 は test 内の frozen assert（estimated **21,808** / actual **21,212** / 上限 32,768）を通過した。
gate 16（fresh T10/PRF web、300 s）:

- `status=PASS`、`notMeasured=[]`、`estimatedConstraints=21,808`、
  circuit 836 B / proof 276 B / PK 6,203,284 B / VK 676 B / witness 4,480 B。
- Node prepare 63,684 ms / first prove 14,030 ms / cached 13,184 ms、
  WASM high-water 103,350,272 B、RSS 173,012 KiB。
- Chromium Worker prepare 65,766 ms / first prove 13,798 ms / cached 12,696 ms、
  high-water 83,165,184 B、`inWorker=true`、`witnessZeroized=true`。
- WASI verify 50.9 ms。PocketIC `verifierInstructions=326,868,361`、memory 1,310,720 B。
- 3×3 matrix **9/9 PASS**（fixture/node/browser × native/WASI/IC）。
  negative は tampered / wrong input を全 verifier で拒否。
- T01 KAT: PRF 7 + Poseidon 3 + Merkle root `7380346e…faf78d6` が Node / Worker で一致。

gate 15（square web、21 s）: Node prepare 34.7 ms / first prove 49.0 ms / cached 31.8 ms、
Worker prepare 41 ms / first prove 53.8 ms / cached 31.8 ms、WASI 45.1 ms、
PocketIC `261,264,364` instructions。全 negative / handle 負例 PASS。

### 4.3 P1（Goldilocks / Plonky3）と P2（Pasta / Zakura）

P1 application（1,477 s）:

- `report.txt`: **PASS 23 / SKIP 1 / FAIL 0 / DONE**。SKIP は
  `external-git-consumer`（published SHA 未設定）で **N/A**。
- `--lib plonky3` **60**、`plonky3_prf` **13**、`plonky3_prf_independent_kat` **10**。
- external AIR lib **43**、integration 合計 **56**（cubic 3 / descriptor 6 /
  hash-bearing 3 / prf 3 / prf_unit_real 9 / spend_u128 7 / spend_u128_prf 7 /
  ffi 6 / spend_u128_prf_matrix 12）。verify-only は lib 1 + descriptor 6 + prf 3。
- Nim application / air_prf_smoke **53 `[OK]`**。
- Worker: 7 AIR すべて prove+verify、Node の 7 proof を cross-verify。
  WASI は AIR 6/8/9 PASS。PocketIC は Rust/Nim canister の report を検証。
- fresh consumer / fresh AIR / fresh WASM / bundle tamper は PASS。

P1 web（281 s）: 7 AIR（deposit/spend/deposit_v2/spend_v2/spend_u128/
spend_u128_prf/prf_unit）を Chromium Worker + Node で prove/verify、WASI は AIR 6/8/9。
runtime wasm 3,291,589 B。P1 IC（89 s）: Rust + Nim canister の 7 AIR と負例 PASS。

P2 runtime（511 s、standalone strict）:

- `runtime-summary.json`: `status=PASS`, `strict=true`,
  `chrome/node/wasi/nim/cAbi=PASS`, `icpPrfUnit=PASS`,
  `icp=BLOCKED_KNOWN_INIT_TIMEOUT`, `p2Bench=NOT_RUN_OPTIONAL`, `failures=[]`。
- `0x2_0004` ICP: honest status 0、`verifierInstructions=269,473,199`、
  proof 2,848 B / public 68 B、negative は status 8 / -100 で拒否、release 0。
- `0x2_0003` ICP: canister build PASS（1,439,500 B）だが k=14 init が
  PocketIC の poll 窓内に完了せず **BLOCKED_KNOWN_INIT_TIMEOUT**（PASS と表示しない）。
- Node prepare 62,512 ms / prove 34,500 ms、Worker prepare 67,340 ms / prove 34,872 ms、
  cross-runtime Node↔Worker true。
- verify-only: zakura archive 265,934 B / 77 global symbols / prover 内部 symbol 不在、
  30 C ABI roots。wasm archive: 35 archives / 706 unique objects / 189 roots / 39,688,722 B。
- isolation: minimal,zakura で 5 archives（common/field_profile/sha256/sha3/zakura）、
  foreign root なし。

### 4.4 package / legacy / feature regression

| gate | 主な実測 |
|---|---|
| Poseidon2 wasm | native / WASI / plain wasm KAT PASS、wasm archive 34/34 |
| Groth16/BN254 web | Browser 79.9 ms / WASI 34.6 ms / Node 72.7 ms、PocketIC `133,416,795` instructions |
| archive split | native / wasm32-unknown / wasip1 とも **34 archives / 159 roots**。sha256 単独・複数方式・umbrella consumer がリンク成功 |
| migration | `minimal,plonky3` / `minimal,zakura` / `minimal,groth16-bls12381` が `ark-bn254` 非依存、BLS は opt-in、BN254 legacy 17 file allowlist。KAT **59 / 49 / 32** |
| Halo2 KZG / IPA wasm | native + WASI + wasm32-unknown smoke PASS、symbol 確認 PASS |
| Poseidon2 Halo2 wasm | native prove 879.9 ms / verify 15.6 ms、WASI prove 4,352.9 ms / verify 161.3 ms、digest 一致 |
| Bulletproofs | lib **9**、integration **17 + 1 ignored**、Nim **12 `[OK]`**、archive 35/165 |
| Plonky3 legacy | prover **86**、verify-only **53**、WASI verify true、Node web `verify/prove: true`、Nim **10 `[OK]`**、native bench / FRI sweep 実行 |
| Halo2 IPA web | Chromium Worker cubic + Poseidon2 prove/verify、`witness_zeroized=true`、負例拒否 |
| ICP branch-85 | cubic IPA `1,304,103,380` / Poseidon2 IPA `1,501,172,523` cold instructions、Poseidon2 hash `866,665`、負例 status 8/9/20 |
| halo2-axiom lint | native / wasm32-unknown / wasip1 とも警告なし |
| lean | Rust **42**、Nim **27 `[OK]`**、37 archives / 780 objects / 202 roots |
| field profiles / C header | profile codec + bn254 field-only + Poseidon/Poseidon2 の Nim suite、fresh field-only consumer の symbol closure PASS |
| release staging | 19 case PASS（manifest-first/last、欠落、旧集約、checksum、symlink、重複、stale 等） |
| Plonky3 boundary | pass 9 / fail 0 / skip 2（release-dist と consumer-build は明示 opt-in）。compat 15 case PASS |
| removed Nim API | 15 checks PASS（module/type/archive/prove symbol 不在） |
| H0d / HMAC PoC | H0d 7 + 4 + 3、HMAC 14 + 7 PASS |

### 4.5 静的検査

| 検査 | 結果 |
|---|---|
| `git diff --check` | exit 0（空白エラーなし） |
| `bash -n` | 変更 script + `ci/*.sh` 全件 OK |
| Python syntax | `ci/parse_zakura_external_log.py` compile OK（`__pycache__` は作らない） |
| YAML | `.github/workflows/test.yml` / `release.yml` parse OK |
| JSON | tracked 15 file parse OK |
| TOML | tracked 24 file parse OK |
| worktree artifact/secret | 秘密鍵・`.env`・`.pem`・`.key`・`.diff`・`*.wasm`・`*.a`・`*.rlib`・`target/`・`dist/`・`vendor/`・`node_modules/` の混入 **none** |
| field-only closure | `cargo tree ... bn254-field-only -e normal` に proof backend なし |
| BLS verify-only closure | `ark-bn254` 0、`ark-r1cs-std` 0、`groth16-bls12381-prover` 0、`rustcrypto-ffi feature "full"` なし。**注**: 初回の grep は `syn feature "full"` に誤反応した。crate の `full` feature ではないことを確認し、精密な pattern で再検査して clean |
| BLS verify-only `nm` | `verify` / `vk_validate` / `proof_validate` あり、`setup` / `prove` / `prepare` / `prove_prepared` なし |
| merge | `git merge-tree --write-tree main HEAD` exit 0、tree `c6df46f1bff4093a0d09295a6cf4a835da9be9f7`（committed 範囲、conflict なし） |
| nimble task | `testFeatureContract` / `testStrictGateContract` を認識 |
| docs link | 本 doc 追加後に `docs/**/*.md` の相対リンクを検査し **1,159 links / missing 0**（fenced/inline code と `third_party` を除外） |

## 5. T01–T14 matrix（本 candidate の実行結果）

「正常」= honest/positive が実 proof/verify または実制約で成立、
「異常」= 対象不変条件を壊す負例が拒否。数値は §4 の実測。

| ID | 要件（要約） | 主な test / gate | 正常 | 異常 | 判定 |
|---|---|---|---|---|---|
| T01 | 独立 KAT（native/Nim/WASM/gadget） | BLS hash 11（Poseidon/Merkle native↔R1CS）、PRF web T01（7+3+Merkle）、Zakura prf / prf_independent_kat、P1 PRF KAT | 全 runtime で digest/root 一致 | 非canonical / short hex / direction 2 / short sibling 拒否 | **PASS**（第三者 KAT は NOT FOUND = Gate D） |
| T02 | 非canonical field / endian / arity / tag / truncated | `t02_parser_rejects_noncanonical_field_wrong_endian_and_arity`（BLS prover 20 内） | v2 decode 正常 | `p`/`p+1`、wrong endian、31/33 B、arity 0/過大、truncated 拒否 | **PASS** |
| T03 | witness / 偽出力 / 中間値 mutation | `t03_changed_witness_fake_output_and_intermediate_mutation_are_rejected`、gadget wrong-output/input | honest proof PASS | changed secret / fake output / mutated public 拒否 | **PASS** |
| T04 | Merkle32 all-left/all-right/mixed + 独立 root | hash 11 の Merkle32 tests、PRF web Merkle root | 3 方向 PASS | wrong sibling/direction/root 拒否 | **PASS** |
| T05 | leaf/sibling/direction/level/root 単独変更、direction 2 / `p-1` | hash 11 の `t_a04_*`、P2 `two_path_u128_prf_matrix` | computed direction 0/1 PASS | booleanity 2 / `p-1`、wire binding、level 0/31、誤 root 拒否 | **PASS** |
| T06 | depth 0/31/33、配列不一致、forward ref | `t05_t06_merkle_depth_array_mismatch_and_forward_reference_are_rejected` | 32 段正常 | depth/配列/arity/forward ref 拒否 | **PASS** |
| T07 | PRF KAT / determinism / domain separation | hash 11 の `prf_gadget_matches_native_kat_and_constraints`（7 vector / 237 constraints）、PRF web | 7 vector + determinism PASS | domain/context 差で digest 差、非canonical key 拒否 | **PASS**（第三者 KAT なし） |
| T08 | 未拘束 PRF key/domain/context/output | hash 11 の mutation、ffi 18 の wrong witness | canonical key 受理 | key/domain/context/output/swap 拒否 | **PASS** |
| T09 | 旧 v1/BN254 wire・profile/key/circuit mismatch 拒否 + v2 正常 | `groth16_bls12381_reject` 5、ffi の v1/prepared binding、Zakura 旧 profile | v2 setup/prove/verify PASS | v1 envelope/prefix、wrong circuit/digest 拒否 | **PASS** |
| T10 | 2 real Merkle + 2 PRF + u128 conservation 単一 proof、正負例 | `t10_two_merkle_two_prf_u128_conservation_single_proof`、`t_a03_*`、PRF web 9/9 | estimated 21,808 / actual 21,212、honest verify PASS、9/9 matrix | root/PRF/key/domain/context/amount/overflow/carry/conservation 拒否 | **PASS** |
| T11 | circuit/PK/operation/constraint cap、truncated/trailing/malformed | `t11_resource_cap_boundaries_are_fail_closed`、`t11_key_and_witness_caps_fail_closed`、fuzz 7 | ちょうど cap を受理 | cap+1、truncated、trailing、malformed 拒否 | **PASS** |
| T12 | entropy failure / wrong VK / altered public / tamper | `t12_*`（ffi 18）、BLS web / PRF web の tamper/wrong input | honest verify PASS | entropy failure で部分出力なし、wrong VK/public、tampered 拒否 | **PASS** |
| T13 | native/Nim/Browser/WASI/ICP cross-runtime、verify-only symbols | BLS core の tree/nm、BLS web / PRF web、P1/P2 runtime、verify-only gate | BLS 9/9、P1 7 AIR、P2 0x2_0004 PASS | verify-only に prover/hash/R1CS symbol 不在、malformed 拒否 | **PASS**（P2 0x2_0003 ICP は ADR-0125 で分離） |
| T14 | v2 基本機能維持、v1 公開経路不在、BN254 legacy 回帰 | `t14_canonical_c_abi_has_no_legacy_or_prepared_symbols`、full build、archive split、migration | canonical C ABI のみ、full build PASS | `_v2_*` / retired prepared root / 旧 API 不在を source+`nm` で確認 | **PASS** |

## 6. M01–M04 の確認結果

| 項目 | 確認 |
|---|---|
| M01: ANSI/CRLF 非依存 parser | strict contract 73 checks（parser 正常 5 / 負例 12 / 本番配線 3 を含む）PASS。実 Zakura で 8/8 target・61 passed・1 ignored を認識 |
| M01: false negative の解消 | 実 Cargo の色付きログでも 8 target を認識。`cargo` / `tee` 失敗は parser 前に非ゼロ |
| M02: Poseidon1 field-only | `poseidon1_smoke` の required-features は `bn254-field-only`。native/default/field-only WASI/plain wasm の全経路 PASS。default で feature 不足のまま拒否されることを feature contract が確認 |
| M03: BLS hash bench | `groth16_bls12381_hash_bench` は `groth16-bls12381-prover`。default examples PASS、prover 明示で check/bench PASS、default では feature 不足で拒否 |
| M04a: feature contract | full 20 / static 13 checks PASS。48 example が required-features を宣言。fixture 6 と実 manifest 変異の拒否を確認済み（M04 doc） |
| M04b: workflow/CI 監査 | YAML parse OK。`continue-on-error` 0、`\|\| true` は探索/証跡用途のみ。KAT strict 化、Plonky3 skip guard、timeout の追加は M06 の実 CI で確認する |
| M04c: mutation 再利用 | `src`/`tests`/feature closure は未変更（未コミット差分 0）。S10c の mutation 17 killed / survived 0 を同一性確認で再利用。M01–M04 は harness/CI/manifest 宣言のみ |

## 7. 性能・資源 evidence の再利用判断（M05e）

### 7.1 同一性

| 項目 | M05 candidate | S06 / S08 / S10c | 判定 |
|---|---|---|---|
| lock | `b65c4249…` | `b65c4249…`（S06/S08/S10c） | 一致 |
| toolchain | rustc/cargo 1.99.1 | 同一 | 一致 |
| target / host | Linux x86_64、AMD EPYC 8 vCPU、24 GB | 同一 | 一致 |
| `groth16_bls12381_prover.rs` | `e6df86d8…` | S06/S08 は `aa1154bc…`（b6a162e）、S10c は `e6df86d8…` | **S10c と一致**。S06/S08 とは test-hook 追加分だけ異なる |
| M01–M04 の resource/security/target 変更 | なし（CI script / example 宣言 / docs のみ） | — | 再測定不要 |
| P1/P2 circuit・制約 | 未変更（T10 21,212、P1 AIR 8、P2 k=14/0x2_0004 k=8） | S08/S10c と同一 | 再利用可 |

`aa1154bc…` → `e6df86d8…` の差分は、`groth16-bls12381-test-hooks` feature 配下の
test-only memory limit override と、その参照を定数から関数へ置換した部分のみで、
production build の値・hot path・制約・cap は変えていない。したがって S06/S08 の
数値を **S10c の採否判断を通じて**再利用する。M05 では新しい p50/p95 を主張しない。

### 7.2 再利用する値と判定

- BLS native R11 n=20（PRF/T10 の prepare/canonical/prepared/verify）は S06/S08 の
  値を維持。T10 prepared p95 は serial 3,812 ms / parallel 1,248 ms で 5 s 目標内、
  canonical は 20,715 / 9,511 ms で **NOT MET**。
- Browser T10 cached prove は p50 11,877 ms / p95 12,518 ms（S08 n=20）で **NOT MET**。
  prepare cold 60,058 ms（n=1）も **NOT MET**。
- P1 native p95 3,913 ms / P2 native p95 1,766 ms は **MET**。
  P1 Node/Worker と P2 Browser は **NOT MET**（S08 の n=10/20 を区別）。
- IC verify は square 0.261B / T10 0.327B instructions で **MET**（local PocketIC）。
- **NOT MEASURED を維持**: T10 の cold 分布、T10 Worker/WASI/ICP n=20、
  IC heap/ingress 分離、P2 Node/Worker n=20、mobile/macOS 実機、mainnet ICP。
- 今回の gate が出力した単発値（BLS web、Zakura runtime、P1/P2 1 sample）は
  §4 に実行証跡として記録したが、p50/p95 の根拠にはしない。

## 8. PASS / FAIL / SKIP / N/A / NOT MEASURED

### 8.1 唯一の FAIL（順序依存、再実行で解消）

`41_zakura_c_header` は
`missing .../librust_crypto_ffi_zakura.a; run 'bash ci/test_zakura.sh' first`
で exit 1。直前に実行した `ci/test_lean.sh` が `dist/linux-x86_64/release` を
lean 入り 37 archives で再生成し、Zakura archive が消えていたためである。
CI の Zakura job は `ci/test_zakura.sh` → C header の順で実行する。
同じ順序に戻すため `ci/test_zakura_consumer.sh` で full+zakura bundle を再生成し、
`41b_zakura_c_header_retry` を実行して **PASS**（30 symbols、C ABI smoke、
profile=1 / circuits=11 / proof 1,440 B）。製品不具合ではなく、
ローカルで gate を並べた際の bundle 状態の衝突である。
本 doc では初回 exit 1 を隠さず記録し、最終判定は再実行 PASS とする。

### 8.2 SKIP / N/A

| 項目 | 状態 | 理由 |
|---|---|---|
| P1 `external-git-consumer` | **SKIP / N/A** | published full SHA 未設定。§0 の scope で PR 必須外。path-based fresh consumer / fresh AIR / fresh WASM は PASS |
| Linux Docker package（`test.sh`） | **NOT RUN** | 本環境に `docker` がない（`command not found`）。M06 の Linux runner で確認 |
| macOS arm64 native / Bash 3.2 boundary / staging | **NOT RUN** | Linux host。M06 の macOS runner で確認 |
| mainnet ICP / mobile 実機 / 非 Chromium engine | **NOT MEASURED** | 実機・権限なし。PocketIC は local replica |
| 第三者 KAT / 独立 cryptanalysis / 外部監査 / ceremony | **NOT FOUND / NOT CLAIMED** | Gate D |
| mutation の全件再実行 | **不要（再利用）** | `src`/`tests`/feature closure 未変更。S10c の 17 killed / survived 0 を同一性確認で維持 |
| P2 `0x2_0003` composite ICP | **BLOCKED_KNOWN_INIT_TIMEOUT** | ADR-0125 の承認済み例外のみ。PASS とは表示しない。`0x2_0004` ICP は PASS |

### 8.3 既知の残課題

- 本 M05 の結果はローカル Linux のものであり、PR #127 の GitHub Actions
  （merge ref、runner の色付き出力、cold cache、Docker/macOS）の代用ではない。
- `ci/test_plonky3_minimal_deps.sh` の Node/export audit は skip を許容する
  （M04 B5）。P1 application の report guard が Worker 実行を必須化するが、
  個別 audit の skip は残る。
- Nim test の 0 件検出は未実装（M04 残課題 2）。今回の各 Nim suite は
  非 0 の `[OK]` を確認したが、script の明示 assert ではない。
- `timeout(1)` 不在時の wall-clock 上限は job timeout のみ（M04 残課題 3）。
- BLS core は vendor bundle を prover profile で上書きし、lean / Plonky3 も
  それぞれの bundle を再生成する。CI は job 分離で回避するが、ローカルで
  連続実行する場合は C header など bundle 依存 gate の順序に注意する。
- 初回の BLS verify-only closure grep は `syn` の feature 名 `full` に誤反応した。
  精密な pattern で再検査し、crate の `full` / `ark-bn254` / `ark-r1cs-std` が
  無いことを確認済み（§4.5）。

## 9. M06（PR CI）で確認する項目

1. M01–M04 と本 doc を反映した head を確定し、latest main との merge ref で
   `.github/workflows/test.yml` の全 required job を実行する。記録する SHA:
   PR head / base main / test merge ref / run URL / attempt。
2. F01–F04 の解消: Zakura 8 target と strict runtime、Poseidon1 field-only WASI、
   default `cargo test` / `cargo check --examples` の BLS hash bench。
3. 前回未到達 step: Zakura の external-circuit example、isolation、verify-only、
   C header、consumer、release tarball、両 wasm archive、後続 step。
4. 新しい workflow step: feature contract（archive-split-native）、static feature
   contract（contract job）、KAT strict（3 suite の非 0 passed）、
   Plonky3 legacy wasm skip guard、Plonky3 application report guard、
   Linux 120 分 / macOS 60 分 timeout。
5. Linux Docker package + 全 Linux staging、macOS arm64 native + Bash 3.2 boundary +
   macOS staging。cold cache での `cargo check` と 45 分 timeout の余裕。
6. 承認済み例外の限定: P2 `0x2_0003` の known init timeout のみ。
   `0x2_0004` / Chromium / WASI / PocketIC の必須経路は FAIL を許容しない。
   external-git は N/A、manual benchmark は skip 可。
7. 0 件実行・未知 report・`continue-on-error`・`|| true` による false-green が
   新 step で発生しないこと。CI artifact に raw log を保存する。

## 10. working tree 監査と raw log

- 検証開始時と終了時の tracked 差分 SHA は
  `134787f3677d39a3e7ec6dabede67ea3a4025d23760be79b982744f4b1b76692` で不変。
  untracked 集合の SHA も本 doc 追加前は `1ddcabfd…` で不変。
- 検証前後の `git status --porcelain -uall` は 15 entries
  （modified 9 / untracked 6、本 doc 追加前）。内訳は M01–M04 の CI/script/
  Cargo/example/nimble/docs と、親セッションが更新した `docs/README.md` /
  branch rule。`rustcrypto-ffi/src` / `tests` / `examples` の未コミット差分は 0。
- 秘密鍵、`.env`、`.pem`、`.key`、`.diff`、`target/`、`dist/`、`vendor/`、
  `node_modules/`、`*.wasm`、`*.a`、`*.rlib` の tracked 混入は **none**。
  `dist/` と `vendor/` は `.gitignore` 対象で、gate が再生成したが tracked 差分はない。
- raw log: `/tmp/opencode/m05/logs/*.log`、`results.tsv`、`identity.txt`、
  `status-before.txt` / `status-mid.txt` / `status-after.txt`、`static.sh`、
  `tree-field-only.txt`、`tree-bls-verify.txt`、`bls-verify-nm.txt`、`merge-tree.txt`。
  artifact: `/tmp/opencode/m05/artifacts/{p1-app,p1-web,p1-ic,bls-prf-web,...}`。
- `git add` / `git commit` は実行していない。本 doc 以外の repository file は
  本 M05 で変更していない。
