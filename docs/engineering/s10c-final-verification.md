# S10c T-A07 — 最終回帰・証跡（#124 PR Ready 判定）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **必須 gate は全て PASS（FAIL 0 / blocker 0）。PR READY 判定は §10 の
進捗反映 2 点（branch rule のチェック更新、`docs/README.md` 索引追記）を
待つ。** 本 doc は T-A01–A06 の後に実施した strict 最終検証の証跡であり、
production / release / 外部監査の承認ではない。`git add` / `git commit` は
未実行。

- 日付: 2026-12-14（UTC）
- 基準 HEAD: `907f693bcc5b2b286be6d3941ca56799de968562`
- working tree: **dirty**（T-A01–A06 の未コミット変更 25 entries。
  modified 19 / untracked 6）
- ブランチ: `124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後`
- 関連: [branch rule §3 S10c / §4 G1–G5](../../.agent/rules/branch/124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後.mdc)、
  [S10b 最終候補履歴](s10-final-verification.md)、
  [T-A01](s10c-ci-fail-closed.md)、[T-A02](s10c-test-integration.md)、
  [T-A03/A04](s10c-constraint-negatives.md)、[T-A05](s10c-g2-decode.md)、
  [T-A06](s10c-mutation-testing.md)、
  [T01–T14 既存 matrix](h6-t01-t14-evidence.md)

## 1. 検証対象の同一性

| 項目 | 値 |
|---|---|
| HEAD | `907f693bcc5b2b286be6d3941ca56799de968562`（`27 commits ahead of main`） |
| main | `0e21e66035b5c6fce11642516c94cf9d56a77ef8`（#126） |
| 未コミット差分 | `git diff` の SHA-256 `c472d5f32a211b682eb0d961352d7797db00c91df1731c97efe5bf458a4f682b`（`git status --porcelain -uall` 25 entries とともに `/tmp/opencode/s10c/snapshot/` に保存） |
| 検証前後の working tree | 名前集合・`git diff` とも不変（§8）。gate 実行による tracked file の変更なし |
| lock | `rustcrypto-ffi/Cargo.lock` SHA-256 `b65c4249ff2bd8cc451b35bc957dacb1db844551e62c6a07741df9063a8b7234`（`--locked`。main からの追加 crate は §7） |
| feature | 各 gate が script 内で明示（`groth16-bls12381`, `groth16-bls12381-prover`（必要箇所 `+parallel`）, `plonky3`, `zakura`, `zakura-verify-only`, `minimal` profiles, `full`） |
| target | native `x86_64-unknown-linux-gnu`、`wasm32-unknown-unknown`、`wasm32-wasip1`、local PocketIC |
| toolchain | rustc 1.99.1 (58cf8f9c3 2026-10-13) / cargo 1.99.1 (5f94df478 2026-08-27) / Nim 2.2.12 / nimble 0.24.1 / Node v24.22.1 / wasm-bindgen 0.2.129 |
| browser / ICP | Chromium 158.0.8127.18（Playwright、single-thread、COOP/COEP なし）/ `@dfinity/pic` 0.25.0（local PocketIC、mainnet ではない） |
| host | Linux 7.0.0-42-generic x86_64、AMD EPYC Processor (with IBPB)、8 vCPU、MemTotal 24,604,100 kB |
| 実行モード | 全 strict。`ZAKURA_EXTERNAL_ALLOW_OPTIONAL=0`、`BLS12381_WEB_ALLOW_OPTIONAL=0`、`BLS12381_PRF_WEB_ALLOW_OPTIONAL=0` |
| 依存の事前 provision | `BLS12381_BROWSER_DEPS_INSTALLED=1`、`GROTH16_BROWSER_DEPS_INSTALLED=1`、`ZKP_RUST_WASM_TARGETS_INSTALLED=1`、`POSEIDON2_RUST_WASM_TARGETS_INSTALLED=1`（ネットワーク install は行っていない） |
| 実行期間 | 2026-12-14T07:06:30Z – 2026-12-14T09:14:41Z（合計 7,691 s。追加の spot 検証 20 s を含めず） |

## 2. gate 結果一覧（strict、逐次実行）

すべて repo root で実行。raw log は `/tmp/opencode/s10c/`（表は §11）。

| # | gate | コマンド（要約） | exit | 所要 s | 判定 |
|---:|---|---|---:|---:|---|
| 1 | strict gate contract | `bash ci/test_strict_gate_contract.sh` | 0 | 12 | **PASS**（52 checks / 0 failure） |
| 2 | Zakura native/Nim + strict external runtime | `ZAKURA_EXTERNAL_ALLOW_OPTIONAL=0 bash ci/test_zakura.sh` | 0 | 1,194 | **PASS**（`0x2_0003` ICP は承認済み `BLOCKED_KNOWN_INIT_TIMEOUT`） |
| 3 | P1 application 総合 | `bash ci/test_plonky3_application.sh <dir>` | 0 | 1,617 | **PASS**（PASS 23 / SKIP 1 / FAIL 0） |
| 4 | P1 web/Worker | `bash ci/test_plonky3_application_web.sh <dir>` | 0 | 261 | **PASS** |
| 5 | P1 PocketIC | `bash ci/test_plonky3_application_ic.sh <dir>` | 0 | 83 | **PASS** |
| 6 | BLS12-381 中核 + stress | `GROTH16_BLS12381_REPORT_DIR=<dir> bash ci/test_groth16_bls12381.sh` | 0 | 3,502 | **PASS** |
| 7 | BLS square web/WASI/Worker/ICP | `BLS12381_WEB_ARTIFACTS=<dir> BLS12381_WEB_ALLOW_OPTIONAL=0 bash ci/test_groth16_bls12381_web.sh` | 0 | 35 | **PASS** |
| 8 | BLS T10/PRF web + 3×3 matrix（fresh） | `BLS12381_PRF_WORK_DIR=<dir> BLS12381_PRF_WEB_ALLOW_OPTIONAL=0 bash ci/test_groth16_bls12381_prf_web.sh` | 0 | 297 | **PASS**（9/9、notMeasured 0） |
| 9 | BLS fuzz/robustness | `bash ci/test_groth16_bls12381_fuzz.sh` | 0 | 53 | **PASS**（7 tests） |
| 10 | 既存 Groth16/BN254 web | `bash ci/test_groth16_web.sh` | 0 | 102 | **PASS** |
| 11 | Poseidon2 wasm | `bash ci/test_poseidon2_wasm.sh <dir>` | 0 | 134 | **PASS** |
| 12 | archive split / root ownership | `RUSTCRYPTO_ARCHIVE_SPLIT_REBUILD=1 bash ci/test_archive_split.sh` | 0 | 24 | **PASS** |
| 13 | migration priority + profile KAT | `RUN_PROFILE_TESTS=1 bash ci/test_migration_priority.sh` | 0 | 207 | **PASS**（KAT 59 / 49 / 32） |
| 14a | Zakura consumer | `bash ci/test_zakura_consumer.sh` | 0 | 21 | **PASS** |
| 14b | Zakura verify-only closure | `bash ci/test_zakura_verifyonly.sh` | 0 | 65 | **PASS** |
| 14c | Zakura wasm archive | `bash ci/test_zakura_wasm_archive.sh` | 0 | 84 | **PASS** |
| 15 | spot: G2 parallel PK decode | `--features groth16-bls12381-prover,groth16-bls12381-parallel --test groth16_bls12381_pk_decode_negative` | 0 | 19 | **PASS**（5 tests） |
| 16 | spot: prepared memory（test hooks） | `--features groth16-bls12381-prover,groth16-bls12381-test-hooks --test groth16_bls12381_prepared_memory` | 0 | 1 | **PASS**（6 tests） |
| S | 静的検査 | §6 | 0 | — | **PASS** |

FAIL: **0**。SKIP: gate 3 の `external-git-consumer` 1 件（§0 により **N/A**）。
N/A: external-git consumer、第三者下流互換、公開配布、mainnet/mobile/macOS 実機
（§0/§5）。release consumer は §0 で必須外のため**再実行していない**（§9）。

## 3. 各 gate の test counts

数値はすべて raw log からの転記。同じ target を複数 gate が実行する場合は
gate ごとに再実行した値である。

### 3.1 gate 2 — Zakura（PASS、1,194 s）

| target / 検査 | 結果 |
|---|---|
| `--lib zakura::` | 74 passed / 0 failed |
| `--lib zakura::`（verify-only） | 33 passed / 0 failed（25 filtered＝意図的 filter） |
| `tests/zakura_codec_props` | 4 passed |
| `tests/zakura_application` | 1 passed |
| external `tests/external_circuit` | 2 passed |
| external `tests/ffi` | 5 passed |
| external `tests/prf` | 8 passed / 1 ignored（`dump_native_kat` 手動 helper） |
| external `tests/prf_independent_kat` | 6 passed |
| external `tests/prf_real` | 6 passed |
| external `tests/two_path_u128` | 10 passed |
| external `tests/two_path_u128_prf` | 14 passed |
| external `tests/two_path_u128_prf_matrix` | **10 passed**（T-A03/A04/A06 追加分を含む） |
| Nim `test_zakura.nim` | `[OK]` 11 |
| external crate `--lib` | 0 tests（unit test なし。想定どおり） |

strict runtime（`runtime-summary.json`）: `status=PASS`, `strict=true`,
`chrome=PASS`, `node=PASS`, `wasi=PASS`, `nim=PASS`, `cAbi=PASS`,
`icp=BLOCKED_KNOWN_INIT_TIMEOUT`, `icpPrfUnit=PASS`,
`p2Bench=NOT_RUN_OPTIONAL`, `failures=[]`。

- Node は P2 composite を prepare/prove、実 Chromium module Worker は
  prepare 66,249.8 ms / prove 36,722.7 ms / verify 704.6 ms、linear memory
  555,024,384 B、`inWorker=true`、Node↔Worker 相互 verify true。
- `0x2_0004` ICP: honest status 0、verifier instructions **269,581,247**、
  proof 2,848 B、public 68 B、negative は status 8 / -100 で拒否、release 0。
- `0x2_0003` ICP: canister build PASS、runtime は既知 k=14 init timeout で
  **PASS とは表示しない**（ADR-0125 の承認済み例外）。

### 3.2 gate 3/4/5 — P1（PASS）

`report.txt`: PASS 23 / SKIP 1 / FAIL 0。SKIP は
`external-git-consumer`（`PLONKY3_EXTERNAL_GIT_SHA` 未設定）で **N/A**。
`fresh-consumer` / `fresh-air-consumer` / `fresh-consumer-wasm`（同ブランチの
local path・自前成果物）は PASS。

| target | 結果 |
|---|---|
| `--lib plonky3` | 60 passed（327 filtered） |
| `--test plonky3_prf` | 13 passed |
| `--test plonky3_prf_independent_kat` | 10 passed |
| external AIR lib | 43 passed |
| integration 合計 | 56 passed（cubic 3 / descriptor 6 / hash-bearing 3 / prf 3 / prf_unit_real 9 / spend_u128 7 / spend_u128_prf 7 / ffi 6 / **spend_u128_prf_matrix 12**） |
| external AIR verify-only | lib 1 + descriptor 6 + prf 3 = 10 passed（prover 系 6 target は `cfg` で 0 件＝正常） |
| Nim application / air_prf_smoke | `[OK]` 合計 53（spend_u128 / spend_u128_prf / prf_unit の real prove+verify を含む） |
| fixtures | 7 pair を生成し各 proof を native verify |

gate 4（`worker-metrics.json`）: 7 AIR すべて Worker prove+verify、proof
378,563–998,235 B、verify 34.4–116.8 ms、Node の 7 proof すべて
`workerCrossVerified=true`。WASI verify は AIR 6/8/9 の 3 PASS 行。

gate 5（`measurements.json`）: Rust/Nim 各 7 AIR、各 warm 10 sample、
negative 8 種、`install/upgrade/cold/upgraded/hash` を検証。p95
verifier instructions（両実装同値）:

| AIR | p95 instructions |
|---|---:|
| deposit | 1,104,608,887 |
| spend | 1,288,250,569 |
| deposit_v2 | 660,656,537 |
| spend_v2 | 720,818,563 |
| spend_u128 | 686,383,206 |
| spend_u128_prf（AIR 8） | 706,251,686 |
| prf_unit（AIR 9） | 481,445,406 |

すべて 5B instructions 以内。

### 3.3 gate 6 — BLS12-381 中核（PASS、3,502 s）

| 検査 | 結果 |
|---|---|
| verifier-only graph（`cargo tree -e features,no-dev`） | `ark-bn254` / `ark-r1cs-std` / legacy `full` / prover feature 不在 |
| verifier-only archive roots | `verify` / `vk_validate` / `proof_validate` のみ |
| default full isolation | BLS archive / legacy root を生成しない |
| wasm32-unknown / wasip1 | verifier / full+prover / prover-only の 3 通り PASS |
| `--lib`（prover profile） | 23 passed（34 filtered） |
| `--lib`（`full,groth16-bls12381-prover`） | 24 passed（337 filtered） |
| `--test groth16_bls12381_hash` | **11 passed**（T-A04 の 2 件を含む） |
| `--test groth16_bls12381_prover` | **20 passed**（2,608.03 s。T-A03 の bounded_sum と T10 を含む） |
| `--test groth16_bls12381_ffi` | 18 passed / 1 ignored（108.13 s） |
| 同 ignored Merkle32 C ABI（`--ignored --exact`, release） | **1 passed**（9.13 s） |
| `--test groth16_bls12381_ffi prepared_` | 6 passed（13 filtered） |
| `--test groth16_bls12381_prepared_memory`（hooks なし） | 5 passed（3.67 s） |
| `--test groth16_bls12381_prepared_stress` | 5 passed（46.75 s） |
| `--test groth16_bls12381_pk_decode_negative` | **5 passed**（T-A05 の G2 負例を含む） |
| `--test groth16_bls12381_reject` | 5 passed（0.01 s） |
| `--test groth16_bls12381_fuzz` | 7 passed（49.50 s） |
| Nim verifier / prover | `[OK]` 15 / 21 |

T10 は test 内で `estimated_constraints() == 21_808`、
`actual == 21_212`、`<= 32_768` を assert し、通過した
（`tests/groth16_bls12381_prover.rs`、`tests/groth16_bls12381_fuzz.rs`）。

追加 spot（§2 #15/#16、作業ツリー最終状態で fresh 実行）:

- G2 非subgroup 負例（`groth16-bls12381-prover,groth16-bls12381-parallel`）:
  **5 passed / 0 failed**、0.59 s。serial と同一 test/fixture/期待 status。
- prepared memory（`groth16-bls12381-test-hooks`）: **6 passed / 0 failed**、
  0.31 s（T-A06 M19 の test-only limit）。production 既定 384 MiB は不変。

### 3.4 gate 7 — BLS square web/WASI/Worker/ICP（PASS、35 s）

- Node WASM: prepare 36.1 ms / 2 回目 18.0 ms、first prove 55.4 ms /
  cached 35.9 ms、proof 276 B、prepared 3,320 B、無効 handle 6 種拒否。
- 実 Chromium Worker: prepare 27.7 ms、first prove 44.4 ms / cached 26.3 ms、
  `inWorker=true`、`witnessZeroized=true`、bad witness / entropy failure 拒否。
- WASI: honest / tampered / wrong input を区別、browser proof と committed
  fixture を verify（46.1 ms）。
- PocketIC: `verifierInstructions=261,273,019`、malformed / tampered /
  wrong public を拒否。
- T01 KAT: PRF 7 vector + Poseidon 3 vector + Merkle32 root
  `7380346e…faf78d6` が Node / Worker で一致（negative 7 種も拒否）。

### 3.5 gate 8 — BLS T10/PRF web + 3×3 matrix（PASS、297 s、fresh）

`cross-runtime-matrix.json`: `status=PASS`、`measuredValidCombinations=9` /
`expected=9`、9 経路すべて PASS、`negativeFailures=[]`、`notMeasured=[]`。

- sizes: circuit 836 B / proof 276 B / VK 676 B / PK 6,203,284 B /
  public 160 B / witness 4,480 B。
- constraints: estimated **21,808** / actual **21,212** / max 32,768。
- Node: prepare **61,096.7 ms**、first prove **13,904.1 ms**、
  cached **12,668.4 ms**、RSS 172,792 KiB、WASM high-water 103,350,272 B。
- Chromium Worker: prepare **63,439.5 ms**、first prove **13,737.4 ms**、
  cached **13,092.7 ms**、high-water 83,165,184 B、`inWorker=true`、
  bad witness / entropy failure / handle 負例拒否、`witnessZeroized=true`。
- WASI: honest / tampered / wrong public 拒否（57.1 / 53.0 ms）。
- PocketIC: `verifierInstructions=326,848,811`、malformed / tampered 拒否。
- T01 KAT（7 PRF + 3 Poseidon + Merkle root）が Node / Worker で一致。
- WASM bytes: browser prover 1,565,064 / WASI verifier 500,454 /
  canister 428,456。

### 3.6 gate 9–14c

| gate | 主な結果 |
|---|---|
| 9 fuzz | 7 passed / 0 failed（52.58 s）。non-canonical、parser robustness、PRF/T10 resource cap、ランダム witness の panic 不在 |
| 10 Groth16/BN254 web | Browser 64.2 ms / WASI 41.2 ms / Node 74.7 ms、PocketIC instructions **133,397,573** |
| 11 Poseidon2 wasm | native/wasm archive、nm、WASI/plain wasm KAT PASS（`Poseidon2 wasm checks passed`） |
| 12 archive split | native 34 archives / 159 roots、wasm32-unknown 34 / 159、wasip1 34 / 159。sha256 単独・複数方式・umbrella の 3 consumer が重複/未解決なしでリンク。staging objects 1,172 |
| 13 migration | `minimal,plonky3` / `minimal,zakura` / `minimal,groth16-bls12381` が `ark-bn254` 非依存、BLS は opt-in、BN254 legacy は 17 ファイル allowlist。profile KAT **59 / 49 / 32 passed** |
| 14a consumer | repo 外 consumer が 35 archives 構成で prepare/prove/verify と負例 PASS |
| 14b verify-only | zakura 30 C ABI roots、archive 内に prover/keygen 内部 symbol なし（265,934 B / 77 global symbols） |
| 14c wasm archive | 35 archives / 706 unique objects / 189 roots / 39,688,722 B、zakura roots 30（archive/compile check。Browser run ではない） |

## 4. T01–T14 test-to-requirement matrix

「正常」= honest/positive が実 proof/verify または実制約で成立、
「異常」= 対象不変条件を壊す負例が拒否。すべて本 candidate の gate で実行済み。

| ID | 要件（要約） | 主な test / command | 正常 | 異常 | 判定 |
|---|---|---|---|---|---|
| T01 | 独立 KAT（native/Nim/WASM/gadget） | `groth16_bls12381_hash::poseidon_gadget_matches_native_neptune`、`merkle32_gadget_matches_native_*`、gate 7/8 の Node/Worker T01 KAT（PRF 7 + Poseidon 3 + Merkle） | PASS | non-canonical / short hex / direction 2 / short sibling 拒否 PASS | **PASS**（第三者 KAT は NOT FOUND = Gate D） |
| T02 | 非canonical field / endian / arity / tag / truncated | `t02_parser_rejects_noncanonical_field_wrong_endian_and_arity` ほか parser 負例 | v2 正常 decode | `p`/`p+1`、wrong endian、31/33 B、arity 0/過大、truncated 拒否 PASS | **PASS** |
| T03 | witness / 偽出力 / 中間値 mutation | `t03_changed_witness_fake_output_and_intermediate_mutation_are_rejected`、gadget wrong-output/input | honest proof PASS | changed secret / fake output / mutated public 拒否 PASS | **PASS** |
| T04 | Merkle32 all-left/all-right/mixed + 独立 root | `merkle32_canonical_all_left_all_right_mixed_and_negative_paths`、`merkle32_gadget_matches_native_*` | 3 方向 PASS | wrong sibling/direction/root 拒否 PASS | **PASS** |
| T05 | leaf/sibling/direction/level/root 単独変更、direction 2 / `p-1` | 上記 + `t_a04_real_assigned_direction_booleanity_is_enforced`、`t_a04_computed_direction_wire_binding_is_enforced` | all-left/right/mixed、computed direction 0/1 PASS | booleanity 単独（2 / `p-1`）、field wire binding 単独、sibling level 0/31、誤 root 拒否 PASS | **PASS** |
| T06 | depth 0/31/33、配列不一致、forward ref | `t05_t06_merkle_depth_array_mismatch_and_forward_reference_are_rejected` | 32 段正常 | depth/配列/arity/forward ref 拒否 PASS | **PASS** |
| T07 | PRF KAT / determinism / domain separation | `prf_gadget_matches_native_kat_and_constraints`（7 vector、237 constraints）、gate 8 T01 | 7 vector + determinism PASS | domain/context 差で digest 差、非canonical key 拒否 PASS | **PASS**（第三者 KAT なし） |
| T08 | 未拘束 PRF key/domain/context/output | `prf_gadget_rejects_key_domain_context_and_output_mutation`、`canonical_prf_wrong_key_domain_and_context_witnesses_are_rejected`、`prf_key_policy_is_caller_side` | canonical key 受理 | key/domain/context/output/swap 拒否 PASS | **PASS** |
| T09 | 旧 v1/BN254 wire・profile/key/circuit mismatch 拒否 + v2 正常 | `groth16_bls12381_reject`（5）、`rejects_revision1_*`、`prepared_key_roundtrip_matches_prove_and_binds_circuit` | v2 setup/prove/verify PASS | v1 envelope/prefix、wrong circuit/digest 拒否 PASS | **PASS** |
| T10 | 2 real Merkle + 2 PRF + u128 conservation 単一 proof、正負例 | `t10_two_merkle_two_prf_u128_conservation_single_proof`、`t_a03_bounded_sum_u128_range_and_conservation_boundaries`、gate 8 9/9 matrix | estimated 21,808 / actual 21,212、honest verify PASS。Node/Worker が独自 proof を生成し 3 verifier で 9/9 | root/PRF/key/domain/context/amount mutation、sum range のみ、summand range のみ、conservation のみ、overflow 拒否 PASS | **PASS** |
| T11 | circuit/PK/operation/constraint cap、truncated/trailing/malformed | `t11_resource_cap_boundaries_are_fail_closed`、`t11_key_and_witness_caps_fail_closed`、`prf_and_t10_resource_caps_hold`、gate 9 fuzz | ちょうど cap を受理 | cap+1、truncated、trailing、malformed 拒否 PASS | **PASS** |
| T12 | entropy failure / wrong VK / altered public / tamper | `t12_entropy_callback_failure_fails_closed`、`t12_prf_entropy_callback_failure_fails_closed`、gate 7/8 の tamper/wrong input | honest verify PASS | entropy failure で部分出力なし、wrong VK/public、tampered proof 拒否 PASS | **PASS** |
| T13 | native/Nim/Browser/WASI/ICP cross-runtime、verify-only symbols | gate 6 の `cargo tree`/`nm`、gate 7/8 の 3 source × 3 verifier、gate 5 の Rust/Nim canister、gate 14b の symbol closure | 9/9（BLS）、P1 7 AIR、P2 0x2_0003/0x2_0004 PASS | verify-only に prover/hash/R1CS symbol 不在、malformed 拒否 PASS | **PASS**（P2 composite ICP のみ ADR-0125 で分離） |
| T14 | v2 基本機能維持、v1 公開経路不在、BN254 legacy 回帰 | `t14_canonical_c_abi_has_no_legacy_or_prepared_symbols`、`cargo check --features full --lib`、archive isolation、gate 13 | canonical C ABI のみ、full build PASS | `_v2_*` / retired prepared root / 旧 API 不在を source+`nm` で確認 | **PASS** |

### 4.1 T-A01–A06 の新規 test の対応

| task | 追加/接続した test・機構 | 本 candidate での実行 |
|---|---|---|
| T-A01 | `ci/test_strict_gate_contract.sh`（52 checks）、5 script の strict 既定、workflow/Nimble 配線 | gate 1 PASS。gate 2/4/5/7/8 を strict で fresh 実行し、report 欠落/child failure/timeout の contract を確認 |
| T-A02 | `ci/test_zakura.sh` の external crate 全 8 target、`plonky3_prf` 13 / `plonky3_prf_independent_kat` 10、BLS ignored Merkle32 C ABI | gate 2 で 8 target（2/5/8+1i/6/6/10/14/10）、gate 3 で 13+10、gate 6 で ignored 1 を実行。0 件実行なし |
| T-A03 | `t_a03_bounded_sum_u128_range_and_conservation_boundaries`、`t_a03_trace_range_carry_and_conservation_are_independent`、`t_a03_wrapping_final_carry_is_isolated_from_hash_and_conservation`、`t_a03_wrapping_carry_conservation_and_fee_range_are_independent` | gate 6 prover 20 / P1 matrix 12 / P2 matrix 10 に含め PASS |
| T-A04 | `t_a04_real_assigned_direction_booleanity_is_enforced`、`t_a04_computed_direction_wire_binding_is_enforced`、`t_a04_non_boolean_direction_is_rejected_by_the_real_merkle_gate`、P1 direction 2/`p-1` | gate 6 hash 11 / P1 matrix 12 / P2 matrix 10 に含め PASS |
| T-A05 | `non_subgroup_g2_points_are_rejected_in_query_and_vk_slots`（G2 fixture 4 slot + positive control + rollback） | gate 6 serial 5、spot parallel 5 とも PASS |
| T-A06 | mutation 17 killed / survived 0（§5）、M02/M06/M09/M19 の補強 test、M05/M08 の fail-closed test | 補強 test は gate 2/3/6 で PASS。mutation 自体は一時コピーで実施し、本 candidate の source hash と一致（§5） |

## 5. mutation testing 最終状態（T-A06）

evidence: [s10c-mutation-testing.md](s10c-mutation-testing.md)。mutation は
`/tmp/opencode/t06-work2` の一時コピーだけで適用し、`/application` の
source/test は変更していない。対象 source の SHA-256 は本 candidate と一致:

```text
e6df86d8…  rustcrypto-ffi/src/groth16_bls12381_prover.rs
8bf9153f…  examples/plonky3-external-air/src/spend_u128_prf.rs
de67df58…  examples/zakura-external-circuit/src/two_path_u128_prf.rs
```

| 不変条件 | representative mutant | 対象 test | 結果 |
|---|---|---|---|
| 1. Merkle direction boolean + wire/select | M01 BLS `field_to_boolean`、M02 P1 `assert_bool`、M03 P2 `bit*(1-bit)` | T-A04 各 test | **killed 3** |
| 2. Merkle root binding | M04 BLS `equal`、M06 P2 `constrain_instance(root)` | Merkle32 単体 / T-A06 wrong instance | **killed 2**（M05 P1 は registration fail-closed で NOT-COUNTED） |
| 3. PRF key/domain/context/output | M07b BLS context wire、M09 P2 `constrain_instance(prf)` | PRF KAT / T-A06 wrong instance | **killed 2**（M07 INVALID、M08 NOT-COUNTED） |
| 4. u128 range / 合計上限 / final carry / 保存則 | M10 summand range、M11 sum range、M12 P1 final carry、M13 P2 last carry | T-A03 各 test | **killed 4** |
| 5. G1/G2 subgroup | M14 G2 batch_check、M15 G1 batch_check | T-A05 | **killed 2** |
| 6. circuit/profile/VK digest pin | M16 BLS `prove_prepared` digest、M17 P2 `verify_pinned` VK digest | prepared roundtrip / tampered VK | **killed 2** |
| 7. Prepared Key reservation/rollback | M18 drop 返却、M19 memory budget | prepared memory | **killed 2** |

- baseline: B1–B11（BLS hash 11 / prover T-A03 / prepared / Merkle32 / PK 5 /
  memory 5・6 / P1 12 / P2 10 / 新規 test）すべて PASS。
- mutant: 17 killed（compilable、対象 assertion の FAIL を確認）。
- survived: **0**。
- equivalent / N/A: なし（M05/M08 は NOT-COUNTED=fail-closed、M07 は INVALID
  として killed に数えない。P2 `s_range` / carry range の単独変異は typed
  witness で到達不能のため未測定として記録し、P1/BLS の同一パターンで補完）。
- restore: 全 mutant で source を復元し SHA-256 一致 + 同一 test PASS。
- 本 candidate への混入: なし（§8。test-only hook は
  `groth16-bls12381-test-hooks` feature 配下で production 既定値不変）。

## 6. 静的検査

| 検査 | コマンド | 結果 |
|---|---|---|
| whitespace | `git diff --check` | exit 0（出力なし） |
| shell 構文 | `bash -n ci/*.sh`（68 script） | 失敗 0 |
| YAML | `.github/workflows/{test,release}.yml` parse | 2/2 OK |
| JSON | 非生成 `*.json` 26 ファイル parse（tracked 15 を含む） | 失敗 0 |
| docs link | docs/ の相対リンク（fenced/inline code 除外、`third_party` 除外） | 1,217 リンク / missing **0** |
| docs link（`third_party` 含む） | 同上 | missing 2（vendored `halo2-axiom` README が参照する `LICENSE-APACHE` / `LICENSE-MIT`。上流同梱物で本ブランチの変更なし。既知の除外） |
| nimble tasks | `nimble tasks` | exit 0（39 行。`testStrictGateContract` 等を認識） |
| merge | `git merge-tree --write-tree main HEAD` | exit 0、tree `35fbab9f936444331cb057b1b4a9b930da55159b`（conflict なし。未コミット変更は対象外） |
| main 差分 | `git rev-list --count main..HEAD` / `git diff --stat main...HEAD` | 27 commits ahead / 234 files、+63,730 / −1,553 |
| lock 差分 | `git diff --stat main...HEAD -- rustcrypto-ffi/Cargo.lock` | +100 行（追加 crate のみ） |
| dependency closure | `cargo tree --locked --no-default-features --features groth16-bls12381 -e features,no-dev` | `ark-bn254` / `ark-r1cs-std` / prover feature 不在（gate 6 と同一） |

## 7. 上流依存・ライセンス（G4）

main から追加された lock crate と SPDX（local registry の Cargo.toml）:

| crate | version | license |
|---|---|---|
| bellpepper | 0.4.1 | MIT/Apache-2.0 |
| bellpepper-core | 0.4.0 | MIT/Apache-2.0 |
| blake2s_simd | 1.0.5 | MIT |
| blstrs | 0.7.1 | MIT/Apache-2.0 |
| byte-slice-cast | 1.2.3 | MIT |
| neptune | 13.0.0 | MIT OR Apache-2.0 |
| trait-set | 0.3.0 | MIT |

GPL/AGPL 等の copyleft は追加されていない。配布物のライセンス全文同梱・SBOM は
未整備（S10b から変化なし、§5 の後続作業）。

## 8. working tree 監査

- `git status --porcelain -uall`: 25 entries（modified 19 / untracked 6）。
  検証前後で**名前集合が一致**し、`git diff` の SHA-256 も
  `c472d5f3…` で不変。gate 実行は tracked file を変更していない。
- 変更は S10c の source/test/CI/docs と branch rule のみ。秘密鍵、`.env`、
  `.pem`、`.key`、`.diff`、`target/`・`dist/`・`vendor/`・`node_modules/`、
  `*.wasm`・`*.a`・`*.rlib` の混入は **NONE**（`/tmp/opencode/s10c/static/worktree-audit.log`）。
- untracked は `ci/test_strict_gate_contract.sh` と S10c の doc 5 件＋本 doc。
- vendor bundle / `dist/` は `.gitignore` 対象。gate が再生成したが tracked
  差分はない。
- `git add` / `git commit` は未実行。

## 9. 未実行・N/A・再利用しない evidence

| 項目 | 状態 | 理由 / 再開条件 |
|---|---|---|
| external-git consumer（`PLONKY3_EXTERNAL_GIT_SHA`） | **N/A**（gate 3 では SKIP 表示） | §0 で published full SHA・下流取得は PR 必須外。SKIP を PASS と表示しない |
| 第三者下流互換 / 公開配布 | **N/A** | §0 |
| `ci/test_release_consumer.sh` | **未実行（必須外）** | §0。S10b の PASS は candidate `b6a162e` で本 candidate と同一性が確認できないため引用しない |
| mainnet ICP / mobile / macOS arm64 実機 | **NOT MEASURED** | §5。PocketIC は local replica |
| T10 Worker/WASI/ICP n=20、IC heap/ingress 分離、P2 n=20 | **NOT MEASURED**（維持） | G3 の 2026-12-14 maintainer 承認で §5 に分離 |
| P2 `0x2_0003` composite ICP | **BLOCKED_KNOWN_INIT_TIMEOUT**（PASS ではない） | ADR-0125。k=14 init / VK serialization 不在。他 target は PASS |
| P2 `s_range` / carry range 単独 mutation | **未測定**（survived ではない） | typed u128 witness で範囲外 limb を作れない。P1/BLS の同一パターンで補完（T-A06 §6） |
| 第三者 KAT / 独立 cryptanalysis / 外部監査 / ceremony | **NONE** | Gate D（§5） |

## 10. G1–G5 判定

| gate | 判定 | 根拠 |
|---|---|---|
| **G1 Safety/correctness** | **PASS（再判定）** | S01/S02/S07/S09 の完了 evidence を維持。T-A03–A06 の受け入れ条件（単独負例、実 proof、mutation killed 17 / survived 0）を本 candidate で確認。T10 estimated 21,808 / actual 21,212（gate 6 の assert 通過、gate 8 の fresh matrix でも同値）。v1 / 旧 AIR / 非canonical / wrong VK は fail closed（reject 5、pk decode 5、fuzz 7、negative matrix）。P2/P3 secret handling の既知ギャップは `prf-secret-handling.md` に開示済みで、証明 statement の欠陥ではない |
| **G2 Runtime** | **PASS（ADR-0125 scope）** | T-A01: contract 52 checks PASS、5 script strict を fresh 実行（gate 2/4/5/7/8）。T-A02: external crate 8 target、`plonky3_prf` 13 / KAT 10、ignored Merkle32 を gate に接続。P1 AIR 3/4/6/8/9 は native/C ABI/Nim/Node/実 Chromium Worker/WASI/PocketIC PASS。P2 `0x2_0003` は native/C ABI/Nim/Node/Worker/WASI PASS、`0x2_0004` は ICP/WASI 含め PASS。P2 composite ICP のみ ADR-0125 で分離し、PASS とは表示しない。compile PASS と runtime PASS を区別 |
| **G3 Evidence** | **PASS（条件付き、maintainer 承認済み）** | S06/S08 の計測・採否判断を維持。MET=prepared/native P1/P2/IC square、NOT MET=T10 canonical/Browser T10、NOT MEASURED=T10 Worker/WASI/ICP n=20・IC heap/ingress・mainnet/mobile。2026-12-14 maintainer 承認により未測定分を §5/後続 Issue に明示分離。hard limit 超過なし（P1 5B 以内、P2 0x2_0004 269.6M、BLS T10 326.8M）。追加高速化は要求しない |
| **G4 Regression** | **PASS** | S10a/b/c の必須回帰を本 candidate で strict 実行し全 PASS（§2）。上流依存 closure・lock・ライセンス（§7）、main 差分・merge（§6）、archive/manifest/verify-only、fresh consumer local path（gate 3）を確認。external-git / 下流 / release は N/A。S10b の PASS は candidate が異なるため再利用せず、本 candidate で再実行した |
| **G5 Final audit** | **条件付き PASS（進捗反映待ち）** | S01–S10c の受け入れ条件と実装・evidence を照合し、未完了/部分/未検証の**技術的 blocker は 0**、FAIL 0、mutation 混入なし。ただし branch rule は T-A06/T-A07 と G1/G2/G4/G5 が未チェックのまま、`docs/README.md` に S10c の 5 doc と本 doc の索引がない。この 2 点は本タスクの変更制約（evidence doc のみ）外のため、親セッションで反映するまで「進捗一致」を満たさない |

**総合判定**: 必須 gate はすべて PASS、FAIL 0、既知 blocker 0。上記 2 点の
進捗・索引反映が完了した時点で **PR READY**。本 doc 単体では PR READY を
宣言しない（G5 の進捗一致が未反映のため）。

## 11. raw log

すべて repo 外の `/tmp/opencode/s10c/`（`git add` 対象外）。

| path | 内容 |
|---|---|
| `results.tsv` / `driver.log` | 16 gate の exit / seconds / start / end |
| `01_strict_contract.log` | 52 checks |
| `02_zakura.log` | native/Nim + strict external runtime（summary JSON 含む） |
| `03_p1_app.log` / `03_p1_app_artifacts/` | report.txt、fixtures、worker-metrics、IC measurements |
| `04_p1_web.log` / `04_p1_web_artifacts/` | P1 Worker/WASI 単独 |
| `05_p1_ic.log` / `05_p1_ic_artifacts/` | P1 PocketIC 単独 |
| `06_bls_core.log` / `06_bls_core_reports/` | 中核回帰、summary、nim logs、nm、manifests |
| `07_bls_web.log` / `07_bls_web_artifacts/` | square web（node/browser/ic measurements） |
| `08_bls_prf_web.log` / `08_bls_prf_web_work/` | T10 fresh（matrix / evidence / fixture / web-pipeline） |
| `09_bls_fuzz.log` – `14c_zakura_wasm_archive.log` | 各 gate |
| `15_bls_pk_parallel.log` / `16_bls_prepared_hooks.log` | 追加 spot |
| `static/` | git diff check、bash -n、YAML/JSON、docs link、nimble tasks、merge-tree、worktree audit |
| `snapshot/` | 検証前の status / diff / target SHA-256 |
| `deps/` | cargo tree、license |

## 12. 本作業で変更したファイル

- `docs/engineering/s10c-final-verification.md`（本ファイル、新規）のみ。
- `src/*`、`tests/*`、`ci/*`、`workflows`、`rustcrypto.nimble`、`Cargo.*`、
  branch rule、既存 docs は変更していない。
- `git add` / `git commit` は実行していない。

## Post-audit sync（2026-12-14）

- ブランチルールの T-A06/T-A07 と G1/G2/G4/G5 を完了に更新した。
- `docs/README.md` に S10c の 6 evidence（T-A01〜A07）を索引追加した。
- `docs/engineering/pr-description.md` を **PR READY** に更新した。
- これにより G5 の「進捗一致」を満たし、**#124 は PR READY**。
  merge/release/production 承認ではなく、Gate D（第三者 KAT・外部監査）と
  §5 の外部依存は別途残る。
