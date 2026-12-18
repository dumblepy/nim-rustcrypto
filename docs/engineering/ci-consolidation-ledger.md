# CI 統合 coverage ledger（R10.1 / R10.4 / R10.7）

> **0.4.0 breaking cutover（#129、2026-12-18）追記:** 本書は #128 時点の CI 統合台帳で
> あり、本文中の `field-only` / `legacy` profile、`bn254-legacy` / `bn254-field-only`、
> 旧 BN254 legacy/field-only/poseidon/Halo2/Groth16/PLONK 行・件数・archive coverage は
> **Historical / superseded** である。現行 profile は標準非 BN254 + 独立 BN254
> standalone（`-d:rustcryptoBn254` / Cargo `minimal,bn254` / archives `bn254` +
> `bn254_field` / `testBn254`）で、退役 7 archive IDs と旧 tests/fixtures/gates は削除済み。
> 現行の coverage / 実行結果は [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md)、
> [test-migration.md](test-migration.md)、[wasi-capability-table.md](wasi-capability-table.md)
> を参照する。

- 対象: Issue #128 / T08 再オープン（branch rule §8.2）、ADR-0126、SYW-TEST-001〜009
- 基準日: 2026-12-16
- 比較基準: 現行 pre-R10 HEAD `d988a26`、直前の参照 `eb7d310`、旧 `main`
- 状態: 設計・静的台帳および 2026-12-16 ローカル統合検証結果。本書は実行結果を
  捏造しない。実行した検証と未測定・未実施の項目を
  [§6](#6-r108実機静的監査チェックリスト) に明記する。
- 注意: 本書のローカル実測は branch rule §8.2 に反映済み。GitHub Actions 実実行、
  macOS 実機、Docker、actionlint、branch protection/ruleset 更新は外部 blocker の
  ため未完了扱いを維持し、R09 / 最終監査は PASS ではない。

## 1. R10.1 ベースライン（取得可能な静的指標）

### 1.1 workflow 規模

行数は `git show <ref>:.github/workflows/<file> | wc -l` で取得した実測値。
job 数は YAML 上の job 定義数と、PR 通常実行の matrix 展開数（手動 bench 除外）を
区別して記載する。

| ref | test.yml 行数 | release.yml 行数 | test.yml job 定義数 | 通常 PR job 数（expanded、手動 bench 除外） | release.yml job 定義数 |
|---|---:|---:|---:|---:|---:|
| `main` | 1297 | 786 | 18 | 17 | 2 |
| `eb7d310` | 1384 | 998 | 17（手動 bench 1 含む） | 17（論理 16 + `s1-native-linux` matrix 展開 +1） | 2 |
| `d988a26` | 1112 | 758 | 17（手動 bench 1 含む） | 17（論理 16 + `s1-native-linux` matrix 展開 +1） | 2 |
| R10 統合後 working tree（未コミット） | 478 | 757 | 7（手動 bench 1 含む） | 8（論理 6 + `s1-native-linux` matrix 3 group 展開 +2） | 2 |

補足:
- branch rule §8.2 の「test.yml 1298→1385 行」は記録時の数え方による差が 1 行ある。
  本書は `git show | wc -l` / `wc -l` の実測値を採用する。
- R10 統合後の通常 PR logical jobs は 6（`s1-native-linux`, `macos-arm64-smoke`,
  `s2-wasi`, `s3-bare-wasm`, `contract`, `linux-x86_64-docker-compose`）。matrix 展開後の
  実行 job 数は 8（S1 Linux の `core`/`zkp-a`/`zkp-b` の 3 + その他 5）。手動
  `zkp-benchmarks` は workflow_dispatch 専用で通常 PR では skip される。
- `main` は JS/Web/ICP テストを実行経路に含む旧構成であり、job 数だけを新構成と
  同質に比較できない。分類・置換は `docs/engineering/test-migration.md` と
  `docs/engineering/js-test-removal-report.md` を参照する。
- 数値目標はこのベースラインから機械的に決めず、検証を削らずに CI 実行時間を
  取得できた時点で判断する。

### 1.2 job 一覧

`main` の test.yml（手動 `zkp-benchmarks` を除く通常 17 jobs）:
`archive-split-native`, `lean-pq`, `zakura`, `ci-strict-gate-contract`,
`zkp-halo2`, `zkp-poseidon2`, `zkp-plonky3`, `zkp-plonky3-application`,
`zkp-plonky3-application-ic`, `zkp-bulletproofs`, `zkp-groth16`,
`zkp-groth16-bls12381`, `zkp-groth16-bls12381-web`, `zkp-halo2-ipa-web`,
`zkp-halo2-axiom-lint`, `linux-x86_64-docker-compose`, `macos-arm64-smoke`。

`eb7d310` / `d988a26` の test.yml（手動 `zkp-benchmarks` を除く論理 16 jobs、
`s1-native-linux` の matrix `release` / `field-only` 展開で通常 17 jobs）:
`s1-native-linux`, `s2-wasi`, `s3-bare-wasm`, `archive-split-native`,
`release-consumer`, `lean-pq`, `zakura`, `zkp-halo2`, `zkp-poseidon2`,
`zkp-plonky3`, `zkp-plonky3-application`, `zkp-bulletproofs`,
`zkp-groth16-bls12381`, `zkp-halo2-axiom-lint`, `linux-x86_64-docker-compose`,
`macos-arm64-smoke`。

release.yml（`main` / `eb7d310` / `d988a26` 共通で 2 jobs）:
`build-release-asset-linux`, `build-release-macos-arm64`。

### 1.3 Actions 実測（public GitHub API）と未測定の指標

公開 GitHub API から取得した実測値（`/repos/dumblepy/nim-rustcrypto/actions/runs/49678633362`、
2026-12-16 取得）:

| ref / run | 結果 | 実行 job | 全体 wall clock | job duration 合計 | 備考 |
|---|---|---:|---:|---:|---|
| `d988a26` / run `49678633362` | success | 17（+ manual bench 1 skipped、計 18） | 1468 秒（24分28秒） | 8333 秒（約 138.9 runner-minutes） | `2026-12-15T23:56:30Z`〜`2026-12-16T00:20:58Z`。旧 17 logical jobs / 18 expanded 構成 |

各 job の実測例（同 run）: Zakura 約24分、S3 Bare 約23分、S2 WASI 約20分、
Groth16 BLS 約14分、Plonky3 application 約10分、Docker 約5分、S1 Native
release/field-only 各約1.5分。R10 統合後の新 workflow はこの worktree が未コミット・
未 push のため Actions 実測不能（`git add`/`commit` 禁止）。したがって新構成の
runner-minutes / wall clock / cache hit / 実 Cargo コンパイル数の削減効果は
**未測定**であり、静的 job/command 数とローカル検証のみで判断する。

以下は未取得・未測定の指標（数値を捏造しない）:

| 指標 | 状態 | 理由 |
|---|---|---|
| R10 統合後 workflow の GitHub Actions 実測 | 未測定 | 最新 worktree を commit/push できず、`gh` / GitHub token / 管理者権限がない。旧 `d988a26` の実測は上表のとおり取得成功 |
| `main` の同一条件 timing | 未取得 | `main` の成功 run を同一条件の比較対象として取得できていない。job 数・行数は静的値のみ |
| CI 上の実 Cargo コンパイル数・cache hit 数 | 未測定 | Cargo registry cache のみで target cache は job 内/間で共有されない。R10 は同一 job 内の target 再利用と bundle identity 再利用で削減するが、実測は Actions 実行後 |
| suite/case の CI 実測重複数 | ローカル検証で確認、Actions は未測定 | R10.5 delta と S2 prepared-bundle fixture 共有の実機結果は §6 参照 |
| Docker/actionlint/macOS 実機の実行結果 | 未測定 | この環境に Docker / actionlint / macOS がない |

## 2. 目標構成（R10.2 / R10.3 / R10.4）

PR の通常実行は 6 logical jobs + 手動 dispatch 専用 bench とする。profile 並列化は
許容するが、検証削除・必須 gate 緩和の根拠にしない。job 名は branch protection の
移行確認まで安定名として扱う。

| 新 logical job | 責務 | 正規 driver / script | 補足 |
|---|---|---|---|
| `s1-native-linux` | Native 機能実行 + native-only opt-in/ゼロ知識検証 | `ci/test_native_profiles.sh`（matrix group `core` / `zkp-*`） | matrix で `release`/field-only/legacy の共通実行と `zkp-*` グループを分ける。`CARGO_TARGET_DIR` を共有し、native-only helper は `--native-only` で wasm build-only を S2/S3 に委譲 |
| `macos-arm64-smoke` | macOS arm64 の S1 Native、system Bash 3.2 compat、macOS staging | `./test.sh` → `ci/test_native.sh`、`ci/test_plonky3_framework_boundary_compat.sh`、`ci/test_release_archive_staging.sh` | Bash 3.2 実機検証と macOS 標準 bundle staging を維持 |
| `s2-wasi` | wasm32-wasip1 の共有 Nim suite・opt-in・interop・fail-closed | `ci/test_wasi_profiles.sh`、`ci/test_proof_interop_contract.sh`、`ci/test_fail_closed_contract.sh` | PR/release で同一 script。prepared bundle を profile ごとに一度だけ準備 |
| `s3-bare-wasm` | wasm32-unknown-unknown の archive 分割・final link・静検証（実行しない） | `ci/build_bare_wasm_profiles.sh` | `ci/wasm/verify_report.py` と `ci/test_bare_archive_coverage.sh`（8 profile）を維持 |
| `contract` | native/feature/ABI/staging consumer 契約 | `ci/test_contract.sh` | `ci/test_release_archive_staging.sh` の実 bundle 検証、`--no-prepare-archives` 再利用分岐、`ci/verify_release_dist_identity.sh` 等の統合先 |
| `linux-x86_64-docker-compose` | Docker image build/start と最小 FFI/WASI smoke のみ | `docker compose` + `ci/rustcrypto_exec_smoke.nim` + `ci/test_wasi.sh --suite smoke` | フル S1/S2/S3、fail-closed、staging の再実行を除去 |
| `zkp-benchmarks`（手動のみ） | benchmark/計測 | 既存 `ci/benchmarks_branch85.sh` | `workflow_dispatch` 専用。日常 PR gate にしない |

削除・統合される旧独立 job:
`archive-split-native`, `release-consumer`, `lean-pq`, `zakura`, `zkp-halo2`,
`zkp-poseidon2`, `zkp-plonky3`, `zkp-plonky3-application`, `zkp-bulletproofs`,
`zkp-groth16-bls12381`, `zkp-halo2-axiom-lint`（手動 `zkp-benchmarks` は残す）。

### 2.1 R10.2 Docker smoke と実 staging

旧 Docker job のフル S1/S2/S3/fail-closed/staging 再実行を除去し、必須を
image build/start、Native SHA-256 FFI KAT（`ci/rustcrypto_exec_smoke.nim`）、
WASI SHA-256 smoke（`ci/test_wasi.sh --suite smoke`）、cleanup に限定する。
3 Linux distribution target の実 staging は standard bundle を生成・検証する
consumer/Contract 経路へ移し、`RUSTCRYPTO_STAGE_REQUIRE_REAL=1` と
`RUSTCRYPTO_STAGE_POLICY=standard` を維持する。Docker 実機実行は本書作成環境では
未実施（Docker なし）。

### 2.2 R10.3 共通 S2/S3 driver

- S2: `ci/test_wasi_profiles.sh` を PR/release で共有。旧 10 profile steps
  （algorithm / roots / field-only / BLS verifier / legacy / Zakura / BLS prover /
  proof interop / Plonky3 application WASI / Bulletproofs WASI）を同じ順序で実行。
  `--contract-only` の代替は使わず、fail-closed 正例は小さい Wasmer smoke、
  正式 suite は S2 全体で維持する。
- S3: `ci/build_bare_wasm_profiles.sh` を PR/release で共有。8 profile
  （`release`, `plonky3-app`, `plonky3-app-verify-only`, `bulletproofs_r1cs`,
  `legacy`, `field-only`, `bls-verifier`, `zakura`）について bundle 構築・final link・
  `verify_report.py`（8 回）・Bare archive coverage を同一順序で実行する。

### 2.3 R10.5 profile 差分実行

release standard の共通 Nim ケースは Native 240 / WASI 240 を各一度実行し、
field-only / legacy は差分 suite を共有 source の import で実行する。

| profile / target | R10.5 実行ケース数 | 根拠・代替証跡 |
|---|---:|---|
| Native release | 240 | `native-root` 共通 suite |
| WASI release | 240 | `algorithm` 220 + `roots` 20 |
| Native field-only delta | 40 | `tests/wasi/bn254_field_suite.nim`、共通 source を import。従来の 262 全再実行を差分化 |
| WASI field-only delta | 40 | `tests/wasi/bn254_field_suite.nim` |
| Native legacy delta | 114 | `tests/wasi/bn254_legacy_suite.nim`、legacy profile 固有 + `test_groth16_prover` を含む |
| WASI legacy delta | 110 | 同上。Native-only の `test_groth16_prover` 4 cases を除く |

- field-only / legacy でも共通の release/root 240 cases は同一 revision の release
  standard 実行を代替証跡として明示し、同一 source の再実装は行わない。
- 必須の cross-profile 契約（common archive closure、manifest、inventory、
  validator、分離 negative）は維持する。`tests/inventory/*.json`、
  `ci/validate_test_cases.py`、`ci/audit_test_entrypoints.py`、capability/support/
  migration 表は同時更新対象。
- 旧実測（Native field-only 262、WASI legacy 312 等）は履歴値であり、新 HEAD の
  実機再実行証跡としては扱わない。

## 3. 旧→新 coverage ledger（R10.1 / R10.4）

### 3.1 `test.yml` 旧 job/step の対応

表の「固有契約分類」は §4 の分類 ID に対応する。case ID は
`tests/inventory/{algorithm-a,algorithm-b,bn254,optin-roots}.json` の
`suite_id` / `case_id` を正規 ID とし、個別行では suite 名・件数・entrypoint を
示す（全 case ID の列挙は inventory を正本とする）。

| 旧 job / step / script | 旧 Cargo build / test | Nim entrypoint / profile / target / case 範囲 | 固有契約分類 | 新 gate / 配置 |
|---|---|---|---|---|
| `s1-native-linux` → `ci/test_native.sh`（matrix release / field-only） | `ci/build_test_archives.sh` で native release/field-only build+split+validate | Native `nimble test -y` (`native-root`, release 240)、field-only delta 40 | Nim functional, Rust safety（Nim から観測不能な内部検証は Rust 側に残す） | `s1-native-linux` matrix `core`、`ci/test_native_profiles.sh`、`ci/test_native.sh` |
| `macos-arm64-smoke` → `./test.sh` → `ci/test_native.sh` | macOS arm64 native build+splits/validate | macOS native `native-root` 240 | Nim functional, release consumer（macOS manifest/install） | `macos-arm64-smoke` 維持。Bash 3.2 compat（§3.1 次行）も同 job |
| `s2-wasi` → `ci/test_wasi.sh --suite algorithm` | Rust wasm32-wasip1 standard build/split（`build_test_archives.sh`） | WASI `algorithm` 220（`tests/wasi/shared_suite.nim`） | Nim functional, WASI runtime, Rust safety 補完 | `s2-wasi` → `ci/test_wasi_profiles.sh`（prepared bundle release 再利用） |
| `s2-wasi` → `ci/test_wasi.sh --suite roots --no-prepare-archives` | 同上 bundle 再利用 | WASI `roots` 20（bitcoin/ethereum/jwt/lightning） | Nim functional, shared root cases | 同上 |
| `s2-wasi` → opt-in BN254 field-only suite | wasm32-wasip1 `full,bn254-field-only` build/split | WASI field-only delta 40（旧 242 全実行） | Nim functional, profile 分離 | 同上、`tests/wasi/bn254_field_suite.nim` |
| `s2-wasi` → opt-in Groth16/BLS12-381 verifier suite | wasm32-wasip1 `full,groth16-bls12381` | WASI `groth16_bls12381_suite` 15 | Nim functional, verify-only | 同上 |
| `s2-wasi` → opt-in BN254 legacy suite | wasm32-wasip1 `full,bn254-legacy` | WASI legacy delta 110（旧 312 全実行） | Nim functional, profile 分離 | 同上 |
| `s2-wasi` → opt-in Zakura suite | wasm32-wasip1 `full,zakura` | WASI `zakura_suite` 11 | Nim functional, ZKP profile | 同上 |
| `s2-wasi` → opt-in Groth16/BLS12-381 prover suite | wasm32-wasip1 `full,groth16-bls12381-prover` | WASI `groth16_bls12381_prover_suite` 21 | Nim functional, prover | 同上 |
| `s2-wasi` → `ci/test_proof_interop.sh --profile all` | 各 profile bundle を再利用（R10.6 prepared identity） | Native↔WASI fresh proof 6 profile・11 方向・延べ 30 cases（BLS/Zakura/Plonky3 app/Bulletproofs/BN254 legacy/Halo2 IPA） | cross-runtime interop, negative tamper/public/VK/profile | `s2-wasi` 維持（`ci/test_wasi_profiles.sh` から実行） |
| `s2-wasi` → `ci/test_plonky3_app_wasi.sh` | wasm32-wasip1 prover/verify-only bundle、shared fixtures | WASI Plonky3 application 26+13+9+3+2+3（AIR PRF smoke 含む） | Nim functional, external AIR consumer, verify-only, fixture reuse | `s2-wasi` 維持。fixtures/bundle を R10.6 で一度だけ生成・検証 |
| `s2-wasi` → `ci/test_bulletproofs_wasi.sh` | wasm32-wasip1 `full,bulletproofs-r1cs-poc` | WASI Bulletproofs R1CS 12 | Nim functional, PoC regression, fixture reuse | `s2-wasi` 維持 |
| `s2-wasi` → `ci/test_proof_interop_contract.sh` | helper 単体（重い build なし） | interop helper negative cases | fail-closed contract | `s2-wasi` 維持 |
| `s2-wasi` → `ci/build_test_archives.sh --target wasm32-unknown-unknown ...` + `ci/test_fail_closed_contract.sh` | unknown-unknown standard bundle build、fail-closed 負例 | 実 Wasmer 成功/失敗/timeout/欠落、Bare link 負例 | fail-closed contract, runtime/toolchain/archive/fixture 欠落 | `s2-wasi` 維持（Contract の実 staging とは役割分離） |
| `s3-bare-wasm` 全 24 steps → `ci/build_bare_wasm_profiles.sh` | wasm32-unknown-unknown を 8 profile で build/split/final link（実行なし） | release 25/25, legacy 34/34, field-only 28/28, bls-verifier 26/26, bulletproofs_r1cs 26/26, plonky3-app 26/26, plonky3-app-verify-only 26/26, zakura 26/26（archive coverage） | Bare build/link, archive/ABI, verify-only closure, imports 0, 37 archive IDs | `s3-bare-wasm` 維持。`ci/wasm/verify_report.py` 8 回 + `ci/test_bare_archive_coverage.sh` |
| `archive-split-native` → native build/check-only + `ci/test_archive_split.sh` | `cargo build --locked --release --lib` + `build_archives.py --check-only` + 3 Nim consumer link + nm | `sha256-only`, `multi-algorithm`, `umbrella` consumer（native） | archive/ABI/unused-code, section GC | `contract` → `ci/test_contract.sh`（archive split phase） |
| `archive-split-native` → `ci/test_field_profiles.sh` | native `full,bn254-field-only` build/split/validate、Nim field tests 4 modules、fresh consumer | field-only manifest/dependency/symbol/native tests（40 delta と重なる証明面） | profile 分離, C ABI/symbol, Rust/Nim safety | `contract` → `ci/test_contract.sh`（field profiles phase） |
| `archive-split-native` → `ci/test_field_profiles_c_header.sh` | field-only archives を C11/C++17 で compile/link/run | `docs/field-profiles.h`、`ci/field_profiles_smoke.c` | C header, ABI/symbol closure | `contract` → `ci/test_contract.sh`（C header phase） |
| `archive-split-native` → `ci/test_feature_contract.sh` | Cargo metadata + `cargo check` 正例 5 / 負例 4 | required-features / feature closure（BN254 legacy/field-only/BLS verify/prover） | Rust build-time feature contract, negative | `contract` → `ci/test_contract.sh`（feature contract phase、full のみ） |
| `archive-split-native` → `ci/test_bn254_legacy_optin.sh` | native legacy/field-only build/split、policy validate、tar staging、Nim consumer、`test_bn254` KAT | legacy 9 archives / field-only 4 archives、legacy KAT 4 cases | profile 分離, archive staging, Nim functional | `contract` → `ci/test_contract.sh`（BN254 opt-in phase。field-only は直前 phase の厳格検証済み bundle を明示再利用） |
| `archive-split-native` → `ci/test_release_archive_staging.sh`（standard, linux） | synthetic fixture + 実/合成 staging | listing/checksum/policy/stale/negative/引数検証 | staging contract, fail-closed negative | `contract` の `ci/test_contract.sh` で 3 Linux target の実 staging に統合。default synthetic は維持し `RUSTCRYPTO_STAGE_SKIP_SYNTHETIC` を明示時のみ許可（§5.2） |
| `release-consumer` → `ci/test_release_consumer.sh` | 3 target standard build/split/validate、vendor sync、isolated Nimble install、consumer、legacy import 拒否 | Native/WASI consumer SHA-256 + field_profile、manifest resolver、3 target manifests | isolated consumer/package, release consumer, legacy isolation | `contract` → `ci/test_contract.sh`（`RUSTCRYPTO_CONTRACT_REUSE_STANDARD` 分岐）。release では `--no-prepare-archives` で prepared identity を厳格検証 |
| `release-consumer` → `ci/test_release_archive_staging.sh`（all Linux bundles, standard policy） | 3 target 実 bundle を staging/validate | 3 target tarball/checksum/manifest/policy | release staging, fail-closed | `contract`（PR）と release 経路。`RUSTCRYPTO_STAGE_REQUIRE_REAL=1`, `RUSTCRYPTO_STAGE_POLICY=standard` |
| `lean-pq` → `ci/test_lean.sh` | `cargo test --locked --release --no-default-features --features lean-sphincs,lean-xmss,lean-vm --lib`、`cargo build full,...`、native split/validate/vendor sync、Nim lean tests | Native-only leanSPHINCS 11 / leanXMSS 13 / leanVM 3 = 27 cases + umbrella smoke | Nim functional, Rust safety, Native-only capability | `s1-native-linux` matrix `zkp-*`（`ci/test_native_profiles.sh lean`） |
| `zakura` → `ci/test_zakura.sh` | Rust zakura unit/verify-only/codec props/application fixture、native build/split、external circuit example tests、Nim zakura suite 11、external runtime P2、umbrella | Native `test_zakura` 11、external circuit 8 test targets、P2 0x2_0003/0x2_0004 | Nim functional, Rust safety, external provider/consumer, PoC regression | `s1-native-linux` matrix `zkp-*`（`zakura`） |
| `zakura` → `ci/test_zakura_isolation.sh` / `verifyonly` / `c_header` / `consumer` / `release_tarball` | minimal,zakura split/manifest/symbol isolation; full,zakura-verify-only build + nm/prover symbol 禁止; C header; standalone consumer; tar staging | archive/root policy, prover symbol closure, C header, package consumer | archive/ABI, verify-only, C header, isolated consumer/package staging | 同上（`zkp-*` の各 zakura profile step） |
| `zakura` → `test_zakura.sh` 外部 circuit step + `ci/test_zakura_wasm_archive.sh`（unknown / wasip1） | `examples/zakura-external-circuit` cargo test、zakura wasm build/split/verify | wasm32-unknown-unknown / wasm32-wasip1 zakura archive manifest | wasm build-only（旧 PR gate）→ 機能/archive 検証へ置換 | 外部 circuit は S1 に維持。**旧 wasm build-only は PR S1 から除去**し、WASI は S2 `zakura_suite` + prepared bundle、Bare は S3 `zakura` profile/coverage、配布は release の 3 target archive 契約で代替 |
| `zkp-halo2` → `ci/test_halo2_wasm.sh` / `ci/test_halo2_ipa_wasm.sh` | 旧: wasm32 2 target archive build + symbol check + native example smoke。新: S1 は `--native-only` で native `halo2_verify` / `halo2_ipa_verify` のみ | Native Halo2 KZG/IPA fixture smoke（BN254 legacy） | native fixture smoke, ABI/symbol（wasm 部分は旧 build-only） | `s1-native-linux` matrix `zkp-*`（`halo2-kzg`, `halo2-ipa`）。**旧 wasm archive symbol/build-only は除去**。WASI は S2 `legacy` delta（Halo2 tests 含む）+ legacy bundle、Bare は S3 `legacy` profile（halo2_kzg/halo2_ipa archive coverage）、配布は release legacy 3 target で代替 |
| `zkp-poseidon2` → `ci/test_poseidon2_wasm.sh` / `ci/test_poseidon1_wasm.sh` / `ci/test_poseidon2_halo2_wasm.sh` | 旧: wasm build/check + native smoke。新: S1 は `--native-only` で native Poseidon1/2 と Poseidon2-Halo2 smoke | Native Poseidon1/2/Halo2 digest・proof smoke | native fixture smoke, ABI/symbol（wasm 部分は旧 build-only） | `s1-native-linux` matrix `zkp-*`（`poseidon2`, `poseidon1`, `poseidon2-halo2`）。**旧 wasm build-only は除去**。WASI は S2 `field-only`（Poseidon1/2）および `legacy`、Bare は S3 `field-only`/`legacy` archive coverage、配布は release field-only/legacy 3 target で代替 |
| `zkp-plonky3` → `ci/test_plonky3_framework_boundary.sh` | Python/Cargo metadata による標準 archives.json/package/identity 監査 | fixed v1 AIR/legacy 混入禁止、Bash identity ログ | Rust build-time boundary audit | S1 `zkp-*` の Plonky3 app 内（`ci/test_plonky3_application.sh`）および release 標準 inventory 監査で維持。**Contract では重複させない** |
| `zkp-plonky3` → `ci/test_plonky3_framework_boundary_compat.sh` | 実 boundary audit を複数 Bash 条件で呼ぶ compat harness（Bash 3.2 互換） | audit exit/negative/report/summary/Bash version 記録 | Bash 3.2, negative contract | `contract` → `ci/test_contract.sh`（出力 `$CONTRACT_ARTIFACT_DIR/plonky3-boundary-compat`、Bash identity ログ）。macOS は `macos-arm64-smoke` の system Bash 3.2 で実機検証 |
| `zkp-plonky3` → `ci/test_plonky3_removed_nim_api.sh`, `ci/test_plonky3_external_git_consumer.sh`（dispatch SHA 指定時のみ）, `ci/test_plonky3.sh` | removed API negative audit; external Git consumer; fixed v1 legacy package Rust/native/wasm build/Nim | removed API compile 拒否; published SHA consumer; legacy package Rust/Nim tests | API removal regression, external consumer, fixed v1 legacy package | S1 `zkp-*`（`plonky3`, `plonky3-app`）。外部 Git consumer は published SHA 指定時のみの既存条件を保持 |
| `zkp-plonky3-application` → `ci/test_plonky3_application.sh` | Rust plonky3 lib/PRF tests、external AIR crate prover/verify-only tests、fixtures 生成、native prover/verify-only bundle 監査、Nim suites 26/13/9/3、verify-only 2、AIR smoke 3、boundary/removed API/fresh consumer/tamper/minimal deps | Native Plonky3 application 26/13/9/3/2 + AIR smoke 3、verify-only prover symbol 不在 | Nim functional, external AIR fixtures/consumers, verify-only, Rust safety | S1 `zkp-*`（`plonky3-app`）。fixtures と prepared bundle identity を S2 と共有（R10.6） |
| `zkp-bulletproofs` → `ci/test_bulletproofs_r1cs.sh` | Rust unit/integration tests、bounded capacity sweep、fixture 生成、bundle build/validate、Nim 12 cases、interop verifier | Native Bulletproofs R1CS 12 cases | Nim functional, Rust safety, PoC regression, bounded sweep（長大 sweep は任意） | S1 `zkp-*`（`bulletproofs`）。長大計測は手動維持 |
| `zkp-groth16-bls12381` → `ci/test_migration_priority.sh`（`RUN_PROFILE_TESTS=1`） | cargo tree feature closure、manifest、native bundle/archive symbol、tar staging、Nim checks + 3 profile KAT suites | Goldilocks/Pasta/BLS KAT 非ゼロ 3 suite、BN254 隔離 | Rust build-time feature closure, PoC/KAT regression, archive staging | S1 `zkp-*`（`bls`）。3 suite 非ゼロ確認を維持 |
| `zkp-groth16-bls12381` → `examples/bls12381-hash-poc` + `examples/hmac-sha256-poc` cargo test | Rust PoC crate tests | H0d Neptune Poseidon PoC、H3 HMAC-SHA-256 PoC | PoC regression, Rust safety | 同上（`bls` profile 内） |
| `zkp-groth16-bls12381` → `ci/test_groth16_bls12381.sh` | verifier-only cargo tree/build、prover build/split/vendor sync、default/legacy cross-reject Rust test、Nim verifier 15 / prover 21、negative | Native BLS verifier 15 / prover 21、verify-only closure | Nim functional, verify-only, Rust safety, ABI/symbol | 同上（`bls` profile 内） |
| `zkp-halo2-axiom-lint` → `ci/check_halo2_axiom_warnings.sh` | vendored halo2-axiom を native / wasm32-unknown-unknown / wasm32-wasip1 で `cargo rustc ... -- -D warnings` | 警告ゼロ（build-only） | Rust build-time quality gate, fail-closed | `contract` → `ci/test_contract.sh`（halo2-axiom warnings phase） |

### 3.2 `release.yml` 旧 step の対応

| 旧 job / step | 旧処理 | 新 gate / 配置 |
|---|---|---|
| Linux → `Run Rust tests` | `cargo test --locked`（native） | release の S1/Contract 経路で維持（Rust safety は削らない） |
| Linux → Plonky3 framework boundary / removed API / external Git consumer / fixed v1 legacy package | native/legacy 契約、認証済み SHA の外部 consumer | S1 `zkp-*`（`plonky3`, `plonky3-app`）と release 検証 step で維持 |
| Linux → `Run S1 Native gate` | `ci/test_native.sh` | release で同一 helper、標準 3 target bundle を後続へ共有 |
| Linux → 旧 10 個の S2 step | 各 `ci/test_wasi.sh` / opt-in / interop / Plonky3 / Bulletproofs | `ci/test_wasi_profiles.sh` に統一（R10.3）。release でも同じ 10 profile |
| Linux → 旧 24 個の S3 step | 各 profile bundle/link/report/coverage | `ci/build_bare_wasm_profiles.sh` に統一（R10.3）。report 再検証も保全 |
| Linux → proof interop contract / fail-closed contract / feature contract / Plonky3 release inventory | contract 負例・feature closure・標準 inventory 監査 | release の S2/Contract step で維持（feature contract は `ci/test_contract.sh` でも同一チェック） |
| Linux → opt-in leanPQ / Zakura / BN254 legacy・field-only archive build + validate + tar staging | 配布用 opt-in bundle を 3 target または linux で build/split/validate/stage | release の配布契約として維持。tar 名・manifest・checksum 契約を変更しない。各 target/profile/features/version の prepared identity を記録・検証 |
| Linux → `Run native unused-code archive split gate` | `ci/test_archive_split.sh` | `contract` / release で維持（Cargo build 再利用） |
| Linux → release archive staging gate（all 3 targets, standard） | synthetic + 実 bundle staging | `ci/test_release_archive_staging.sh`。Contract では合成/実を分離可能にし、実 staging は各 target 一度（§5.2） |
| Linux → isolated release consumer | `ci/test_release_consumer.sh` | `ci/test_release_consumer.sh --no-prepare-archives` で同一 job の standard dist 3 target を prepared identity 厳格検証して再利用（R10.6、fallback なし） |
| Linux → Sync vendor tree / native static libs / Stage release archives / Upload GitHub Release asset | vendored bundle、standard tar.gz + sha256、GitHub Release upload | release のみ。最終 tarball と検証済み archive の hash 一致を `ci/verify_release_dist_identity.sh` で確認する統合契約を追加（並行実装）。tar 名・checksum・upload 契約は維持 |
| Linux → artifact uploads（WASI/NATIVE/BARE/interop/boundary） | 失敗時も含む artifact 保存 | `if: always()` を維持（R07）。専用 artifact dir と upload path を揃える |
| macOS → Rust tests / S1 Native / boundary / removed API / manifest validate / verify archives | `cargo test --locked`、`ci/test_native.sh`、boundary、`build_archives.py --verify` | `macos-arm64-smoke` で維持 |
| macOS → release archive staging gate | `RUSTCRYPTO_STAGE_REAL_TARGETS=macos-arm64`, `REQUIRE_REAL=1`, `POLICY=standard` | 維持。合成 regression は OS 別 target（macos-arm64）で実行または明示 skip 可能（§5.2） |
| macOS → Verify Nimble consumer install | 隔離 Nimble install + passL なし consumer + standard bundle 内容確認 | macOS release consumer 契約として維持 |
| macOS → opt-in BN254 legacy/field-only archive build + stage / standard stage / release upload | macOS 3 profile 配布 archive と tar/checksum | 維持。tar 名・checksum・manifest 契約は変更しない |

### 3.3 `main` のみに存在した旧 job（JS/Web/ICP 撤去分）

| 旧 job / step | 旧検証 | 分類・置換 |
|---|---|---|
| `ci-strict-gate-contract` | Node/report parser による旧 JSON 契約 | `ci/test_fail_closed_contract.sh` の実実行・negative contract へ置換（旧形式再現のみの PASS は禁止） |
| `zkp-plonky3-application-ic` | PocketIC/Chrome canister 実行 | 実行保証を廃止。Plonky3 application の Native/WASI 機能・verify-only closure は S1/S2、Bare final link は S3 で代替。ICP 実行は非保証 |
| `zkp-groth16` | BN254 Groth16 の Node/web 実行 | BN254 legacy の Native/WASI delta bundle と consumer 契約、Bare legacy archive/link、Release の legacy tarball で代替。Browser/Web 実行保証は廃止 |
| `zkp-groth16-bls12381-web` | Node/Playwright web 実行 | BLS verifier/prover の Native/WASI 共有 suite（15/21）と fresh proof interop、Bare bls-verifier profile、Release 配布契約で代替 |
| `zkp-halo2-ipa-web` | Node/Playwright web 実行 | Halo2 IPA/KZG の Native fixture smoke、WASI legacy delta、Bare legacy archive coverage、Release legacy 契約で代替 |
| Node/npm/Playwright/Chromium/wasm-bindgen install・test steps | JS テスト実行基盤 | 全削除。実行経路に再導入しない（SYW-TEST-005、`js-test-removal-report.md`） |

### 3.4 旧 wasm build-only 検証の撤去と代替（未分類なし）

以下は「コンパイルできる」ことだけを確認していた旧 PR gate のうち、S2/S3 の
同一 feature/target のより強い検証で置換済みのものである。置換の対応は
feature/target/archive ID 単位で追跡する。

| 撤去した旧 wasm build-only | 旧 target/profile | 代替 gate（同一 feature/target） |
|---|---|---|
| `test_zakura_wasm_archive.sh`（`ZAKURA_WASM_TARGET=wasm32-unknown-unknown`） | wasm32-unknown-unknown `full,zakura` | S3 `zakura` profile の bundle build/split/manifest/final link/`verify_report.py`/archive coverage |
| `test_zakura_wasm_archive.sh`（`wasm32-wasip1`） | wasm32-wasip1 `full,zakura` | S2 `zakura_suite` 11 cases + prepared bundle identity、Release zakura wasm32-wasip1 tarball |
| `test_halo2_wasm.sh` / `test_halo2_ipa_wasm.sh` の wasm32 build+symbol check | wasm32-unknown-unknown / wasm32-wasip1 `full,bn254-legacy` | S2 legacy WASI delta、S3 `legacy` profile（halo2_kzg / halo2_ipa archive coverage）、Release legacy 3 target bundle |
| `test_poseidon1_wasm.sh` / `test_poseidon2_wasm.sh` の wasm32 build check | wasm32-unknown-unknown / wasm32-wasip1 `bn254-field-only` | S2 `bn254_field_suite`（field-only 40 delta の Poseidon 部分）、S3 `field-only` profile（poseidon/poseidon2/bn254_field/field_profile archive coverage）、Release field-only 3 target bundle |
| `test_poseidon2_halo2_wasm.sh` の wasm32-wasip1 build check | wasm32-wasip1 `full,bn254-legacy` | S2 legacy WASI delta（Halo2/Poseidon 系 legacy suite）、S3 `legacy` profile、Release legacy wasm32-wasip1 tarball |
| `ci/test_plonky3.sh` 内の independent legacy package wasm32 build checks | wasm32-unknown-unknown / wasm32-wasip1 fixed v1 independent package | **除去せず S1 `zkp-*` に残す**（標準 archive/S3 profile とは別 crate のため代替未証明。将来置換する場合は独立 legacy package の Bare/WASI build 契約を先に新設する） |

`test_halo2_wasm.sh` / `test_halo2_ipa_wasm.sh` / `test_poseidon1_wasm.sh` /
`test_poseidon2_wasm.sh` / `test_poseidon2_halo2_wasm.sh` は単独実行時の既定動作を
維持し、S1 の `ci/test_native_profiles.sh` からのみ明示 `--native-only` を渡す。
これにより native fixture smoke とレポート assertion は削除せず、wasm build-only の
重複だけを S2/S3 に一本化する。

### 3.5 旧 job / artifact / check 名の対応（R10.4）

| 旧 job / artifact 名（`d988a26`） | 新 job / check 名・driver | 新 artifact / 証跡 |
|---|---|---|
| `s1-native-linux` (`matrix.profile`: release / field-only) | `s1-native-linux` (`matrix.group`: core / zkp-a / zkp-b)、`ci/test_native_profiles.sh` | `native-artifacts-s1-linux-${{ matrix.group }}`（`S1_PROFILE_ARTIFACT_DIR`、core は release/field-only/legacy delta） |
| `archive-split-native` | `contract` → `ci/test_contract.sh` phases 1–5 | `contract-artifacts`（`CONTRACT_ARTIFACT_DIR`） |
| `release-consumer` | `contract` → `ci/test_contract.sh` phase 8（`--no-prepare-archives` / source build） | `contract-artifacts`；release Linux は `release-contract-artifacts-linux` |
| `lean-pq` | `s1-native-linux` group `zkp-a`（`ci/test_native_profiles.sh lean`） | `native-artifacts-s1-linux-zkp-a` の `logs/lean.log` + `lean` 出力 |
| `zakura` | `s1-native-linux` group `zkp-a`（zakura / isolation / verifyonly / c-header / consumer / release-tarball） | `native-artifacts-s1-linux-zkp-a` の `logs/zakura*.log` + 出力 |
| `zkp-halo2` artifact `halo2-kzg-bn254-smoke` | `s1-native-linux` group `zkp-a` → `ci/test_halo2_wasm.sh --native-only` | `native-artifacts-s1-linux-zkp-a/halo2-kzg/**` |
| `zkp-halo2` artifact `halo2-ipa-bn254-smoke` | `s1-native-linux` group `zkp-a` → `ci/test_halo2_ipa_wasm.sh --native-only` | `native-artifacts-s1-linux-zkp-a/halo2-ipa/**` |
| `zkp-poseidon2` artifact `poseidon2-bn254-smoke` | `s1-native-linux` group `zkp-a` → Poseidon2 / Poseidon1 `--native-only` | `native-artifacts-s1-linux-zkp-a/poseidon2/**`, `poseidon1/**` |
| `zkp-poseidon2` artifact `poseidon2-halo2-gate-native` | `s1-native-linux` group `zkp-a` → Poseidon2-Halo2 `--native-only` | `native-artifacts-s1-linux-zkp-a/poseidon2-halo2/**` |
| `zkp-plonky3` artifacts `plonky3-branch91`, `plonky3-branch91-benchmarks`, `plonky3-boundary-logs-ubuntu` | `s1-native-linux` group `zkp-b` → `ci/test_plonky3.sh`（benchmarks は `PLONKY3_RUN_BENCHMARKS=0` で manual へ分離） | `native-artifacts-s1-linux-zkp-b/plonky3/**` + `logs/plonky3.log` |
| `zkp-plonky3-application` artifact `plonky3-application` | `s1-native-linux` group `zkp-b` → `ci/test_plonky3_application.sh` | `native-artifacts-s1-linux-zkp-b/plonky3-app/**` |
| `zkp-bulletproofs` artifact `bulletproofs-r1cs-poc-measurements` | `s1-native-linux` group `zkp-b` → `ci/test_bulletproofs_r1cs.sh`（長大 sweep は opt-in） | `native-artifacts-s1-linux-zkp-b/bulletproofs/**` |
| `zkp-groth16-bls12381` artifact `groth16-bls12381` | `s1-native-linux` group `zkp-b` → migration priority + PoC + `ci/test_groth16_bls12381.sh` | `native-artifacts-s1-linux-zkp-b/bls/**` |
| `zkp-halo2-axiom-lint` | `contract` → `ci/test_contract.sh` phase 6 | `contract-artifacts` |
| `zkp-plonky3` boundary/compat logs | `contract` phase 7（Bash compat） + `s1-native-linux` `zkp-b`（full boundary/removed API）+ macOS/macOS-release jobs | `contract-artifacts/plonky3-boundary-compat/**`, `plonky3-boundary-logs-macos/**` |
| `zkp-benchmarks` artifact `branch-85-benchmarks` | `zkp-benchmarks`（`workflow_dispatch` 専用のまま維持） | `branch-85-benchmarks`（任意手動） |
| `linux-x86_64-docker-compose` | 同一 job 名を維持し full suite 再実行を除去（Native/WASI SHA-256 smoke のみ） | Docker ログ（artifact なし） |
| `macos-arm64-smoke` | 同一 job 名を維持（`./test.sh`、Bash 3.2 compat、macOS staging） | `native-artifacts-macos-arm64`, `plonky3-boundary-logs-macos` |

旧 required check 名（job 名ベース）から新 check 名への branch protection/ruleset 更新は
管理者権限が必要なため未実施（§6）。失敗握り潰し・skip・0 tests を許容しない負例は
`ci/test_fail_closed_contract.sh`（proof interop contract を含む）と各 contract test で維持する。

## 4. 固有 assertion 分類（R10.4）

| 分類 | 代表 assertion | 保持先 |
|---|---|---|
| Rust safety | FFI raw pointer/panic 不在、zeroization、codec/property/fuzz（短い必須回帰）、X25519/BLS etc. の Rust unit/integration、`examples/*-poc` cargo test | S1 `zkp-*`、release `cargo test --locked`。Nim から観測可能な機能は Nim 側でも確認 |
| external AIR fixtures/consumers | Plonky3 external AIR crate prover/verify-only tests、fixtures 生成、fresh consumer/tamper/minimal deps/external Git consumer | S1 `zkp-*`（`plonky3-app`）。WASI は共有 fixtures を private preopen にコピーして再利用（S2） |
| Bash 3.2 | `test_plonky3_framework_boundary_compat.sh` の Bash 3.2 互換・空配列/nounset 回帰、identity ログ | `contract`（Linux compat harness、`$CONTRACT_ARTIFACT_DIR/plonky3-boundary-compat`）と `macos-arm64-smoke`（system `/bin/bash`、`PLONKY3_BOUNDARY_REQUIRE_BASH32=1`） |
| C header | `docs/field-profiles.h` の C11/C++17 compile/link/run、`ci/field_profiles_smoke.c`、Zakura C header smoke | `contract`（field profiles C header phase）、S1 `zkp-*`（`zakura-c-header`） |
| verify-only | BLS verifier/prover isolation、Zakura verify-only prover symbol 不在、Plonky3 app verify-only、`ci/wasm/verify_only_policy.py` の manifest/archive/final wasm 3 層 | S1 `zkp-*`、S2 WASI verifier/verify-only suites、S3 `verify_report.py`、`contract` の feature/boundary 契約 |
| PoC regression | H0d Neptune Poseidon PoC、H3 HMAC-SHA-256 PoC、Bulletproofs R1CS bounded sweep、external Zakura runtime P2 | S1 `zkp-*`（`bls`, `bulletproofs`, `zakura`）。長大 sweep/bench は手動 |
| native fixture smoke | Halo2 KZG/IPA、Poseidon1/2、Poseidon2-Halo2、Plonky3 external AIR smoke、Zakura native | S1 `zkp-*`（`halo2-*`, `poseidon*`, `plonky3*`, `zakura`） |
| archive/ABI/unused-code | `test_archive_split.sh` 3 consumer + nm、manifest/checksum/owner/symbol、section GC、feature closure、halo2-axiom `-D warnings` | `contract`（`ci/test_contract.sh` の archive/field/feature/halo2 phase）、S3 archive coverage |
| isolated consumer/package staging | isolated Nimble install、passL なし consumer、manifest resolver、legacy import 拒否、tar listing/checksum/policy/stale 負例、Zakura release tarball | `contract`（release consumer + staging phases）、S1 `zkp-*`（Zakura tarball/consumer）、release 配布経路 |
| release consumer | 3 Linux/macOS standard bundle の prepared identity、`--no-prepare-archives` 再利用、最終 release tarball identity | release（S1/S2/S3 同一 job の bundle 再利用）、`contract` PR 経路、`ci/lib/prepared_bundle.py` / `ci/verify_release_dist_identity.sh` 統合 |

## 5. R10.6 / R10.7 実装契約との対応

### 5.1 R10.6 build reuse / identity

- release Linux job は同一 job 内で生成・検証した S1/S2/S3 standard dist 3 target を
  isolated consumer に再利用する。`ci/test_release_consumer.sh --no-prepare-archives`
  は `ci/lib/prepared_bundle.py` により source revision、target、profile、features、
  policy、package version、manifest/archive checksum を厳格検証し、欠落・stale・
  wrong-profile・tamper は fallback なしで失敗する。既定 CLI（引数なし）は従来どおり
  source build。
- S2 は profile ごとの wasm32-wasip1 bundle を一度だけ build/split/validate し、
  `RUSTCRYPTO_REUSE_PREPARED_BUNDLES=1` / `RUSTCRYPTO_REQUIRE_PREPARED_IDENTITY=1`
  で interop・Plonky3 application・Bulletproofs R1CS が再利用する。Plonky3 fixtures/
  witnesses と Bulletproofs fixtures は一度だけ生成し、consumer は private copy を使う。
- isolated Nimble install は `rustcrypto.nimble` と `src/` だけを一時ディレクトリへ
  ステージして実行し、作業ツリー側の `target/` ビルド成果物を Nimble の buildtemp へ
  コピーさせない（`.gitignore` にも `target/` を追加）。install 後は fallback なしの
  `nimble c --offline` consumer build を必須とし、`--no-prepare-archives` の strict
  identity 再利用、standard 3 target の実 staging、tarball hash 一致まで実測 PASS。
- release の最終 tarball は検証した dist archive と同一であることを hash で確認する。
  `ci/verify_release_dist_identity.sh --dist rustcrypto-ffi/dist --version <version>
  --targets "linux-x86_64 wasm32-unknown-unknown wasm32-wasip1"` を release workflow の
  `Stage release archives` 後・`Upload GitHub Release asset` 前に実行し、identity
  sidecar、dist 検証、tarball checksum、tarball 内の regular file 集合と各 SHA-256 が
  pre-staging bundle と完全一致しない場合は fail closed とする。macOS arm64 release job
  でも `Stage macOS arm64 release archive` 後・upload 前に `--targets "macos-arm64"` で
  同じ検証を行う。tar 名・manifest schema・checksum 形式は変更しない。
- 上記の prepared-bundle identity sidecar による tarball hash 検証の対象は標準 3 target
  （Linux）と macOS arm64 の standard bundle である。lean / Zakura / BN254 legacy /
  field-only の opt-in tarball は従来どおり、直前に build・validate した bundle に対する
  `ci/stage_rustcrypto_ffi_release.sh` の manifest/listing/checksum 検証を維持する
  （別 sidecar 形式は新設しない）。
- 負例（missing/stale/wrong-profile/tamper）は Contract/Consumer の既存 validator と
  prepared-bundle contract で fail closed を維持する。

### 5.2 R10.7 Contract 最終整理

`ci/test_contract.sh` は fail-closed（`set -euo pipefail`、`|| true` / `set +e` なし）で
次の固定順序を実行する。

1. `ci/test_archive_split.sh`
2. `ci/test_field_profiles.sh`
3. `ci/test_field_profiles_c_header.sh`
4. `ci/test_feature_contract.sh`（full mode）
5. `ci/test_bn254_legacy_optin.sh`（直前の厳格検証済み field-only bundle を
   `RUSTCRYPTO_BN254_OPTIN_REUSE_FIELD_ONLY=1` で再利用。欠落/不正は失敗し
   fallback build しない）
6. `ci/check_halo2_axiom_warnings.sh`
7. `ci/test_plonky3_framework_boundary_compat.sh "$CONTRACT_ARTIFACT_DIR/plonky3-boundary-compat"`（`PLONKY3_BOUNDARY_BASH` と Bash identity ログを保持。Plonky3 の full boundary/removed API は S1 `test_plonky3_application.sh` が担当し重複させない）
8. `ci/test_release_consumer.sh`（`RUSTCRYPTO_CONTRACT_REUSE_STANDARD=1` のときのみ `--no-prepare-archives`）
9. `ci/test_release_archive_staging.sh`（`RUSTCRYPTO_STAGE_REAL_TARGETS` に
   `linux-x86_64 wasm32-unknown-unknown wasm32-wasip1` を必須包含、
   `RUSTCRYPTO_STAGE_REQUIRE_REAL=1`、`RUSTCRYPTO_STAGE_POLICY=standard`）

共通環境:
- `CONTRACT_ARTIFACT_DIR`（既定 `build/ci-contract`）を作成し compat 出力先に使用。
- `CARGO_TARGET_DIR` が未設定なら `rustcrypto-ffi/target` を設定・export し、
  各 script が同一 target を共有する。
- `test_archive_split.sh` / `test_field_profiles.sh` /
  `test_field_profiles_c_header.sh` / `test_bn254_legacy_optin.sh` は Linux x86_64
  以外を skip PASS せず失敗させ、必要 tool（cargo/rustc/python3/nim/nm 等）を事前確認する。
  nm 失敗を `|| true` で握り潰さず、`assert_has_symbol` / `assert_no_symbol` /
  `assert_no_prefix` は nm 出力を取得してから判定する（nm 失敗は即失敗）。
- bench/fuzz の長大実行、benchmark 計測、JS/Node runtime は Contract に含めない。
  `zkp-benchmarks` は手動専用、Plonky3 の benchmark は `PLONKY3_RUN_BENCHMARKS=0`
  で日常 gate から分離する。

staging 合成 regression の整理:
- `ci/test_release_archive_staging.sh` は既定で従来の全合成 case・negative policy
  case・引数検証を実行し、OS に応じた synthetic target（Linux: `linux-x86_64`、
  macOS arm64: `macos-arm64`、`RUSTCRYPTO_STAGE_SYNTHETIC_TARGET` で明示変更可）を
  使う。
- `RUSTCRYPTO_STAGE_SKIP_SYNTHETIC=1` は
  `RUSTCRYPTO_STAGE_REQUIRE_REAL=1` かつ非空の `RUSTCRYPTO_STAGE_REAL_TARGETS` が
  ある場合のみ許可し、その場合は合成 case を実行せず、requested target の実 bundle
  staging/validation を一度ずつ実行する。不正な組合せ・不正値は staging 前に
  non-zero 終了する。
- 実行ログに `synthetic=skipped` / `synthetic=executed`、各実 target の
  `staging real: target=...`、`staging summary: ...` を明示する。
- `RUSTCRYPTO_STAGE_REAL_DIST_ROOT` は実 bundle 探索 root の明示上書き
  （既定 `rustcrypto-ffi/dist`）で、欠落時は `REQUIRE_REAL=1` により失敗する。

## 6. R10.8 実機・静的監査チェックリスト

2026-12-16 にローカル環境（Nim 2.2.12 / Rust 1.99.1 / WASI SDK 35.0+m / Wasmer 7.6.0 /
Python 3.14.4、WASI SDK・Wasmer は `/tmp/opencode`）で実行した検証と、環境制約で
未実施の検証を分けて記録する。未実施を PASS として扱わない。

| 項目 | コマンド / 対象 | 結果（基準日 2026-12-16） |
|---|---|---|
| Contract cleanup static/unit test | `python3 ci/test_contract_cleanup.py` | **PASS**（7 tests OK） |
| CI consolidation static | `python3 ci/test_ci_consolidation.py` | **PASS**（12 tests OK。macOS release identity 配線を含む） |
| 変更 shell 構文 | `bash -n` 全変更 shell / `bash ci/test_prepared_bundle_contract.sh` / `bash ci/test_proof_interop_contract.sh` | **PASS**（prepared bundle 30 cases、proof interop contract PASS） |
| toolchain / inventory / audit | `python3 ci/check_toolchain.py`, `ci/test_validate_test_cases.py`(10), `ci/audit_test_entrypoints.py`(65 modules / 494 cases / 24 entries), `ci/wasm/test_verify_only_policy.py`(45), `ci/wasm/test_verify_report.py`(12), `ci/wasm/test_archive_coverage.py`(17), `ci/test_check_toolchain.py`(14) | **PASS** |
| Contract full 実行 | `RUSTCRYPTO_CONTRACT_REUSE_STANDARD=1 RUSTCRYPTO_STAGE_REAL_TARGETS="linux-x86_64 wasm32-unknown-unknown wasm32-wasip1" RUSTCRYPTO_STAGE_REQUIRE_REAL=1 RUSTCRYPTO_STAGE_POLICY=standard bash ci/test_contract.sh` | **PASS**（全 9 phase。archive split、field profiles、C header、feature contract、BN254 opt-in、halo2-axiom warnings、Bash compat、release consumer `--no-prepare-archives`、実 staging 3 target。合成 18 case + real 3 target PASS） |
| fail-closed contract | `bash ci/test_fail_closed_contract.sh`（`WASI_SDK_PATH=/tmp/opencode/wasi-sdk WASMER=/tmp/opencode/wasmer-extract/bin/wasmer`） | **PASS**（`ALL FAIL-CLOSED CONTRACT TESTS PASSED`、35 PASS checks。proof interop contract、実 Wasmer 成功/故意失敗/timeout/欠落、Bare link 負例、hygiene を含む） |
| S1 Linux | `bash ci/test_native_profiles.sh core` / `zkp-a` / `zkp-b` | **PASS**。core: release 240 / field-only delta 40 / legacy delta 114。zkp-a: lean（SPHINCS 11 / XMSS 13 / VM 3）、Zakura 11 + external runtime、Halo2 KZG/IPA、Poseidon1/2/Halo2 native smoke。zkp-b: Plonky3、Plonky3 application、Bulletproofs、BLS migration/PoC/Groth16-BLS12-381（verifier 15 / prover 21） |
| S1 macOS | `./test.sh` / macOS staging | **未実施（blocker）** この環境は Linux x86_64。Bash 3.2 / macOS arm64 実機検証は未実施 |
| S2 WASI | `bash ci/test_wasi_profiles.sh` | **PASS**。algorithm 220 / roots 20 / field-only delta 40 / BLS verifier 15 / legacy delta 110 / Zakura 11 / BLS prover 21 / proof interop 6 profile・9 方向（embedded BLS 4 cases 各方向含む）/ Plonky3 app 26+13+9+3+2+3 / Bulletproofs 12。prepared identity 再利用を各所で確認 |
| S3 Bare Wasm | `bash ci/build_bare_wasm_profiles.sh` | **PASS**（8 profile final link + `verify_report.py` 8 回、imports 0、実行なし）。archive coverage: release 25/25、legacy 34/34、field-only 28/28、bls-verifier 26/26、bulletproofs_r1cs 26/26、plonky3-app 26/26、plonky3-app-verify-only 26/26、zakura 26/26 |
| release consumer / 実 staging / tarball identity | Contract phase 8/9、`ci/test_prepared_bundle_contract.sh`、実 standard bundle への `ci/verify_release_dist_identity.sh` | **PASS**（consumer 隔離 Nimble `nimble c` が fallback なしで成功、3 target 実 staging、prepared identity 負例 30 cases。実 standard 3 target bundle を temp dist で `stage_rustcrypto_ffi_release.sh` → `verify_release_dist_identity.sh --version 0.4.0 --targets "linux-x86_64 wasm32-unknown-unknown wasm32-wasip1"` し、3 target すべて `identity OK` / `PASS release dist identity verified` を実測） |
| actionlint | `actionlint` | **未実施（blocker）** この環境に actionlint がない |
| Docker smoke | `docker compose build app` 等 | **未実施（blocker）** この環境に Docker がない |
| GitHub Actions 実実行・時間比較 | test.yml / release.yml | **未測定・未実施（blocker）** `git add`/`commit` 禁止・token/管理者権限なし。R09 は未完了 |
| branch protection / ruleset の required check 更新 | GitHub 設定 | **未実施（blocker）** 管理者権限が必要。保護設定を無断変更しない |

R10 完了判定: ローカルで実行可能な R10.1〜R10.7 および R10.8 の静的・ローカル検証は
通過した。ただし Docker 実機（R10.2）、actionlint、macOS 実機、GitHub Actions 実実行、
required check 移行（R10.8/R09）は外部 blocker のため未完了として残し、R09・最終監査を
PASS としない。§6 の未実施項目を実行・証跡化した後に再評価する。
