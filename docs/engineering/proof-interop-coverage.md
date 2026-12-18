# Proof Native↔WASI 相互運用カバレッジ表（R03 / T04、T06a-d 更新）

> **0.4.0 breaking cutover（#129、2026-12-18）追記:** BN254 legacy proof/hash profiles
> （Groth16/BN254、PLONK/BN254、Halo2 IPA/BN254、Halo2 KZG/BN254、Poseidon/Poseidon2）
> は **REMOVED** され、旧 interop fixture / profiles / suites は現行 tree に存在しない。
> 下表の `BN254 legacy` / `groth16-bn254` / `halo2-ipa` / `BN254 field-only` 行と
> 旧件数・PASS 記録は **Historical / superseded** である。現行 interop 対象は Plonky3 /
> Zakura / BLS12-381 v2 等の保持 profile と退役拒否の negative gate。実行結果は
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照する。


- 対象: Issue #128 R03（`docs/engineering/test-platform-completion-design.md` §5）
- 正規 runner: `ci/test_proof_interop.sh --profile <profile>`（BLS は既存の
  `ci/test_groth16_bls12381_interop.sh` も直接呼び出し可能）
- Nimble task: `nimble testProofInterop`（全実装 profile を実行）
- 共通 formatter: `tests/support/test_event_formatter.nim`（WASI 経由は
  `../wasi/summary_formatter` を import）
- 必須ケース inventory: `tests/inventory/optin-roots.json` の各
  `*_interop` module（`ci/validate_test_cases.py` で厳格照合）

## 交換ハーネス契約

- 実行ごとに `umask 077` の新規一時ディレクトリを作成し、Native と WASI の
  producer 出力を別々の exchange directory に保存する。旧 release archive や
  既存 fixture の proof へ fallback しない。archive bundle は毎回ソースから
  `ci/build_test_archives.sh` / `ci/build_plonky3_example_bundle.sh` で構築する。
- producer は公開 API の prover を実際に呼び、fresh proof を生成して自己検証
  する。consumer は同一の共有 Nim driver source を別 target 向けにコンパイルし、
  受け取った bytes を独立に decode/verify する。
- 各 exchange には `sidecar.txt`（schema_version、origin、profile、codec、
  ファイル数）と `hashes.sha256` を付け、`sha256sum -c` で consumer 実行前後
  に完全性を確認する。exchange directory には witness / PK / secret を書かず、
  ファイル名・個数も明示リストで検査する。
- consumer は正常 proof に加え、proof 改ざん、proof 切り詰め、誤った public
  input/statement、適用可能な場合は VK/circuit/key pair・profile 不一致を拒否する。
  producer 側でも自己改ざん拒否を確認する。
- 各 target/profile/entrypoint の実行ログは
  `ci/validate_test_cases.py --target ... --profile ... --entry ... --log ...` で
  必須 case がちょうど 1 回 PASS であることを検証する。0 cases、欠落、重複、
  SKIP、summary 不整合、producer/consumer 非ゼロ、timeout はすべて失敗する。
- WASI は pinned Wasmer 7.6.0 + WASI SDK 35 + Nim 2.2.12 で実行し、Wasm import は
  `wasi_snapshot_preview1` のみを許可、必要な公開ディレクトリだけを preopen する。
  `plonky3-app` consumer と `bulletproofs-r1cs` consumer は witness を含まない
  public fixture ディレクトリだけを preopen する。
- `ci/test_proof_interop.sh` は profile ごとに方向台帳
  (`directions.tsv`) を記録し、宣言した全方向が期待 case 数で 1 回ずつ実行され
  なかった場合に失敗する。
- **Zakura 全 built-in 12 回路（T06a/b/d）**: `tests/fixtures/zakura/interop_expected.json`
  が回路ごとの circuit id/version、k、VK digest、params digest、public instances
  の SHA-256/長さ、`RCZKURPS` params artifact の SHA-256/長さを独立 pin する。
  producer は `Zakura.paramsArtifact(k)` で artifact を生成して exchange へ書き、
  consumer は pin 済み fixture を `staticRead` で読み、交換された vkdigest /
  paramsdigest sidecar と artifact の SHA-256、独立構築した期待 instances、
  artifact の `validateParamsArtifact` / `loadParamsArtifact` を照合したうえで、
  ローカル `prepare` の `vkDigest` / `paramsDigest` が pin と一致することを
  **proof 検証より前に**確認する。producer の出力だけを承認根拠にしない。
  proof は乱数を含むため byte 一致を要求しない。witness は producer プロセス外へ
  書かず、exchange は 1 回路につき proof / instances / vkdigest / paramsdigest /
  params.artifact の 5 ファイル + sidecar のみ。
  `interop_expected.json` は checked-out の公開 API
  (`Zakura.prepare` / `encodeInstances` / `paramsArtifact` / `digest` /
  `sha256Hex`) を使う一時的な Native Nim driver から決定的に一度生成して
  review・pin したものであり（`provenance` field に生成元・再生成手順を記録）、
  更新時は同じ生成手順と差分レビューを要求する。検証コマンドは
  `PROOF_INTEROP_REUSE_PREPARED=0 bash ci/test_proof_interop.sh --profile zakura`
  （WASI SDK / Wasmer を固定環境に設定）。fixture 生成に witness の保存や
  ログ出力は含めない。
  12 回路すべてで以下を両方向に拒否する: proof 改ざん、truncated / trailing /
  malformed proof、不正な形式の instances（truncated / trailing / malformed）、
  誤った public instances、誤った pinned VK digest（code 23）、別 circuit/k の
  prepared key、proof と instances の envelope に対する version/profile/
  circuit/version/k 改ざん。`zcU128Conservation`（id 12, k=11）は
  `u128ConservationDomainTag` / `u128ConservationCommitment` /
  `u128ConservationWitness` を使った 2-in/2-out + domain-bound statement
  commitment の positive/negative を含む。

## Profile 別 interop 実装状況

| Profile / API | Public surface | Native/WASI producer | Driver / runner | 実装済み方向 | Fresh proof と negative 検証 |
|---|---|---|---|---|---|
| Groth16/BLS12-381 verifier/prover v2 | `rustcrypto/algorithm/groth16_bls12381{, _prover}` | 両方あり（WASI は `full,groth16-bls12381-prover`） | `tests/interop/groth16_bls12381_interop.nim` / `ci/test_groth16_bls12381_interop.sh` | Native→WASI 4 cases、WASI→Native 4 cases | square / Poseidon / Merkle32 / PRF を producer が fresh setup+prove、consumer は verifier-only bundle。tamper（先頭/末尾）、truncated、wrong public、wrong profile byte、別 VK、vkDigest 不一致、released prepared key 拒否。exchange は vk/proof/public（PK/witness 非出力）+ sidecar |
| Zakura built-in reviewed circuits（全 12） | `rustcrypto/algorithm/zakura` (`Zakura.prepare/prove/verify/verifyPinned` / `paramsArtifact` / `validateParamsArtifact` / `loadParamsArtifact`) | 両方あり（`full,zakura`、`-d:rustcryptoZakura`） | `tests/interop/zakura_interop.nim` / `ci/test_proof_interop.sh --profile zakura` | Native→WASI 12 cases、WASI→Native 12 cases | cubic(1,k=8)、Poseidon preimage(2,k=8)、u64 range(3,k=8)、value conservation(4,k=9)、Merkle32(5,k=11)、u128 range(6,k=9)、conditional select(7,k=8)、equality/nonzero(8,k=8)、note commitment(9,k=8)、nullifier(10,k=8)、arbitrary-depth Merkle(11,k=11)、u128 conservation(12,k=11, domain commitment)。`tests/fixtures/zakura/interop_expected.json` の pin に対し producer は fresh prove + params artifact 出力、consumer は同じ deterministic prepare を独立実行し、pinned VK/params/instances/params artifact を信頼して検証。各回路で tamper、truncated/trailing/malformed proof、malformed instances、wrong instances、wrong pinned VK digest(code 23)、別 circuit/k の prepared key、envelope の version/profile/circuit/version/k 改ざんを拒否。exchange は proof/instances/vkdigest/paramsdigest/params.artifact + sidecar（witness 非出力、計 60 files）。T14 追加回帰: 内部 transcript 末尾に 1 byte を付けて `proof_len` を正しく更新した envelope は `validateProof` 構造通過でも `verify` / `verifyPinned` が false / raw FFI status 8 で拒否されることを両方向で確認。T16 追加: 全12 built-in の verify-only public fixture（60 files + manifest）を Native/WASI 9 cases で検証し、external 3 profile は専用 verify-only consumer で 63 checks×Native/WASI・Bare link-only（19 roots built-in probe / external 12 non-prove roots）を確認 |
| Plonky3 application AIR（external AIR registry） | `rustcrypto/algorithm/plonky3_app` + `examples/plonky3-external-air/nim/plonky3_app_example` | 両方あり（prover bundle）。consumer は verify-only bundle も使用 | `tests/interop/plonky3_app_interop.nim` / `ci/test_proof_interop.sh --profile plonky3-app` | Native→WASI 3 cases、WASI→Native 3 cases | AIR 6 `spend_u128` / AIR 8 `spend_u128_prf` / AIR 9 `prf_unit`。producer は prover bundle で fixture witness から fresh prove、consumer は verify-only bundle（`rustCryptoProfile=plonky3-app-verify-only`、prover symbol 不在を nm 検査）で検証。tamper、truncated、wrong public value、wrong profile byte、wrong AIR byte を拒否。exchange は proof/public + sidecar（witness 非出力、consumer preopen は public のみ） |
| Bulletproofs R1CS | `rustcrypto/algorithm/bulletproofs_r1cs` (`BulletproofsR1cs` / `BulletproofsR1csProver`) | 両方あり（`full,bulletproofs-r1cs-poc`、`-d:rustcryptoBulletproofsR1csPoc`） | `tests/interop/bulletproofs_r1cs_interop.nim` / `ci/test_proof_interop.sh --profile bulletproofs-r1cs` | Native→WASI 2 cases、WASI→Native 2 cases | composite と range128。Rust example が circuit/public/context と一時 witness を生成し、producer は fresh prove。consumer は witness なしで独立 verify。tamper、truncated、circuit id 改ざん（構造は valid だが別 circuit）、wrong public（composite）/ public input 数不一致（range128）、wrong context を拒否。exchange は proof のみ + sidecar |
| BN254 legacy Groth16 | `rustcrypto/algorithm/groth16` + `groth16_prover`（Native のみ prover） | Native のみ（WASI Nim prover は意図的除外） | `tests/interop/groth16_bn254_interop.nim` / `ci/test_proof_interop.sh --profile groth16-bn254` | Native→WASI 2 cases（WASI→Native は producer 非対応） | square / Poseidon を Native producer が fresh setup+prove。WASI verifier-only が verify。tamper、profile byte 改ざん、truncated、wrong public、tampered VK、別 circuit VK 不一致を拒否。exchange は vk/proof/public + sidecar（PK/witness 非出力） |
| BN254 legacy PLONK | `rustcrypto/algorithm/plonk` (`PlonkBn254.verify` のみ) | なし（Native/WASI とも prover 公開 API なし） | 相互運用 driver なし | なし | Fresh prover が存在しないため交換不能。代替 gate: Native/WASI 共通 `tests/algorithm/test_plonk.nim` の fixture 正例 + 改ざん/wrong public/wrong VK/truncated/空/非 canonical 拒否、`test_zkp_scheme_separation.nim`。WASI は BN254 legacy suite に含まれる。fixture は `tests/fixtures/plonk_bn254_v1.hex` |
| BN254 legacy Halo2 KZG | `rustcrypto/algorithm/halo2` (`Halo2KzgBn254.verify` のみ) | なし（Native/WASI とも prover 公開 API なし） | 相互運用 driver なし | なし | Fresh prover が存在しないため交換不能。代替 gate: Native/WASI 共通 `test_halo2.nim` / `test_halo2_multi.nim` / `test_halo2_umbrella.nim` の複数 fixture 正例 + 改ざん/wrong instance/wrong params/wrong VK/truncated/非 canonical 拒否、scheme separation。WASI は BN254 legacy suite に含まれる |
| Halo2 IPA/BN254（transparent IPA） | `rustcrypto/algorithm/halo2_ipa` (`prepare/prove/verify/verifyPinned`) | 両方あり（`full,bn254-legacy`、`-d:rustcryptoBn254Legacy`） | `tests/interop/halo2_ipa_interop.nim` / `ci/test_proof_interop.sh --profile halo2-ipa` | Native→WASI 2 cases、WASI→Native 2 cases | cubic（id 1, k=8）と Poseidon2 arity-3（0x103, k=8）。producer は両方で fresh prove、consumer は交換した vk/proof/instances を独立 verify。tamper、truncated、wrong instances、別 circuit VK、予約 circuit id 2 改ざん VK を拒否。exchange は vk/proof/instances + sidecar |
| Plonky2/Goldilocks | `rustcrypto/algorithm/plonky2` (`Plonky2Goldilocks.verify` のみ) | なし（verifier-only FFI） | 相互運用 driver なし | なし | Fresh prover が公開 API に存在しないため交換不能。代替 gate: default Native/WASI 共通 suite の `tests/algorithm/test_plonky2.nim`（mul/add fixture 正例、circuit data mismatch、改ざん、truncated、validate helper 負例）と `test_zkp_scheme_separation.nim` |
| Plonky3 fixed v1 legacy profile | 旧 `Plonky3Stark` adapter は PR #109 で削除済み | なし（現行公開 API なし） | 相互運用 driver なし | なし | 現行サポート profile ではない。`ci/test_plonky3_removed_nim_api.sh` と framework boundary gate が削除 API の再混入を拒否。現行の正規 profile は Plonky3 application（上表） |
| BN254 field-only / Poseidon / Poseidon2 | `rustcrypto/algorithm/{bn254_field, poseidon, poseidon2}` | 対象外（ハッシュ/field primitive） | 相互運用 driver 対象外 | N/A | proof 交換は対象外。Native/WASI 共通 KAT（`test_poseidon.nim` / `test_poseidon2.nim` / `test_poseidon2_umbrella.nim`）を BN254 field-only / legacy suite で検証。BLS の Poseidon/Merkle/PRF は上表の interop driver で fresh proof 検証 |
| lean-pq（leanSPHINCS/XMSS/VM） | `rustcrypto/algorithm/lean_*`（`-d:rustcryptoLean`） | Native のみ | 相互運用 driver なし | なし | Rust が `not(target_arch="wasm32")` で WASI/Bare 除外、Native-only capability。代替 gate: `ci/test_lean.sh` の Native Rust/Nim テスト。WASI 非対応理由は capability table に明示 |

## 旧 Web / PRF / ICP gate の環境非依存ケース対応

旧 Browser/Node WASI/PocketIC 実行環境自体の保証は対象外（T07 で実行経路から撤去）だが、
環境非依存の暗号・改ざん・cross-runtime 検証は以下の新しい gate で代替・維持している。

| 旧 gate / ファイル（test-migration.md の行） | 旧環境非依存ケース | 現行の代替 gate | 状態 |
|---|---|---|---|
| `ci/test_groth16_bls12381_web.sh`, `ci/test_groth16_bls12381_prf_web.sh`（T01/H3/T10 3x3 matrix） | v2 KAT、Poseidon/Merkle32/PRF、改ざん/wrong public/wrong VK/profile/truncated、cross-runtime prove→verify | `ci/test_groth16_bls12381_interop.sh`（Native↔WASI 4 cases 各方向、fresh proof、負例）、`tests/wasi/groth16_bls12381_suite.nim` 15 tests、`tests/wasi/groth16_bls12381_prover_suite.nim` 21 tests | 実装済み（R03 実測は §実測参照） |
| `ci/test_groth16_web.sh`（BN254 setup/Node/Worker/PocketIC） | Groth16/BN254 proof cache/verify、改ざん/wrong public/wrong VK 拒否 | `ci/test_proof_interop.sh --profile groth16-bn254`（Native producer→WASI verifier 2 cases）、Native `test_groth16.nim` / `test_groth16_prover.nim`、WASI `bn254_legacy_suite` | 片方向実装済み（WASI prover は仕様上非対応、理由は上表） |
| `ci/test_halo2_ipa_web.sh`, `ci/test_halo2_ipa_wasm.sh`, `ci/test_halo2_ipa_msm_wasm.sh` | cubic/Poseidon2 prepare/prove/verify、改ざん/wrong public/truncated、params/keys、WASI 検証 | `ci/test_proof_interop.sh --profile halo2-ipa`（各方向 2 cases、fresh proof）、Native/WASI `test_halo2_ipa.nim` / `test_halo2_ipa_umbrella.nim`、Bare build gate | 実装済み |
| `ci/test_halo2_wasm.sh`, `ci/test_halo2_lookup_probe.sh`, `ci/test_poseidon2_halo2_wasm.sh` | Halo2 KZG/Poseidon2 fixture 検証、改ざん/非 canonical 拒否、gate prove/verify（旧 JS） | Native/WASI 共通 `test_halo2*.nim`、`test_poseidon2.nim`、`test_zkp_scheme_separation.nim`、Bare build gate。prover 公開 API なしのため fresh exchange なし | 代替維持（prover 不存在を明示） |
| `ci/test_plonky3_application_web.sh`, `ci/test_plonky3_application_ic.sh`, `web/plonky3-external-air`, `web/plonky3-ic` | AIR 3/4/6/7/8/9 の検証・改ざん拒否、PRF/composite prove/verify、verify-only capability | `ci/test_proof_interop.sh --profile plonky3-app`（AIR 6/8/9 fresh proof、prover↔verify-only 各方向 3 cases）、`ci/test_plonky3_app_wasi.sh`（26/13/9/3/2/3 tests、AIR 3/4/6/7/8/9 fixture）、Bare prover/verify-only build gate、fresh consumer gates | 実装済み（PRF/composite fresh exchange）。AIR 3/4/7 は共有 fixture 検証で維持 |
| `web/plonky3-fresh-consumer/smoke.mjs`, `ci/test_plonky3_fresh_consumer_web.sh` | fresh AIR prove/verify/改ざん/entropy fail-closed | `ci/test_plonky3_fresh_consumer.sh`（Native consumer、Rust/tamper）、`ci/test_plonky3_fresh_air_consumer.sh`、Rust entropy/fail-closed 内部テスト | 既存の代替 gate 維持（WASI fresh-consumer 専用 gate は未追加、capability として誇張しない） |
| `ci/test_plonky3.sh`, `ci/plonky3_wasi_smoke.mjs`, `web/plonky3-legacy*` | 旧 fixed v1 Plonky3 verify | 旧 adapter 削除（PR #109）。現行は Plonky3 application interop + WASI suites + `ci/test_plonky3_removed_nim_api.sh` / boundary gate | 旧 API 非対応を明示、現行 profile で代替 |
| `ci/test_bulletproofs_r1cs.sh` の Node/Worker smoke、`web/bulletproofs-r1cs/*` | composite/range128 prove/verify、改ざん/context/public/proof/非 canonical 拒否 | `ci/test_proof_interop.sh --profile bulletproofs-r1cs`（各方向 2 cases、fresh proof）、Native/WASI `test_bulletproofs_r1cs.nim` 12 tests、Bare final link gate | 実装済み |
| `ci/test_zakura_web.sh`, `ci/test_zakura_browser.sh`, `web/zakura-prover/*` | Zakura built-in circuit prepare/prove/verify/verifyPinned、改ざん/wrong public/wrong vk digest | `ci/test_proof_interop.sh --profile zakura`（全 12 回路・各方向 12 cases、fresh proof）、Native/WASI `test_zakura.nim` 12 tests（独立 Poseidon KAT と u128 conservation fixture 含む）、Bare build gate | 実装済み |
| `ci/test_zakura_external_runtime.sh`, `web/zakura-external-circuit/*`, `examples/zakura-external-circuit-ic-verifier*` | P2 external circuit prepare/prove/verify/verifyPinned、改ざん拒否、verify-only 閉包 | `ci/test_zakura_external_runtime.sh`、`examples/zakura-external-circuit` の cargo tests、`ci/test_zakura.sh`、`ci/test_zakura_external_nim.sh`（Native↔WASI 同一 Nim consumer、0x2_0002/0x2_0003/0x2_0004、proof 交換両方向、fixture pin/negative/core archive isolation） | 実装済み（consumer-owned example のため library interop とは別 gate。`ci/test_wasi_profiles.sh` の S2 から実行） |
| `ci/test_zakura_external_runtime.sh` 旧 entropy-failure/Worker/ICP、`web/*/entropy-failure*` | entropy failure 時 fail-closed | Rust 内部 tests / fail-closed 契約（capability table の RNG 経路分離）、Nim `RustCryptoErrRandomFailed` 経路 | 環境固有 harness は撤去。Rust/Nim fail-closed 契約を維持し、固定 seed fallback なし |
| `ci/test_halo2_ipa_external_wasm.sh`, `ci/test_halo2_ipa_external_ic.sh`, `web/halo2-ipa-external-circuit/*`, `web/ic-*` | external ChainCircuit prepare/prove/verify/改ざん拒否 | `examples/halo2-ipa-external-circuit` の Rust テストと既存 build/link 契約、Halo2 IPA core interop | consumer-owned external circuit のため library interop 対象外。環境非依存の core 検証は上記 Halo2 IPA interop で維持 |

## 実行コマンド

```bash
export WASI_SDK_PATH=/tmp/opencode/wasi-sdk
export WASMER=/tmp/opencode/wasmer-extract/bin/wasmer

# 個別 profile
bash ci/test_groth16_bls12381_interop.sh
bash ci/test_proof_interop.sh --profile zakura
bash ci/test_proof_interop.sh --profile plonky3-app
bash ci/test_proof_interop.sh --profile bulletproofs-r1cs
bash ci/test_proof_interop.sh --profile groth16-bn254
bash ci/test_proof_interop.sh --profile halo2-ipa
bash ci/test_zakura_external_nim.sh

# 全実装 profile + runner 契約 selftest
bash ci/test_proof_interop.sh --profile all
bash ci/test_proof_interop_contract.sh

# Nimble 入口（all を実行）
nimble testProofInterop -y
```

## CI workflow 配線（R03 完了後に統合済み）

`.github/workflows/test.yml` の S2 WASI job と `.github/workflows/release.yml` の
S2 WASI release job で、既存の BLS 単独ステップを次の一括ステップへ置換し、
`--profile all` が内部で既存 BLS script を呼ぶ（二重実行なし）:

```yaml
      - name: Run Native/WASI proof interop exchange (all implemented profiles)
        run: bash ci/test_proof_interop.sh --profile all
```

`Run proof interop runner contract checks` ステップで
`bash ci/test_proof_interop_contract.sh` を実行し、`PROOF_INTEROP_ARTIFACT_DIR` の
診断 artifact を `if: always()` で upload する。既存の BLS script は個別実行入口
として維持する。S3 には `bash ci/test_bare_archive_coverage.sh` を追加し、
`BARE_ARTIFACT_DIR` を always upload する。Native/Bare の failure 証跡も
`NATIVE_ARTIFACT_DIR` / `BARE_ARTIFACT_DIR` で保存する。
`shard`/`matrix` 分割する場合は profile 名を個別ステップとして実行し、
`--profile all` の代わりに方向台帳が profile ごとに検証される。

## 実測（この作業で実行したもの）

環境: Nim 2.2.12、Rust/Cargo 1.99.1、WASI SDK 35.0+m（LLVM 23.1.6、clang
23.1.6-wasi-sdk）、Wasmer 7.6.0、Python 3.14.4。
すべて `WASI_SDK_PATH=/tmp/opencode/wasi-sdk`、
`WASMER=/tmp/opencode/wasmer-extract/bin/wasmer` を export して実行した。

### 個別 profile 実行結果

| Command | 検証ログ（validator） | 最終出力 |
|---|---|---|
| `bash ci/test_groth16_bls12381_interop.sh` | native `bls-prover` 4 cases / wasi `bls-prover` 4 cases / wasi `bls-verifier` 4 cases / native `bls-verifier` 4 cases すべて `test inventory: PASS` | `PASS Groth16/BLS12-381 Native <-> WASI proof exchange (4 cases each direction)` |
| `bash ci/test_proof_interop.sh --profile zakura`（T06 更新後） | native/wasi `zakura` `zakura_interop` 各 12 cases PASS（producer/consumer + 両方向、全 12 回路） | `PASS proof interop profile=zakura cases=12 native->wasi=12 wasi->native=12` |
| `bash ci/test_zakura_external_nim.sh`（T06c、`ci/test_wasi_profiles.sh` からも実行） | fixture manifest/regeneration、15 consumer roots、core archive isolation、Native/WASI consumer と逆方向 verify の全 negative/PASS | `native consumer PASS: checks=56 failed=0 profiles=3 prove=pass` / `WASI consumer PASS: checks=59 failed=0 profiles=3 prove=pass` / `native reverse verify PASS: checks=50 failed=0 profiles=3 prove=skipped` / `Zakura external Nim consumer gate passed (Native <-> WASI)` |
| `bash ci/test_proof_interop.sh --profile plonky3-app` | native/wasi `plonky3-app` 3 cases + native/wasi `plonky3-app-verify-only` 3 cases PASS（verify-only wasm の prover symbol 不在検査 PASS） | `PASS proof interop profile=plonky3-app cases=3 native->wasi=3 wasi->native=3` |
| `bash ci/test_proof_interop.sh --profile bulletproofs-r1cs` | native/wasi `bulletproofs_r1cs` `bulletproofs_r1cs_interop` 各 2 cases PASS（producer/consumer + 両方向） | `PASS proof interop profile=bulletproofs-r1cs cases=2 native->wasi=2 wasi->native=2` |
| `bash ci/test_proof_interop.sh --profile groth16-bn254` | native `legacy` `groth16_bn254_interop` 2 cases PASS（Native producer）、wasi `legacy` 2 cases PASS（WASI verifier） | `PASS proof interop profile=groth16-bn254 cases=2 native->wasi=2 wasi->native=unsupported` |
| `bash ci/test_proof_interop.sh --profile halo2-ipa` | native/wasi `legacy` `halo2_ipa_interop` 各 2 cases PASS（producer/consumer + 両方向） | `PASS proof interop profile=halo2-ipa cases=2 native->wasi=2 wasi->native=2` |
| `bash ci/test_proof_interop_contract.sh` | selftest: exchange artifact missing/tamper/truncated/extra、missing direction、zero-case direction、zero-case structured log、producer/consumer failure、timeout をすべて拒否 | `PASS proof interop contract selftest` / `PASS proof interop runner contract checks` |
| `nimble testProofInterop -y`（`--profile all` 相当、T06 以前の基準記録） | 6 profile（11 方向・延べ 30 case）の全 validator ログを一括実行しすべて PASS | `PASS proof interop profile=all implemented=6/6 directions=9`（generic runner の台帳 9 方向 + 既存 BLS script 内の方向 marker 2 方向）。T06 更新後は Zakura が各方向 12 cases となり `--profile all` は延べ 48 case 相当（全体再実行は TF-a で確認） |

### 負例証跡（各実測内で PASS、失敗は gate 非ゼロ）

- BLS12-381: `square`/`poseidon`/`merkle32`/`prf` で proof 末尾/先頭改ざん、
  truncated proof、wrong public input、wrong profile byte、別 circuit の VK、
  改ざん VK、released prepared key を拒否。exchange の全 12 artifact + origin +
  sidecar の SHA-256 を両方向で `OK` 確認。
- Zakura: 全 12 circuit で proof 末尾改ざん、truncated / trailing / malformed
  proof、truncated / trailing / malformed instances、wrong public instances、
  改ざん pinned VK digest（`ZakuraError` code 23）、別 circuit/k の prepared key
  と pinned VK の不一致、proof/instances envelope の version / profile /
  circuit / circuit_version / k 改ざんを拒否。exchange の 60 public artifact
  (12 × proof/instances/vkdigest/paramsdigest/params.artifact) は両方向とも
  sidecar SHA-256 を確認し、witness/secret/PK を含まない。
- Plonky3 application: 3 AIR で proof 中央 byte 改ざん、truncated proof、
  wrong public value、wrong profile id byte、wrong AIR id byte を拒否。
  consumer は verify-only bundle で実行し、`rustcrypto_plonky3_app_prove` が
  wasm に存在しないことを nm で確認。
- Bulletproofs R1CS: composite/range128 で proof body 改ざん、truncated proof、
  structurally-valid な別 circuit id proof、wrong public（composite は値変更、
  range128 は public input 数不一致）、wrong context byte を拒否。
- BN254 legacy Groth16: square/Poseidon で proof 末尾/先頭改ざん、truncated proof、
  wrong public、tampered VK、別 circuit VK を拒否。
- Halo2 IPA/BN254: cubic/Poseidon2 で proof 末尾改ざん、truncated proof、
  wrong instances、別 circuit VK、予約 circuit id 2 へ改ざんした VK を拒否。

### Inventory / audit / shell 検証（基準時点の履歴）

以下は T06/T12 基準時点の履歴値（現行 T20 は inventory 66 modules / 514 cases、
`ci/test_ci_consolidation.py` 13 tests、`ci/test_parse_zakura_external_log.py` 21 tests。
下記 T14/T16 追補を参照）。

- `python3 ci/test_validate_test_cases.py`: 10 tests OK（inventory 総数 510 cases）
- `python3 ci/test_audit_test_entrypoints.py`: 5 tests OK
- `python3 ci/audit_test_entrypoints.py`: `PASS modules=66 cases=510 entries=25`
- `bash -n ci/test_proof_interop.sh ci/test_proof_interop_contract.sh ci/test_groth16_bls12381_interop.sh ci/test_wasi_profiles.sh`: PASS
- `bash ci/test_proof_interop_contract.sh`: `PASS proof interop contract selftest` / `PASS proof interop runner contract checks`
- `python3 ci/test_ci_consolidation.py`: 12 tests OK
- `python3 ci/wasm/test_verify_only_policy.py`: 45 tests OK

### T05/T12/T06 追加検証（2026-12-16、ローカル）

- Native `tests/algorithm/test_zakura.nim`（`-d:rustcryptoZakura`、`zakura_suite`）:
  12 cases PASS。T12c の独立 arity-2 Poseidon KAT 10 vectors（`poseidon_kat.json`、
  `staticRead`）を既存 Poseidon test 内で検証し、arity 不正（`ValueError`）と
  modulus 非canonical 入力（`ZakuraError` code 20）も拒否。
- WASI `tests/wasi/zakura_suite.nim`（wasm32-wasip1 / Wasmer 7.6.0）:
  12 tests PASS（wasm 6,167,460 bytes）。
- Native/WASI `tests/wasi/zakura_verifyonly_suite.nim`
  （`full,zakura-verify-only`）: 各 6 cases PASS（WASI wasm 4,599,436 bytes）。
  cubic と u128_conservation fixture の positive/tamper/wrong instances/
  wrong VK digest (code 23)/params artifact strict validate/load を検証。
- `bash ci/test_proof_interop.sh --profile zakura`
  （`PROOF_INTEROP_REUSE_PREPARED=0`、fresh archive build）:
  `PASS proof interop profile=zakura cases=12 native->wasi=12 wasi->native=12`。
- `bash ci/test_zakura_external_nim.sh`（Native↔WASI consumer-owned external
  0x2_0002/0x2_0003/0x2_0004）: fixture manifest + 15 C ABI roots + core archive
  isolation PASS、Native consumer checks=56 failed=0、WASI consumer checks=59
  failed=0、Native reverse verify checks=50 failed=0、
  `Zakura external Nim consumer gate passed (Native <-> WASI)`。

### 未実装・非対応（R03 の主張範囲）

- BN254 legacy Groth16 の WASI 生成方向は仕様上非対応。理由は
  `src/rustcrypto.nim` の `when not defined(wasm32)` による
  `groth16_prover` 除外、`tests/test_algorithm.nim` の同除外、Native の
  `std/sysrand` 依存。Native→WASI の fresh proof 交換と負例で代替する。
- BN254 legacy PLONK、Halo2 KZG、Plonky2、旧 Plonky3 fixed v1 は公開 Nim
  prover が存在しない（または API 削除済み）ため fresh proof を作れない。
  それぞれ既存 Native/WASI fixture 正負検証・scheme separation・removed API
  gate を代替として維持し、未対応方向を成功と主張しない。
- consumer-owned external circuit example のうち Zakura P2 external circuit
  （0x2_0002 / 0x2_0003 / 0x2_0004）は library の配布 profile ではないため、
  library の `test_proof_interop.sh` には含めず、専用の
  `ci/test_zakura_external_nim.sh` で同一 Nim consumer の Native↔WASI 両方向
  proof 交換と fixture pin/negative/core archive isolation を検証する
  （S2 の `ci/test_wasi_profiles.sh` から呼び出す）。Halo2 IPA external
  ChainCircuit は従来の Rust example / build-link gate を維持する。
- T01 の旧 Web/PRF/ICP matrix のうち環境固有の Browser/Node WASI/PocketIC 実行
  自体は対象外（T07 撤去方針を維持）。環境非依存ケースの対応は上表のとおり。

### T14 / T16 追補（2026-12-16）

- **T14 internal trailing 拒否:** built-in / external / verify-only の共通 snapshot
  verifier は `CountingReader` で proof transcript payload を完全消費する。正規 proof の
  内部 transcript 末尾へ 1 byte を追加し `proof_len` と全体長を正しく更新した envelope は
  `parseProof` / `validateProof` の構造検査を通るが、T06 interop の Native→WASI /
  WASI→Native 両方向および built-in / verify-only で `verify` / `verifyPinned` は false
  （raw FFI は status 8 `VERIFICATION_FAILED`）で拒否される。既存 T06 の tamper / truncate /
  trailing / malformed 負例、VK/params/instances/params artifact pin、witness 非交換、
  proof wire/framing は不変。Rust lib / Nim prover 13 cases / verify-only 9 cases /
  interop 12 cases 各方向 / `descriptor_binding` 3 passed を確認した。
- **T16 verify-only 全12:** `tests/fixtures/zakura/verifyonly/` に全12 built-in の public
  fixture 60 files + manifest（608,216 bytes、proof 30,528 bytes、witness/PK/secret なし）を
  固定し、Native/WASI 共通 `tests/wasi/zakura_verifyonly_suite.nim` を 9 cases に拡張した
  （manifest identity、prepare、pinned verify、wrong instance/VK/params、tamper、T14 trailing、
  stale handle、prove 拒否 status 27、release、wrong-profile）。external 3 profile は
  `nim/verifyonly_consumer.nim` を Native/WASI 同一 source で実行して 63 checks×2 target、
  15 ABI roots（prove 3 は status 27 stub）、Bare built-in 19 roots / 1,819,567 bytes
  final link と external 3 profile link-only を検証した。詳細・再現コマンドは
  [`zakura-verifyonly-coverage-122.md`](zakura-verifyonly-coverage-122.md)、証跡は
  [`zakura-evidence-122.md`](zakura-evidence-122.md) §10 を参照。T20 時点の inventory は
  66 modules / 514 cases（旧 510 は基準時点の履歴）。
