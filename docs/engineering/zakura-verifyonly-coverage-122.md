# Zakura verify-only / Bare Wasm coverage（#122 T16、2026-12-16）

対象: T16a–T16e（`tests/fixtures/zakura/verifyonly/`、`tests/wasi/zakura_verifyonly_suite.nim`、
`ci/test_zakura_verifyonly*.sh`、external verify-only consumer、`ci/wasm/zakura_verifyonly_probe.nim`）。

## 1. T16a: 全12 built-in fixture と pin manifest

- 新規ディレクトリ: `tests/fixtures/zakura/verifyonly/`
  - 12 circuits × 5 public files（`<name>.proof`, `.instances`, `.vk_digest`,
    `.params_digest`, `.params.artifact`）と `manifest.json`。
  - 合計: 61 files（60 fixture + manifest 16,242 bytes）、fixture 合計 608,216 bytes
    （proof 30,528 bytes、instances 1,104 bytes、params artifact 575,024 bytes、
    digest sidecar 65 bytes × 24 = 1,560 bytes）。
    witness / PK / secret material は保存しない。
- fixture 名 / circuit id / k: cubic(1,8), poseidon_preimage(2,8), range_u64(3,8),
  value_conservation(4,9), merkle_membership(5,11), range_u128(6,9),
  conditional_select(7,8), equality_nonzero(8,8), note_commitment(9,8),
  nullifier(10,8), arbitrary_depth_merkle(11,11), u128_conservation(12,11)。
- 生成元: `ci/generate_zakura_verifyonly_fixtures.sh [--out DIR] [--skip-archive-build]`。
  prover-enabled Native archive (`full,zakura`) と T06 producer
  `tests/interop/zakura_interop.nim` (`-d:rustcryptoInteropProducer`) を再利用し、
  producer が synthetic witness をメモリ内で構築して実 proof を
  verify/verifyPinned/negative 検証してから public files のみを exchange に書き出す。
  generator は書き出し前に circuit id/version/k、`vk_digest`、`params_digest`、
  instances bytes/sha256、params_artifact bytes/sha256 を
  `tests/fixtures/zakura/interop_expected.json` と独立照合する。
  canonical VK/PK artifact は作成しない。
- manifest pin: `schema_version=1`, `kind=zakura-verifyonly-fixtures`,
  `profile=zakura`, `profile_id=1`, `codec_version=1`,
  `fixture_revision=zakura-verifyonly-fixtures-v1`、circuit ごとの
  id/version/k、VK/params digest、各ファイルの bytes/sha256、
  generator/target/source pin、no-witness policy、再生成手順。
- proof bytes は prover 乱数で毎回変わるため `proof.sha256` は再生成で変化する。
  identity pins（vk/params/instances/params artifact）は不変で独立 pin と一致する。
  再生成検証: 一時出力へ generator を再実行して identity pin 全一致、proof sha256 は
  12/12 circuit で変化することを確認。checked-in fixture は再実行していない。
- 検証: `python3 ci/validate_zakura_verifyonly_fixtures.py tests/fixtures/zakura/verifyonly`
  → PASS `circuits=12 files=60 bytes=608216 proof_bytes=30528`（exit 0）。

## 2. T16b: 全12回路 Native/WASI verify-only suite

`tests/wasi/zakura_verifyonly_suite.nim` は既存7 casesを維持し、table-driven の
新規2 casesを追加した（inventory `zakura_verifyonly.001`–`.009`、9 cases）。

- `008 all 12 built-in verify-only fixture manifest pins match circuit identities`:
  manifest schema/profile/revision/no-witness/regeneration note、12件数の機械照合、
  実際の `circuitInfo` id/version/minK/maxK と table の circuit id/table length/count、
  embedded fixture の bytes/sha256、VK/params digest 文字列、
  `ZakuraMaxCircuitId == 12` を照合。
- `009 all 12 built-in verify-only fixtures verify with prepare, params pins and negatives`:
  各回路で profile capability（prepare/verify/verifyPinned/paramsArtifact/proveなし）、
  `prepare`、VK/params digest pin、`validateVkPinned`、params artifact の
  validate/load、wrong params digest/tamper reject、独立 verify/verifyPinned 成功、
  proof tamper、canonical だが異なる expected instances、
  wrong VK digest（status 23）、T14 internal trailing（structural valid / verify false）、
  wrong-profile fixture（proof envelope の circuit id / profile 変更）、
  cubic handle による cross-profile reject、prove 拒否（status 27）、
  explicit release、stale verify/verifyPinned/digest（status 15）、double release（status 15）。
- inventory/validator 更新: `tests/inventory/optin-roots.json` に `.008/.009` 追加、
  `ci/test_validate_test_cases.py` の総件数 514・verifyonly 9 cases 期待値更新。
- `ci/test_wasi_profiles.sh` の verify-only WASI 呼び出しに `--timeout 600` と
  `rustcrypto_zakura_prepare` / `rustcrypto_zakura_encode_instances` require を追加。

検証結果:
- Native: `bash ci/test_zakura_verifyonly.sh` 内 Native suite 9 cases PASS、
  `validate_test_cases.py` 9 cases PASS（exit 0）。
- WASI: `bash ci/test_wasi.sh --source tests/wasi/zakura_verifyonly_suite.nim
  --features full,zakura-verify-only --profile-label zakura-verify-only --policy any
  --nim-define rustcryptoZakura --timeout 600 ...` → 9 cases、`failures=0`、
  `wasmer_exit=0`、wasm 4,834,634 bytes（exit 0）。

## 3. T16c: external 3 profile verify-only gate

- 追加: `examples/zakura-external-circuit/nim/verifyonly_consumer.nim`、
  `zakura_external_verifyonly_manifest.json`、`bare/verifyonly_probe.rs`、
  `ci/test_zakura_external_verifyonly.sh`。
- link 切替は example-local `zakura_external_prf_link.nim` の compile-time define
  `-d:zakuraExternalVerifyOnly` で行い、既存 prover manifest
  `zakura_external_prf_manifest.json` と resolver の既定動作は変更しない。
  consumer に手動 `--passL` は書かない。verify-only archives は
  `--target-dir target/verifyonly` に分離ビルドする。
- root 契約:
  - prover 契約: 3 profile × 5 = 15 literal C ABI roots。
  - verify-only 契約（実測 expected set）: 同じ15 roots（`_prove` 3 roots は
    UNSUPPORTED_PROFILE 27 を返す ABI stub）。consumer は raw prove 呼び出しで
    status 27、出力バッファ/長さ不変を確認。
- 専用 consumer は同一 Nim source を Native と wasm32-wasip1 で実行:
  3 profiles の fixture 正負（verify/verifyPinned、vk/params digest pin、
  instances encode、wrong public/tamper/truncated/indices、pin mismatch/length、
  wrong k、wrong-profile handle status 32、prove stub 27、stale handle status 15、
  double release）。Native 63 checks / WASI 63 checks、failed=0、exit 0。
- k=14 bounded fail-closed timeout: 実測 Native 4 s / WASI 89 s に基づき
  default 600 s（`ZAKURA_EXTERNAL_VERIFYONLY_TIMEOUT`、300 s 未満と非正整数は拒否）。
  `timeout --signal=TERM --kill-after=15` を使用。
- core archive isolation: vendor の verify-only bundle
  （linux-x86_64 / wasm32-unknown-unknown / wasm32-wasip1）に
  `zakura_external_` root がないこと、および `create_proof`/`keygen_pk`/
  `SecretWitness`/`new_prover_rng`/`prover_rng` がないことを nm/llvm-nm で確認。
- staticlib 3 targets に consumer 15 roots と禁止 internal symbol 不在を確認。
  upstream VK keygen helper（`keygen_vk` / `SynthesisBackend` /
  `WitnessCollection` / `AdviceWitness`）は verifier prepare 用に許容し、
  実際の出現数（native 1817 / wasi 955 / bare 955 の symbol 行一致）を記録する。

## 4. T16d: Bare Wasm final link coverage（実行しない）

- built-in probe `ci/wasm/zakura_verifyonly_probe.nim` を ID12 適用可能 API まで拡張:
  `circuitInfo`、`u64ToField`、`u128ToField`、`u128ConservationDomainTag`、
  `u128ConservationWitness`、`u128ConservationCommitment`、`encodeInstances`、
  `prepare`、`vkDigest`/`paramsDigest`、`validateVkPinned`、proof/instances validate、
  verify/verifyPinned、prove stub、params artifact validate/load、paramsDigest、release。
- `ci/test_zakura_verifyonly_wasm.sh` / `verify_report.py` の require symbols を
  19 roots に拡張。final wasm: 1,819,567 bytes、
  sha256 `73d12fe55feaba7fa8fd3dd82da6109debf5d33b406b765f4a80d664a3c94919`、
  imports 0、exports `memory` + `nim_probe_zakura_verify_only`、
  policy `zakura-verify-only`（sha256 `d429bc0d...`）、forbidden hits 0、実行しない。
- external 3 profile Bare final link: verify-only staticlib
  (`wasm32-unknown-unknown`) と `bare/verifyonly_probe.rs` を rust-lld で final link。
  12 non-prove external roots と `rustcrypto_zakura_release` を保持し、
  未参照の prove stub は GC されることを確認。S3 link-only として扱い実行しない。
- 既存 `examples/zakura-external-circuit-ic-verifier{,-prf}/canister.rs` も
  同じ verify-only staticlib で final link し、import allowlist（ic0 5 imports）、
  exports（`canister_init`, `canister_update verify`, `canister_update release`）、
  forbidden symbols 不在を検証（PocketIC/ICP 実行なし）。

## 5. T16e: closure / policy / wrong-profile

- `ci/wasm/verify_only_policy.py` の既存 allowlist は緩和せず、`zakura-verify-only`
  policy に高信頼 forbidden token（`SecretWitness` / `new_prover_rng` /
  `prover_rng` / `random_cb`、uppercase `Prover`）を追加。broad lowercase
  `prover` token は従来どおり scheme archive のみに scoped 適用する。
- `ci/wasm/validate_wasm.py` / `verify_report.py` が `archive_scoped_patterns`
  を final wasm に適用しないよう `check_wasm()` と整合修正（allowlist 拡大ではなく
  文書化済み scoped policy の一致）。これにより keygen_vk 由来の
  `WitnessCollection` / `AdviceWitness` / `keygen_vk` は許容し、
  `create_proof` / `keygen_pk` / uppercase `Prover` / secret RNG は拒否する。
- manifest ownership/checksum/linkOrder は既存 `verify_only_policy.py` の
  `validate_manifest()` / `check_bundle()` が fail-closed 検証し、
  `ci/wasm/test_verify_only_policy.py`（45 tests）・
  `ci/wasm/test_verify_report.py`（12 tests）が PASS。
- wrong-profile fixture reject は built-in suite（proof envelope の profile/circuit id
  改変と cross-profile prepared keys）および external consumer（profile 間 handle 拒否）
  で確認済み。
- 注意: verify-only final link（prepare を含む）には、現行 `keygen_for` の戻り値型
  `Option<ProvingKey>` 由来の compiler drop-glue 1 symbol
  (`drop_glue::<Option<ProvingKey<EqAffine>>>`) が local symbol として残る。
  `keygen_pk` / `create_proof` / `SecretWitness` / `new_prover_rng` / uppercase
  `Prover` は存在せず、PK 生成・PK bytes・prover root ではない。upstream VK
  keygen helper と同様、実行コードではなく型 drop glue として区別して記録する。

## 6. 実行コマンドと結果（HEAD 30c23ed + 作業ツリー、2026-12-16）

環境: Ubuntu Linux x86_64 / Rust・Cargo 1.99.1 / Nim 2.2.12 /
WASI SDK 35.0+m (LLVM 23.1.6) `/tmp/opencode/wasi-sdk` / Wasmer 7.6.0
`/tmp/opencode/wasmer-extract/bin/wasmer`。

| コマンド | 結果 |
|---|---|
| `bash ci/generate_zakura_verifyonly_fixtures.sh --out tests/fixtures/zakura/verifyonly` | exit 0、12 circuits / 60 files、独立 pin PASS |
| 一時 `--out` 再生成 + `validate_zakura_verifyonly_fixtures.py` | exit 0、identity pin 一致、proof sha256 12/12 変化 |
| `python3 ci/validate_zakura_verifyonly_fixtures.py tests/fixtures/zakura/verifyonly` | exit 0、`circuits=12 files=60 bytes=608216 proof_bytes=30528` |
| `bash ci/test_zakura_verifyonly.sh`（WASI env + external timeout 600） | exit 0: Rust verify-only 1 test、split manifest 33 roots、policy PASS、Native suite 9 cases、Bare final link 19 symbols、external gate Native 63 checks / WASI 63 checks / elapsed 4 s・89 s、Bare external/IC link-only PASS |
| `bash ci/test_zakura_verifyonly_wasm.sh` | exit 0（`test_zakura_verifyonly.sh` 内で実行）: 1,819,567 bytes、imports 0、19 symbols、verify_report PASS |
| `bash ci/test_wasi.sh --source tests/wasi/zakura_verifyonly_suite.nim --features full,zakura-verify-only --profile-label zakura-verify-only --policy any --nim-define rustcryptoZakura --timeout 600 --require-symbol ...` | exit 0: WASI suite 9 cases、`failures=0`、`wasmer_exit=0`、4,834,634 bytes |
| `bash ci/test_zakura_external_verifyonly.sh` | exit 0: Native 63 / WASI 63 / profiles 3 / prove stub 27、Bare link-only PASS |
| `python3 ci/test_validate_test_cases.py` | exit 0、10 tests OK（inventory 514 cases） |
| `python3 ci/test_audit_test_entrypoints.py`、`python3 ci/audit_test_entrypoints.py` | exit 0、5 tests OK、audit PASS `modules=66 cases=514 entries=25` |
| `python3 ci/wasm/test_verify_only_policy.py`、`python3 ci/wasm/test_verify_report.py` | exit 0、45 tests / 12 tests OK |
| `python3 ci/test_ci_consolidation.py` | exit 0、13 tests OK |

## 7. 未実施・制限

- Bare Wasm（`wasm32-unknown-unknown`）の built-in/external/IC canister は
  final link・import/export/symbol 検証のみで、Browser/Node/Wasmer/PocketIC では実行しない。
- external verify-only の k=14 prepare は Wasmer で実測 89 s のため、timeout は
  600 s bounded（fail-closed）であり性能 SLO ではない。
- 独立監査・第三者 KAT・本番承認は対象外（experimental / production-blocked 維持）。
- T19 が並行編集した `registry.rs` の未使用関数 warning（`prove_inflight_cost` 等）は
  既存の作業中変更由来で、本 T16 の変更ではない。
