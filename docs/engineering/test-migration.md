# テスト移行表（T01 coverage mapping）

> **0.4.0 breaking cutover（#129、2026-12-18）追補 — 現行テスト profile:**
> BN254 の独立 opt-in は Cargo `bn254` / `minimal,bn254`、Nim `-d:rustcryptoBn254`、
> archive `bn254` / `bn254_field`、独立 bundle、Nimble `fetchRustFfiBn254` /
> `buildRustFfiBn254` / `testBn254` に統一された。**旧 profile `bn254-legacy` /
> `bn254-field-only`、旧 define `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly`、
> 旧 modules / archives / 旧 fixture / 旧 gate（`test_bn254_legacy_optin.sh`,
> `bn254_legacy_suite.nim`, `bn254_field_suite.nim` 等）は削除済み**であり、本文中の
> 該当する移行表・件数・PASS 記録は **Historical / superseded** である。現行テストは
> 標準非 BN254 profile + 独立 BN254 standalone、および Plonky3/Zakura/BLS v2/その他
> の既存 opt-in を対象とする。実行結果は
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) と
> [wasi-capability-table.md](wasi-capability-table.md) を参照する（未実行を PASS と
> 書かない）。Browser / JS / Node / PocketIC 実行は現在のテスト経路・保証ではない。

- 対象ブランチ: #128 Nim 中心のテスト基盤再設計（Native + Wasmer/WASI + Bare Wasm build）
- 根拠方針: `.agent/rules/project.mdc` 6 章、`docs/adr/ADR-0126-nim-centered-test-platform.md`
- 生の棚卸し: `docs/engineering/test-execution-inventory.md`
- 状態（T01時点の棚卸し）: **T01 は棚卸しと移行先の定義のみ**。本書の§1〜§12は
  T01 作成時点のスナップショットであり、行内に「追記:」がある場合は実装後の検証結果を
  反映している。最新の実装後ステータスは冒頭の追加と capability table を優先する。
- #121 再監査追記（2026-12-17）: Halo2 KZG/BN254 廃止と Pasta IPA / Plonky3 FRI 移行例の
  現行 gate は §6 の更新行と §13 の coverage mapping を参照する（実測は evidence §7）。旧 2026-12-16 の v1 実測
  （Rust 11 tests、333/331 checks、Bare 1,265,863 bytes、FRI rev1 11 tests / verify-only
  4 tests 等）は履歴であり、現行 v2/rev2 の PASS 証跡に流用しない。
- #120 追記（2026-12-18 再監査 T09–T14 完了）: PLONK/BN254（genshi KZG / RCPLK1）廃止と
  Pasta IPA / Plonky3 AIR 移行例の gate は §6 の `ci/test_plonk_bn254_*` 行を参照する。
  当時の `ci/test_plonk_bn254_legacy.sh`（legacy 2+8 tests / Nim 9 cases / 標準 25 archives・129 roots）は
  **0.4.0 #129 で削除済みの Historical 記録**であり現行手順ではない。現行の
  `ci/test_plonk_bn254_migration.sh`（Zakura Rust 13+5、Plonky3 Rust 10+4、Native/WASI consumer
  265/275 checks・verify-only 268/268、共通 suite 各4、FRI interop 9×両方向、FRI verify-only
  Native/WASI 9 cases 決定性、IPA Bare 1,388,045 B / FRI Bare 2,492,749 B link-only、
  共有 resolver 39 + report 15 + #120 negative 32）は **PASS（2026-12-18 ローカル実行）**。
  `ci/bench_plonk_bn254_migration.sh` は v2 12 records（IPA 6 + FRI 6、validator PASS、
  旧 v1 不変）。inventory の 72 modules / 567 cases / 31 entries は当時の履歴値で、現行は
  §14 の 58 modules / 484 cases / 28 entries。実測は
  [`plonk-bn254-migration-evidence.md`](plonk-bn254-migration-evidence.md) §7–§10 と branch rule を参照
  （[ADR-0131](../adr/ADR-0131-plonk-bn254-genshi-kzg-abolition-pasta-fri-migration.md)）。
- 実装後ステータス追記（2026-12-15、T02〜T09 実装後）:
  > #129 追補: 本節および §6 に残る BN254 field-only / legacy の delta suite・旧 gate
  > （`ci/test_bn254_legacy_optin.sh`、`ci/test_halo2_kzg_migration_legacy.sh`、
  > `ci/test_plonk_bn254_legacy.sh`、`tests/wasi/bn254_legacy_suite.nim`、
  > `tests/wasi/bn254_field_suite.nim` 等）および旧件数の記録は **Historical / superseded（削除済み）**。
  > 現行の独立 BN254 は `bn254` standalone（Native/WASI 各35 cases、Bare link-only）のみ。
  - S1 Native: `ci/test_native.sh` で release 240 tests、field-only delta 40 tests、
    legacy delta 114 tests PASS。
  - S2 WASI: `nimble testWasi` で共有 suite `algorithm` 220 tests / 28 suites PASS、
    root suite `roots` 20 tests PASS（Wasmer 7.6.0 + WASI SDK 35）。bcrypt / RSA
    randomized / BLS random-scalar / HPKE / JWT の WASI 実装と fixture の
    `staticRead` 化を完了。
  - S2 WASI opt-in: BN254 legacy delta 110 / BN254 field-only delta 40 / Groth16/BLS12-381
    verifier 15 / prover 21 / Zakura 11 / Bulletproofs R1CS 12 tests PASS。
    - Groth16/BLS12-381 prover: `bash ci/test_wasi.sh --source tests/wasi/groth16_bls12381_prover_suite.nim --features full,groth16-bls12381-prover --profile-label bls-prover --policy any --timeout 600`。`hostRandom` は native で `std/sysrand`、wasm32-wasip1 で `common.urandomBytes` 経由の `__wasi_random_get`、wasm32-unknown-unknown では fail closed。umbrella は native または `defined(rustcryptoWasi)` で許可。
    - Bulletproofs R1CS: `bash ci/test_bulletproofs_wasi.sh` が Rust example で fixtures を生成し、書込み可能 preopen と guest パス引数付きで `tests/wasi/bulletproofs_suite.nim` を実行して 12 tests PASS。
    - Plonky3 application: `bash ci/test_plonky3_app_wasi.sh` が fixtures 生成、wasm32-wasip1 prover/verify-only bundle 構築、更に `plonky3_app_suite` 26 / typed 13 / provider 9 / coexistence 3 / verify_only 2 / `air_prf_smoke` 3 tests を Wasmer で実行してすべて PASS。
  - `ci/test_wasi.sh` は `--env`/`--app-arg`/`--require-symbol` と resolver ベースの
    manifest 解決（dist bundle でも動作し vendor 限定ではない）を追加。既定 suite は
    `algorithm`/`roots` のまま。
  - S3 Bare Wasm: `ci/build_wasm.sh` で Nim consumer final link（SHA-256 / Ed25519 /
    BLS）と静的検証 PASS（145,382 bytes、imports 0、verify-only 検査対応）。
    `ci/build_wasm.sh` は `--probe`/`--nim-define`/`--nim-path`/`--export`/
    `--require-archive-id`/`--require-symbol`/`--forbid-symbol-file` に対応し、
    `ci/wasm/verify_report.py` を追加。`ci/wasm/validate_wasm.py` は別 archive object 由来の
    同名 LOCAL symbol 重複（mangled monomorphization 等）を許容しつつ GLOBAL/external
    symbol 重複は拒否する。
    - Plonky3 application prover/verify-only: final link PASS、imports 0、必須 symbol 5
      （`profile_id`/`profile_revision`/`header_len`/`digest_len`/`max_proof_len`）、
      verify-only prover symbol 0。
    - Bulletproofs R1CS: `ci/wasm/bulletproofs_probe.nim` で final link PASS、imports 0、
      `rustcrypto_bulletproofs_r1cs_validate` 到達。
    - BN254 legacy: bundle（`--features full,bn254-legacy --profile-label legacy --policy legacy`、
      34 archives / 159 roots）→ `ci/build_wasm.sh --profile legacy --probe
      ci/wasm/bn254_legacy_probe.nim --nim-define rustcryptoBn254Legacy ...` で final link PASS、
      961,304 bytes（#121 K5 で `halo2_kzg` archive + Halo2 KZG 4 symbols を追加後）、
      imports 0、exports `memory` + `nim_probe_bn254_legacy`、必須 5 symbols
      （`rustcrypto_bn254_g1_validate` + Halo2 KZG 4 roots）、`verify_report.py` OK（実行しない）。
    - BN254 field-only: bundle（`--features full,bn254-field-only --profile-label field-only
      --policy field-only`、28 archives / 135 roots）→ `ci/build_wasm.sh --profile field-only
      --probe ci/wasm/bn254_field_probe.nim --nim-define rustcryptoBn254FieldOnly ...` で
      final link PASS、30,436 bytes、imports 0、必須 symbols `rustcrypto_bn254_field_fr_validate`
      + `rustcrypto_bn254_field_codec_version`、`verify_report.py` OK（実行しない）。
      `profile_id` は ICF alias のため `codec_version` のみ最終 symbol table に残る。
    - Groth16/BLS12-381 verifier: bundle（`--features full,groth16-bls12381 --profile-label
      bls-verifier --policy any`）→ `ci/build_wasm.sh --profile bls-verifier --probe
      ci/wasm/groth16_bls12381_verifier_probe.nim --forbid-symbol-file
      ci/wasm/verify_only_forbidden_symbols.txt ...` で final link PASS、455,558 bytes、
      imports 0、exports `memory` + `nim_probe_groth16_bls12381_verifier`、必須 5 symbols 検出、
      forbidden symbol hit 0、`verify_report.py` OK（実行しない）。`profile_id` は
      `codec_version` の ICF alias。
    - Zakura: bundle（`--features full,zakura --profile-label zakura --policy any`、
      26 archives / 159 roots）→ `ci/build_wasm.sh --profile zakura --probe
      ci/wasm/zakura_probe.nim ...` で final link PASS、75,210 bytes、imports 0、必須 7 symbols
      検出、`verify_report.py` OK（実行しない）。`field_len` / `digest_len` は ICF alias。
    - Groth16/BLS prover の Bare は unknown-unknown の CSPRNG 不在により Unsupported、
      lean-pq は Native-only で WASI/Bare とも Unsupported。
  - `.github/workflows/test.yml` と `release.yml` は上記 4 profile の Bare bundle build/verify と
    `ci/wasm/verify_report.py` 呼び出しを配線済みで、artifact は
    `build/wasm/wasm32-unknown-unknown/**` を upload する（YAML parse はローカル PASS、
    GitHub Actions 実実行は未確認）。
  - fail-closed contract: `ci/test_fail_closed_contract.sh` 全32項目 PASS（R01〜R07 の追加負例含む）。
  - JS/ICP 撤去: T07 で Node/npm/Playwright/Chromium/wasm-bindgen/Node WASI/
    PocketIC の実行経路と test-only web harness を削除。詳細と保持ファイルは
    [`js-test-removal-report.md`](js-test-removal-report.md)。
  - 残件: 実装可能なアルゴリズム profile の Bare gate はすべて Build-only で検証済み。
    明示的 Unsupported は lean-pq と Groth16/BLS prover（unknown-unknown CSPRNG 不在）のみ。
    `tests/optin/test_bulletproofs_r1cs.nim` は default Nimble discovery から除外され、
    define なし直接コンパイルは明示 compile error になる。
    `.github/workflows/test.yml` / `release.yml` の S2/S3 配線と YAML parse は
    ローカルで PASS したが、GitHub Actions の実行と branch protection の required check
    更新はこの環境では未実施（権限・実行環境の制約）。
- R10.5 profile delta 実行と代替証跡（2026-12-16）:
  - release/debug 標準: Native `native-root` 240 cases（algorithm 202 +
    field-profile 12 + inventory 6 + roots 20）、WASI `shared_suite` 220 cases
    （algorithm 202 + field-profile 12 + inventory 6）+ `root_suite` 20 cases =
    240 cases。未変更の共通 algorithm source と root 4 modules は両 target の
    release 標準で検証する。
  - BN254 field-only: 共有 delta wrapper `tests/wasi/bn254_field_suite.nim` が
    `test_bn254_field` / `test_poseidon*`（field 22）と cross-profile
    `test_field_profile`（12）/ `test_inventory`（6）を直接 import し、
    Native/WASI とも 40 cases PASS。旧 `test_algorithm` 全再実行
    （Native 262 / WASI 242）は廃止した。
  - BN254 legacy: 共有 delta wrapper `tests/wasi/bn254_legacy_suite.nim` が
    field 22 + legacy 70（`test_bn254`, `test_groth16`, `test_plonk`, `test_halo2*`,
    `test_zkp_scheme_separation`）+ cross-profile 18（field-profile 12 + inventory 6）+
    Native-only `test_groth16_prover` 4 を直接 import し、Native 114 / WASI 110 cases
    PASS（`when not defined(wasm32)` の prover 除外は明示維持）。旧全再実行
    （Native 336 / WASI 312）は廃止した。
  - 代替証跡: delta は共有 test source を再実装・複製せず同じモジュールを直接 import
    する。未変更の common algorithm 202 cases と cross-profile contract 18 cases は
    release 標準 240 Native / 240 WASI cases が同じ assertion を検証し、root modules
    20 cases も release 標準で検証する。`tests/inventory/*.json` は 65 modules /
    494 cases を維持し、field-profile / inventory を全 4 profile の cross-profile
    contract とする。
- 追加実装フェーズ（R01〜R07）実測同期（2026-12-15）:
  - R01: `tests/inventory/*.json` の必須 case inventory は 65 modules / 494 cases、
    `ci/validate_test_cases.py`（8 unit tests）と `ci/test_audit_test_entrypoints.py`
    （5 unit tests）、`ci/audit_test_entrypoints.py` は
    `PASS modules=65 cases=494 entries=24`。共通 structured formatter は
    `tests/support/test_event_formatter.nim`。
  - R02: Bulletproofs R1CS は `tests/optin/test_bulletproofs_r1cs.nim` へ移動。
    default `nimble test -y` は 32 suites / 240 `[OK]` で Bulletproofs root を
    compile しない。missing define は明示 compile error（`ci/test_fail_closed_contract.sh`
    の負例 PASS）。Native/WASI とも 12 cases PASS。
  - R03: fresh proof 相互運用は
    [`proof-interop-coverage.md`](proof-interop-coverage.md) を参照。実装済み 6 profile
    （BLS12-381、Zakura、Plonky3 application、Bulletproofs R1CS、BN254 legacy Groth16
    は Native→WASI のみ、Halo2 IPA）、11 方向・延べ 30 case の正例と tamper/truncated/
    wrong public/VK/instances/profile 等の負例 PASS。`nimble testProofInterop` は
    `ci/test_proof_interop.sh --profile all` を呼ぶ。
  - R04: `ci/wasm/archive_probe_inventory.json` の 37 archive ID と
    `ci/wasm/run_archive_coverage.py` で全 8 適用 profile（release 25/25、legacy 34/34、
    field-only 28/28、bls-verifier 26/26、bulletproofs_r1cs 26/26、plonky3-app 26/26、
    plonky3-app-verify-only 26/26、zakura 26/26）が missing/exempt 0、imports 0 PASS。
    非適用の bls-prover / plonky3 は fail closed。`nimble testBareArchiveCoverage` は
    `ci/test_bare_archive_coverage.sh` を呼ぶ。
  - R05: `ci/wasm/verify_only_policy.py`（43 tests）と `ci/wasm/verify_report.py`
    （12 tests）が scheme 別 verify-only policy の Cargo feature graph / manifest /
    実 archive nm / final wasm 検査と report 実ファイル SHA-256/整合を検証。
    `ci/test_zakura_verifyonly.sh` も同 policy を適用する。
  - R06: `ci/toolchain.env` / `rust-toolchain.toml` / Dockerfile / workflow の固定値を
    `ci/check_toolchain.py` と `ci/test_toolchain_contract.sh` が整合検査する。
  - R07: 共通 artifact helper（`ci/lib/test_artifacts.sh`）を WASI/Native/Bare/interop
    runner に接続し、成功・失敗・timeout(124)・compile failure・missing tool・
    summary mismatch・保存失敗・再入・stale を契約テストと実 runner で検証。
    workflow は `if: always()` upload を追加。
  - 未完了: GitHub Actions 実実行と branch protection 更新（R09）は権限・実行環境の
    制約により未実施。Docker build も未実行。詳細は branch rule と
    `test-platform-runbook.md` を参照。

## 1. 棚卸しサマリ

| 対象 | 件数 | 備考 |
|---|---|---|
| workflow | 2 ファイル / 20 job | `test.yml` 18 + `release.yml` 2 |
| Nimble task | 41 | `test*`/`bench*` 33 + build/fetch 8 |
| `ci/test_*.sh` | 53（T01開始時点）/ 54（現在） | うち JS/ICP 実行を含むもの 28、含まないもの 26。並行追加 `ci/test_wasi.sh` を含む |
| `ci/bench*.sh` | 8 | 3 本が Node/ICP を含む |
| `ci/*.mjs` / `ci/*.cjs` | 6 | すべてテスト用 Node WASI / WebAssembly ラッパー |
| `web/` JS 実行ファイル | 48 | 5 `package.json`、3 `package-lock.json` |
| `examples/` JS | 2 | Node WASI 実行と PocketIC smoke |
| `rustcrypto-ffi/tools/*.cjs` | 1 | snarkjs 形式の test vector 変換のみ |
| `tests/test_*.nim` | 65（R01 inventory: 494 cases） | Native 既存テストスイート + `tests/optin/test_bulletproofs_r1cs.nim` + `tests/interop/*` 5 本。詳細は `ci/audit_test_entrypoints.py` |
| `rustcrypto-ffi/tests/*.rs` | 18 | Rust 内部/FFI/codec 検証 |
| `examples/*/tests/*.rs` | 27 | 外部 AIR / external circuit / PoC 検証 |
| `tests/fixtures/` | 14 | 既存 fixture を Native/WASI で共用予定 |
| テスト関連参照を含む docs | 126（T01 追加前） | T09 で同期対象 |

T01時点の未定義・未整備: `nimble testWasi` と `nimble buildWasm` は task 未定義、
`tests/algorithm/test_plonky3.nim` は不在、`docs/engineering/wasi-capability-table.md`
は未作成。`ci/test_*.sh` の 6 本が workflow / nimble / `test.sh` / 他 script から
未参照（詳細は棚卸し文書 §8）。これらは T02〜T09 で解消済み（`testWasi` / `buildWasm` は
`rustcrypto.nimble` に実装、capability table は作成、Plonky3 application は
`test_plonky3_app*.nim` を別 entrypoint として整備）。

## 2. Profile 別 現行/移行先 対応表

| Scenario | 対象 | 現行の主な経路 | 移行後の扱い |
|---|---|---|---|
| S1 Native functional | Linux x86_64 / macOS arm64 | `test.sh`, `nimble test -y`, Rust `cargo test`, 多数の `ci/test_*.sh` | Nim unittest を正規面に維持。Rust 内部不変条件のみ Rust に残す |
| S2 WASI functional | wasm32-wasip1 + Wasmer | 現状なし（Node WASI と素の WebAssembly 実行で代替中） | T02/T05 で Wasmer runner を新設。S1 と同じ Nim テスト/fixture/期待値を実行 |
| S3 Bare Wasm build | wasm32-unknown-unknown | 現状は Node/WebAssembly 実行や cdylib smoke が混在 | T06 で Nim consumer の final link と静的 Wasm 検証のみ。実行 PASS とはしない |
| Release contract | linux-x86_64, macos-arm64, wasm32-* | `release.yml`, `ci/test_release_consumer.sh`, staging/validate scripts | T03/T08 で同一 helper を共有し維持。JS 実行経路は撤去 |
| Browser / Node / PocketIC | Chromium, Node, ICP canister | JS adapter, `web/`, Node WASI, PocketIC | 本ライブラリの品質保証から外す。旧 gate は代替確立後 T07 で撤去 |
| Bench / fuzz long-run | Native または WASI | `ci/bench*.sh`, Rust fuzz, nimble bench tasks | 非日常 gate として Native（必要なら WASI）のみ。JS/ICP bench は撤去 |

## 3. Workflow job 分類（全 20 job）

| 旧ファイル・ケースID / job・task名 | 検証内容 | 対象API/feature | 現行runtime | 移行先 | fixture | 受入条件 | 廃止理由（環境固有のみ） | 証跡/status |
|---|---|---|---|---|---|---|---|---|
| `.github/workflows/test.yml` `archive-split-native` | native archive生成/分割/manifest、未使用symbol除去、field-only分離、C header、feature contract、BN254 opt-in、staging | 標準24方式、BN254 opt-in、feature closure | Rust native + build script + Nim consumer | build-time gate（維持、T03/T08で共通化） | 一時bundle、`docs/field-profiles.h`、合成tarball | 全scriptが非0で成功、manifest/checksum/root所有検証 | なし（維持） | 既存で同等以上（build-time gate、T01未実行） |
| `.github/workflows/test.yml` `lean-pq` | `ci/test_lean.sh`: lean archive build、Rust lib test、Nim lean統合とumbrella | leanSPHINCS/XMSS/VM | Rust native + Nim native | Nim native（Native-only capability明示）、Rust内部 | inlineベクタ、生成状態 | Rust/Nim test成功、WASI非対応をcapability tableに明記 | なし（Native-only維持） | 既存で同等以上（Native既存、WASI非対応明記はT04） |
| `.github/workflows/test.yml` `zakura` | `ci/test_zakura.sh` 経由でRust unit、codec props、application、external circuit、Nim統合、P2 runtime matrix、archive isolation/verify-only/consumer/tarball/wasm build | Zakura/Pasta、external circuit | Rust/Nim native + Node/Chromium + Node WASI + PocketIC | Nim native/WASI、Rust内部、build-time gate | inline KAT、`tests/fixtures/halo2_ipa_external_chain.hex`、外部回路fixture生成 | Native/WASI同一assertion、改ざん拒否、archive/verify-only閉包、旧JS/ICP撤去後も同等以上 | Node WASI/Chromium Worker/wasm-bindgen/PocketIC実行環境固有 | 追記: Native/WASI（11 tests）PASS、Bare は Build-only PASS（75,210 bytes、imports 0、必須 7 symbols）。旧 JS/ICP gate は T07 で撤去 |
| `.github/workflows/test.yml` `ci-strict-gate-contract` | strict gateのPASS判定ブロック、stub cargo失敗/timeout伝播、parser回帰、feature static契約 | CI fail-closed契約 | Shell + Node heredoc + stub | build-time/CI contract test（T05/T06/T08の新gate向け） | 合成report/log、stub | 正常系実Wasmer KAT、故意failure/trap/timeout/missingが非0 | Node/旧JS gate report形式依存 | T07/T08 で `ci/test_fail_closed_contract.sh` に置換済み（R01〜R07・proof interop・hygiene 負例を含む 35 項目 PASS、2026-12-16 実測） |
| `.github/workflows/test.yml` `zkp-halo2` | `test_halo2_wasm.sh`, `test_halo2_ipa_wasm.sh`: archive分割/symbol、native/WASI(wasm32-wasip1)/unknown-unknown実行smoke | Halo2 KZG/BN254、Halo2 IPA/BN254 | Rust native + Node WASI + JS WebAssembly | Nim native/WASI（既存Nim検証を共有）、Rust内部、Bare build gate | `tests/fixtures/halo2_kzg_bn254_v1.hex`, `halo2_kzg_bn254_multi_v1.hex`, `halo2_ipa_bn254.hex`, `halo2_ipa_poseidon2*.hex` | 同一fixture検証と改ざん拒否がNative/WASIでPASS、Bareはfinal link/検証のみ | Node WASI/JS WebAssembly実行基盤固有、unknown-unknown実行保証は非目標 | 追記: WASI BN254 legacy/field-only PASS、Bare は legacy/field-only とも Build-only PASS（imports 0）。Halo2 KZG は #121 / ADR-0130 で新規用途廃止、K5 移行は `ci/test_halo2_kzg_migration.sh` で実行、旧 `ci/test_halo2_kzg_migration_legacy.sh` は 0.4.0 #129 で削除済み（Historical）、evidence は [`halo2-kzg-migration-evidence.md`](halo2-kzg-migration-evidence.md) |
| `.github/workflows/test.yml` `zkp-poseidon2` | `test_poseidon2_wasm.sh`, `test_poseidon1_wasm.sh`, `test_poseidon2_halo2_wasm.sh`: KAT、symbol、native/Node WASI/WebAssembly、Halo2 gate prove/verify負例 | Poseidon1/2 BN254、Poseidon2 Halo2 gate | Rust native + Node WASI + JS WebAssembly | Nim native/WASI、Rust内部、build gate | inline KAT、固定digest | 同一KAT/負例をNative/WASIでPASS、gateはprove/verify/負例維持 | Node WASI/JS WebAssembly実行基盤固有 | 追記: WASI BN254 legacy/field-only で Poseidon/Poseidon2 PASS、Bare は legacy/field-only とも Build-only PASS（imports 0） |
| `.github/workflows/test.yml` `zkp-plonky3` | boundary audit/compat、removed API、external Git consumer、`test_plonky3.sh`（Rust legacy tests、native/wasm archive、Node WASI、Node wasm-bindgen smoke、Nim legacy wrapper）、manual bench | Plonky3 fixed v1 legacy package、AIR framework境界 | Rust/Nim native + Node WASI + wasm-bindgen Node | Nim native/WASI、Rust内部、build-time boundary gate、Bare build | `tests/fixtures/plonky3_v1.hex`、legacy package生成fixture | Native/WASI同一Nim検証、boundary/verify-only閉包、JS smoke非依存 | Node WASI/wasm-bindgen/Node adapter実行環境固有 | 既存で同等以上（Nim/Rust/boundary一部既存、JS/WASI未移行） |
| `.github/workflows/test.yml` `zkp-plonky3-application` | `test_plonky3_application.sh`: Rust PRF/KAT、external AIR tests、prover/verify-only bundle、Nim wrapper/typed/P1 smoke/provider/verify-only/coexistence、removed API、Worker/Chromium + Node/WASI、minimal deps、PocketIC、fresh consumer、tamper、fresh AIR WASM | Plonky3 application AIR 3/4/6/8/9、fresh AIR、PRF | Rust/Nim native + Node/Chromium + Node WASI + PocketIC | Nim native/WASI、Rust内部、build-time gate | tests fixture + `examples/plonky3-external-air`/`fresh-consumer` 生成fixture | 全AIRの検証と改ざん/不正入力拒否がNative/WASIで維持、tamper/consumer契約維持、必須runtime skipなし | Chromium/Node/PocketIC/wasm-bindgen実行環境固有 | 追記: WASI は `bash ci/test_plonky3_app_wasi.sh` で 26/13/9/3/2/3 tests PASS（fixtures 生成 + prover/verify-only bundle）。Bare は prover/verify-only final link PASS（imports 0、symbol closure）。旧 Web/ICP gate は T07 で撤去 |
| `.github/workflows/test.yml` `zkp-plonky3-application-ic` | 7 AIRのRust/Nim verify-only canisterをPocketICで実行、負例、measurements | Plonky3 application verify-only canister | Rust/Nim canister + PocketIC + Node driver | Nim native/WASI（検証機能）、build-time gate（canister build/linkを必要に応じ維持） | `examples/plonky3-external-air` fixture生成 | 全AIR検証と負例拒否をNative/WASIで確認、ICP実行保証は主張しない | PocketIC/ICP host実行環境固有 | 追記: WASI `verify_only` 2 tests と AIR 6/8/9 smoke 3 tests PASS、Bare は verify-only final link PASS（prover symbol 0）。PocketIC 実行は対象外化し T07 で削除 |
| `.github/workflows/test.yml` `zkp-bulletproofs` | `test_bulletproofs_r1cs.sh`: Rust lib/integration、独立evaluator照合、負例、wasm32-wasip1 Node WASI、wasm-bindgen Worker/Node smoke、Nim FFI smoke、archive | Bulletproofs R1CS | Rust/Nim native + Node WASI + Node/Chromium | Nim native/WASI、Rust内部、build gate | `rustcrypto-ffi/examples/support/bulletproofs_fixture.rs` | 同一proof/負例をNative/WASIで検証、archive/manifest検証 | Node WASI/Chromium/wasm-bindgen実行環境固有 | 追記: WASI は `bash ci/test_bulletproofs_wasi.sh` で 12 tests PASS（書込み可能 preopen + guest パス引数）。Bare は `ci/build_wasm.sh` final link PASS（imports 0、`rustcrypto_bulletproofs_r1cs_validate`）。JS/Node gate は T07 で撤去 |
| `.github/workflows/test.yml` `zkp-groth16` | `test_groth16_web.sh`: BN254 setup、Node WASI verifier、wasm-bindgen prover、Chromium/Node smoke、PocketIC canister | Groth16/BN254 legacy opt-in | Rust native + Node/Chromium + Node WASI + PocketIC | Nim native/WASI、Rust内部、build gate（consumer/archive） | `tests/fixtures/groth16_bn254_v1.hex`、生成setup | 既存proof検証・改ざん/不正入力拒否をNative/WASIで維持 | Node/Chromium/PocketIC/wasm-bindgen実行環境固有 | 既存で同等以上（Nim verifier native既存、JS/ICP未移行） |
| `.github/workflows/test.yml` `zkp-groth16-bls12381` | RUN_PROFILE_TESTS付きmigration priority（3 suite非0 passed要求）、hash PoC、HMAC PoC、`test_groth16_bls12381.sh`（dependency隔離、archive/manifest、wasm check、Rust test、Nim verifier/prover test） | Groth16/BLS12-381 verifier/prover v2、H0d/H3 PoC、ADR-0114 | Rust native + Nim native + cargo check（wasm target） | Rust内部、Nim native（WASIはcapability table）、build-time gate | `tests/fixtures/groth16_bls12381_v1.hex`、`rccirb1_legacy.hex`、`snarkjs_v1.hex`、生成fixture | verifier/prover/負例維持、dependency/archive/symbol閉包、wasm compile | なし（既存テスト/契約維持） | 追記: WASI は verifier 15 / prover 21 tests PASS（`tests/wasi/groth16_bls12381{,_prover}_suite.nim`）。Bare は verifier が Build-only PASS（455,558 bytes、imports 0、必須 5 symbols、forbidden 0）、prover は CSPRNG 不在で Unsupported |
| `.github/workflows/test.yml` `zkp-groth16-bls12381-web` | `test_groth16_bls12381_web.sh`, `test_groth16_bls12381_prf_web.sh`: Node WASM prover、WASI verifier、Chromium Worker、PocketIC、T01 KAT、改ざん/不正入力拒否、3x3 cross-runtime matrix | Groth16/BLS12-381 browser/WASI/ICP、H3 PRF/T10 | Node/Chromium + Node WASI + PocketIC | Nim native/WASI（Native↔WASI相互検証）、Rust内部、build gate | BLS fixtures + T10/PRF生成fixture | Native/WASI相互検証、改ざん/不正公開入力/KAT拒否、deterministic codec同一期待値 | Chromium/Node/PocketIC実行環境固有 | 追記: WASI verifier 15 / prover 21 tests PASS（既存 BLS fixture/negative suite）。Browser/ICP matrix は T07 で撤去し、Native↔WASI 専用 cross-runtime matrix は未追加 |
| `.github/workflows/test.yml` `zkp-halo2-ipa-web` | `test_halo2_ipa_web.sh`: cubic/Poseidon2 circuitをbrowser module Workerでprepare/prove/verify、負例 | Halo2 IPA/BN254 browser prover | Node/Chromium + wasm-bindgen | Nim native/WASI（`test_halo2_ipa.nim`拡張）、Rust内部 | `halo2_ipa_bn254.hex`, `halo2_ipa_poseidon2.hex` | prepare/prove/verify/負例/改ざん拒否をNative/WASIでPASS | Chromium Worker/wasm-bindgen実行環境固有、Worker計測は保証外 | 既存で同等以上（Nim native既存、WASI未移行） |
| `.github/workflows/test.yml` `zkp-halo2-axiom-lint` | `check_halo2_axiom_warnings.sh`: native/wasm32-unknown-unknown/wasm32-wasip1で`-D warnings` | vendored halo2-axiom | Rust build-time | build-time gate（維持） | なし | 全targetでwarningゼロ、非0失敗 | なし（維持） | 既存で同等以上（build-time gate） |
| `.github/workflows/test.yml` `zkp-benchmarks`（0.4.0 #129 で REMOVED） | workflow_dispatch限定で`benchmarks_branch85.sh`: Poseidon1/2、Halo2 IPA native bench、RSS | ベンチ対象API | Rust native | Native bench（手動、非日常gate） | 生成JSON | 手動実行のみ、PR gateにしない | なし（非日常bench維持） | 既存で同等以上（手動維持） |
| `.github/workflows/test.yml` `linux-x86_64-docker-compose` | Docker内`test.sh`（Rust test、native/wasm archive、vendor同期、`nimble test -y`、exec smoke）とstaging | Linux x86_64標準bundle、Nimテスト | Docker + Rust/Nim native + build（WASI実行なし） | S1/S2/S3共通helperへ再構成（T03/T05/T08） | 生成archive、bundle | Rust/Nimテスト成功、staging契約成功、Wasmer WASIを追加検証 | なし（基盤移行） | 既存で同等以上（既存範囲、WASI未搭載） |
| `.github/workflows/test.yml` `macos-arm64-smoke` | `test.sh`（macOS native）、system Bash 3.2 boundary compat、macos-arm64 staging | macOS arm64 native、release境界 | Rust/Nim native + Bash | 維持（Native macOS + build gate） | 生成archive、staging | macOS native test/staging成功、Bash 3.2互換維持 | なし（維持） | 既存で同等以上（macOS wasmは対象外） |
| `.github/workflows/release.yml` `build-release-asset-linux` | Rust test、boundary/removed API/external Git、fresh AIR Chromium、legacy Plonky3、3 target archive build、opt-in banners、validate/stage、archive split、vendor同期、`nimble test`、隔離Nimble consumer、release upload | release bundle全契約、consumer | Rust/Nim native + Node/Chromium + Node WASI + wasm-bindgen（JS gateを含む） | build/test helper（T03/T05/T06/T08）へ統合。release契約は維持 | 配布tarball/manifest/checksum、consumer生成 | S1/S2/S3とパッケージ契約成功後にrelease、JS実行なし、consumerがpassLなしでlink | Node/Playwright/wasm-bindgen/Node WASI実行基部固有 | T07/T08 で JS gate 撤去・helper 統合済み（S1/S2/S3/interop/coverage/contract 配線、YAML parse/check_toolchain PASS）。GitHub Actions 実実行のみ R09 blocker |
| `.github/workflows/release.yml` `build-release-macos-arm64` | Rust test、macOS archive build/validate/verify、boundary/removed API、vendor同期、`nimble test`、隔離consumer、BN254 opt-in tarball、release upload | macOS arm64 release契約 | Rust/Nim native + build | 維持（T08でhelper共有、JS非依存） | 配布tarball/manifest/checksum、consumer生成 | macOS release契約・consumer・opt-in bundle成功 | なし（維持） | 既存で同等以上（T08 helper統合対象） |

## 4. Nimble task 分類（全 41）

| 旧ファイル・ケースID / job・task名 | 検証内容 | 対象API/feature | 現行runtime | 移行先 | fixture | 受入条件 | 廃止理由（環境固有のみ） | 証跡/status |
|---|---|---|---|---|---|---|---|---|
| `fetchRustFfi` | GitHub Releaseから標準bundle取得 | 配布bundle | network/install | build/install helper（維持、T03でsource buildと区別） | release asset | 正しいtarget/manifestを取得 | なし（維持） | 既存で同等以上（install経路） |
| `fetchRustFfiZakura` | opt-in Zakura bundle取得 | Zakura opt-in | network/install | build/install helper（維持） | release asset | checksum/manifest一致 | なし（維持） | 既存で同等以上 |
| `fetchRustFfiBn254`（0.4.0 #129。旧 `fetchRustFfiBn254Legacy` / `fetchRustFfiBn254FieldOnly` は **REMOVED**） | 独立 BN254 standalone bundle取得（asset `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz` + `.sha256`、profile label `bn254`） | 独立 BN254 standalone（Fr codec + G1/G2 validation） | network/install | release asset / bundle validator | `bn254`, `bn254_field`, `field_profile`, `common` manifest/checksum | checksum/manifest一致、退役 archive 不在 | なし（維持） | 実行結果は [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照 |
| `buildRustFfiArchives` | 構築済みstaticlibを方式別archiveへ分割 | archive split | build | build-time helper（T03） | Cargo staging staticlib | manifest/root/checksum検証 | なし（維持） | 既存で同等以上 |
| `buildRustFfiLocal` | 3 target Rust build、split、vendor同期 | 標準bundle build | build | build helper（T03、T08でCIと共有） | source lockfile | 3 target生成・同期成功 | なし（維持） | 既存で同等以上 |
| `buildPlonky3ExampleBundle` | example/consumer Plonky3 bundle build | Plonky3 example | build | build helper（維持、T06/T08で参照） | example source | verify-only/prover bundle生成、root所有検証 | なし（維持） | 既存で同等以上 |
| `buildRustFfiGroth16Bls12381` | BLS prover bundle build/sync | Groth16/BLS opt-in | build | build helper（維持、T03でprofile管理） | Cargo lockfile | native/wasm bundle生成・sync | なし（維持） | 既存で同等以上 |
| `testPlonky3ApplicationWeb` | Chromium Worker + Node + WASI strict gate | Plonky3 application | Node/Chromium/Node WASI | Nim native/WASI + build gate | `tests/fixtures/plonky3_v1.hex`ほか生成fixture | 全AIR検証/負例をNative/WASIで維持 | Browser/Node WASI実行環境固有 | 追記: `bash ci/test_plonky3_app_wasi.sh` で 26/13/9/3/2/3 tests PASS。Bare prover/verify-only final link PASS。旧 Web gate は T07 で削除 |
| `testPlonky3ApplicationIc` | Rust/Nim PocketIC canister gate | Plonky3 application verify-only | PocketIC/ICP | Nim native/WASI + build-time link gate | external AIR fixture | 検証/負例維持、ICP実行は必須外 | PocketIC/ICP host固有 | 追記: WASI `verify_only` 2 + AIR 6/8/9 smoke 3 tests PASS、Bare verify-only final link PASS（prover symbol 0）。PocketIC gate は T07 で削除 |
| `testLean` | lean archive build + Rust/Nim lean tests | leanSPHINCS/XMSS/VM | Rust/Nim native | Nim native（Native-only明示）、Rust内部 | inline/生成状態 | Rust/Nim test成功、WASI非対応明記 | なし（Native-only維持） | 既存で同等以上 |
| `testZakura` | Zakura Rust/Nim test、external runtime、archive/consumer系 | Zakura | Rust/Nim native + JS/Node WASI/PocketIC | Nim native/WASI + Rust内部 + build gate | zakura fixture生成 | Native/WASI検証・改ざん拒否・archive閉包、JS/ICP非依存 | JS/Node WASI/PocketIC実行環境固有 | 追記: Native/WASI（11 tests）PASS、Bare は Build-only PASS（75,210 bytes、imports 0、必須 7 symbols） |
| `testZakuraExternalCircuit` | external circuit example Rust tests | external circuit API | Rust native | Rust統合テスト（維持、Nim/WASI相当をT04で検討） | 生成PRF fixture | example cargo test成功 | なし（維持） | 既存で同等以上 |
| `testStrictGateContract` | strict gate validator/子プロセス失敗契約 | CI contract | Shell + Node | 新fail-closed contract（T05/T06/T08） | 合成report/stub | 実Wasmer KATと故意failure/timeout非0 | JS/Node report前提固有 | T07/T08 で `ci/test_fail_closed_contract.sh` に置換済み |
| `testFeatureContract` | required-featuresとcargo checkマトリクス | Cargo feature closure | Rust build-time | build-time gate（維持） | Cargo.toml/metadata | 正負のcargo check期待どおり | なし（維持） | 既存で同等以上 |
| `testZakuraExternalRuntime` | P2 external circuitのC ABI/Nim/Node/Chromium/WASI/ICP matrix | P2 external circuit | Rust/Nim native + JS/Node WASI/PocketIC | Nim native/WASI + build gate | external circuit proof/instances | Native/WASI検証と改ざん拒否、skipなし | Browser/Node WASI/PocketIC実行環境固有 | 未移行 |
| `testZakuraExternalRuntimeDev` | 上記を局所optional許容で実行 | P2 external circuit | 同上 | 新gateへ統合（optional skip廃止） | 同上 | 新gateではmissingを非0 | 開発用optional実行モード固有 | 未移行（統合時に廃止） |
| `testZakuraIsolation` | minimal,zakura archive分離と外国symbol不在 | Zakura archive isolation | Rust build | build-time gate（維持） | 一時bundle | 他方式archive/symbol不在 | なし（維持） | 既存で同等以上 |
| `testZakuraVerifyOnly` | verify-only archiveにprover内部symbol不在 | Zakura verify-only | Rust build | build-time gate（維持） | 一時bundle | prover symbol不在、root契約一致 | なし（維持） | 既存で同等以上 |
| `testZakuraWasmArchive` | unknown-unknown/wasip1でZakura archive build/split | Zakura wasm archive | Rust build | build-time gate（S3、維持） | Cargo staging | 両targetでmanifest/root検証 | なし（build-only維持） | 既存で同等以上 |
| `testZakuraOrbits` | experimental orbit/MSM featureのRust lib test | Zakura orbits experimental | Rust native | Rust内部（維持） | inline | cargo test成功 | なし（維持） | 既存で同等以上 |
| `testZakuraWeb` | wasm-bindgen Node adapterでprepare/prove/verify | Zakura browser/Node adapter | JS Node + wasm-bindgen | Nim native/WASIへ機能移行 | 生成fixture | 同一prepare/prove/verify/負例 | Node/wasm-bindgen adapter実行環境固有 | 未移行（Nim native既存） |
| `testZakuraReleaseTarball` | Zakura bundleのrelease tarball契約 | release archive | build | build-time gate（維持） | 一時tarball | listing/checksum/manifest検証 | なし（維持） | 既存で同等以上 |
| `testZakuraConsumer` | 外部Nim consumerがmanifest resolverでlink/実行 | consumer link | Nim native | Nim native consumer（維持、WASI/BareはT04/T06） | consumer生成 | 手動passLなしでlink、負例拒否 | なし（維持） | 既存で同等以上 |
| `testZakuraCHeader` | docs/zakura.hのC compile/link/runとmanifest一致 | C ABI/header | C + native | build-time/C ABI gate（維持） | `docs/zakura.h`、manifest | header/manifest一致、smoke成功 | なし（維持） | 既存で同等以上 |
| `testZakuraBrowser` | Chromium single-thread Worker smoke | Zakura browser Worker | Node/Chromium + wasm-bindgen | Nim native/WASI（機能）、Worker保証は対象外 | 生成fixture | 同一機能/負例がNative/WASIでPASS | Chromium Worker実行環境固有 | 未移行 |
| `benchZakuraMatrix` | Zakura cold/warm/k/params matrix計測 | Zakura性能 | Rust native | Native bench（手動、非gate） | inline | 手動計測のみ | なし（MC/性能計測） | 既存で同等以上 |
| `testZakuraBento` | Bento Pod layout/embedding PoC | Zakura PoC | Rust native | Rust PoC（維持、非gate） | inline | example実行成功 | なし（PoC維持） | 既存で同等以上 |
| `testGroth16Bls12381` | profile隔離、archive/feature/symbol、Rust/Nim verifier/prover | Groth16/BLS12-381 | Rust/Nim native + cargo check wasm | Rust内部 + Nim native/WASI capability + build gate | BLS fixtures | 隔離/閉包/verifier/prover/負例維持 | なし（維持） | 追記: WASI verifier 15 / prover 21 tests PASS。Bare は verifier Build-only PASS、prover Unsupported |
| `testGroth16Bls12381Web` | Node/Chromium/WASI/PocketIC + T01 KAT + tamper | Groth16/BLS browser/ICP | Node/Chromium/Node WASI/PocketIC | Nim native/WASI（KAT/tamper）、Rust内部 | BLS fixture + 生成witness/PK | Native/WASI検証と拒否、JS/ICP非依存 | Browser/Node WASI/PocketIC実行環境固有 | 追記: WASI verifier 15 / prover 21 tests PASS、旧 Web gate は T07 で削除 |
| `testGroth16Bls12381PrfWeb` | H3 PRF/T10 3x3 cross-runtime matrix | Groth16/BLS PRF/T10 | Node/Chromium/Node WASI/PocketIC | Nim native/WASI相互検証 + Rust内部 | T10/PRF生成fixture | Native↔WASI相互検証、改ざん/不正入力拒否 | Browser/Node WASI/PocketIC実行環境固有 | 追記: WASI prover suite 21 tests PASS に Poseidon/Merkle/PRF 検証を含む。3x3 cross-runtime matrix は未移植・旧 Web gate は T07 で削除 |
| `testGroth16Bls12381Fuzz` | RCCIRB2/PRF決定論fuzzとresource cap | codec/parser/FFI内部 | Rust native | Rust内部（維持） | 固定seed/生成corpus | no panic、非canonical/malformed拒否 | なし（維持） | 既存で同等以上 |
| `benchGroth16Bls12381Opt` | PK cache/parallel MSM native bench | BLS prover性能 | Rust native | Native bench（手動） | 生成fixture | 手動計測のみ | なし（維持） | 既存で同等以上 |
| `benchGroth16Bls12381PkDecode` | PK decode native bench | BLS prover性能 | Rust native | Native bench（手動） | 生成fixture | 手動計測のみ | なし（維持） | 既存で同等以上 |
| `testBls12381HashPoc` | H0d Neptune/Filecoin Poseidon R1CS bridge PoC | H0d PoC | Rust native | Rust内部/PoC（維持） | 固定ベクタ | cargo test成功 | なし（維持） | 既存で同等以上 |
| `testHmacSha256Poc` | H3 HMAC-SHA-256 native/R1CS PoC | H3 PoC | Rust native | Rust内部/PoC（維持） | RFC4231等 | cargo test成功 | なし（維持） | 既存で同等以上 |
| `benchP1P2Composites` | P1/P2 native prove/verify bench | P1/P2 composites | Rust native | Native bench（手動） | 生成fixture | 手動計測のみ | なし（維持） | 既存で同等以上 |
| `benchP1P2PrfComposites` | P1/P2 PRF composite bench | P1/P2 PRF | Rust native | Native bench（手動） | 生成fixture | 手動計測のみ | なし（維持） | 既存で同等以上 |
| `benchBrowserPrepared` | `web/groth16-bls12381-prover/bench-decode.mjs` Node/WASM計測 | browser prover PK cache | Node + wasm-bindgen | Native Nim/Rust benchへ置換、Browser計測は廃止 | 生成PK | 新benchはNativeのみ、Browser性能主張なし | Node/WebAssembly/browser固有 | 未移行（代替bench未定義） |
| `benchGroth16Bls12381NimHash` | BLS PRF Rust例 + Nim microbench | BLS PRF性能 | Rust native + Nim native | Native bench（手動） | 生成fixture | 手動計測のみ | なし（維持） | 既存で同等以上 |
| `testMigrationPriority` | ADR-0114静的検査、cargo tree/check、Nim positive/negative、staging、任意profile KAT | 移行優先順位/BN254境界 | Rust/Nim native + build | build-time gate + Rust/Nim（維持） | 合成bundle、Cargo metadata | 静的契約とKAT（RUN_PROFILE_TESTS=1）成功 | なし（維持） | 既存で同等以上 |

## 5. JS / web / ICP 実行入口の分類（全 57 JS ファイル）

表の「移行先」は T04-T07 の目標。既存の同等 Nim テストがある場合も、JS 固有の
実行保証（Browser Worker、Web Crypto、PocketIC host API）は代替したと主張しない。

### 5.1 全 JS ファイルの個別分類（57）

| JS ファイル | 分類 | 扱い / 移行先 |
|---|---|---|
| `ci/halo2_ipa_wasm_smoke.mjs` | テスト専用（Node WASI/WebAssembly） | Nim WASI / Bare build gate |
| `ci/halo2_wasm_smoke.mjs` | テスト専用（Node WASI/WebAssembly） | Nim WASI / Bare build gate |
| `ci/plonky3_wasi_smoke.mjs` | テスト専用（Node WASI） | Nim WASI |
| `ci/plonky3_web_smoke.cjs` | テスト専用（Node wasm-bindgen） | Bare build + Nim |
| `ci/poseidon2_halo2_wasm_smoke.mjs` | テスト専用（Node WASI） | Nim WASI / Rust内部 |
| `ci/poseidon2_wasm_smoke.mjs` | テスト専用（Node WASI/WebAssembly） | Nim WASI / Bare build gate |
| `examples/zakura-external-circuit-ic-verifier-prf/smoke.cjs` | テスト専用（PocketIC） | ICP実行廃止、canister link gate必要時のみ |
| `examples/zakura-external-circuit-wasi/run.mjs` | テスト専用runner（Node WASI） | Wasmer/T05 または Nim WASI |
| `rustcrypto-ffi/tools/groth16_bls12381_snarkjs_convert.cjs` | テスト/fixture生成専用（Node tool） | Rust/Nim生成へ移行または手順分離 |
| `web/bulletproofs-r1cs/smoke.mjs` | テスト専用（Node WASI/Chromium） | Nim WASI |
| `web/bulletproofs-r1cs/worker.mjs` | テスト専用（Worker） | Nim WASI |
| `web/groth16-bls12381-prover/bench-decode.mjs` | テスト/計測専用（Node） | Native benchへ置換 |
| `web/groth16-bls12381-prover/bench-ic.cjs` | テスト/計測専用（PocketIC） | ICP計測廃止 |
| `web/groth16-bls12381-prover/bench-worker.mjs` | テスト/計測専用（Chromium Worker） | Browser計測廃止 |
| `web/groth16-bls12381-prover/ic-matrix.cjs` | テスト専用（PocketIC matrix） | Native/WASI相互検証へ |
| `web/groth16-bls12381-prover/ic-smoke.cjs` | テスト専用（PocketIC） | ICP実行廃止 |
| `web/groth16-bls12381-prover/node-prove.cjs` | テスト専用（Node WASM prover） | Nim/Rust native/WASI |
| `web/groth16-bls12381-prover/node-smoke.cjs` | テスト専用（Node WASM smoke） | Nim/Rust native/WASI |
| `web/groth16-bls12381-prover/page.mjs` | テスト専用（Browser page harness） | Browser廃止 |
| `web/groth16-bls12381-prover/pkg/groth16_bls12381_browser.js` | wasm-bindgen生成物 | T07で実行経路から除去 |
| `web/groth16-bls12381-prover/smoke.mjs` | テスト専用（Chromium Worker） | Browser廃止 |
| `web/groth16-bls12381-prover/stress-cache.mjs` | テスト/計測専用（Browser） | Browser廃止 |
| `web/groth16-bls12381-prover/worker.mjs` | テスト専用（Browser Worker） | Browser廃止 |
| `web/groth16-prover/ic-smoke.cjs` | テスト専用（PocketIC） | ICP実行廃止 |
| `web/groth16-prover/node-prove.cjs` | テスト専用（Node WASM prover） | Nim/Rust native/WASI |
| `web/groth16-prover/pkg/groth16_browser.js` | wasm-bindgen生成物 | T07で実行経路から除去 |
| `web/groth16-prover/smoke.cjs` | テスト専用（Node/Chromium/PocketIC） | Browser/ICP廃止 |
| `web/halo2-ipa-external-circuit/page.mjs` | テスト専用（Browser page harness） | Browser廃止 |
| `web/halo2-ipa-external-circuit/pkg/halo2_ipa_external_circuit_wasm.js` | wasm-bindgen生成物 | T07で実行経路から除去 |
| `web/halo2-ipa-external-circuit/smoke.mjs` | テスト専用（Chromium Worker） | Browser廃止 |
| `web/halo2-ipa-external-circuit/worker.mjs` | テスト専用（Browser Worker） | Browser廃止 |
| `web/halo2-ipa-prover/page.mjs` | テスト専用（Browser page harness） | Browser廃止 |
| `web/halo2-ipa-prover/pkg/halo2_ipa_prover.js` | wasm-bindgen生成物 | T07で実行経路から除去 |
| `web/halo2-ipa-prover/smoke.mjs` | テスト専用（Chromium Worker） | Browser廃止 |
| `web/halo2-ipa-prover/worker.mjs` | テスト専用（Browser Worker） | Browser廃止 |
| `web/hpke-interop/browser.js` | テスト専用（独立hpke-js実装） | Nim/WASI vector検証へ |
| `web/hpke-interop/smoke.cjs` | テスト専用（Chromium/Node interop） | Nim/WASI vector検証へ |
| `web/ic-branch85/extract-fixture.cjs` | テスト専用（ICP fixture抽出） | fixture生成をRust/Nimへ、ICP廃止 |
| `web/ic-branch85/ic-smoke.cjs` | テスト専用（PocketIC） | ICP実行廃止 |
| `web/ic-branch88-composite/ic-smoke.cjs` | テスト専用（PocketIC） | ICP実行廃止 |
| `web/ic-external-circuit/extract-fixture.cjs` | テスト専用（ICP fixture抽出） | fixture生成をRust/Nimへ、ICP廃止 |
| `web/ic-external-circuit/ic-smoke.cjs` | テスト専用（PocketIC） | ICP実行廃止 |
| `web/plonky3-external-air/client.mjs` | 外部consumer向けsample/API例 | テスト経路から分離しT07で保持判断 |
| `web/plonky3-external-air/entropy-failure-worker.mjs` | テスト専用（Web Crypto失敗注入） | Rust/Nim test-only注入へ |
| `web/plonky3-external-air/smoke.mjs` | テスト専用（Chromium/Node） | Nim native/WASIへ |
| `web/plonky3-external-air/worker.mjs` | 外部consumer向けsample兼テスト（Worker） | 分離保持をT07で判断 |
| `web/plonky3-fresh-consumer/smoke.mjs` | テスト専用（Chromium） | Nim native/WASIへ |
| `web/plonky3-ic/smoke.cjs` | テスト専用（PocketIC） | ICP実行廃止 |
| `web/zakura-external-circuit/client.mjs` | 外部consumer向けsample/adapter候補（テスト兼用） | T07で利用実態確認、保持時は分離 |
| `web/zakura-external-circuit/entropy-failure-worker.mjs` | テスト専用（Web Crypto失敗注入） | Rust/Nim test-only注入へ |
| `web/zakura-external-circuit/ic-smoke.cjs` | テスト専用（PocketIC） | ICP実行廃止 |
| `web/zakura-external-circuit/pkg/zakura_external_circuit_wasm.js` | wasm-bindgen生成物 | T07で実行経路から除去 |
| `web/zakura-external-circuit/smoke.mjs` | テスト専用（Node/Chromium） | Nim native/WASIへ |
| `web/zakura-external-circuit/worker.mjs` | 外部consumer向けsample/adapter候補（テスト兼用） | T07で利用実態確認、保持時は分離 |
| `web/zakura-prover/page.mjs` | テスト専用（Browser page harness） | Browser廃止 |
| `web/zakura-prover/smoke.mjs` | テスト専用（Chromium Worker） | Browser廃止 |
| `web/zakura-prover/worker.mjs` | テスト専用（Browser Worker） | Browser廃止 |

### 5.2 JS / web / ICP 実行入口のグループ分類

| 旧ファイル・ケースID / job・task名 | 検証内容 | 対象API/feature | 現行runtime | 移行先 | fixture | 受入条件 | 廃止理由（環境固有のみ） | 証跡/status |
|---|---|---|---|---|---|---|---|---|
| `ci/halo2_ipa_wasm_smoke.mjs`, `ci/halo2_wasm_smoke.mjs` | Node WASI / 素のWebAssemblyでHalo2 fixture smoke | Halo2 IPA/KZG | Node WASI / JS | Nim WASI（S2）、Bare build（S3、実行しない） | `tests/fixtures/halo2_*.hex` | 同一fixtureがNim WASIでPASS、Bareはlink検証 | Node WASI/JS実行基盤固有 | 追記: WASI BN254 legacy/field-only PASS、Bare は legacy/field-only とも Build-only PASS（imports 0） |
| `ci/poseidon2_wasm_smoke.mjs`, `ci/poseidon2_halo2_wasm_smoke.mjs` | Node WASI / 素のWebAssemblyでPoseidon KAT・gate証明/負例 | Poseidon1/2 | Node WASI / JS | Nim WASI（S2）、Rust内部 | inline KAT/固定digest | Nim WASIでKAT/負例PASS | Node WASI/JS実行基盤固有 | 追記: WASI BN254 legacy/field-only PASS、Bare は legacy/field-only とも Build-only PASS（imports 0） |
| `ci/plonky3_wasi_smoke.mjs`, `ci/plonky3_web_smoke.cjs` | Plonky3 verifierをNode WASI/Node WebAssemblyで実行 | Plonky3 fixed v1 | Node WASI/JS | Nim WASI、Rust内部、Bare build | `plonky3_v1.hex` | 同一fixture検証がNim WASIでPASS | Node WASI/wasm-bindgen Node固有 | 未移行 |
| `web/groth16-bls12381-prover/smoke.mjs`, `page.mjs`, `worker.mjs`, `node-smoke.cjs`, `node-prove.cjs` | Node/Chromium Workerでprove/prepare/prove2/verify、負例、T01 KAT | Groth16/BLS browser prover | Node/Chromium/wasm-bindgen | Nim native/WASI（KAT/検証）、Rust内部 | BLS fixture + 生成PK/witness | Native/WASI相互検証と改ざん拒否 | Chromium/Node/Web Crypto実行環境固有 | 追記: WASI prover suite 21 tests PASS（fixture/KAT/負例）、Bare は CSPRNG 不在で Unsupported。旧 Web harness は T07 で削除 |
| `web/groth16-bls12381-prover/ic-smoke.cjs`, `ic-matrix.cjs`, `bench-ic.cjs` | PocketIC canister verify、3x3 matrix、ICP冷/暖計測 | Groth16/BLS ICP | PocketIC/Node | ICP実行は必須保証外。canister build/linkは必要ならbuild gate | 生成proof/public | 新gateはNative/WASI検証、ICPは非主張 | PocketIC/ICP host固有 | 未移行（ICP対象外化） |
| `web/groth16-bls12381-prover/bench-decode.mjs`, `bench-worker.mjs`, `stress-cache.mjs` | Browser/Node PK cache・decode計測/負荷 | browser prover cache | Node/Chromium/wasm-bindgen | Native Nim/Rust bench（手動） | 生成PK | Native benchのみ、Browser性能主張なし | Browser/Node性能計測環境固有 | 未移行 |
| `web/groth16-bls12381-prover/pkg/groth16_bls12381_browser.js` | 生成wasm-bindgen JS glue | browser adapter | JS generated | JSテスト撤去に伴い生成物は実行経路から除去（adapter本体の保持はT07判断） | wasm出力 | テスト経路から参照なし | wasm-bindgen生成物固有 | 未移行 |
| `web/groth16-prover/smoke.cjs`, `node-prove.cjs`, `ic-smoke.cjs`, `pkg/groth16_browser.js` | BN254 browser prover Node/Chromium/WASI/ICP smoke | Groth16/BN254 | Node/Chromium/Node WASI/PocketIC | Nim native/WASI、Rust内部、build gate（ICP実行は対象外） | `groth16_bn254_v1.hex` + 生成setup | Native/WASI検証維持、JS/ICP非依存 | Browser/PocketIC/wasm-bindgen固有 | 未移行 |
| `web/halo2-ipa-prover/smoke.mjs`, `page.mjs`, `worker.mjs`, `pkg/halo2_ipa_prover.js` | 2 circuitをWorkerでprove/verify、負例 | Halo2 IPA/BN254 | Node/Chromium/wasm-bindgen | Nim native/WASI（`test_halo2_ipa.nim`拡張） | halo2_ipa fixtures | 同一circuitのprove/verify/負例PASS | Chromium/wasm-bindgen固有 | 未移行 |
| `web/halo2-ipa-external-circuit/smoke.mjs`, `page.mjs`, `worker.mjs`, `pkg/halo2_ipa_external_circuit_wasm.js` | ChainCircuitをWorkerでprove/verify、Node相互検証 | external Halo2 IPA circuit | Node/Chromium/wasm-bindgen | Nim native/WASI、Rust外部回路tests | `halo2_ipa_external_chain.hex` | Native/WASI検証と改ざん拒否 | Chromium/wasm-bindgen固有 | 未移行 |
| `web/bulletproofs-r1cs/smoke.mjs`, `worker.mjs` | Node WASI interop + Worker prove/verify + 負例 | Bulletproofs R1CS | Node WASI/Chromium | Nim native/WASI、Rust内部 | 生成fixture | 同一proof/負例PASS | Node WASI/Chromium固有 | 追記: WASI `tests/wasi/bulletproofs_suite.nim` 12 tests PASS、Bare final link PASS。旧 Web gate は T07 で削除 |
| `web/hpke-interop/browser.js`, `smoke.cjs` | hpke-js独立実装とのRFC9180 interop、Chromium/Node | HPKE | Node/Chromium/esbuild | Nim native/WASI（`tests/algorithm/test_hpke.nim` + `tests/hpke_interop.nim`）、Rust内部 | `tests/fixtures/hpke/base.json` | 標準ベクタ/改ざん拒否をNim/WASIでPASS | Browser/Node interop環境固有 | 未移行（Nimベクタ既存） |
| `web/plonky3-external-air/smoke.mjs`, `entropy-failure-worker.mjs`, `worker.mjs`, `client.mjs` | 外部AIRをWorker/Nodeで検証、Web Crypto失敗、キャンセル、metrics | Plonky3 external AIR | Node/Chromium/Web Crypto | Nim native/WASI（検証/負例）、Rust内部、RNG fail-closedはRust/Nim注入試験 | 生成Deposit/Spend fixture | Native/WASI検証、RNG失敗fail-closed、キャンセル相当のlifecycle検証 | Chromium/Web Crypto/Worker固有 | 追記: WASI は `bash ci/test_plonky3_app_wasi.sh` で 26/13/9/3/2/3 tests PASS、Bare は prover/verify-only final link PASS。旧 smoke/entropy harness は T07 で削除（client/worker は外部サンプルとして分離保持） |
| `web/plonky3-fresh-consumer/smoke.mjs` | fresh AIRをChromiumでprove/verify、改ざん/不正入力/entropy失敗 | fresh AIR consumer | Node/Chromium/wasm-bindgen | Nim native/WASI、Rust内部 | 生成fresh proof/public | Native/WASI検証と拒否、entropy fail-closed | Chromium/wasm-bindgen固有 | 追記: 旧 Web gate は T07 で削除。Plonky3 application は WASI 26/13/9/3/2/3 tests PASS（fresh consumer 専用 WASI gate は未追加） |
| `web/plonky3-ic/smoke.cjs` | Rust/Nim canisterをPocketICで全AIR検証/負例 | Plonky3 application canister | PocketIC/Node | Nim native/WASI + build-time link gate | 生成AIR fixture | 検証/負例維持、ICP実行は非主張 | PocketIC/ICP host固有 | 追記: WASI `verify_only` 2 + AIR 6/8/9 smoke 3 tests PASS、Bare verify-only final link PASS（prover symbol 0）。PocketIC gate は T07 で削除 |
| `web/zakura-external-circuit/smoke.mjs`, `worker.mjs`, `client.mjs`, `entropy-failure-worker.mjs`, `pkg/zakura_external_circuit_wasm.js` | Node/Chromium WorkerでP2 external circuit prove/verify、entropy失敗、改ざん拒否 | Zakura P2 external circuit | Node/Chromium/Web Crypto/wasm-bindgen | Nim native/WASI、Rust内部 | external circuit fixture | Native/WASI検証、改ざん拒否、RNG fail-closed | Chromium/Web Crypto/wasm-bindgen固有 | 未移行 |
| `web/zakura-external-circuit/ic-smoke.cjs`, `web/ic-external-circuit/extract-fixture.cjs`, `ic-smoke.cjs` | external circuit canisterをPocketICで検証 | external Halo2 IPA canister | PocketIC/Node | build/link gate（必要なら）、ICP実行は対象外 | fixture抽出 | 新gateはNative/WASI検証 | PocketIC/ICP host固有 | 未移行 |
| `web/ic-branch85/extract-fixture.cjs`, `ic-smoke.cjs`, `web/ic-branch88-composite/ic-smoke.cjs` | branch85/88 canisterをPocketICで検証・計測 | Halo2 IPA / composite canister | PocketIC/Node | Native/WASI検証 + 必要ならcanister link gate、ICP実行は対象外 | 抽出fixture/生成fixture | 同一circuit検証/負例/改ざん拒否 | PocketIC/ICP host固有 | 未移行 |
| `web/zakura-prover/smoke.mjs`, `page.mjs`, `worker.mjs` | cubic等をWorkerでprepare/prove/verify、負例/改ざん拒否 | Zakura namespace | Node/Chromium/wasm-bindgen | Nim native/WASI（`test_zakura.nim`） | inline/生成fixture | 同一circuit検証/負例PASS | Chromium/wasm-bindgen固有 | 未移行 |
| `examples/zakura-external-circuit-wasi/run.mjs` | Node WASIでexternal circuit WASI binaryを実行 | external circuit WASI verify | Node WASI | Wasmer runner（T05）で同等実行、またはNim WASIへ統合 | proof/instances fixtures | Wasmerでverify/改ざん拒否PASS | Node WASI実行基盤固有 | 未移行 |
| `examples/zakura-external-circuit-ic-verifier-prf/smoke.cjs` | PRF unit canisterのPocketIC smoke | Zakura PRF canister | PocketIC/Node | build/link gateが必要なら維持、ICP実行は対象外 | PRF proof/instances | 新gateはNative/WASI検証 | PocketIC/ICP host固有 | 未移行 |
| `rustcrypto-ffi/tools/groth16_bls12381_snarkjs_convert.cjs` | snarkjs JSONをhex test vectorへ変換 | external test vector生成 | Node tool（実行testではない） | Rust/Nim fixture生成へ移行または外部手順として分離 | snarkjs vector | ベクタ再生成手順をT09で文書化、テスト実行経路から除外 | Node/snarkjs外部ツール固有 | 未移行（テスト実行経路外） |
| `web/*/package.json` 5件と `web/*/package-lock.json` 3件 | Playwright, PocketIC, hpke-js, esbuild依存定義 | JS test依存 | npm | T07でテスト用manifest/lockを撤去（外部sample保持時は分離） | lockfile | テスト経路からnpm依存ゼロ | Node/npm実行環境固有 | 未移行 |

## 6. `ci/test_*.sh` と `ci/bench*.sh` のケース対応（全 62 script）

| 旧ファイル・ケースID / job・task名 | 検証内容 | 対象API/feature | 現行runtime | 移行先 | fixture | 受入条件 | 廃止理由（環境固有のみ） | 証跡/status |
|---|---|---|---|---|---|---|---|---|
| `ci/test_archive_split.sh` | 3 Nim consumerのlinkとnmで未使用symbol不在、manifest検証 | 標準archive分離 | Rust/Nim native | build-time gate（維持） | 生成archive | 未使用root不在、重複/未解決なし | なし | 既存で同等以上 |
| ~~`ci/test_bn254_legacy_optin.sh`~~（**REMOVED #129 / Historical**） | 旧 legacy/field-only opt-in bundle、policy、Nim consumer、legacy KAT（現行 tree に script・fixture・backend なし） | 旧 BN254 opt-in | — | 退役拒否は `ci/test_retired_bn254_rejection.sh`、現行 standalone は `ci/test_bn254_standalone.sh` | 旧 `tests/fixtures/groth16_bn254_v1.hex` 等は削除済み | 現行ゲートでは旧 feature/define/module/archive/root/asset を fail-closed 拒否 | なし（Historical） | **REMOVED (#129) / Historical**。旧 PASS 記録は現行 coverage に数えない |
| `ci/test_bulletproofs_r1cs.sh` | Rust test、WASI/Node/Worker smoke、Nim FFI、archive | Bulletproofs R1CS | Rust/Nim native + Node WASI/Chromium | Nim native/WASI + Rust + build gate | 生成fixture | Native/WASI同一proof/負例PASS | Node WASI/Chromium/wasm-bindgen固有 | 追記: WASI は `bash ci/test_bulletproofs_wasi.sh` で 12 tests PASS、Bare は `ci/build_wasm.sh` final link PASS（imports 0、`rustcrypto_bulletproofs_r1cs_validate`）。旧 JS 部分は T07 で削除 |
| `ci/test_feature_contract.sh` | required-features/feature closureの静的+`cargo check` | Cargo feature | Rust build-time | build-time gate（維持） | Cargo metadata/Toml | 全check期待どおり | なし | 既存で同等以上 |
| `ci/test_field_profiles.sh` | field-only bundle/manifest、symbol分離、Nim test、consumer | field profile/BN254 field | Rust/Nim native + build | build-time gate + Nim native（維持） | 生成bundle | 禁止archive/root不在、field-only test成功 | なし | 既存で同等以上 |
| `ci/test_field_profiles_c_header.sh` | `docs/field-profiles.h`でC compile/link/run、symbol closure | field profile C ABI | C + native | build-time/C ABI gate（維持） | 生成bundle | header/manifest一致、smoke成功 | なし | 既存で同等以上 |
| `ci/test_groth16_bls12381.sh` | profile隔離、archive/feature/symbol、wasm check、Rust/Nim test | Groth16/BLS12-381 | Rust/Nim native + cargo check | Rust内部 + Nim native/WASI + build gate | BLS fixtures | 隔離/closures/verifier/prover/負例成功 | なし（維持） | 追記: WASI verifier 15 / prover 21 tests PASS。Bare は verifier Build-only PASS、prover Unsupported |
| `ci/test_groth16_bls12381_fuzz.sh` | RCCIRB2/PRF決定論fuzz/robustness | parser/codec/FFI内部 | Rust native | Rust内部（維持） | 固定seed/corpus | no panic、境界/負例拒否 | なし | 既存で同等以上 |
| `ci/test_groth16_bls12381_prf_web.sh` | Node/Chromium/WASI/PocketIC 3x3 cross-runtime matrix、T10 KAT/負例 | Groth16/BLS PRF | Node/Chromium/Node WASI/PocketIC | Nim native/WASI相互検証 + Rust内部 | T10/PRF生成fixture | Native↔WASI相互検証、改ざん/不正入力拒否、matrix相当 | Browser/Node WASI/PocketIC固有 | 追記: WASI prover suite 21 tests PASS に Poseidon/Merkle/PRF 検証を含む。3x3 cross-runtime matrix は未移植、旧 Web gate は T07 で削除 |
| `ci/test_groth16_bls12381_web.sh` | Node WASM/WASI/Worker/PocketIC smoke、T01 KAT、tamper | Groth16/BLS browser/ICP | Node/Chromium/Node WASI/PocketIC | Nim native/WASI、Rust内部 | BLS fixture + 生成鍵 | KAT/tamper/wrong inputをNative/WASIでPASS | Browser/Node WASI/PocketIC固有 | 追記: WASI verifier 15 / prover 21 tests PASS（fixture/KAT/負例）、旧 Web gate は T07 で削除 |
| `ci/test_groth16_web.sh` | BN254 setup、Node WASI、wasm-bindgen prover、Worker、PocketIC | Groth16/BN254 | Node/Chromium/Node WASI/PocketIC | Nim native/WASI、Rust内部 | `groth16_bn254_v1.hex` + 生成 | 検証/負例をNative/WASIで維持 | Browser/Node WASI/PocketIC固有 | 未移行 |
| `ci/test_halo2_ipa_codec_robustness.sh` | codec fuzz/DoS/panic耐性、verify-only pass | Halo2 IPA codec/FFI | Rust native | Rust内部（維持） | 生成mutation | no panic、文書化されたstatus | なし | 既存で同等以上 |
| `ci/test_halo2_ipa_external_ic.sh` | external ChainCircuit canisterをPocketICで検証 | external circuit canister | PocketIC/Node（未接続gate） | build/link gate（必要時）、ICP実行は対象外 | fixture抽出 | Native/WASI検証、ICP非主張 | PocketIC/ICP host固有 | 未移行 |
| `ci/test_halo2_ipa_external_wasm.sh` | external ChainCircuitをWorker/Nodeでprove/verify | external circuit browser | Node/Chromium/wasm-bindgen（未接続gate） | Nim native/WASI、Rust外部回路tests | `halo2_ipa_external_chain.hex` | Native/WASI検証/改ざん拒否 | Chromium/wasm-bindgen固有 | 未移行 |
| `ci/test_halo2_ipa_msm_wasm.sh` | final-MSM/BN254 arithmetic native/Node WASI、import検査、entropy未使用確認 | Halo2 IPA MSM | Rust native + Node WASI | Nim WASI（S2）、Rust内部、Bare build | 生成/既存fixture | 同一検証をNim WASIでPASS、import allowlist検証 | Node WASI実行基盤固有 | 未移行 |
| `ci/test_halo2_ipa_wasm.sh` | archive/symbol、native/Node WASI/WebAssembly fixture smoke | Halo2 IPA/BN254 | Rust native + Node WASI/JS | Nim native/WASI + Bare build | halo2_ipa fixtures | 同一fixture/負例PASS、Bare link検証 | Node WASI/JS実行基盤固有 | 未移行 |
| `ci/test_halo2_ipa_web.sh` | 2 circuit Worker prove/verify、負例 | Halo2 IPA browser | Node/Chromium/wasm-bindgen（未接続gate） | Nim native/WASI | halo2_ipa fixtures | prepare/prove/verify/負例PASS | Chromium/wasm-bindgen固有 | 未移行 |
| `ci/test_halo2_lookup_probe.sh` | lookup argument native/Node WASI、positive/negative report、import検査 | Halo2 lookup probe | Rust native + Node WASI | Rust内部（native）またはNim WASI検証、Bare build | 生成/固定probe | 正負結果一致、想定外importなし | Node WASI実行基盤固有 | 未移行 |
| `ci/test_halo2_wasm.sh` | archive/symbol、native fixture smoke + K5 legacy Rust gate | Halo2 KZG/BN254 legacy v1 | Rust native + Node WASI/JS | Nim native/WASI（legacy delta wrapper）+ Bare build + 新 profile gate | `halo2_kzg_bn254_v1.hex`, `halo2_kzg_bn254_multi_v1.hex` 等 | 同一legacy fixture正負はNative/WASI（R10.5 legacy delta 114/110）とBare build-only（961,304 bytes / imports 0、Halo2 KZG 4 symbols 追加後）で維持済み。新規用途廃止・Pasta IPA/Plonky3 AIR移行と混用拒否は現行 `ci/test_halo2_kzg_migration.sh` で検証済み（旧 `ci/test_halo2_kzg_migration_legacy.sh` は 0.4.0 #129 で削除済み） | Node WASI/JS実行基盤固有（K5: ADR-0130） | 旧 Node/JS smoke は historical。K5 実行結果は [`halo2-kzg-migration-evidence.md`](halo2-kzg-migration-evidence.md) §7 |
| `ci/test_halo2_kzg_migration.sh`（新規・2026-12-17 v2 更新） | Pasta IPA external example（`0x2_1001` single v1 / `0x2_1002` multi v2、256 rows）の正負、copy/gate/transition/16-bit range boolean+recomposition 制約レベル負例、instance 列数/交換/長さ、wrong k/VK/params/public/proof、malformed/non-canonical/subgroup/trailing/oversize、historical multi v1 拒否、旧KZG⇔新profile相互拒否、Native/WASI/Bare | Halo2 KZG legacy → Pasta IPA（Plonky3 FRI AIR は別 gate） | Rust example 20 tests / verify-only 14 tests + Native/WASI Nim consumer（emit 356 / cross 354 checks）+ verify-only consumer（pinned 360 / fresh 372 checks）+ Bare link-only | Native/WASI 共通 consumer + Rust内部 + Bare build/link（実行しない） | `tests/fixtures/halo2_kzg_migration/*`（revision `...-v2`、single v1 / multi v2 + historical 4 files、witness/PK なし） | 全 positive/negative が fail-closed、独立 pin と独立 public inputs、verify-only 3 target 10 roots/2 stubs、Bare Nim 1,301,833 B / `61abc6be...` imports 0 exports 2 roots 9 は link のみ | なし（新規 gate） | **PASS**（2026-12-17 再監査）。旧 2026-12-16 v1 の Rust 11 tests、333/331 checks、Bare 1,265,863 B は履歴。詳細は §13 と evidence §7 |
| `ci/test_halo2_kzg_migration_fri.sh`（新規・実行済み） | Plonky3 external AIR `(10,2)` rev2 migration の prover 正負・constraint-level 負例、descriptor pin/schema/limit、historical v1 / 旧 KZG / IPA wire 拒否、Native/WASI prover suite + fresh proof interop、verify-only Native/WASI 9 cases + prove compile-negative + feature/manifest/archive/symbol closure、Bare verify-only final link/負例 | Plonky3 application `plonky3-app` / `plonky3-app-verify-only` 上の Halo2 FRI migration AIR | Rust example 14 / verify-only 6、FFI 8 / verify-only 5、prover Nim 各 11 cases、interop 3×両方向、verify-only Nim 各 9 cases + Bare link-only | Native/WASI 共通 Nim suite + Rust内部 + build/link closure + Bare build/link（実行しない） | `tests/fixtures/halo2_kzg_migration/fri/{v1,v2,manifest.json}`（public-only、witness/PK なし、rev2 manifest 334 B pin `35ef1898...`） | 全 positive/negative fail-closed、manifest 負例 39 / report 負例 15、Bare 1,921,876 B / `7b54fcaf...` imports 0 exports 2 roots 10、実行しない | なし（新規 gate） | **PASS**（2026-12-17）。inventory 69 modules / 537 cases。詳細は §13 と evidence §7 |
| ~~`ci/test_halo2_kzg_migration_legacy.sh`~~（**REMOVED #129 / Historical**） | 旧 legacy v1 互換・旧 KZG wire の履行記録（現行 tree に script・旧 fixture・`full,bn254-legacy` feature なし） | 旧 Halo2 KZG legacy v1 + 新 profile 分離 | — | 現行 IPA 移行 gate は `ci/test_halo2_kzg_migration.sh`、退役拒否は `ci/test_retired_bn254_rejection.sh` | 旧 fixture は削除済み | 現行ゲートでは旧 feature/define/module/archive/root/asset を fail-closed 拒否 | なし（Historical） | **REMOVED (#129) / Historical**（旧 PASS 記録 2026-12-16: `lib_halo2` 117 / `halo2_multi_fixture` 1 / `halo2_robustness` 12 / `halo2_kzg_migration` 3 tests）。現行 evidence へ流用しない |
| ~~`ci/test_plonk_bn254_legacy.sh`~~（**REMOVED #129 / Historical**） | 旧 PLONK/BN254 legacy v1（genshi / KZG / RCPLK1）opt-in 回帰の履行記録（現行 tree に script・旧 fixture・legacy feature なし） | 旧 PLONK/BN254 legacy opt-in | — | 現行 PLONK 移行 gate は `ci/test_plonk_bn254_migration.sh`、退役拒否は `ci/test_retired_bn254_rejection.sh` | 旧 `tests/fixtures/plonk_bn254_v1.hex` 等は削除済み | 現行ゲートでは旧 feature/define/module/archive/root/asset を fail-closed 拒否し標準 profile に退役 symbol なし | なし（Historical） | **REMOVED (#129) / Historical**（旧 PASS 記録 2026-12-17）。現行 evidence へ流用しない |
| `ci/test_plonk_bn254_migration.sh`（新規・実行済み） | Pasta/IPA 移行例 `0x2_2001`–`0x2_2003` と Plonky3 Hiding FRI AIR `(11,1)`–`(13,1)` の正負、constraint-level 負例、旧 RCPLK1 相互拒否、独立 pin / expected public、FRI public-only fixtures/exporter、Native/WASI 共通 suite（prover 4 + verify-only 9 + interop 9×両方向）、fresh consumer、IPA/FRI Bare final link（link-only）、verify-only closure | PLONK/BN254 legacy → Pasta IPA / Plonky3 FRI（#120） | Rust example tests + Native/WASI 共通 Nim suite + build-time closure + Bare build/link（実行しない） | Native/WASI 共通 suite + Rust 内部 + Bare build/link | IPA public-only fixtures + `tests/fixtures/plonk_bn254_migration/fri/*`（manifest sha256 `4de8ccbf...`、AIR pins `ad5dcba0...`/`7fff79ca...`/`cd3a0658...`） | 全 positive/negative fail-closed、verify-only に prover roots 不在、FRI interop 9×両方向、FRI verify-only Native/WASI 9 cases 決定性 runs=2、Bare link-only は IPA 1,388,045 B / FRI 2,492,749 B、negative 32/39/15 | なし（新規 gate） | **PASS**（2026-12-18 T09–T14）。Zakura Rust 13+5、Plonky3 Rust 10+4、Native/WASI consumer 265/275 checks、IPA verify-only 268/268、FRI verify-only Native 8,534,448 B / WASI 5,411,880 B、FRI Bare 2,492,749 B sha256 `7f808d79...` imports 0 exports 2 roots 10、inventory 72/567。詳細は evidence §7–§10 / guide / branch rule |
| `ci/test_hpke_web.sh` | HPKE interop vectorをNim/Chromium(Node)で検証 | HPKE RFC9180 | Rust/Nim native + Node/Chromium（未接続gate） | Nim native/WASI、Rust内部 | `tests/fixtures/hpke/base.json` | vector/負例をNim/WASIでPASS | Browser/Node interop環境固有 | 未移行 |
| `ci/test_ic_branch85.sh` | branch85 canisterをPocketICで検証 | Halo2 IPA/composite canister | PocketIC/Node（未接続gate） | Native/WASI検証 + 必要ならcanister link gate | 抽出fixture | 検証/負例/改ざん拒否 | PocketIC/ICP host固有 | 未移行 |
| `ci/test_ic_branch88_composite.sh` | composite canisterをPocketICで検証 | composite circuits canister | PocketIC/Node（未接続gate） | Native/WASI検証 + 必要ならcanister link gate | 生成fixture | 全circuit検証/負例/改ざん拒否 | PocketIC/ICP host固有 | 未移行 |
| `ci/test_lean.sh` | lean archive build、Rust lib test、Nim lean test/umbrella | leanSPHINCS/XMSS/VM | Rust/Nim native | Nim native（Native-only）、Rust内部 | inline/生成状態 | Rust/Nim test成功、WASI非対応明記 | なし | 既存で同等以上 |
| `ci/test_migration_priority.sh` | ADR-0114契約、cargo tree/check、Nim正負、staging、profile KAT | 移行優先順位/BN254境界 | Rust/Nim native + build | build-time gate + Rust/Nim（維持） | 合成bundle/metadata | 契約+KAT成功、skip時は明示 | なし | 既存で同等以上 |
| `ci/test_plonky3.sh` | legacy package Rust test、archive、Node WASI、Node wasm-bindgen smoke、Nim wrapper、任意bench | Plonky3 fixed v1 | Rust/Nim native + Node WASI/JS | Nim native/WASI + Rust内部 + build gate | `plonky3_v1.hex`等 | Native/WASI検証、JS非依存 | Node WASI/wasm-bindgen固有 | 未移行（一部既存） |
| `ci/test_plonky3_application.sh` | 親gate: boundary/Rust/Nim/bundles/removed API/JS/ICP/fresh consumer/tamper | Plonky3 application | Rust/Nim native + Node/Chromium/Node WASI/PocketIC | Nim native/WASI + Rust + build gate | 生成AIR fixture | 親gateのS1/S2/S3再構成、skipなし | Chromium/Node/PocketIC/wasm-bindgen固有 | 追記: WASI は `bash ci/test_plonky3_app_wasi.sh` で 26/13/9/3/2/3 tests PASS、Bare は prover/verify-only final link PASS（imports 0、symbol closure）。旧 Web/ICP 部分は T07 で削除 |
| `ci/test_plonky3_application_ic.sh` | 7 AIR canister PocketIC検証/負例/measurements | Plonky3 application verify-only | Rust/Nim canister + PocketIC | Nim native/WASI + build/link gate | 生成AIR fixture | 検証/負例維持、ICP非主張 | PocketIC/ICP host固有 | 追記: WASI `verify_only` 2 + AIR 6/8/9 smoke 3 tests PASS、Bare verify-only final link PASS（prover symbol 0）。PocketIC gate は T07 で削除 |
| `ci/test_plonky3_application_web.sh` | Chromium Worker + Node/WASM + wasm32-wasip1 verifier | Plonky3 application | Node/Chromium/wasm-bindgen/Node WASI | Nim native/WASI + Rust | 生成AIR fixture | 全AIR検証/負例維持 | Chromium/Node/wasm-bindgen固有 | 追記: WASI gate へ移行済み（26/13/9/3/2/3 tests PASS）、旧 Web gate は T07 で削除 |
| `ci/test_plonky3_bundle_tamper.sh` | archive 1 byte改ざんでNim resolver fail-closed、復元で成功 | manifest/checksum resolver | Nim compile + build | build-time/Nim gate（維持） | 生成bundle | tamper時compile失敗、復元成功 | なし | 既存で同等以上 |
| `ci/test_plonky3_external_git_consumer.sh` | 公開Git SHAの外部consumerでRust/Nim/fresh AIR検証 | release/external consumer契約 | Rust/Nim + network + build | release consumer gate（T08、Network要否は別途） | 外部consumer source | 指定SHAでconsumer契約成功 | なし（外部consumer契約として維持検討） | 既存で同等以上 |
| `ci/test_plonky3_framework_boundary.sh` | package/dependency/source/archive/release/dist/Nim inventory境界監査 | Plonky3 framework境界 | Shell + Python + Rust metadata | build-time gate（維持） | allowlist、生成bundle | 違反0、source不変 | なし | 既存で同等以上 |
| `ci/test_plonky3_framework_boundary_compat.sh` | boundary auditをBash 3.2/現行Bashで正負fixture検証 | boundary audit harness | Bash + Python | build-time gate（維持） | 合成fixture | 全case期待どおり、Bash3.2互換 | なし | 既存で同等以上 |
| `ci/test_plonky3_fresh_air_consumer.sh` | fresh consumerのRust prover/verify-only、wasm check、bundle、Nim link/verify/負例 | fresh AIR consumer | Rust/Nim + build | Rust/Nim native（維持）、WASI/BareはT04/T06 | 生成fresh fixture | consumer独立、負例/改ざん拒否、passLなし | なし | 既存で同等以上 |
| `ci/test_plonky3_fresh_consumer.sh` | 外部置きconsumerのprove/verify/tamper/descriptor/sponge/SHA256 | application bundle consumer | Nim native + Rust + build | Nim native consumer（維持） | 生成Deposit/Spend fixture | consumer独立、passLなし、tamper拒否 | なし | 既存で同等以上 |
| `ci/test_plonky3_fresh_consumer_web.sh` | fresh AIRをChromiumでprove/verify、Native/Nim検証、negative/entropy failure | fresh AIR browser | Node/Chromium/wasm-bindgen | Nim native/WASI、Rust内部 | 生成fresh fixture | 検証/負例/entropy fail-closed維持 | Chromium/wasm-bindgen固有 | 未移行 |
| `ci/test_plonky3_minimal_deps.sh` | minimal dependency graph/size、Node export/API smoke | Plonky3 minimal | Rust build + Node/wasm-bindgen | build-time dependency/size gate（維持）+ Nim/WASI API検証 | Cargo tree、wasm size | graph/size契約、API export検証 | Node/wasm-bindgen固有 | 未移行（build部分は既存） |
| `ci/test_plonky3_removed_nim_api.sh` | removed module/typeのcompile-negative、provider/verify-only isolation | Nim API境界 | Nim compile-only/check | build-time/Nim compile gate（維持） | 合成bundle | 削除API不在、正負compile期待どおり | なし | 既存で同等以上 |
| `ci/test_poseidon1_wasm.sh` | Poseidon1 KAT native/Node WASI/WebAssembly | Poseidon1/BN254 | Rust native + Node WASI/JS | Nim native/WASI | inline KAT | 同一KAT/負例PASS | Node WASI/JS固有 | 未移行 |
| `ci/test_poseidon2_halo2_wasm.sh` | gate/IPA prove/verify native/Node WASI、負例digest/proof | Poseidon2 Halo2 gate | Rust native + Node WASI | Nim native/WASI、Rust内部 | 固定digest | prove/verify/負例PASS | Node WASI固有 | 未移行 |
| `ci/test_poseidon2_wasm.sh` | archive/symbol/native/Node WASI/WebAssembly KAT | Poseidon2/BN254 | Rust native + Node WASI/JS | Nim native/WASI + build gate | inline KAT | KAT/negative/負例PASS | Node WASI/JS固有 | 未移行 |
| `ci/test_release_archive_staging.sh` | staging/listing/manifest/checksum/symlink/duplicate/extra/policyの正負 | release archive契約 | Shell + Python + tar | build-time release gate（維持、T08共通化） | 合成bundle/tarball | 全正負case期待どおり | なし | 既存で同等以上 |
| `ci/test_release_consumer.sh` | 隔離Nimble install、3 target bundle、consumer build/run、legacy import拒否 | release consumer契約 | Rust/Nim + build（未接続だがREADME記載） | release consumer gate（T08、必須gateへ統合） | 生成bundle/consumer | passLなしlink、標準manifest隔離、legacy拒否 | なし | 既存で同等以上 |
| `ci/test_strict_gate_contract.sh` | strict gate validator、子失敗/timeout、parser、static契約 | CI fail-closed契約 | Shell + Node heredoc + stub | 新fail-closed contract（T05/T06/T08） | 合成report/log、stub cargo | 実Wasmer正常系+故意failure/trap/timeout/missing非0 | Node/旧JS gate report形式固有 | T07/T08 で `ci/test_fail_closed_contract.sh` の実実行・negative contract へ置換済み（35 項目 PASS、2026-12-16 実測、旧形式再現のみの PASS は禁止） |
| `ci/test_zakura.sh` | Zakura Rust/Nim test、external circuit、P2 runtime、umbrella | Zakura/Pasta | Rust/Nim native + Node/Chromium/Node WASI/PocketIC | Nim native/WASI + Rust + build gate | Zakura fixture/生成 | Native/WASI検証/改ざん拒否、JS/ICP非依存 | Browser/Node WASI/PocketIC固有 | 未移行（一部既存） |
| `ci/test_zakura_browser.sh` | cubicをChromium Workerでprepare/prove/verify、負例 | Zakura browser | Node/Chromium/wasm-bindgen | Nim native/WASI | inline/生成fixture | 機能/負例PASS、Worker保証は対象外 | Chromium/wasm-bindgen固有 | 未移行 |
| `ci/test_zakura_c_header.sh` | docs/zakura.h compile/link/runとmanifest一致 | Zakura C ABI | C + native | build-time/C ABI gate（維持） | `docs/zakura.h` | header/manifest一致、smoke成功 | なし | 既存で同等以上 |
| `ci/test_zakura_consumer.sh` | 外部Nim consumerのprepare/prove/verify/負例 | Zakura consumer | Nim native | Nim native consumer（維持） | 生成fixture | passLなしlink、負例拒否 | なし | 既存で同等以上 |
| `ci/test_zakura_external_runtime.sh` | C ABI/Nim/Node/Chromium/WASI/ICP P2 matrix | Zakura external circuit | Rust/Nim native + JS/Node WASI/PocketIC | Nim native/WASI + build/link gate | external circuit fixtures | Native/WASI検証/改ざん拒否、skipなし | Browser/Node WASI/PocketIC固有 | 未移行 |
| `ci/test_zakura_isolation.sh` | minimal,zakura archive/manifest/symbol isolation | Zakura isolation | Rust build | build-time gate（維持） | 一時bundle | 他方式のarchive/symbol不在 | なし | 既存で同等以上 |
| `ci/test_zakura_release_tarball.sh` | Zakura bundleのrelease tarball staging/listing | Zakura release契約 | build | build-time gate（維持） | 一時tarball | manifest/checksum/archive包含検証 | なし | 既存で同等以上 |
| `ci/test_zakura_verifyonly.sh` | verify-only capability unit、archive/manifest/symbol閉包 | Zakura verify-only | Rust build | build-time gate（維持） | 一時bundle | prover内部symbol不在、root契約一致 | なし | 既存で同等以上 |
| `ci/test_zakura_wasm_archive.sh` | unknown-unknown/wasip1でarchive build/split | Zakura wasm archive | Rust build | build-time gate（S3、維持） | Cargo staging | 両targetでmanifest/root検証 | なし（build-only維持） | 既存で同等以上 |
| `ci/test_zakura_web.sh` | wasm-bindgen Node adapterでprepare/prove/verify/verifyPinned | Zakura Node adapter | Node + wasm-bindgen | Nim native/WASI | 生成fixture | 同一検証/負例PASS | Node/wasm-bindgen adapter固有 | 未移行 |
| `ci/bench_groth16_bls12381.sh` | BLS native setup/prove/verify bench | BLS prover性能 | Rust native | Native bench（手動、維持） | 固定seed fixture | 手動計測のみ | なし | 既存で同等以上 |
| `ci/bench_groth16_bls12381_targets.sh` | Node/Chromium/PocketIC含むBLS性能計測 | BLS browser/ICP性能 | Node/Chromium/Node WASI/PocketIC | Native Nim/Rust bench（手動）へ縮小、Browser/ICP計測廃止 | 生成鍵/fixture | Nativeのみ計測、Browser/ICP数値主張なし | Browser/Node WASI/PocketIC固有 | 未移行 |
| `ci/bench_zakura.sh` | Zakura native prepare/prove/verify計測 | Zakura性能 | Rust native | Native bench（手動、維持） | inline | 手動計測のみ | なし | 既存で同等以上 |
| `ci/bench_zakura_matrix.sh` | Zakura cold/warm/k/params matrix計測 | Zakura性能 | Rust native | Native bench（手動、維持） | inline | 手動計測のみ | なし | 既存で同等以上 |
| `ci/benchmarks_branch85.sh` | Poseidon1/2、Halo2 IPA native bench/RSS | ZKP性能 | Rust native | Native bench（手動、維持） | inline | 手動計測のみ | なし | 既存で同等以上 |
| `ci/benchmarks_branch88.sh` | Halo2 IPA scaling/composite/Poseidon比較 native bench | ZKP性能 | Rust native | Native bench（手動、維持） | inline | 手動計測のみ | なし | 既存で同等以上 |
| `ci/benchmarks_halo2_range_lookup.sh` | RangeLookup vs bit-decomposition native bench + 任意Node WASI smoke | Range lookup性能 | Rust native + 任意Node WASI | Native bench（手動）+ Nim WASI必要時 | 生成probe | 手動計測、Node依存除去 | Node WASI計測経路固有 | 未移行（native部分既存） |
| `ci/benchmarks_halo2_range_lookup_sweep.sh` | RangeLookup sweep native bench + 任意Node WASI smoke | Range lookup性能 | Rust native + 任意Node WASI | Native bench（手動）+ Nim WASI必要時 | 生成probe | 手動計測、Node依存除去 | Node WASI計測経路固有 | 未移行（native部分既存） |
| `ci/test_wasi.sh` | Wasmer 7.6.0 + WASI SDK 35のWASI runner（T01作業中に並行T05実装が未コミット追加） | SHA-256 smoke / exec-smoke / 故意failure / 任意Nim suite | 新規: Native Nim compile + Wasmer WASI | Nim WASI（S2、T05/T08で正式統合） | `ci/wasi/sha256_smoke.nim`, `ci/rustcrypto_exec_smoke.nim`, `ci/wasi_smoke_fail.nim`, `tests/fixtures/` | 正常KAT PASS、故意failure/trap/timeout/missingが非0、0 tests失敗 | なし（新規runner維持） | 追記: T05/T08 で実測・統合済み。`--env`/`--app-arg`/`--require-symbol`、resolver ベースの manifest 解決（dist bundle 対応）を追加。既定 suite は algorithm 220 / roots 20 tests PASS |

## 7. Nim テストスイートのマッピング（`tests/` 全 58 ファイル）

既存 Nim テストは Native の正規面として維持し、T04 で同じファイル/suite/fixture を
WASI inventory に含める。profile 条件付き import（`tests/test_algorithm.nim`）は
capability table と明示 runner の対象一致を T04 で確認する。

対象ファイル（全 58、suite 名は `docs/engineering/test-execution-inventory.md` §5.1 と下表）:
`tests/algorithm/test_aesgcm.nim`, `tests/algorithm/test_aesgcmsiv.nim`,
`tests/algorithm/test_argon2.nim`, `tests/algorithm/test_bcrypt.nim`,
`tests/algorithm/test_blake2.nim`, `tests/algorithm/test_bls.nim`,
`tests/algorithm/test_bn254.nim`, `tests/algorithm/test_bn254_field.nim`,
`tests/algorithm/test_chacha20poly1305.nim`, `tests/algorithm/test_ed25519.nim`,
`tests/algorithm/test_field_profile.nim`, `tests/algorithm/test_groth16.nim`,
`tests/algorithm/test_groth16_bls12381.nim`,
`tests/algorithm/test_groth16_bls12381_prover.nim`,
`tests/algorithm/test_groth16_prover.nim`, `tests/algorithm/test_halo2.nim`,
`tests/algorithm/test_halo2_ipa.nim`, `tests/algorithm/test_halo2_ipa_umbrella.nim`,
`tests/algorithm/test_halo2_multi.nim`, `tests/algorithm/test_halo2_umbrella.nim`,
`tests/algorithm/test_hkdf.nim`, `tests/algorithm/test_hmac.nim`,
`tests/algorithm/test_hpke.nim`, `tests/algorithm/test_lean_sphincs.nim`,
`tests/algorithm/test_lean_vm.nim`, `tests/algorithm/test_lean_xmss.nim`,
`tests/algorithm/test_p256.nim`, `tests/algorithm/test_p384.nim`,
`tests/algorithm/test_passwordhash.nim`, `tests/algorithm/test_pbkdf2.nim`,
`tests/algorithm/test_pem.nim`, `tests/algorithm/test_pkcs8.nim`,
`tests/algorithm/test_plonk.nim`, `tests/algorithm/test_plonky2.nim`,
`tests/algorithm/test_plonky3_app.nim`,
`tests/algorithm/test_plonky3_app_coexistence.nim`,
`tests/algorithm/test_plonky3_app_provider.nim`,
`tests/algorithm/test_plonky3_app_typed.nim`,
`tests/algorithm/test_plonky3_app_verify_only.nim`,
`tests/algorithm/test_poseidon.nim`, `tests/algorithm/test_poseidon2.nim`,
`tests/algorithm/test_poseidon2_umbrella.nim`, `tests/algorithm/test_rsa.nim`,
`tests/algorithm/test_schnorr.nim`, `tests/algorithm/test_scrypt.nim`,
`tests/algorithm/test_secp256k1.nim`,
`tests/algorithm/test_secp256k1_ecdsa_der.nim`,
`tests/algorithm/test_sha256.nim`, `tests/algorithm/test_sha3.nim`,
`tests/algorithm/test_x509.nim`, `tests/algorithm/test_zakura.nim`,
`tests/algorithm/test_zkp_scheme_separation.nim`,
`tests/hpke_interop.nim`, `tests/test_algorithm.nim`,
`tests/test_bitcoin.nim`, `tests/optin/test_bulletproofs_r1cs.nim`,
`tests/test_ethereum.nim`, `tests/test_jwt.nim`, `tests/test_lightning.nim`

| 旧ファイル・ケースID / job・task名 | 検証内容 | 対象API/feature | 現行runtime | 移行先 | fixture | 受入条件 | 廃止理由（環境固有のみ） | 証跡/status |
|---|---|---|---|---|---|---|---|---|
| `tests/algorithm/test_sha256.nim` (`sha256`), `test_sha3.nim` (`sha3 and keccak`), `test_blake2.nim` (`blake2`) | KAT、empty/boundary、NULL pointer、短buffer拒否、署名連携 | SHA-256/SHA3/Keccak/BLAKE2 | Native (Nim) | Nim native（維持）+ Nim WASI（T04/T05） | inline RFC/NISTベクタ | 同一assertionと負例がNative/WASIでexit 0、0 test不可 | なし（維持） | 追加実装フェーズで実測同期済み（capability table 参照） |
| `test_hmac.nim` (`hmac`), `test_hkdf.nim` (`hkdf`), `test_pbkdf2.nim` (`pbkdf2`), `test_scrypt.nim` (`scrypt`), `test_argon2.nim` (`argon2`), `test_passwordhash.nim` (`password-hash`), `test_bcrypt.nim` (`bcrypt`) | RFC/PHC/KAT、NULL/空入力、短buffer、malformed拒否 | MAC/KDF/password hashing | Native (Nim) | Nim native + Nim WASI | inline RFC/PHCベクタ | 正例/異常系をNative/WASIでPASS | なし | 追加実装フェーズで実測同期済み（capability table 参照） |
| `test_aesgcm.nim` (`aes-gcm`), `test_aesgcmsiv.nim` (`aes-gcm-siv`), `test_chacha20poly1305.nim` (`chacha20poly1305`), `test_hpke.nim` (`RFC 9180 HPKE Base`), `tests/hpke_interop.nim` | AEAD NIST/RFC KAT、tamper tag拒否、HPKE vector/roundtrip/entropy/secret clear、interop | AEAD/HPKE | Native (Nim) | Nim native + Nim WASI | inline RFC/NISTベクタ、`tests/fixtures/hpke/base.json` | 暗号文/tag/AAD/wrong recipient拒否、HPKE KATを両targetでPASS | なし | 追加実装フェーズで実測同期済み（capability table 参照） |
| `test_secp256k1.nim` (`secp256k1`), `test_secp256k1_ecdsa_der.nim` (`secp256k1 ecdsa der`), `test_schnorr.nim` (`schnorr`), `test_ed25519.nim` (`ed25519`), `test_p256.nim` (`p256`), `test_p384.nim` (`p384`), `test_rsa.nim` (`rsa`), `test_x509.nim` (`x509`), `test_pem.nim` (`pem-rfc7468`), `test_pkcs8.nim` (`pkcs8`), `test_bls.nim` (`bls12-381`) | 鍵導出/署名/検証KAT、DER/PEM/PKCS#8/X.509 roundtrip、tamper/malformed/length拒否 | 楕円曲線署名、RSA、X.509、鍵エンコーディング、BLS | Native (Nim) | Nim native + Nim WASI | inline RFC/NISTベクタ、Rust fixture鍵 | 正例/tamper/不正入力拒否をNative/WASIでPASS | なし | 追加実装フェーズで実測同期済み（capability table 参照） |
| `test_bitcoin.nim` (`bitcoin`), `test_ethereum.nim` (`ethereum`), `test_jwt.nim` (`jwt`), `test_lightning.nim` (`lightning`) | メッセージハッシュ、署名/検証、marker API roundtrip | 高レベルプロトコルAPI | Native (Nim) | Nim native + Nim WASI | inline vector | 正例/tamper/roundtripをNative/WASIでPASS | なし | 追加実装フェーズで実測同期済み（capability table 参照） |
| `test_field_profile.nim` (`field profile codec`), `test_bn254_field.nim` (`bn254 field-only`), `test_bn254.nim` (`bn254`) | canonical長さ/boundary、profile分離、hex、G1/G2 validation、unknown profile拒否 | field_profile、BN254 field/curve（opt-in） | Native (Nim) | Nim native + Nim WASI（capabilityに従う） | inlineベクタ | profile分離と非canonical拒否を両targetでPASS | なし | 追記: R10.5 delta で field-only 40 tests（field 22 + field-profile 12 + inventory 6）が Native/WASI とも PASS。legacy は Native 114 / WASI 110 tests（delta: 共通/root は release 標準 240 cases で代替）。Bare は bn254-legacy / bn254-field-only とも Build-only PASS（imports 0） |
| `test_groth16.nim` (`groth16 bn254`), `test_groth16_prover.nim` (`Groth16 prover`), `test_plonk.nim` (`plonk bn254`), `test_halo2.nim` (`halo2 kzg bn254`), `test_halo2_multi.nim`, `test_halo2_umbrella.nim`, `test_halo2_ipa.nim`, `test_halo2_ipa_umbrella.nim`, `test_zkp_scheme_separation.nim` | fixture検証、proof/VK/public input/tag/compact magic改ざん拒否、prover roundtrip/lifecycle、scheme分離 | BN254 legacy ZKP（opt-in） | Native (Nim) | Nim native + Nim WASI（capabilityに従う）+ Rust内部 | `tests/fixtures/*_bn254*.hex`、`halo2_*`, `plonk_bn254_v1.hex` | 既存の正例/負例/分離契約を維持 | なし | 追記: R10.5 delta の `bn254_legacy_suite` が同じ共有 source を直接 import し Native 114 / WASI 110 tests PASS（prover の wasm 除外は明示維持、未変更 common/root は release 標準 240 Native / 240 WASI cases で代替）。Bare は Build-only PASS（961,304 bytes、imports 0、`rustcrypto_bn254_g1_validate` + Halo2 KZG 4 symbols、#121 K5 追加後） |
| `test_poseidon.nim` (`poseidon bn254`), `test_poseidon2.nim` (`poseidon2 bn254`), `test_poseidon2_umbrella.nim` | KAT、arity/length/order分離、非canonical拒否、umbrella export | Poseidon1/2（legacy field-only） | Native (Nim) | Nim native + Nim WASI | inline KAT | KATと負例を両targetでPASS | なし | 追記: R10.5 delta で field-only 40 tests、legacy Native 114 / WASI 110 tests PASS（同じ共有 KAT/負例、未変更 common/root は release 標準 240 cases で代替）。Bare は bn254-legacy / bn254-field-only とも Build-only PASS（imports 0） |
| `test_plonky2.nim` (`plonky2 goldilocks`) | fixture検証、mismatch/modified/truncated拒否 | Plonky2/Goldilocks | Native (Nim) | Nim native + Nim WASI | `tests/fixtures/plonky2_v1.hex` | 正例/負例を両targetでPASS | なし | 追加実装フェーズで実測同期済み（capability table 参照） |
| `test_plonky3_app.nim`, `test_plonky3_app_coexistence.nim`, `test_plonky3_app_provider.nim`, `test_plonky3_app_typed.nim`, `test_plonky3_app_verify_only.nim` | AIR identity/descriptor/envelope、negatives、PRF/digest、provider coexistence、verify-only capability | Plonky3 application/framework | Native (Nim) | Nim native + Nim WASI（capability表で非対応明示可）、Rust内部 | `tests/fixtures/plonky3_v1.hex`、example生成fixture | 正例/負例/capability契約を維持 | なし | 追記: WASI は `bash ci/test_plonky3_app_wasi.sh` で 26/13/9/3/2/3 tests PASS、Bare は prover/verify-only final link PASS（imports 0、symbol closure） |
| `test_groth16_bls12381.nim`, `test_groth16_bls12381_prover.nim` | verifier/prover KAT、Poseidon/Merkle/PRF、改ざん/非canonical/resource cap、prepared key lifecycle、clearWitness | Groth16/BLS12-381 v2 | Native (Nim) | Nim native + Nim WASI（capability表） + Rust内部 | `tests/fixtures/groth16_bls12381_*.hex` | KAT/負例/lifecycle/zeroization相当を維持 | なし | 追記: WASI verifier 15 / prover 21 tests PASS（prover は `__wasi_random_get`）。Bare は verifier Build-only PASS（455,558 bytes、imports 0、必須 5 symbols）、prover Unsupported |
| `test_zakura.nim` (`Zakura`) | profile/circuit shape、cubic/Poseidon/range/Merkle/note roundtrip、tamper、released handle、invalid k | Zakura/Pasta | Native (Nim) | Nim native + Nim WASI、Rust内部 | inline/生成fixture | roundtrip/負例/handle lifecycleを両targetでPASS | なし | 追記: WASI 11 tests PASS。Bare は Build-only PASS（75,210 bytes、imports 0、必須 7 symbols） |
| `tests/optin/test_bulletproofs_r1cs.nim`（旧 `tests/test_bulletproofs_r1cs.nim`、`Bulletproofs R1CS inspect`, `Bulletproofs R1CS proof envelopes`） | metadata/旧形式拒否、proof envelope、range128、tamper/context/public/proof拒否、witness長 | Bulletproofs R1CS | Native (Nim) | Nim native + Nim WASI、Rust内部 | `rustcrypto-ffi/examples/support/bulletproofs_fixture.rs` | 正例/負例を両targetでPASS | なし | 追記: default Nimble discovery から除外、missing define は compile error（負例 PASS）、Native/WASI 12 tests PASS（structured validator）、fresh interop 2 cases 両方向 PASS、Bare archive coverage 26/26 PASS（imports 0） |
| `test_lean_sphincs.nim`, `test_lean_xmss.nim`, `test_lean_vm.nim` | KAT、署名/検証、tamper、durable state/crash/cross-process、rollback limitation、recursive aggregation | leanSPHINCS/XMSS/VM（opt-in） | Native (Nim) | Nim native（Native-onlyをcapability表に明記）、Rust内部 | inline/生成状態 | Native test維持、WASI非対応理由と代替を明記 | なし | 既存で同等以上（Native既存、WASI非対応扱い） |
| `tests/test_algorithm.nim`, `tests/config.nims`, `tests/utils.nim`, `tests/algorithm/utils.nim` | 条件付きsuite import集約、path設定、ヘルパー | テストinventory基盤 | Native (Nim) | 共通inventory（T04）+ WASI runner明示対象 | なし | auto discoveryと明示runnerの対象一致、0 test失敗 | なし | 既存（Native集約、WASI共通化未実装） |

## 8. Rust 内部検証と examples のマッピング

Nim 公開 API から観測できない内部不変条件、FFI raw pointer 安全性、panic境界、
secret zeroization、cache/handle lifecycle、codec/property/fuzz、feature/symbol閉包は
Rust または build-time gate に残す。Nim が同等以上を検証する場合は重複追加しない。

Rust テスト対象（全 18）:
`rustcrypto-ffi/tests/bulletproofs_r1cs.rs`,
`rustcrypto-ffi/tests/field_profile_boundaries.rs`,
`rustcrypto-ffi/tests/groth16_bls12381_ffi.rs`,
`rustcrypto-ffi/tests/groth16_bls12381_fuzz.rs`,
`rustcrypto-ffi/tests/groth16_bls12381_hash.rs`,
`rustcrypto-ffi/tests/groth16_bls12381_pk_decode_negative.rs`,
`rustcrypto-ffi/tests/groth16_bls12381_prepared_memory.rs`,
`rustcrypto-ffi/tests/groth16_bls12381_prepared_stress.rs`,
`rustcrypto-ffi/tests/groth16_bls12381_prover.rs`,
`rustcrypto-ffi/tests/groth16_bls12381_reject.rs`,
`rustcrypto-ffi/tests/groth16_prover.rs`,
`rustcrypto-ffi/tests/halo2_ipa_codec_robustness.rs`,
`rustcrypto-ffi/tests/halo2_multi_fixture.rs`,
`rustcrypto-ffi/tests/halo2_robustness.rs`,
`rustcrypto-ffi/tests/plonky3_prf.rs`,
`rustcrypto-ffi/tests/plonky3_prf_independent_kat.rs`,
`rustcrypto-ffi/tests/zakura_application.rs`,
`rustcrypto-ffi/tests/zakura_codec_props.rs`

examples テスト対象（全 27）:
`examples/bls12381-hash-poc/tests/bridge_lifecycle.rs`,
`examples/bls12381-hash-poc/tests/neptune_poc.rs`,
`examples/bls12381-hash-poc/tests/reference_kat.rs`,
`examples/halo2-ipa-external-circuit/tests/adapter.rs`,
`examples/hmac-sha256-poc/tests/native_kat.rs`,
`examples/hmac-sha256-poc/tests/r1cs_prf.rs`,
`examples/plonky3-external-air/tests/cubic_air.rs`,
`examples/plonky3-external-air/tests/descriptor_provenance.rs`,
`examples/plonky3-external-air/tests/hash_bearing_composite.rs`,
`examples/plonky3-external-air/tests/prf.rs`,
`examples/plonky3-external-air/tests/prf_unit_real.rs`,
`examples/plonky3-external-air/tests/spend_u128.rs`,
`examples/plonky3-external-air/tests/spend_u128_prf.rs`,
`examples/plonky3-external-air/tests/spend_u128_prf_ffi.rs`,
`examples/plonky3-external-air/tests/spend_u128_prf_matrix.rs`,
`examples/plonky3-fresh-consumer/tests/descriptor_contract.rs`,
`examples/plonky3-fresh-consumer/tests/ffi_contract.rs`,
`examples/plonky3-fresh-consumer/tests/prover_contract.rs`,
`examples/plonky3-fresh-consumer/tests/verify_only.rs`,
`examples/zakura-external-circuit/tests/external_circuit.rs`,
`examples/zakura-external-circuit/tests/ffi.rs`,
`examples/zakura-external-circuit/tests/prf.rs`,
`examples/zakura-external-circuit/tests/prf_independent_kat.rs`,
`examples/zakura-external-circuit/tests/prf_real.rs`,
`examples/zakura-external-circuit/tests/two_path_u128.rs`,
`examples/zakura-external-circuit/tests/two_path_u128_prf.rs`,
`examples/zakura-external-circuit/tests/two_path_u128_prf_matrix.rs`

| 旧ファイル・ケースID / job・task名 | 検証内容 | 対象API/feature | 現行runtime | 移行先 | fixture | 受入条件 | 廃止理由（環境固有のみ） | 証跡/status |
|---|---|---|---|---|---|---|---|---|
| `rustcrypto-ffi/tests/field_profile_boundaries.rs` | canonical長さ/boundary、null/unknown profile、独立reference照合、panic耐性 | field_profile FFI | Rust native | Rust（維持） | 生成/固定ベクタ | 全positive/negative/no-panic | なし | 既存で同等以上（Rust内部） |
| `rustcrypto-ffi/tests/bulletproofs_r1cs.rs` | 全fixture proof/statement binding、独立evaluator、range/sum/swap負例、parser/envelope | Bulletproofs FFI/codec | Rust native | Rust（維持） | 生成fixture | 正例/負例/parser拒否 | なし | 既存で同等以上（Rust内部） |
| `rustcrypto-ffi/tests/groth16_prover.rs` | Poseidon arity、setup/prove/負例、null entropy/output、callback失敗、Merkle32 | Groth16/BN254 prover FFI | Rust native | Rust（維持） | 生成回路/固定ベクタ | 正例/負例/no-panic/no-output破壊 | なし | 既存で同等以上（Rust内部） |
| `rustcrypto-ffi/tests/groth16_bls12381_ffi.rs`, `..._prover.rs`, `..._reject.rs`, `..._hash.rs` | C ABI setup/prove/verify、PRF/entropy callback失敗、tamper/不正key/circuit、Poseidon/Merkle gadget、v1削除拒否 | Groth16/BLS internal/FFI | Rust native | Rust（維持） | 生成/固定ベクタ | 正例/負例/fail-closed | なし | 既存で同等以上（Rust内部） |
| `rustcrypto-ffi/tests/groth16_bls12381_fuzz.rs` | random/boundary入力、PRF mutation、resource cap、parser耐性 | parser/codec/FFI | Rust native | Rust（維持） | 固定seed/corpus | no panic、非canonical/不正拒否 | なし | 既存で同等以上（Rust内部） |
| `rustcrypto-ffi/tests/groth16_bls12381_pk_decode_negative.rs`, `..._prepared_memory.rs`, `..._prepared_stress.rs` | PK decode負例、prepared handle cap/メモリ会計/release/clear/race、leakなし、in-flight保持 | prepared key C ABI/lifecycle | Rust native | Rust（維持） | 生成PK/fixture | handle/memory戻り、leakなし、負例拒否 | なし | 既存で同等以上（Rust内部） |
| `rustcrypto-ffi/tests/halo2_robustness.rs`, `halo2_multi_fixture.rs`, `halo2_ipa_codec_robustness.rs` | null/length/truncated/trailing、非canonical、mutation fuzz、magic/circuit id、multi fixture、verify-only | Halo2/FFI/codec | Rust native | Rust（維持） | halo2 fixtures/生成mutation | no panic、status/負例契約 | なし | 既存で同等以上（Rust内部） |
| `rustcrypto-ffi/tests/plonky3_prf.rs`, `plonky3_prf_independent_kat.rs` | PRF KAT/独立reference、AIR負例、canonical transport、constraint count、key policy | Plonky3 PRF内部 | Rust native | Rust（維持） | 固定/独立KAT | 独立reference一致、mutation拒否 | なし | 既存で同等以上（Rust内部） |
| `rustcrypto-ffi/tests/zakura_codec_props.rs`, `zakura_application.rs` | codec property/random/truncated/境界、deposit/spend/withdraw fixture | Zakura codec/application | Rust native | Rust（維持） | 生成fixture | no panic、正例/負例 | なし | 既存で同等以上（Rust内部） |
| `rustcrypto-ffi/src` の `#[cfg(test)]` 72ファイル（`aead_common.rs`〜`zakura/registry.rs`、棚卸し文書§6.2に全件） | module単位のKAT/境界/内部API/panic/FFI/codec/feature/zeroization等の内部検証 | Rust内部不変条件 | Rust native（必要時`cargo test --lib`） | Rust（維持。Nim観測可能なものはNim参照を記録し重複最小化） | inline/固定ベクタ | 内部不変条件の維持、Nim非観測範囲を削除しない | なし | 既存で同等以上（Rust内部） |
| `examples/bls12381-hash-poc/tests/*`, `examples/hmac-sha256-poc/tests/*` | H0d Neptune/Filecoin Poseidon bridge/lifecycle/independent KAT、H3 HMAC native/R1CS | PoC/Hash gadget | Rust native | Rust（維持、PoC/非日常） | 固定ベクタ | 正例/負例/reference一致 | なし | 既存で同等以上（Rust内部） |
| `examples/plonky3-external-air/tests/*` | cubic/descriptor/PRF/spend_u128/PRF matrix/FFI、negatives | 外部AIR example | Rust native | Rust（例示consumer）+ Nim対応テスト | 生成fixture | 正例/負例/独立検証 | なし | 既存で同等以上 |
| `examples/plonky3-fresh-consumer/tests/*` | descriptor/ffi/prover/verify-only契約 | fresh AIR consumer | Rust native | Rust（consumer例）+ Nim consumer | 生成fixture | prover/verify-only分離、負例 | なし | 既存で同等以上 |
| `examples/plonky3-legacy-air` inline tests | legacy codec/constraint/e2e/refactor/fuzz | legacy AIR package | Rust native | Rust（legacy regression維持） | fixture/生成 | 既存Nim legacy regressionと整合 | なし | 既存で同等以上 |
| `examples/zakura-external-circuit/tests/*` | external circuit/FFI/PRF/independent KAT/two-path/matrix | external circuit example | Rust native | Rust（consumer例） | 生成fixture | 正例/負例/独立KAT | なし | 既存で同等以上 |
| `examples/halo2-ipa-external-circuit/tests/adapter.rs` | external ChainCircuit adapter | external circuit example | Rust native（concurrent WorkerはJS側） | Rust（native検証維持）+ Nim/WASI（T04） | `halo2_ipa_external_chain.hex` | adapter検証/負例 | なし | 既存で同等以上 |
| `examples/plonky3-nim-ic-verifier/`, `examples/lean-pq/lean_pq.nim` | Nim→freestanding C→Wasm link参考、lean外部consumer参考 | T06/外部consumer参考 | Nim/C/build | T06参考として維持（非JS） | example source | final link/symbol検証の参考に利用 | なし | 既存（参考実装） |

## 9. 明示的な非カバーと保存必須契約

### 9.1 新方針でカバーしない（保証を主張しない）

- Browser Web Worker、`SharedArrayBuffer`、COOP/COEP、マルチスレッドprover、
  モバイルSafari/Android、Chrome以外のブラウザ実行保証。
- Web Crypto `getRandomValues` のブラウザ実装差、JS/WASM境界の所有権・
  メモリ計測・Worker `inWorker` 観測。
- PocketIC/ICP host API、canister instruction/cycle、ICP mainnet、canister実行保証。
  既存 ICP integration を必須の公開契約と判断する場合は非JSの別 Issue で扱う。
- `wasm32-unknown-unknown` の機能実行PASS（S3はbuild/link/validationのみ）。
  Browser/Node/unknown-unknown runtimeの代替としてWasmer/WASIを主張しない。
- Linux/macOS以外のnative、macOSでのwasm cross-build必須化。
- snarkjs/circom の外部ベクタ再生成をテスト必須手順にすること（T09で手順を分離）。

### 9.2 保存必須（移行中・移行後に欠落を許さない）

- **KAT/正例**: SHA-256("abc")、RFC/NIST/HPKE vector、BLS/Groth16/Zakura/Plonky3/PRF
  独立KAT、Nim/WASI同一期待値。証跡: `tests/algorithm/test_*.nim`,
  `rustcrypto-ffi/tests/*kat*.rs`, `tests/fixtures/*`。
- **Security/negative tests**: 空/境界長、NULL/invalid pointer、有効バッファでの拒否、
  tamper proof/tag/signature/public input/witness/VK/PK/descriptor/codec拒否、
  malformed/truncated/non-canonical拒否。証跡: 各Nim suiteのnegative test、
  `*_reject.rs`, `*_fuzz.rs`, `halo2_*_robustness.rs`, `zakura_codec_props.rs`。
  T07で旧gateを消す前に、対応するNative/WASI/Nim検証またはRust保持の対応表を閉じる。
- **Feature/symbol closure**: verify-onlyにprover symbol/依存を混入させない、
  archive分離/未使用symbol不在、root ownership、framework boundary、
  minimal dependency境界。証跡: `ci/test_archive_split.sh`,
  `test_feature_contract.sh`, `test_field_profiles*.sh`, `test_zakura_isolation.sh`,
  `test_zakura_verifyonly.sh`, `test_plonky3_framework_boundary.sh`,
  `test_plonky3_removed_nim_api.sh`, `test_plonky3_fresh_air_consumer.sh`。
- **Archive/manifest/checksum**: `librust_crypto_ffi_<id>.a` と
  `librust_crypto_ffi_common.a`、schema/target/profile、checksum、旧集約`.a`不在、
  stagingのfail-closed検査。証跡: `ci/validate_rustcrypto_ffi_bundle.sh`,
  `ci/check_release_archive_listing.sh`, `ci/test_release_archive_staging.sh`,
  `ci/test_plonky3_bundle_tamper.sh`, `rustcrypto-ffi/tools/build_archives.py`。
- **Release consumer**: 隔離Nimble install、passLなしresolve/link、標準bundleの
  BN254隔離、legacy opt-in分離、両OS/両wasm targetの配布物。証跡:
  `ci/test_release_consumer.sh`, `ci/test_zakura_consumer.sh`,
  `ci/test_zakura_release_tarball.sh`, `release.yml`, `docs/release-artifacts.md`。
- **Tamper rejection**: 暗号文/tag/署名/proof/public input/VK/PK/descriptor改ざん拒否、
  checksum tamperでのcompile失敗。Rust/Nimの既存negativeを維持し、
  JS adapterのみにあった負例もNim/Rustへ列挙して移植する。
- **RNG fail-closed**: entropy callback/供給失敗で決定論seedへfallbackしない、
  outputを壊さない、handle/memory leakなし。証跡:
  `rustcrypto-ffi/tests/groth16_bls12381_ffi.rs` のentropy callback失敗、
  `groth16_prover.rs` のnull/callback失敗、`groth16_bls12381_prepared_stress.rs`、
  `web/plonky3-external-air/entropy-failure-worker.mjs` と
  `web/zakura-external-circuit/entropy-failure-worker.mjs` の相当ケースをNim/Rust
  test-only注入へ移す（Browser実行自体は廃止）。
- **Zeroization/secret handling**: `clearWitness`, `clearSecretKey`,
  prepared key `clearPrepared`/release、HPKE secret clear、PRF/Nim witness clear、
  secret非ログ。証跡: `tests/algorithm/test_hpke.nim`,
  `test_groth16_bls12381_prover.nim`, `test_zakura.nim`,
  `docs/engineering/prf-secret-handling.md`, 各Rust内部テスト。
- **Lifecycle**: prepared handleのcap(8)/memory cap/release/clear/use-after-release拒否、
  in-flight保持、rolling state/XMSS durable state/crash/exhaustion、cache cold/warm、
  並行prepare/prove/release。証跡: `test_groth16_bls12381_prover.nim`,
  `test_lean_xmss.nim`, `test_zakura.nim`, `groth16_bls12381_prepared_*.rs`。
- **FFI/ABI/panic境界**: C ABI型、panic漏出なし、raw pointer/length契約、
  malformed serialization、fuzz。証跡: `rustcrypto-ffi/tests/*`, src unit tests。
- **Fail-closed runner契約**: runner/toolchain/target/archive/fixture/report欠落、
  0 tests、skip、timeoutを成功扱いしない。実WasmerのSHA-256 KAT正常PASSと
  故意failure/trap/timeoutが非0になるcontract testをT05/T06/T08で必須化。

## 10. 移行依存関係

要求された依存関係を明示する。

```text
T01 (棚卸し/coverage mapping) ──> T07 (JSテスト基盤撤去)
T01 ──> T02/T03/T04/T05/T06/T08/T09 の入力
T02 (WASI最小PoC: 実Wasmer SHA-256 + failure propagation)
T03 (build/profile管理: target/feature切替、archive検証、vendor同期)
T02 + T03 ──> T04 (共通Nimスイート/inventory/fixture/capability)
T02 + T03 ──> T05 (Wasmer runner + fail-closed contract)
T02 + T03 ──> T06 (Bare Wasm build/link gate)
T02 + T03 ──> T08 (CI/Nimble/release再構成)
T02 + T03 ──> T09 (文書・サポート表・runbook)
T04 + T05 + T06 ──> T07 (代替検証確立後にのみ旧JS/ICP gateを削除)
T04 + T05 + T06 ──> T08 の必須gate確定
T07 + T08 ──> T09 の最終文書同期/最終監査
```

| 依存元 | 依存先 | 内容 | 現時点の状態 |
|---|---|---|---|
| T01 | T07 | coverage mapping完成と未分類/未移植ゼロの確認が旧gate削除の前提 | 本書で棚卸し完了。T07 の JS/ICP 撤去は実施済み（`js-test-removal-report.md`） |
| T01 | T02-T06, T08, T09 | 旧テスト/実行経路の全件一覧とfixture/受入条件の基準 | 本書と `test-execution-inventory.md` を作成 |
| T02 | T04/T05 | 実Wasmerで動く最小構成（Nim flags/WASI SDK/toolchain固定/SHA-256 KAT/故意failure非0）が共通Nim suiteとrunnerの前提 | 実装・実測済み（S1/S2 実 Wasmer PASS、負例は fail-closed contract PASS） |
| T03 | T04/T05/T06/T08/T09 | target/profile別archive build/split/validate/vendor同期と汚染防止が全S1/S2/S3/releaseの基盤 | `ci/build_test_archives.sh` 実装・全 profile 検証済み |
| T04 | T05/T06/T07/T08 | 共通Nim suite/inventory/fixture/capability/RNG注入/proof相互検証 | structured validator / 共通 suite / 全 opt-in / fresh proof interop 実測済み（`proof-interop-coverage.md`） |
| T05 | T06/T07/T08 | Wasmer runnerとfail-closed contract（0 tests/skip/timeout/trap/欠落） | `ci/test_wasi.sh` 実装・全 suite と fail-closed 負例 PASS |
| T06 | T07/T08 | Bare Wasm final link/wasm検証/import allowlist/verify-only symbol closure | `ci/build_wasm.sh`、archive coverage 全 8 profile PASS、verify-only policy 実装・検証済み |
| T07 | T08/T09 | JS/Node/npm/Playwright/wasm-bindgen/Node WASI/PocketIC実行経路の撤去（保持する外部consumer sourceは分離） | 撤去済み（`js-test-removal-report.md`） |
| T08 | T09 | `nimble test`/`testWasi`/`buildWasm`、CI/release、共通helper、必須check名 | 実装・ローカル検証済み。GitHub Actions 実行と required check 更新は R09 blocker |
| T02/T03 | T09 | 固定toolchain/WASI flags/fixture/サポート表/runbookの実測値 | `ci/toolchain.env` を正規値に文書・workflow・Dockerfile を同期済み |

## 11. 残存 JS / ICP 実行経路（テスト専用か外部consumer例か）

T07 で撤去・分離するまで残存する全 JS/ICP 実行経路の分類。この一覧は
`docs/engineering/test-execution-inventory.md` §7 の全 57 JS ファイルと
ICP driver を網羅する。

| 経路 | ファイル/コマンド | 分類 | 扱い |
|---|---|---|---|
| Node WASI Halo2 smoke | `ci/halo2_wasm_smoke.mjs`, `ci/halo2_ipa_wasm_smoke.mjs` | テスト専用 | T05 Wasmer runnerへ置換後に削除 |
| Node WASI Poseidon smoke | `ci/poseidon2_wasm_smoke.mjs`, `ci/poseidon2_halo2_wasm_smoke.mjs` | テスト専用 | 同上 |
| Node WASI Plonky3 smoke | `ci/plonky3_wasi_smoke.mjs` | テスト専用 | 同上 |
| Node wasm-bindgen Plonky3 smoke | `ci/plonky3_web_smoke.cjs` | テスト専用 | Bare build + Nimへ移行後削除 |
| Node WASI embedded scripts | `ci/test_halo2_lookup_probe.sh`, `ci/test_halo2_ipa_msm_wasm.sh`, `ci/benchmarks_halo2_range_lookup.sh`, `ci/benchmarks_halo2_range_lookup_sweep.sh` 内のNodeコード | テスト/計測専用 | Wasmer/Nativeへ置換または計測から除外 |
| Node JSON fixture harness | `ci/test_strict_gate_contract.sh` 内のNode heredoc | テスト専用（旧gate contract） | 新fail-closed contractへ置換後削除 |
| Node/WASM embedded smoke | `ci/test_zakura_web.sh` 内の一時CJS、`ci/test_plonky3_minimal_deps.sh` 内の一時CJS | テスト専用 | 機能をNimへ、依存/size監査からNodeを除去 |
| Browser/Node prover harness | `web/groth16-bls12381-prover/{smoke.mjs,page.mjs,worker.mjs,node-smoke.cjs,node-prove.cjs,bench-decode.mjs,bench-worker.mjs,stress-cache.mjs}` | テスト/計測専用 | Browser/Node実行保証廃止、Nim/Rustへ移行後削除 |
| Browser/Node BN254 prover harness | `web/groth16-prover/{smoke.cjs,node-prove.cjs,pkg/groth16_browser.js}` | テスト専用（pkgは生成物） | T07で削除。src/Cargo adapterは利用実態確認 |
| Browser Halo2 harness | `web/halo2-ipa-prover/{smoke.mjs,page.mjs,worker.mjs,pkg/*}`, `web/halo2-ipa-external-circuit/{smoke.mjs,page.mjs,worker.mjs,pkg/*}` | テスト専用（pkgは生成物） | Nim WASIへ移行後削除 |
| Browser/Node Bulletproofs harness | `web/bulletproofs-r1cs/{smoke.mjs,worker.mjs}` | テスト専用 | Nim WASIへ移行後削除 |
| Browser HPKE interop harness | `web/hpke-interop/{smoke.cjs,browser.js}` + package manifests | テスト専用（hpke-jsはテスト独立実装） | Nim/WASI vector検証へ移行後削除 |
| Browser Zakura harness | `web/zakura-prover/{smoke.mjs,page.mjs,worker.mjs}` | テスト専用 | Nim WASIへ移行後削除 |
| Browser Plonky3 application harness | `web/plonky3-external-air/{smoke.mjs,entropy-failure-worker.mjs}` | テスト専用 | Nim/Rustへ移行後削除 |
| Plonky3 external AIR client/worker | `web/plonky3-external-air/{client.mjs,worker.mjs}` | 外部consumer向けsample/API例（`README.md`掲載） | テスト廃止と混同せず分離保持をT07で判断（テスト実行経路から外す） |
| Fresh consumer browser harness | `web/plonky3-fresh-consumer/smoke.mjs` | テスト専用 | T07で削除 |
| Zakura external circuit client/worker | `web/zakura-external-circuit/{client.mjs,worker.mjs,pkg/zakura_external_circuit_wasm.js}` | sample/生成adapter（テスト兼用、外部consumer例の可能性あり） | T07で利用実態確認し、保持時はテスト経路から分離 |
| Zakura external circuit test harness | `web/zakura-external-circuit/{smoke.mjs,entropy-failure-worker.mjs,ic-smoke.cjs}` | テスト専用（Browser/Node WASI/ICP） | T07で削除 |
| PocketIC Halo2/BN254 drivers | `web/ic-branch85/{extract-fixture.cjs,ic-smoke.cjs}`, `web/ic-branch88-composite/ic-smoke.cjs`, `web/ic-external-circuit/{extract-fixture.cjs,ic-smoke.cjs}` | テスト専用（ICP） | ICP実行保証を外しT07で削除。必要ならcanister build/linkのみ残す |
| PocketIC Groth16/BLS drivers | `web/groth16-bls12381-prover/{ic-smoke.cjs,ic-matrix.cjs,bench-ic.cjs}`, `web/groth16-prover/ic-smoke.cjs` | テスト/計測専用（ICP） | 同上 |
| PocketIC Plonky3 driver | `web/plonky3-ic/smoke.cjs` | テスト専用（ICP） | 同上 |
| PocketIC Zakura PRF driver | `examples/zakura-external-circuit-ic-verifier-prf/smoke.cjs` | テスト専用（ICP） | 同上 |
| External circuit WASI Node runner | `examples/zakura-external-circuit-wasi/run.mjs` | テスト専用runner（external exampleの実行補助） | T05 Wasmer runnerまたはNim WASIへ置換。example本体はexternal consumer例として確認 |
| snarkjs vector converter | `rustcrypto-ffi/tools/groth16_bls12381_snarkjs_convert.cjs` | テスト/fixture生成専用（実行testではない） | T07/T09でRust/Nim生成または手動手順へ分離 |
| package manifests | `web/groth16-bls12381-prover/package.json`, `web/groth16-prover/package.json`, `web/halo2-ipa-external-circuit/package.json`, `web/halo2-ipa-prover/package.json`, `web/hpke-interop/package.json` + 3 `package-lock.json` | テスト専用依存定義 | T07で削除（外部sample保持時は依存を完全分離） |
| CI JS/ICP workflow setup | `.github/workflows/test.yml` / `release.yml` の Node, npm ci, Playwright, wasm-bindgen install steps | テスト専用CI | T07/T08で撤去 |
| ICP canister examples | `examples/{groth16-ic-verifier,groth16-bls12381-ic-verifier,halo2-ipa-ic-verifier,halo2-ipa-composite-ic-verifier,halo2-ipa-poseidon2-ic-verifier,halo2-ipa-external-circuit-ic-verifier,plonky3-external-air-ic-verifier,poseidon2-ic-hash,zakura-external-circuit-ic-verifier,zakura-external-circuit-ic-verifier-prf}` | 外部consumer向けICP example（Rust canister） | テスト実行経路から分離。無断削除せずT07で保持判断。ICP runtime matrixは導入しない |
| 非JS ICP link参考 | `examples/plonky3-nim-ic-verifier/{canister.nim,link.py}`, `examples/zakura-external-circuit-wasm/`, `examples/halo2-ipa-external-circuit-wasm/`, `examples/plonky3-external-air-wasm/`, `examples/plonky3-fresh-consumer-wasm/` | 外部consumer参考/ build対象（JS実行なし） | T06のfinal link参考として維持（PocketIC実行なし） |

## 12. 既知のギャップと T01 完了条件の確認

- T01 の成果物は本表と `test-execution-inventory.md` の棚卸しのみ。旧 gate・
  旧 task・JS/web ファイル・CI workflow は一切変更していない。
- T01 開始時点で未実装だった代替: `ci/test_wasi.sh`、`ci/build_test_archives.sh`、
  `ci/build_wasm.sh`、`nimble testWasi`、`nimble buildWasm`、WASI capability table、
  新 fail-closed contract test。T01 作業中に並行タスクが `ci/test_wasi.sh`,
  `ci/build_test_archives.sh`, `ci/build_wasm.sh`, `ci/lib/`, `ci/wasi/`, `ci/wasm/`
  を未コミットで追加したが、T01 ではこれらを検証・実行しておらず、
  Nimble task と WASI capability table は未確認のままである。
- 未接続の旧 JS/ICP gate 6 本（`test_halo2_ipa_external_ic.sh`,
  `test_halo2_ipa_external_wasm.sh`, `test_hpke_web.sh`,
  `test_ic_branch85.sh`, `test_ic_branch88_composite.sh`,
  `test_release_consumer.sh`）を棚卸しに含めた。JS/ICP 実行の 5 本は T07 の
  撤去対象、`test_release_consumer.sh` は T08 で必須 release gate へ接続する。
- `tests/algorithm/test_plonky3.nim` 不在と `docs/engineering/wasi-capability-table.md`
  不在を記録した。前者は `examples/plonky3-legacy-air/nim/test_plonky3.nim` で
  暫定カバーされており、T04 で正規配置と inventory を確定する。
- 証跡/status は「既存コードの分類」であり、T01 での実行結果ではない。
  T02-T09 の実測結果が出るまで「移行済み」と表示しない。

## 13. #121 T01 coverage mapping（2026-12-17 再監査）

新 IPA/FRI の共通 multi statement は旧 KZG fixture の全意味を置換するものではない。
#122 / Plonky3 の既存 constraint-level tests を維持した上で、共通 statement の
copy / gate / transition / 16-bit range（boolean + recomposition）/ public binding を
追加検証する。以下の test 名・gate は現行ソースに実在するものを参照する。

| 要求 / 共通制約 | 既存 #122 / Plonky3 の gate / test（維持） | 新 IPA v2（`ci/test_halo2_kzg_migration.sh`） | 新 FRI rev2（`ci/test_halo2_kzg_migration_fri.sh`） | ギャップ / 扱い |
|---|---|---|---|---|
| cubic（`y=x^3+x+5`、`x=3→35`）と single public binding | `tests/algorithm/test_zakura.nim` `"cubic roundtrip at k=8 and tamper/negative paths"`、`tests/interop/zakura_interop.nim` `test "cubic"`、`examples/plonky3-external-air/tests/cubic_air.rs` `cubic_statement_proves_and_verifies_through_the_public_api` / `wrong_public_values_and_witnesses_are_rejected` / `relabeled_cubic_proof_does_not_verify_as_another_identity` | `examples/halo2-kzg-migration/tests/roundtrip.rs` `single_roundtrip_independent_public_inputs_and_negatives`、`ffi.rs` `c_abi_single_root_contract` | FRI rev2 は共通 multi statement のみを対象（single FRI は本タスクの必須外）。既存 Plonky3 cubic gate を維持 | IPA `single_v1` は既存 v1 を維持。FRI single を新設しない |
| u64 / u128 range、overflow / underflow | `tests/algorithm/test_zakura.nim` `"u64 range roundtrip at k=8"` / `"u128 range roundtrip at k=9"`、`tests/interop/zakura_interop.nim` `test "range_u128"`、`examples/zakura-external-circuit/tests/two_path_u128.rs` `amount_overflow_is_rejected_in_circuit` / `amount_underflow_is_rejected_in_circuit`、`examples/plonky3-external-air/tests/spend_u128.rs` `spend_u128_amount_overflow_and_underflow_are_rejected`、`hash_bearing_composite.rs` `deposit_u128_range_rejects_wrong_and_inflated_amounts` | `examples/halo2-kzg-migration/tests/multi_constraints.rs` `honest_starts_zero_one_and_max_boundary_satisfy_constraints` / `s_65281_and_out_of_range_starts_are_rejected_by_circuit` / `out_of_range_trace_with_valid_relation_progression_and_zero_bits_fails` | `examples/plonky3-external-air/tests/halo2_kzg_migration.rs` `boundary_starts_zero_one_max_prove_and_65281_is_rejected` / `wrong_witness_starts_and_redundant_b_start_are_rejected` / `constraint_level_progression_range_and_last_row_negatives_are_rejected`、`tests/algorithm/test_halo2_kzg_migration_fri.nim` `"proves and verifies boundary starts s=0, s=1 and s=65280"` / `"rejects s=65281, wrong b_start and malformed witnesses"` | 新共通 statement は全論理行 `a` の 16-bit boolean + recomposition を constraint-level で検証。u128 2-in/2-out overflow は新 statement に含めず既存 #122 / Plonky3 gate を維持 |
| depth-32 Merkle path / direction / root binding | `tests/algorithm/test_zakura.nim` `"depth-32 Merkle membership roundtrip at k=11"` / `"arbitrary-depth Merkle roundtrip at k=11"`、`tests/interop/zakura_interop.nim` `test "merkle_membership"` / `test "arbitrary_depth_merkle"`、`examples/zakura-external-circuit/tests/two_path_u128.rs` `wrong_root_is_rejected` / `non_boolean_direction_is_rejected`、`two_path_u128_prf.rs` `merkle_sibling_and_direction_mutation_are_rejected` / `each_public_instance_mutation_is_rejected`、`examples/plonky3-external-air/tests/spend_u128.rs` `spend_u128_both_merkle_paths_are_independently_bound` / `wrong_root_total_and_fee_are_rejected` / `spend_u128_non_boolean_direction_is_rejected_by_witness_and_air`、`spend_u128_prf.rs` `spend_u128_prf_rejects_note_amount_and_path_mutations` / `spend_u128_prf_air_rejects_direct_trace_mutations`、`hash_bearing_composite.rs` `spend_v2_two_memberships_and_value_conservation_reject_wrong_publics` | 新 multi には Merkle path はない。公開列 copy/binding は `multi_constraints.rs` `copy_and_public_column_order_mutations_fail`、`multi_descriptor_binding.rs` `multi_v2_descriptor_mismatches_and_version_registration`、IPA/FRI Nim consumer の pinned / wrong public 負例で補完 | `halo2_kzg_migration.rs` `wrong_public_value_at_each_field_is_rejected_by_prove_and_verify` / `constraint_level_copy_gate_and_public_negatives_are_rejected` / `wrong_witness_starts_and_redundant_b_start_are_rejected`、`halo2_kzg_migration_ffi.rs` `cross_air_cross_revision_legacy_kzg_and_ipa_bytes_are_rejected` | Merkle32 は新 statement の対象外なので既存 #122 / Plonky3 gate を正本とする。新規 Merkle 試験を捏造しない |
| value conservation / composite / PRF | `tests/algorithm/test_zakura.nim` `"value conservation roundtrip at k=9"` / `"u128 conservation with domain commitment roundtrip at k=11"` / `"conditional select and equality/nonzero roundtrip at k=8"` / `"note commitment and nullifier roundtrip at k=8"`、`tests/interop/zakura_interop.nim` `test "value_conservation"` / `test "u128_conservation"` / `test "conditional_select"` / `test "equality_nonzero"` / `test "note_commitment"` / `test "nullifier"`、`examples/zakura-external-circuit/tests/two_path_u128.rs` `honest_statement_satisfies_constraints` / `wrong_total_and_fee_are_rejected`、`two_path_u128_prf.rs` `honest_statement_satisfies_constraints_and_matches_native_prf` / `wrong_key_is_rejected` / `wrong_domain_output_is_rejected` / `leaf_context_mutation_is_rejected_even_with_recomputed_root_or_prf` / `amount_and_carry_mutation_are_rejected`、`examples/plonky3-external-air/tests/prf_unit_real.rs` `honest_unit_prf_proves_and_verifies` / `every_public_digest_limb_mutation_is_rejected_by_real_verification` / `every_key_domain_and_context_mutation_is_rejected_by_real_proving`、`prf.rs` `prf_air_accepts_honest_trace_and_binds_public_digest` / `prf_air_rejects_all_key_lanes_domain_and_context_mutations`、`hash_bearing_composite.rs` `spend_v2_two_memberships_and_value_conservation_reject_wrong_publics` / `deposit_u128_range_rejects_wrong_and_inflated_amounts` | 新 IPA multi は `b=2a` gate と copy/progression のみ（conservation/PRF/composite は既存 gate）。`multi_constraints.rs` `intermediate_row_transition_and_relation_mutations_fail` / `last_row_transition_and_no_wraparound_boundary` を追加 | 新 FRI rev2 は共通 statement の copy/gate/transition/range のみ（PRF/conservation は既存 `spend_u128_prf` / `prf_unit_real` / `hash_bearing_composite` gate を維持） | 新 statement へ composite/PRF を混入させず、既存 #122 / Plonky3 の独立 AIR/gate を維持する |
| 共通 multi の copy / gate / transition / selector / 最終行・no-wrap / 非 boolean / recomposition | 既存 v1 IPA/FRI の descriptor/roundtrip 負例（`examples/halo2-kzg-migration/tests/descriptor_binding.rs` `descriptor_digest_and_shape_mismatch_rejected`、`examples/plonky3-external-air/tests/halo2_kzg_migration.rs` の v1 fixture 拒否系）を維持 | `multi_constraints.rs` `digest_framing_and_profile_constants` / `honest_starts_zero_one_and_max_boundary_satisfy_constraints` / `s_65281_and_out_of_range_starts_are_rejected_by_circuit` / `intermediate_row_transition_and_relation_mutations_fail` / `out_of_range_trace_with_valid_relation_progression_and_zero_bits_fails` / `copy_and_public_column_order_mutations_fail` / `last_row_transition_and_no_wraparound_boundary`、`multi_descriptor_binding.rs` `multi_v2_descriptor_mismatches_and_version_registration` | `halo2_kzg_migration.rs` `descriptor_pins_identity_schema_shape_and_digests` / `public_envelope_uses_current_profile_and_fixture_values` / `descriptor_mutation_or_mismatched_air_is_rejected` / `historical_rev1_and_current_rev2_fixtures_have_verified_pins_and_reject_cross_revision`、`halo2_kzg_migration.rs` 内 `honest_multi_public_fixture_proves_verifies_and_satisfies_air` / `boundary_starts_zero_one_max_prove_and_65281_is_rejected` / `constraint_level_copy_gate_and_public_negatives_are_rejected` / `constraint_level_progression_range_and_last_row_negatives_are_rejected` / `tampered_truncated_trailing_and_oversize_proofs_are_rejected` | 旧 v1 / 旧 KZG `RCH2*` / IPA `RCZKUR*` との cross-profile 拒否は両 gate の fixture/consumer/interop negative で明示 |
| 正負 fixture / codec / FFI / verify-only / interop | `tests/algorithm/test_halo2.nim`、`test_halo2_multi.nim`、`test_halo2_ipa.nim`、`test_halo2_ipa_umbrella.nim`、`rustcrypto-ffi/tests/halo2_robustness.rs`、`halo2_multi_fixture.rs`、`halo2_ipa_codec_robustness.rs`、`tests/fixtures/halo2_kzg_bn254{,_multi}_v1.hex` | `tests/fixtures.rs` `fixtures_manifest_and_checksums_are_consistent` / `fixtures_verify_and_pin_digests` / `historical_multi_v1_and_old_version_headers_rejected_by_v2` / `legacy_kzg_bn254_fixtures_are_rejected_by_new_profile`、`instance_proof_validation.rs` `instance_shape_validation_rejects_wrong_layout` / `mutated_instances_rejected_by_codec_and_verify` / `proof_tamper_truncate_trailing_and_oversize_rejected`、`verify_only.rs` `verify_only_pinned_fixtures_and_prepare_release_lifecycle` / `verify_only_negative_rejections_do_not_crash` / `verify_only_prove_roots_are_side_effect_free_unsupported_stubs`、`ffi.rs` `c_abi_multi_root_contract_and_cross_root_isolation` | `halo2_kzg_migration_ffi.rs` `inspect_pin_and_fixture_roundtrip_match_independent_public_values` / `unknown_pairs_and_historical_rev1_are_rejected_before_decoding` / `malformed_public_and_proof_statuses_are_distinct_from_cryptographic_failure` / `null_with_nonzero_length_is_rejected_on_every_input` / `cross_air_cross_revision_legacy_kzg_and_ipa_bytes_are_rejected` / `fresh_prove_verify_and_boundary_starts_through_the_c_abi` / `prove_rejects_overlapping_caller_buffers` / `a_proof_for_another_registered_air_is_rejected_by_halo2_rev2`、`tests/interop/halo2_kzg_migration_fri_interop.nim` `fixture v2 proof verifies with pinned descriptor` / `fresh proof exchange verifies and rejects mutations` / `artifact metadata is public-only and pinned` | `tests/algorithm/test_halo2_kzg_migration_fri_verification_body.nim` の 8 tests（`profile constants and descriptor pin match the checked-in fixture`、`honest v2 fixture validates and verifies through the typed API`、`descriptor validation rejects relabel, schema and limit mutations`、`rejects the historical v1 fixture proof, public and descriptor`、`rejects legacy KZG and IPA artifacts without reinterpretation`、`rejects another AIR proof and unsupported AIR or revision`、`distinguishes valid-but-false public values from malformed envelopes`、`rejects tampered, trailing, truncated and oversized proofs`）、verify-only `test "prove API is unavailable and repeated verification is entropy-independent"`、Native/WASI wrapper は各 9 cases | manifest resolver/generator 負例（IPA 20 / FRI 39）と Bare report 負例（FRI 15）を §6 のとおり維持。Rust 内部 codec/property/fuzz は既存 test を維持 |

**entrypoint / profile / inventory（2026-12-17 時点）:**

- `nimble testHalo2KzgMigration` は `ci/test_halo2_kzg_migration.sh`、
  `nimble testHalo2KzgMigrationFri` は
  `ci/test_halo2_kzg_migration_fri.sh`、`nimble benchHalo2KzgMigration` は
  `ci/bench_halo2_kzg_migration.sh` を呼ぶ（旧 `ci/test_halo2_kzg_migration_legacy.sh` は
  0.4.0 #129 で削除済み）。いずれも opt-in で、標準 `nimble test` /
  `testWasi` / `buildWasm` の既定動作・test inventory を変更しない。
- （0.4.0 #129 追補: 現行 `RUSTCRYPTO_TEST_PROFILE` は `release` / `default` / `bn254` のみ。旧 `field-only` / `legacy` は削除済み）旧記録: `RUSTCRYPTO_TEST_PROFILE` は `release` / `default` / `field-only` / `legacy` のみ、
  `BUILD_WASM_PROFILE` は標準 `ci/build_wasm.sh` の label 用であり、IPA/FRI 移行 gate の
  profile 切替には使わない（専用 script の固定 profile / manifest 経路を使用）。
- 共有 inventory は 2026-12-17 時点の履歴値 69 modules / 537 cases。**#129 現行は
  58 modules / 484 cases / 28 entries**（`python3 ci/audit_test_entrypoints.py`、
  `python3 ci/test_validate_test_cases.py`、`cd ci/wasm && python3 -m unittest` で再検証）。
  Bare は final link / 静的検証のみで実行 PASS ではない
  （experimental / 未監査 / production-blocked を維持）。

## 14. #129 0.4.0 coverage mapping（BN254 独立化・退役 backend 削除）

- 現行 BN254 テスト profile は **bn254 standalone** のみ: Cargo `bn254` / `minimal,bn254`、
  Nim `-d:rustcryptoBn254`、archives `bn254` + `bn254_field` + shared `field_profile` /
  `common`、独立 bundle `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz`、Nimble
  `fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`。Native/WASI は既存 Fr/G1/G2
  codec/validation の同一 Nim suite、Bare は `nimble buildWasm` による final link /
  static validation のみ（実行 PASS ではない）。
- 退役テスト・gate・fixture は現行 tree から削除: `tests/wasi/bn254_legacy_suite.nim`,
  `tests/wasi/bn254_field_suite.nim`, `ci/test_bn254_legacy_optin.sh` 等の旧 legacy /
  field-only gate、`test_groth16.nim` / `test_groth16_prover.nim` / `test_plonk.nim` /
  `test_halo2*.nim` / `test_halo2_ipa*.nim` / `test_poseidon*.nim`、旧 BN254 fixtures。
  本文の旧行・旧件数は Historical / superseded であり現行 coverage に数えない。
- 新規/保持テスト: 独立 BN254 standalone positive/negative（Fr canonical/noncanonical、
  G1/G2 encoding・infinity・on-curve/subgroup・長さ/NULL/error）、退役
  feature/define/module/C ABI/archive/asset の拒否（実際の compile/link/unknown feature
  診断）、標準・独立 bundle の manifest/ownership/symbol closure、新 API（Plonky3 HP-4 /
  Zakura HP-3 / BLS v2）の KAT・negative・interop。実行コマンド・件数・結果は
  [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) と
  [wasi-capability-table.md](wasi-capability-table.md) を参照する（本改訂では未実行の
  結果を主張しない）。Browser / JS / Node / PocketIC 実行は現在の保証ではない。

## BN254 実行責務

Contract の `ci/test_bn254_standalone.sh --contract-only` は Native suite、4 archive と ABI、tarball、direct/umbrella consumer を検証する。引数なしの standalone は加えて WASI 実行と Bare final link を検証する。正規 S2 は `ci/test_wasi_profiles.sh` の BN254 suite、S3 は `ci/build_bare_wasm_profiles.sh` の BN254 probe と report 検証であり、Contract から runtime を実行しない。`ci/test_native_profiles.sh` は `core`（release/bn254）/ `zkp-a`（lean/Zakura 系）/ `zkp-b`（Plonky3 application、Bulletproofs、migration priority と BLS/Groth16）を提供し、既定成果物先は repo 外の `${TMPDIR:-/tmp}/opencode/ci-native-profiles`（path-based fresh consumer 用）。`RUSTCRYPTO_BN254_SKIP_WASI` は拒否する。実行結果は [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照。
