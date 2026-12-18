# WASI capability table（Native / WASI / Bare）

> **0.4.0 breaking cutover（#129、2026-12-18）追補:**
> 独立 BN254 の現行 capability row は **bn254 standalone**（`-d:rustcryptoBn254` /
> Cargo `minimal,bn254` / archives `bn254` + `bn254_field` / asset
> `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz` / `testBn254`）である。Native/WASI は
> 既存 Fr/G1/G2 codec/validation のテスト、Bare Wasm は final link / static validation
> のみ（実行 PASS ではない）。実行結果は
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照する。
> **旧 `bn254-legacy` / `bn254-field-only` profile、旧 define、旧 probe、旧 fixture、
> 旧件数・PASS 記録は削除済みの retired backend に基づく Historical / superseded である**
> （`poseidon` / `poseidon2` / `groth16` / `groth16_prover` / `plonk_bn254` /
> `halo2_kzg` / `halo2_ipa` は現行 tree に存在しない）。現行 profile は標準非 BN254
> と独立 BN254 standalone、および Plonky3/Zakura/BLS v2 等の既存 opt-in。
> WASI は Wasmer 実行、Bare は build/link-only であり、Browser / JS / Node /
> Web Crypto / ICP / PocketIC の実行保証はない。

- 対象ブランチ: #128 Nim 中心のテスト基盤再設計（T04）
- 根拠: `.agent/rules/project.mdc` 6 章、`docs/adr/ADR-0126-nim-centered-test-platform.md`
- 正規テストソース: `tests/test_algorithm.nim` + `tests/algorithm/test_*.nim` +
  `tests/test_*.nim`
- 共有 inventory: `tests/wasi/root_tests.txt`、`tests/wasi/default_suites.txt`、
  `tests/wasi/inventory.nim`、`tests/wasi/test_inventory.nim`
- 実測日: 2026-12-15（#121 Halo2 KZG migration 行と T09–T12 追補は 2026-12-17 更新。
  T12 は候補 snapshot 検証（履歴）に続き commit `c98b6cbe95fb03f001ca570d99e1407b01b89d22`
  の正式 committed clean checkout 検証が PASS、#121 最終ローカル受入完了・Gate A–D 最終
  ローカル完了）。**#129 0.4.0 最終検証と現行 inventory は 2026-12-18:
  58 modules / 484 cases / 28 entries（[bn254-stage-d-evidence.md](bn254-stage-d-evidence.md)）**

## Status の定義

| Status | 意味 |
|---|---|
| `Supported` | 同一 Nim テストが対象 runtime で実際に PASS し、受入可能な検証経路がある |
| `Partial` | 一部の機能/テストは PASS するが、fixture I/O・entrypoint・entropy などに明示的な制約または未完了作業がある |
| `Unsupported` | 対象 runtime では機能が実装 stub/除外で、PASS として扱わない |
| `Build-only` | S3（wasm32-unknown-unknown）の final link / 静的検証のみ対象。実行 PASS ではない |
| `Not verified` | 未検証。**Supported として扱わない** |

Bare Wasm は本ブランチの T06 が所有する。S3 は final link / 静的検証のみで
実行 PASS ではない。本表の `Build-only` は対応する profile の final link / symbol closure が
PASS したことを意味し、実行保証ではない。`Not verified` は S3 の build/link 検証も
未実施であり、PASS と主張しない。

## 実測環境と再現コマンド

- Nim 2.2.12、Rust/Cargo 1.99.1、WASI SDK 35（clang 23.1.6-wasi-sdk）、
  Wasmer 7.6.0。
- Native の入口は `ci/test_native.sh`（標準は `nimble test -y`）。
- WASI の入口は T05 所有の `ci/test_wasi.sh`。T04 のローカル監査では次の明示 flags
  で共有テストを compile/link し、Wasmer で実行した。

```bash
WASI_SDK=/opt/wasi-sdk
clang --target=wasm32-wasip1 --sysroot=$WASI_SDK/share/wasi-sysroot \
  -O2 -c tests/wasi/wasi_main.c -o wasi_main.o

nim c --os:linux --cpu:wasm32 --cc:clang \
  --clang.exe:$WASI_SDK/bin/clang \
  --clang.linkerexe:$WASI_SDK/bin/clang \
  --passC:--target=wasm32-wasip1 --passC:--sysroot=$WASI_SDK/share/wasi-sysroot \
  --passL:--target=wasm32-wasip1 --passL:--sysroot=$WASI_SDK/share/wasi-sysroot \
  --mm:arc --threads:off --exceptions:goto \
  -d:useMalloc -d:noSignalHandler -d:rustcryptoWasi -d:release \
  --noMain --passL:wasi_main.o tests/test_algorithm.nim -o:test_algorithm.wasm

wasmer run --volume /application/tests/fixtures:/application/tests/fixtures \
  test_algorithm.wasm
```

`tests/config.nims` は `thisDir()` 基準で `src` を追加するだけにし、suite の
target 別分岐や assertion の複製は置かない。Native/WASI は同じ
`tests/test_algorithm.nim`、`tests/wasi/test_inventory.nim`、fixture、期待値を読む。

## コード監査サマリ

> **#129 追補:** 以下は #121/T04 時点の監査スナップショットである。`rustcryptoBn254Legacy` /
> `rustcryptoBn254FieldOnly`、`groth16_prover.nim`（BN254 legacy）、`test_groth16*.nim` /
> `test_plonk.nim` / `test_halo2*.nim` / `test_poseidon*.nim`、`bn254_legacy_suite.nim` /
> `bn254_field_suite.nim` は 0.4.0 #129 で削除済みであり現行実装ではない。現行の独立 BN254 は
> `-d:rustcryptoBn254` / `minimal,bn254` / archives `bn254` + `bn254_field` + shared
> `field_profile` / `common` / `tests/wasi/bn254_suite.nim`（Native/WASI 各35 cases）で、
> 退役 backend は fail-closed で拒否する。以下は Historical として保持する。

### `when defined(wasm32)` / Native-only gating

| 場所 | 内容 | 扱い |
|---|---|---|
| `src/rustcrypto.nim:23,57` | `rustcryptoBn254Legacy` の `groth16_prover` import/export を `when not defined(wasm32)` | BN254 legacy prover は Native-only。WASI/Bare で supported としない |
| `src/rustcrypto.nim:101-104` | `rustcryptoGroth16Bls12381Prover` を `not defined(wasm32) or defined(rustcryptoWasi)` で gate | BLS prover は Native/WASI で利用可能。wasm32-unknown-unknown（Bare）は除外し Unsupported |
| `tests/test_algorithm.nim:34` | `rustcryptoBn254Legacy` の `test_groth16_prover` を `when not defined(wasm32)` で除外 | 既存除外を維持。capability table に明記 |
| `src/rustcrypto/algorithm/ffi/link.nim:76` | Native のみ `-ffunction-sections -fdata-sections` を passC | WASI は wasm-ld の `--gc-sections` のみ |
| `src/rustcrypto/tools/resolve_rustcrypto_ffi.nim:272` | wasm で `-lm` を追加しない | target 別 linker flag |
| `src/rustcrypto/tools/resolve_rustcrypto_ffi.nim:25-31` | host Nim 側 resolver の target 判定 | `-d:rustcryptoWasi` は `wasm32-wasip1`、`defined(wasm32)` のみは `wasm32-unknown-unknown` |

`tests/` 配下に JS/Node/emscripten 固有コードはない。旧 JS テスト基盤の撤去は
T07 の所有で、本 T04 では触っていない。

### fixture / ファイル I/O

- compile-time embedding (`staticRead`) は Native/WASI 共通で利用可能:
  `tests/fixtures/*.hex`、`tests/utils.nim` の RSA certificate/key fixture、
  `tests/algorithm/test_groth16.nim`、`test_plonk.nim`、`test_plonky2.nim`、
  `test_halo2*.nim`、`test_zkp_scheme_separation.nim`、
  `test_groth16_bls12381.nim`。
- 実行時 `readFile` を使う共有テストだった `tests/algorithm/test_hpke.nim` は
  `staticRead` へ移行した。よって shared suite は Wasmer の preopen なしで
  実行できる。
- Native-only/opt-in のファイル I/O: `test_lean_xmss.nim`（`std/posix`、
  `getTempDir`、write/remove）、`test_lean_vm.nim`（`getTempDir`）。
- WASI でも実行する opt-in のファイル I/O: `test_plonky3_app*.nim`
  （`getEnv("PLONKY3_APP_FIXTURES")` + `readFile`。`ci/test_plonky3_app_wasi.sh` が
  最小 preopen と `--env` を設定）、`tests/optin/test_bulletproofs_r1cs.nim`
  （`readFile`/`writeFile`/`paramStr`。`ci/test_bulletproofs_wasi.sh` が書込み可能
  preopen と `--app-arg /wasi/bulletproofs` を設定）。
- `tests/fixtures/hpke/base.json` は `test_hpke.nim` が `staticRead` で埋め込むため、
  shared suite 同様 preopen 不要。

### RNG / entropy

- `tests/test_jwt.nim` は `std/random` を `randomize(0)` で決定的に使用。
  共有 test の本番 entropy ではない。
- WASI 標準の `random_get` を `common.urandomBytes` が直接使用するようにした。
  `rustcrypto-ffi/Cargo.toml` の getrandom も `target_os = "unknown"`（`js`）と
  `target_os = "wasi"`（`random_get`）へ分離した。WASI 上で bcrypt / RSA
  randomized / BLS random-scalar は実実装が使われ、`RANDOM_FAILED` stub は
  `wasm32-unknown-unknown` 専用になっている。
- `src/rustcrypto/algorithm/groth16_prover.nim`（BN254 legacy）は Nim の
  `/dev/urandom` callback を使い Native-only 扱い。
- `src/rustcrypto/algorithm/groth16_bls12381_prover.nim` の `hostRandom` は
  native で `std/sysrand`、wasm32-wasip1 で `common.urandomBytes` 経由の
  `__wasi_random_get` を使用し、wasm32-unknown-unknown では
  `RustCryptoErrRandomFailed` で fail closed する。

### threads / signals / stdio / unittest

- `tests/` に明示的な thread・signal・pthread・parallel 実行はない。
  WASI ビルドは `--mm:arc --threads:off --exceptions:goto -d:useMalloc
  -d:noSignalHandler` を明示する。Nim 標準 `std/exitprocs` は lock を持つが
  `--threads:off` で compile/link 可。
- `std/unittest` は WASI で compile/run 可能。ただし **Nim 2.2 の生成 main
  は `main(int, char**, char**)`** で、wasi-libc の command CRT が期待する
  2 引数/0 引数 main と一致せず、`--noMain` なしの直 link では
  `undefined_weak:main` stub により `_start` が trap する。
  `--noMain` + `tests/wasi/wasi_main.c`（`cmdCount`/`cmdLine`/`gEnv` を定義し
  `nim_program_result` を返す）で解決でき、`std/unittest` の check failure は
  exit 1、`-d:release` の `doAssert` failure も exit 1 を実測した。
  `ci/lib/wasi_toolchain.sh` の T05 wrapper も `nim_program_result` を返すよう
  修正済み。
- 0 tests / 0 suites は `ci/test_native.sh` の parser が失敗にする。
  `tests/optin/test_bulletproofs_r1cs.nim` は default Nimble discovery から除外され、
  define なしで直接コンパイルすると明示 compile error（`-d:rustcryptoBulletproofsR1csPoc`
  必須）になる。Native/WASI の opt-in gate は 12 tests PASS。

### feature-gated test import

`tests/test_algorithm.nim` の条件 import:

| Define | 読み込むテスト | 既定 | 備考 |
|---|---|---|---|
| `rustcryptoBn254` | 独立 BN254 standalone（Fr canonical codec + G1/G2 validation）。`rustcrypto/algorithm/bn254` / `bn254_field`、archives `bn254` / `bn254_field` + shared `field_profile` / `common` | なし（`-d:rustcryptoBn254` が必須） | 現行 contract: Native/WASI で既存 Fr/G1/G2 codec/validation の同一 Nim suite を実行し、Bare は final link / static validation のみ（実行 PASS ではない）。entrypoint は `nimble fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`、CI は `nimble testWasi` / `buildWasm` の対象 profile に従う。実測件数・結果は [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照（未実行を PASS としない）。旧 `bn254-legacy` / `bn254-field-only` profile と旧 define/suite/probe は REMOVED |

**R10.5 profile delta 実行と代替証跡（Historical / superseded by #129）:** 以下の release/debug 標準は現行の標準 suite の基礎記録だが、`field-only/legacy` delta は退役済みであり現行 profile ではない。現行の独立 BN254 standalone 実行結果は [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照する。旧時点: release/debug 標準では Native
`native-root` 240 cases（algorithm 202 + field-profile 12 + inventory 6 + roots 20）と
WASI `shared_suite` 220 cases（algorithm 202 + field-profile 12 + inventory 6）+
`root_suite` 20 cases を実行し、両 target で同じ 240 cases を検証する。
field-only/legacy は旧 `tests/test_algorithm.nim` 全再実行（Native 262/336、WASI 242/312）
を廃止し、同じ共有 test source を直接 import する delta wrapper で
field 22 + field-profile 12 + inventory 6 = 40 cases（Native/WASI）、
legacy は field 22 + legacy 70 + field-profile 12 + inventory 6 + Native-only prover 4 =
Native 114 / WASI 110 cases を検証する。代替証跡として、未変更の共通 algorithm 202 cases と
cross-profile contract（field-profile 12 + inventory 6）は release 標準 240 cases で
Native/WASI 両方に実行され、変更対象の BN254/Poseidon/Halo2/PLONK/separation と contract は
delta wrapper が同一の共有 source（再実装なし）を使って同一 target/profile で検証する。
未変更の root 4 modules（20 cases）も release 標準で検証する。inventory は基準時点の
510 cases から T16 で拡張され、T20 時点では 66 modules / 514 cases、2026-12-17 #121 T03/T05b 追加後は 69 modules、T10 で provider suite 8 cases を追加して **69 modules / 545 cases**（[`halo2-kzg-migration-evidence.md`](halo2-kzg-migration-evidence.md) §7–§9）。field-profile と
inventory は cross-profile contract として release/debug/field-only/legacy の全 profile に適用する。
| `rustcryptoPlonky3` | 旧 `test_plonky3.nim` は PR #109 で削除済み。壊れた死に import を T04 で削除しコメント化 | なし | 代替は `test_plonky3_app*.nim` の別 entrypoint（WASI/Bare は下記 capability table 参照） |
| `rustcryptoLean` | `test_lean_sphincs`, `test_lean_xmss`, `test_lean_vm` | なし | Native-only。WASI/Bare 非対応 |

既定 suite 外の別 entrypoint: `test_groth16_bls12381*.nim`、`test_plonky3_app*.nim`、
`test_zakura.nim`、`test_lean_*.nim`、`tests/optin/test_bulletproofs_r1cs.nim`。
Halo2 KZG/BN254 の新規用途廃止と新 profile 移行 gate（`ci/test_halo2_kzg_migration*.sh`）は
ADR-0130 / [`halo2-kzg-migration-evidence.md`](halo2-kzg-migration-evidence.md) §7–§9 に
実測を記録済みである。2026-12-17 再監査の現行値は下記 `halo2-kzg-migration-example`
（IPA multi v2）と `halo2-kzg-migration-fri`（FRI AIR `(10,2)` rev2）行を正とし、
旧 2026-12-16 の v1 値（Native/WASI 333/331 checks、Bare 1,265,863 B、Rust 11 tests 等）は
履歴として保持するのみで現行 PASS に流用しない。Native/WASI は Supported、Bare は
Build-only（link-only、実行しない）であり、experimental / 未監査 / production-blocked
を維持する。
うち Plonky3 application は `bash ci/test_plonky3_app_wasi.sh`（WASI 26/13/17/3/2/3 tests PASS、
provider 17 は T10 の single-call prove 回帰。Bare は prover/verify-only final link PASS）、Groth16/BLS12-381 verifier/prover は
`tests/wasi/groth16_bls12381*.nim`（WASI 15/21 tests PASS、Bare は verifier Build-only・prover Unsupported）、
Bulletproofs R1CS は `bash ci/test_bulletproofs_wasi.sh`（WASI 12 tests PASS、Bare final link PASS）。
新鮮な proof の Native↔WASI 交換は `ci/test_proof_interop.sh` / `proof-interop-coverage.md` を参照。

## Capability table

各行の正規データは `tests/wasi/inventory.nim` の `CapabilityRows` と一致する。

| ID | Profile / feature | Native | WASI | Bare | 理由 / 代替検証 |
|---|---|---|---|---|---|
| `default-core` | default/release の標準暗号・AEAD・KDF・署名・field_profile・Plonky2・PEM/PKCS#8/X.509 | Supported | Supported | Build-only (T06) | WASI は同じ Nim suite（`tests/wasi/shared_suite.nim`）を Wasmer で実行し、220 tests/28 suites PASS。root suite は 20 tests PASS |
| `bcrypt` | bcrypt hash/verify/validate/cost | Supported | Supported | Build-only | wasm32-wasip1 は実 bcrypt をリンクし Wasmer で PASS。`bcrypt_wasm.rs` stub は `wasm32-unknown-unknown` 専用 |
| `rsa-deterministic` | RSA key DER codec + PKCS#1 v1.5 署名/検証 | Supported | Supported | Build-only (T06) | key codec と deterministic PKCS#1 v1.5 sign/verify は Wasmer で PASS |
| `rsa-randomized` | RSA PSS sign、OAEP encrypt、PKCS#1 v1.5 encrypt | Supported | Supported | Build-only | wasm32-wasip1 は実 RSA + getrandom SysRng（WASI `random_get`）で PASS。`RANDOM_FAILED` stub は unknown-unknown 専用 |
| `bls-deterministic` | BLS12-381 deterministic key/sign/verify/aggregate/pairing/hash-to-G1 | Supported | Supported | Build-only (T06) | `test_bls` が Wasmer で PASS |
| `bls-random-scalar` | `Bls.randomScalar` の entropy | Supported | Supported | Build-only | wasm32-wasip1 は OsRng/`random_get` で PASS。stub は unknown-unknown 専用 |
| `hpke` | HPKE RFC 9180 Base | Supported | Supported | Build-only | `test_hpke.nim` を `staticRead` 化。3/3 が Wasmer で preopen なし PASS |
| `jwt` | JWT/JWK marker API | Supported | Supported | Build-only | `tests/test_jwt.nim` 2/2 が Wasmer で PASS（RSA-PSS JWK 含む） |
| `lean-pq` | leanSPHINCS / leanXMSS / leanVM（opt-in） | Supported | Unsupported | Unsupported | Rust が `not(target_arch = "wasm32")` で除外。tests は `std/posix` と temp directory I/O を使用。Native-only を維持し `ci/test_lean.sh` で検証 |
| `bn254` | 独立 BN254 standalone（`-d:rustcryptoBn254`、Cargo `minimal,bn254`、archives `bn254` + `bn254_field` + shared `field_profile`/`common`、asset `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz`、Nimble `fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`） | Supported（`testBn254` / `ci/test_native.sh` bn254: 35 cases） | Supported（`nimble testWasi` / `ci/test_wasi_profiles.sh` BN254: 35 cases + Wasmer） | Build-only（`nimble buildWasm` / `ci/build_bare_wasm_profiles.sh`: final link + static validation、実行しない） | 実行結果は [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照。旧 `bn254-legacy` / `bn254-field-only` rows は削除済み backend に基づく Historical / superseded |
| `halo2-kzg-migration-example` | Halo2 KZG/BN254 legacy → Pasta/Vesta IPA external example（`examples/halo2-kzg-migration`、`0x2_1001` single v1 / `0x2_1002` multi v2） | Supported | Supported | Build-only (link-only) | 2026-12-17 現行（fixture revision `halo2-kzg-migration-pasta-ipa-fixtures-v2`）: `ci/test_halo2_kzg_migration.sh` PASS。Rust 20 passed / verify-only 14 passed、manifest は現行 2 circuits（single v1/multi v2）+ historical 4 files を検証し witness/PK/旧 `RCH2*` なし、core archive isolation（`zakura_halo2_kzg_` roots 不在）。Native/WASI prover archives 各 10 roots、同一 Nim consumer は `--emit` **各 356 checks** / cross-target **各 354 checks**（failed 0）、Native↔WASI 両方向 proof 交換 PASS。verify-only は 3 target archives 各 10 roots・prove stubs 2（status 27）・forbidden symbol 不在、Native/WASI pinned **各 360 checks** / fresh prover proofs **各 372 checks**（failed 0）、final Nim artifacts は Native/WASI とも 10 roots で forbidden prover/PK/secret-RNG symbol 不在。T08 時点の履歴値（T12 正式値は下記）: Bare は generated schemaVersion 2 local manifest + Nim verify-only final link **1,301,833 bytes / SHA-256 `61abc6be668ac34346947c10ffd5064328450a34d2223e87816f6adda1c6e287`**、imports 0 / exports 2、required roots 9、final prove stubs 0、forbidden symbol absent、archive 17,451,644 bytes `c1a2bc66...`（consumer roots 10 / prove stubs 2）、resolver/generator negative 20 cases、**link-only で実行しない**。supplemental Rust Bare probe 1,276,884 bytes は補助証跡、prover-enabled Bare は未構築・PASS 主張なし。（Historical: 旧 `ci/test_halo2_kzg_migration_legacy.sh` の `lib_halo2` 117 / `halo2_multi_fixture` 1 / `halo2_robustness` 12 / `halo2_kzg_migration` 3 tests は 0.4.0 #129 で削除済み。）T12 候補 snapshot 検証（2026-12-17、base `f842131` + reviewed 36 paths、候補 patch hash `8818042c...`、**候補・履歴**）では `nimble testHalo2KzgMigration` PASS、verify-only S3 再検証は `verify_report: OK symbols=9`、archive 17,450,208 B / manifest sha256 `2788e937...` / report sha256 `337fe19a...` / final Bare wasm **1,301,945 B / SHA-256 `3501fd770749f52ffd213fa0bd8163b7f2853da90b90d9f7524379f228b99f9e`**（imports 0 / exports 2 / required roots 9 / final prove stubs 0 / forbidden absent、**link-only、未実行**）、`audit_summary.json` all_checks_pass=true、manifest negatives 20。**T12 正式 committed clean checkout PASS（2026-12-17、commit `c98b6cbe95fb03f001ca570d99e1407b01b89d22`、evidence §10）**: `nimble testHalo2KzgMigration` exit 0（1086s）、Rust prover 20 / verify-only 14、legacy 117/1/12/3、Native/WASI consumer checks emit 356 / cross 354、verify-only archives roots 10 / prove_stubs 2、pinned 360 / fresh prover proofs 372 Native/WASI、Bare Nim final **1,301,875 B / SHA-256 `4c98dc1c828e11f538ab39a44b571ca2f8edc20ca8f43785edaae3a8688ab8d1`**（imports 0 / exports 2 / required roots 9 / final prove stubs 0 / forbidden absent、**link-only、未実行**）、manifest negatives 20、supplemental Rust Bare probe 1,276,918 B sha256 `5f508debadf45fa522406c09d1440c6578cf4fbdd387122e3bc8d3fc277fecb8`; S3 verify-only 再検証は `verify_report: OK symbols=9`、archive 17,450,842 B sha256 `47de5a10eb7b9070c81fe3ba25fe16ea38465446e44f3629476830b0160800dd`、manifest 2,977 B sha256 `38728d3fad19c7d72753fbe380096885d22f156afef2c2eb28d685d3cb27ee81`、final Bare wasm 1,301,875 B sha256 `4c98dc1c...`、report 6,489 B sha256 `57cd883ea84d5e6d6ed98dd62cb51806376fb4c1d2917c6bf8ff08d5d98f6c63`、audit_summary 3,461 B sha256 `d5dab89a47535d8c73ac317f8b379ff7f60dcf66521913f404d3063882fbff0f` all_checks_pass=true（defined_symbols_full 602 / nm lines 924 / undefined 0）、policy sha256 `158e59f5b1997775e3995021ff89a05e3d4e7f2153ebfad81c4b3ccf68ccf69d`。source/fixture 不変（baseline 1,288 tracked files・FRI 9 paths）、lock 正常。上記 1,301,833 B は T08、1,301,945 B は T12 候補の履歴値。詳細は [`halo2-kzg-migration-evidence.md`](halo2-kzg-migration-evidence.md) §7–§10、決定は [ADR-0130](../adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md) §7–§8。experimental / 未監査 / production-blocked を維持。旧 2026-12-16 v1 実測（Rust 11 tests、333/331 checks、Bare 1,265,863 bytes）は履歴 |
| `halo2-kzg-migration-fri` | Plonky3 external AIR `(10,2)` rev2 migration（`examples/plonky3-external-air`、application profile `plonky3-app` / `plonky3-app-verify-only`、interop profile `halo2-kzg-migration-fri`） | Supported | Supported | Build-only (link-only) | 2026-12-17: `ci/test_halo2_kzg_migration_fri.sh` PASS。Rust `halo2_kzg_migration` 14 passed / verify-only 6 passed、`halo2_kzg_migration_ffi` 8 / verify-only 5。prover suite は Native/WASI **各 11 cases**（WASI wasm 6,482,034 B）、interop は `ci/test_proof_interop.sh --profile halo2-kzg-migration-fri` で **3 cases × 両方向**。verify-only suite は Native/WASI **各 9 cases**、Native 2 回反復で structured events 一致、verify-only の `prove` は compile-negative（undeclared routine）・prover は compile exit 0。closure audit は prover/verify-only の feature tree・manifest/archive 分離・forbidden prover/PK/secret-RNG root 不在を確認し、verify-only final artifact は Native 8,154,352 B `355e6ef2...` / WASI 5,191,552 B `526ecadf...`（`random_get` import なし）。T08/T10 時点の履歴値（T12 正式値は下記）: Bare は verify-only Nim final link **1,921,876 bytes / SHA-256 `7b54fcaf81c411bac454891d459bcb08d66cc611117bb26516e536efe6741061`**、imports 0 / exports 2（`memory` + `nim_probe_halo2_kzg_migration_fri`）、required roots 10、defined 531 / undefined 0 / sections 13、local manifest negative 39 cases / report negative 15 cases PASS、**link-only で実行しない**（prover-enabled Bare final link は主張しない）。descriptor manifest 334 B、独立 pin `35ef189838515e8df3e99c7116bec10ebcd82ed6fe2cd579d1c6bb9c15ad003d`、fixture は public-only（`tests/fixtures/halo2_kzg_migration/fri/{v1,v2,manifest.json}`、witness/PK なし）、historical v1 / 旧 `RCH2*` / IPA wire は拒否。T10 で generic `Plonky3Backend.prove` は検証済み `maxProofLen`（<= 1,048,576 B）を 1 回確保して `providerProve` を 1 回だけ呼ぶ単発化に変更され、provider suite は 9→17 cases（`.010`–`.017`）。T12 候補 snapshot 検証（**候補・履歴**）では preflight が build 前に `mode=snapshot tracking=inventory` で PASS、`nimble testHalo2KzgMigrationFri` PASS、S3 再検証は `verify_report: OK symbols=10`、app archive 3,898,664 B (`5aa407ef...`) / common 11,724,688 B (`a68923e9...`) / manifest `ea4ba419...` / report `bfc5387e...` / final Bare wasm **1,922,114 B / SHA-256 `335b1e1668a07068ec82fc68cf2a755002a7e9dd318a6a78c0e87e5d6ae51bd3`**（imports 0 / exports 2 / required roots 10 / forbidden・getrandom absent、**link-only、未実行**）、`audit_summary.json` all_checks_pass=true、closure/matrix PASS。**T12 正式 committed clean checkout PASS（2026-12-17、commit `c98b6cbe95fb03f001ca570d99e1407b01b89d22`、evidence §10）**: preflight PASS（`mode=snapshot tracking=inventory`、files=8+manifest、v1 historical / V2 current air10 rev1/2、unittest 44 tests OK）、`nimble testHalo2KzgMigrationFri` exit 0（506s、preflight PASS before build）、prover Native/WASI 各 11、interop 3×両方向、verify-only Native/WASI 各 9（determinism runs=2 identical、structured_events=9）、compile-negative PASS、closure feature/archive 3 targets（verify roots 12 / prover roots 13）/ closure audit PASS、manifest negatives 39 / report negatives 15、Bare final **1,921,975 B / SHA-256 `c4a3bec24a1936df190f5c8bd68ed5241410ce9a6fb56fb41dbd00d9cbcda3ff`**（imports 0 / exports 2 / required roots 10 / forbidden・getrandom・random_cb absent、**link-only、未実行**）; S3 verify-only 再検証は `verify_report: OK symbols=10`、app archive 3,901,316 B sha256 `7b5ade4024d2a3151962ce8c1da0e77e018e3df0fbf4545be6afa67745f9d130` / common 11,724,928 B sha256 `9bf322b7c2ca3c3ccd26f57854130ca322e0d19f205f9a2fb25d8bedad60d651` / manifest 4,156 B sha256 `6c39dd82dac4bc575627f7b33470e663513fcca6a5a3827a90d2f305d0b42a4a` / report 6,869 B sha256 `cd5bc88ee637b3895e36912fc20749802f635107fea21c2adfdd0897a1dbc56c` / audit_summary 3,921 B sha256 `1cc142081e83ca16e780b28e4b92e95e65d6ac6a6f371461ba6bcf87d6b4bf3c` all_checks_pass=true、policy sha256 `e3aaea5ff60c947f3750039ce5b78070bd10ba735b377b572403cb2bea331c36`、final Bare wasm 1,921,975 B `c4a3bec2...`、FRI bare audit PASS（defined_symbols_full 531 / nm lines 847 / undefined 0）、feature/archive/closure audit PASS。source/fixture 不変（baseline 1,288 tracked files・FRI 9 paths）、lock 正常。T08/T10 dirty-worktree 記録の Bare 1,921,876 B (`7b54fcaf...`) と T12 候補の 1,922,114 B (`335b1e16...`) は履歴値（正式は 1,921,975 B）。inventory は **69 modules / 545 cases**。詳細は [`halo2-kzg-migration-evidence.md`](halo2-kzg-migration-evidence.md) §7–§10 と [ADR-0130](../adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md) §7–§8。experimental / 未監査 / production-blocked を維持 |
| `plonky3-app` | Generic external Plonky3 application AIR | Supported | Supported | Build-only | Native は `ci/test_plonky3_application.sh`。WASI は `bash ci/test_plonky3_app_wasi.sh` で fixtures 生成、wasm32-wasip1 prover/verify-only bundle 構築、`plonky3_app_suite` 26 / typed 13 / provider **17** / coexistence 3 / verify_only 2 / `air_prf_smoke` 3 tests が Wasmer 実行 PASS。T10 で generic `Plonky3Backend.prove` は検証済み `maxProofLen`（<= 1,048,576 B）を 1 回確保し `providerProve` を 1 回だけ呼ぶ単発化に変更（provider suite 9→17 cases `.010`–`.017`、OUTPUT_TOO_SHORT 再試行なし、written fail-closed）。T10 再測定は FRI warm prove p50/p95 Native 1,501.219/1,835.291 ms、WASI 2,079.302/3,001.274 ms（参考値、`f842131` + dirty 30-path worktree 実測で clean commit の性能証明ではない）、initial capacity 1 MiB・1 call/invocation・一時 allocation 増最大 +786,432 B を開示。T12 候補 snapshot 検証（履歴）および T12 正式 committed clean checkout PASS（commit `c98b6cb`、evidence §10）でも application PASS 20 / SKIP 1（`external-git-consumer` は `PLONKY3_EXTERNAL_GIT_SHA` unset の既存明示 SKIP）・provider Native 17、WASI suites 26/13/17/3/2/3 PASS、prepared identity strict PASS。Bare は `ci/build_wasm.sh`（`--probe ci/wasm/plonky3_app_probe.nim`、`--require-archive-id plonky3_app`/`common`、`--require-symbol` 5 件）で prover/verify-only の final link PASS、imports 0、verify-only prover symbol 0 |
| `groth16-bls12381-verifier` | Groth16/BLS12-381 verifier v2 | Supported | Supported | Build-only | Native は `ci/test_groth16_bls12381.sh`。WASI は `ci/test_wasi.sh --source tests/wasi/groth16_bls12381_suite.nim --features full,groth16-bls12381 --profile-label bls-verifier --policy any` で 15 fixture tests PASS（Native と同じ fixture/negative 検証）。Bare は `ci/build_test_archives.sh --target wasm32-unknown-unknown --features full,groth16-bls12381 --profile-label bls-verifier --policy any` → `ci/build_wasm.sh --profile bls-verifier --out-dir build/wasm/wasm32-unknown-unknown/bls-verifier --probe ci/wasm/groth16_bls12381_verifier_probe.nim --export nim_probe_groth16_bls12381_verifier --require-archive-id groth16_bls12381 --require-archive-id common --require-symbol rustcrypto_groth16_bls12381_verify --require-symbol rustcrypto_groth16_bls12381_vk_validate --require-symbol rustcrypto_groth16_bls12381_proof_validate --require-symbol rustcrypto_groth16_bls12381_vk_digest --require-symbol rustcrypto_groth16_bls12381_codec_version --forbid-symbol-file ci/wasm/verify_only_forbidden_symbols.txt` で 455,558 bytes、imports 0、exports `memory` + `nim_probe_groth16_bls12381_verifier`、必須 5 symbols 検出、forbidden symbol hit 0、`verify_report.py` OK（実行しない）。`profile_id` は最終 symbol table で `codec_version` の ICF alias |
| `groth16-bls12381-prover` | Groth16/BLS12-381 experimental prover | Supported | Supported | Unsupported | Native prover は既存 gate で維持。WASI は `bash ci/test_wasi.sh --source tests/wasi/groth16_bls12381_prover_suite.nim --features full,groth16-bls12381-prover --profile-label bls-prover --policy any --timeout 600` で 21 tests PASS。`hostRandom` は native で `std/sysrand`、wasm32-wasip1 で `common.urandomBytes` 経由の `__wasi_random_get`、wasm32-unknown-unknown では fail closed。umbrella は native または `defined(rustcryptoWasi)` で許可するため Bare は Unsupported |
| `zakura` | Zakura/Pasta transparent ZKP（12 built-in、ID12 u128 conservation、T14 transcript trailing 拒否、T15 entropy failure Native/WASI、T17 default multicore/control、T18 k=14 heavy opt-in、T19 weighted budget 1024 units） | Supported | Supported | Build-only | Native は `ci/test_zakura.sh`（Nim prover suite **13 cases**、Rust lib **146 passed / 1 ignored**、verify-only lib **122 passed**、core prover 5 / verify-only 2 integration targets、external 9 parser-required targets（`descriptor_binding` 含む）、T15 entropy gate）。WASI は `tests/wasi/zakura_suite.nim` **13 cases** と `tests/wasi/zakura_verifyonly_suite.nim` **9 cases**（全12 built-in fixture 60 public files + manifest）が Wasmer 7.6.0 で PASS。T15 entropy failure は Native/WASI 各3 tests・verify-only 各3 tests、3 target 製品/verify-only archive に test hook symbol なし。Fresh proof interop は `ci/test_proof_interop.sh --profile zakura` で全12回路・各方向12 cases。T14 internal transcript trailing は `validateProof` 構造通過でも verify/verifyPinned false / FFI status 8。T17 Native default は upstream multicore（`RAYON_NUM_THREADS=1` が single-worker control、観測 threads 2/3/5/9）、WASI は serial、Bare は build/link-only。T18 k=14 external は重い opt-in profile（ADR-0129、5s 参考値は SLO ではない）。T19 weighted budget は 1024 units（prepared prover 4x / verify-only 1x、params 1x、prove 2x / verify 1x、status 28）、64 handles は別上限、RSS 保証ではない。Bare は verify-only probe **19 roots / 1,819,567 bytes** / imports 0 / 実行しない、external 3 profile と IC canister は link-only。旧 T06 時点の 12 prover / 6 verify-only や 7 symbols / 75,210 bytes は historical。詳細は `docs/engineering/zakura-evidence-122.md` §10 / `zakura-verifyonly-coverage-122.md` |
| `zakura-external-example` | consumer-owned external circuits（0x2_0002 two-path-u128 / 0x2_0003 two-path-u128-prf / 0x2_0004 prf） | Supported | Supported | Build-only (link-only) | library 配布 profile ではなく `examples/zakura-external-circuit` の compile-time `ApprovedCircuit`。Native/WASI は同一 Nim consumer（`nim/external_consumer.nim`）を `ci/test_zakura_external_nim.sh` で実行し、15 consumer C ABI roots、独立 fixture manifest pin、core archive isolation、fixture 正負、Native↔WASI 両方向 proof 交換を PASS（WASI は wasm32-wasip1 + pinned Wasmer）。T16 の専用 verify-only consumer は Native/WASI 各 **63 checks**（3 profile、15 ABI roots、prove 3 は status 27 stub、k=14 timeout 600s）、Bare は external 3 profile の final link のみ（12 non-prove roots、prove stubs GC'd、実行しない）と IC canister link-only。Browser/Node/ICP/PocketIC 実行は historical / 対象外で実行 PASS を主張しない |
| `bulletproofs-r1cs-poc` | Bulletproofs R1CS PoC（opt-in） | Supported | Supported | Build-only | Native は `ci/test_bulletproofs_r1cs.sh`。WASI は `bash ci/test_bulletproofs_wasi.sh` で Rust example の fixtures を生成し、書込み可能 preopen と `--app-arg /wasi/bulletproofs` 付きで `tests/wasi/bulletproofs_suite.nim` 12 tests PASS。Bare は `ci/build_wasm.sh --profile bulletproofs_r1cs --probe ci/wasm/bulletproofs_probe.nim --nim-define rustcryptoBulletproofsR1csPoc --require-symbol rustcrypto_bulletproofs_r1cs_validate` で final link PASS、imports 0 |
| `nim-urandom-entropy` | Nim の鍵生成 entropy (`common.urandomBytes`) | Supported | Supported | Not verified | wasm32-wasip1 は `__wasi_random_get` を使用。Rust getrandom は `target_os` で unknown(`js`) / wasi(`random_get`) を分離。entropy 失敗時の固定 seed fallback なし |
| `nim-wasi-entry-and-unittest` | WASI entrypoint と unittest exit code | Supported | Supported | Not verified | `--noMain` + entry shim が `nim_program_result` を返し、unittest check failure / doAssert failure が Wasmer exit 1。`ci/lib/wasi_toolchain.sh` も修正済み |
| `runtime-fixture-io` | fixture の `staticRead` と runtime `readFile` | Supported | Supported | Not verified | 共有 suite の fixture はすべて `staticRead` で埋め込み、Wasmer preopen なしで実行可能 |

## 実行結果

> **Historical / superseded 注記:** 以下の 2026-12-15/16 記録に含まれる `field-only` /
> `legacy` / `bn254_legacy_suite` / `bn254_field_suite` 等は 0.4.0 #129 で削除済みであり
> 現行の実行結果ではない。現行独立 BN254（Native/WASI 35 cases、Bare final link）および
> standard/Native・WASI・Bare/Contract の最終結果は
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照する。

### Native（S1）

`ci/test_native.sh` 実行結果:

- `ci/build_test_archives.sh` による source build → split → validate → vendor sync
- `nimble test -y` exit 0（release 標準 root discovery）
- `test_native: PASS profile=release modules=6 suites=32 passed=240 failed=0`
- `RUSTCRYPTO_TEST_PROFILE=field-only bash ci/test_native.sh`:
  共有 delta wrapper `tests/wasi/bn254_field_suite.nim` を compile/run し
  `test inventory: PASS target=native profile=field-only entry=bn254_field_suite cases=40` /
  `test_native: PASS profile=field-only entry=bn254_field_suite passed=40 failed=0`
- `RUSTCRYPTO_TEST_PROFILE=legacy bash ci/test_native.sh`:
  共有 delta wrapper `tests/wasi/bn254_legacy_suite.nim` を compile/run し
  `test inventory: PASS target=native profile=legacy entry=bn254_legacy_suite cases=114` /
  `test_native: PASS profile=legacy entry=bn254_legacy_suite passed=114 failed=0`

### WASI（S2）

実 WASI SDK 35 + Wasmer 7.6.0 で共通 Nim テストを実行。`ci/test_wasi.sh` は
`--env`/`--app-arg`/`--require-symbol` と resolver ベースの manifest 解決
（dist bundle でも動作し vendor 限定ではない）に対応し、既定 suite は
`algorithm`/`roots` のまま:

- `WASI_SDK_PATH=... WASMER=... bash ci/test_wasi.sh --no-prepare-archives`:
  `PASS algorithm: tests_executed=220 failures=0 wasmer_exit=0`
  （`tests/wasi/shared_suite.nim`、28 suites、preopen なし）
- `bash ci/test_wasi.sh --suite roots --no-prepare-archives`:
  `PASS roots: tests_executed=20 failures=0 wasmer_exit=0`
  （bitcoin 6 / ethereum 7 / jwt 2 / lightning 5）
- opt-in profile（delta suite。未変更共通/root cases は release 標準 240 cases で代替）:
  - BN254 legacy: `PASS custom: tests_executed=110 failures=0 wasmer_exit=0`（delta: field 22 + legacy 70 + field-profile 12 + inventory 6）
  - BN254 field-only: `PASS custom: tests_executed=40 failures=0 wasmer_exit=0`（delta: field 22 + field-profile 12 + inventory 6）
  - Groth16/BLS12-381 verifier: `PASS custom: tests_executed=15 failures=0 wasmer_exit=0`
  - Groth16/BLS12-381 prover: `PASS custom: tests_executed=21 failures=0 wasmer_exit=0`
    （`bash ci/test_wasi.sh --source tests/wasi/groth16_bls12381_prover_suite.nim --features full,groth16-bls12381-prover --profile-label bls-prover --policy any --timeout 600`）
  - Zakura/Pasta: `PASS custom: tests_executed=13 failures=0 wasmer_exit=0`（verify-only は全12 fixture / 9 cases PASS；旧 12 / 6 記録は historical）
  - Zakura external example: `ci/test_zakura_external_nim.sh` で Native consumer checks=56 / WASI consumer checks=59 / Native reverse verify checks=50（failed=0、3 profiles、15 C ABI roots、core archive isolation）と両方向交換 PASS。T16 の専用 verify-only consumer は Native/WASI 各 63 checks（15 roots、prove 3 は status 27 stub、k=14 timeout 600s）
  - Plonky3 application: `bash ci/test_plonky3_app_wasi.sh` で `plonky3_app_suite` 26 / typed 13 / provider **17**（T10 後、旧 9 は履歴）/ coexistence 3 / verify_only 2 / `air_prf_smoke` 3 tests PASS
  - Bulletproofs R1CS: `bash ci/test_bulletproofs_wasi.sh` で `PASS custom: tests_executed=12 failures=0 wasmer_exit=0`（書込み可能 preopen + guest パス引数）
- Bare Wasm link gates（`ci/build_wasm.sh` に `--probe`/`--nim-define`/`--nim-path`/`--export`/`--require-archive-id`/`--require-symbol`/`--forbid-symbol-file` を追加、`ci/wasm/verify_report.py` で report を追検証。`ci/wasm/validate_wasm.py` は別 archive object 由来の同名 LOCAL symbol（mangled monomorphization 等）の重複を許容しつつ、GLOBAL/external symbol の重複は引き続き拒否する）:
  - default（SHA-256/Ed25519/BLS）: final link PASS、145,382 bytes、imports 0
  - Plonky3 app prover / verify-only: final link PASS、imports 0、required symbols 5（`profile_id`/`profile_revision`/`header_len`/`digest_len`/`max_proof_len`）、verify-only prover symbol 0
  - Bulletproofs R1CS: final link PASS、imports 0、`rustcrypto_bulletproofs_r1cs_validate` 到達（`ci/wasm/bulletproofs_probe.nim`）
  - BN254 legacy: final link PASS、961,304 bytes（`halo2_kzg` archive + Halo2 KZG 4 symbols 追加後）、imports 0、exports `memory` + `nim_probe_bn254_legacy`、必須 5 symbols（`rustcrypto_bn254_g1_validate` + Halo2 KZG 4 roots）、`verify_report.py` OK（実行しない）
  - BN254 field-only: final link PASS、30,436 bytes、imports 0、必須 symbols `rustcrypto_bn254_field_fr_validate` + `rustcrypto_bn254_field_codec_version`、`verify_report.py` OK（実行しない）。`profile_id` は ICF alias
  - Groth16/BLS12-381 verifier: final link PASS、455,558 bytes、imports 0、exports `memory` + `nim_probe_groth16_bls12381_verifier`、必須 5 symbols 検出、forbidden symbol hit 0（`--forbid-symbol-file ci/wasm/verify_only_forbidden_symbols.txt`）、`verify_report.py` OK（実行しない）
  - Zakura: final link PASS、75,210 bytes、imports 0、必須 7 symbols 検出、`verify_report.py` OK（実行しない）
  - Groth16/BLS12-381 prover: wasm32-unknown-unknown は CSPRNG 不在のため Unsupported
  - `.github/workflows/test.yml` と `release.yml` は上記 4 profile の Bare bundle build/verify と `ci/wasm/verify_report.py` 呼び出しを配線済みで、artifact は `build/wasm/wasm32-unknown-unknown/**` を upload する（GitHub Actions 上の実実行は未確認）。
- failure propagation:
  - 意図的 `doAssert` failure: Wasmer exit 1、`AssertionDefect` を確認。
  - 意図的 `check 1 == 2` failure: Wasmer exit 1（wrapper の
    `nim_program_result` 返却修正後）。
  - 0 tests / missing summary / timeout / missing Wasmer / missing WASI SDK /
    missing fixture / wrong profile はすべて nonzero。

## 残件・未検証

1. 実装可能なアルゴリズム profile の Bare gate はすべて Build-only で検証済み。
   明示的な Unsupported は lean-pq（Native-only、Rust が wasm32 除外）と
   Groth16/BLS12-381 prover（unknown-unknown の CSPRNG 不在、fail closed）のみ。
2. 旧 `tests/test_bulletproofs_r1cs.nim` の既定 define なし 0 tests 問題は
   `tests/optin/test_bulletproofs_r1cs.nim` へ分離し missing define を compile error に
   変更済み。default Nimble discovery からの除外、missing define 負例、Native/WASI
   12 cases、structured validator、fresh interop 2 cases 両方向を検証済み。
3. S3 Bare Wasm は `ci/build_wasm.sh` で default（SHA-256/Ed25519/BLS）、
   Plonky3 app prover/verify-only、Bulletproofs R1CS、BN254 legacy、BN254 field-only、
   Groth16/BLS12-381 verifier、Zakura の final link と静的検証を実行済み（いずれも実行しない）。
   `nim-urandom-entropy` / `nim-wasi-entry-and-unittest` / `runtime-fixture-io` の
   Not verified は WASI runtime capability 行であり、アルゴリズム profile の Bare gate
   とは別枠。
4. T07/T08 の JS 撤去・CI/Nimble/release 再構成は実装済みで、`.github/workflows/test.yml` /
   `release.yml` の S2/S3 に新 gate を配線し YAML parse はローカルで PASS。
   GitHub Actions 上の実実行と branch protection 更新は未確認。

## 追加実装 HEAD の実測（R01〜R07）— 基準時点の履歴

上記の PASS は追加実装前の履歴。以下 R01〜R07 の件数（inventory 510 等）は基準時点の
履歴であり、T13–T20 の現行件数（inventory 514、Zakura prover 13 / verify-only 9 等）は
本節末尾の「Zakura T13–T20 現行検証（2026-12-16）」と
[`zakura-evidence-122.md`](zakura-evidence-122.md) §10 を参照する。
追加実装フェーズでは以下を実機検証した
（Nim 2.2.12 / Rust 1.99.1 / WASI SDK 35.0+m / Wasmer 7.6.0 / Python 3.14.4）:

- ケース inventory: 66 modules / 510 cases、`ci/audit_test_entrypoints.py` は
  `PASS modules=66 cases=510 entries=25`。structured formatter/validator と負例契約
  （`ci/test_validate_test_cases.py` 10 tests、`ci/test_audit_test_entrypoints.py` 5 tests）PASS。
- fresh proof 相互運用: 実装済み 6 profile・11 方向・延べ 48 case の正例と tamper /
  truncated / wrong public / wrong VK / instances / profile 等の負例 PASS。詳細は
  [`proof-interop-coverage.md`](proof-interop-coverage.md)。
  BN254 legacy Groth16 の WASI producer は仕様上除外、PLONK/Halo2 KZG/Plonky2 等は
  公開 Nim prover が存在しないため既存 Native/WASI fixture 正負検証で代替する。
- Bare archive coverage: 37 archive ID inventory を全 8 適用 profile で 100% 検証
  （release 25/25、legacy 34/34、field-only 28/28、bls-verifier 26/26、
  bulletproofs_r1cs 26/26、plonky3-app 26/26、plonky3-app-verify-only 26/26、
  zakura 26/26）。missing/exempt 0、imports 0、manifest/report/wasm hash 整合、
  `verify_report.py` PASS。Bare は実行しない。非適用の bls-prover / plonky3 は fail closed。
- verify-only policy: `ci/wasm/verify_only_policy.py` 43 tests、`verify_report.py`
  12 tests、`ci/test_zakura_verifyonly.sh` の実 policy 適用、`ci/wasm/test_archive_coverage.py`
  17 tests PASS。`ci/test_wasi.sh` / `ci/build_wasm.sh` は policy ID/hash を report に記録。
- toolchain 固定: `ci/check_toolchain.py`（14 unit tests）と
  `ci/test_toolchain_contract.sh` が固定値・checksum・target 欠落・version mismatch・
  host/SDK 混同の正負を検証 PASS。
- failure artifact: `ci/lib/test_artifacts.sh` を WASI / Native / Bare / interop に配線し、
  成功・compile failure・missing tool・unittest failure・summary mismatch・timeout(124)・
  保存失敗（0→1 反転、失敗 status 保持）・一意ディレクトリ・秘密/fixture/witness/PK 非コピー・
  stale なし・trap 再入を実 runner と契約テストで PASS。workflow は `if: always()` で
  native/wasi/bare/interop artifact を upload する。

残件・ブロッカー: GitHub Actions 上の実実行、PR 証跡添付、branch protection/ruleset の
required check 更新はこの環境では未実施（権限・実行環境の制約）。Docker イメージ build も
docker 未導入のため未実行。詳細な実測ログと残件は branch rule を参照。

## Zakura T13–T20 現行検証（2026-12-16）

- **Native（S1）**: `ci/test_zakura.sh` は Rust lib **146 passed / 1 ignored**、
  verify-only lib **122 passed**、core prover 5 integration targets、verify-only 2 targets、
  external parser 9 required targets（`descriptor_binding` 含む、64 passed / 1 allowed ignore）、
  Nim prover suite **13 cases**、cross-process identity、external runtime、T15 entropy gate を
  実行して exit 0。`ci/test_parse_zakura_external_log.py` 21 tests、`ci/test_ci_consolidation.py`
  13 tests が exit 0。`ci/test_zakura_verifyonly.sh` は全12 built-in fixture
  （60 public files + manifest、608,216 bytes、proof 30,528 bytes、witness/PK なし）を
  Native/WASI **9 cases** で検証し exit 0。external 3 profile の専用 verify-only consumer は
  Native/WASI 各 **63 checks**（15 ABI roots、prove 3 は status 27 stub、k=14 timeout 600s）を
  exit 0。Bare は built-in verify-only probe **19 roots / 1,819,567 bytes**（imports 0、実行しない）、
  external 3 profile は final link のみ（12 non-prove roots、prove stubs GC'd）、IC canister 2 種も
  link-only。
- **T14/T15/T16/T17/T18/T19**: T14 internal transcript trailing は `validateProof` 構造通過でも
  `verify` / `verifyPinned` false / raw FFI status 8。T15 entropy failure は Native/WASI 各3 tests と
  verify-only 各3 tests を実行し、3 target の製品/verify-only archive に test-only hook symbol 不在。
  T16 external verify-only 63 checks×2 と Bare 19 roots。T17 Native default は upstream
  multicore / rayon global pool、`RAYON_NUM_THREADS=1` は single-worker control、WASI は serial、
  Bare は build/link-only。T18 k=14 external 2 profile は重い opt-in profile（ADR-0129）で
  Native default multicore formal candidate は prove p50/p95 1,396/1,849 ms・1,556/1,784 ms、
  WASI 38.0/41.1 s、5s 参考値は SLO ではない。T19 weighted budget は 1024 units（status 28）、
  64 handles は別上限、RSS 保証ではなく allocator abort / OS OOM / guest grow trap を捕捉しない。
- **履歴・非主張**: 旧 T06/R01–R07 の件数（11 tests、6 verify-only tests、7 symbols / 75,210 bytes、
  inventory 510 等）は基準時点の履歴であり現行値ではない。Browser/Node/JS/ICP/mobile 実行は
  historical / superseded（ADR-0126）で本表の Native/WASI/Bare 以外の実行保証ではない。
  canonical VK/PK 永続 artifact は upstream 4.0.0 に serialization がなく blocked、第三者監査・
  第三者 KAT は未実施、experimental / production-blocked を維持する。詳細は
  [`zakura-evidence-122.md`](zakura-evidence-122.md) §10 と branch rule §27。

## #121 T09–T12 現行状態（2026-12-17 追補）

- **T09**: FRI fixture 8 files は commit `a0975c4` で拡張子付き
  （`fixture.proof` / `.public` / `.descriptor` / `.descriptor.sha256`）へ改名・追跡済み。
  旧拡張子なし path は禁止、v1 履歴 hash 不変。preflight、候補 snapshot（履歴）および
  正式 committed clean checkout（commit `c98b6cb`、evidence §10）で 9 tracked paths の
  bytes/SHA-256 一致を確認。
- **T10**: generic `Plonky3Backend.prove` は bounded 1 MiB（検証済み `maxProofLen`）を
  1 回確保して `providerProve` を 1 回だけ呼ぶ。provider suite 17 cases、inventory
  69 modules / **545 cases**、`ci/test_validate_test_cases.py` 10 tests OK、
  `ci/audit_test_entrypoints.py` は `PASS modules=69 cases=545 entries=28`。Plonky3 app /
  WASI / FRI gate / proof interop 回帰 PASS。T10 benchmark は 16 records（先頭 10 を
  byte-for-byte 保持）、FRI warm prove p50/p95 Native 1,501.219/1,835.291 ms、WASI
  2,079.302/3,001.274 ms（参考値、`f842131` + dirty 30-path worktree 実測で clean commit
  の性能証明ではない）。初期 capacity 1 MiB・1 call/invocation・一時 allocation 増最大
  +786,432 B を開示。詳細は evidence §8。
- **T11**: `ci/lib/shared_archive_lock.sh` の共有 lock
  （`rustcrypto-ffi/dist/.shared-archive.lock`、再入可能・refcounted flock / mkdir
  fallback、timeout、stale PID recovery）と staging → validate → atomic publish /
  rollback / recovery を #121 gate に統合し、**#121 スコープの逐次実行契約 + atomic
  publish を採用**。完全な immutable gate snapshot 隔離は resolver/provider/example/dist
  path 再設計が必要なため **DEFERRED**（別の共通基盤 Issue 向け）。残リスク: global lock
  による並列性低下、未更新 script（archive_split / migration_priority 等）は lock 対象外で
  無制御並列 unsafe、lock 無視 reader / swap 中 SIGKILL は次回 publish の fail-closed で
  検出され得る。完全並列安全性は PASS と主張しない。0-byte の
  `.shared-archive.lock` は flock placeholder で active/stale lock ではない。
  `ci/test_shared_archive_concurrency.py` 10 tests OK。
  **#129 R01/R02 追補:** `ci/test_contract.sh`、`ci/test_bn254_standalone.sh`、
  `ci/test_retired_bn254_rejection.sh`、`ci/test_migration_priority.sh` は共有 lock を取得し、
  standalone/retired/migration priority の cleanup は共有 `dist/.../bn254`・vendor・identity を
  削除しない。Contract は `--contract-only` の standalone と各 helper を lock 下で直列実行する。
  `ci/test_archive_split.sh` / `ci/test_feature_contract.sh` / `ci/test_field_profiles*.sh` /
  `ci/test_release_consumer.sh` / `ci/test_release_archive_staging.sh` 単独呼び出しは lock を
  取らないため、直接の無制御並列は依然 unsafe（Contract 経由の逐次実行が正規経路）。
  `ci/test_shared_archive_concurrency.py` は最終状態で 14 tests を再検証する。
- **T12**: `ci/halo2_kzg_migration_fri_fixture_preflight.py` を FRI gate の toolchain 検証後・
  lock/build 前に統合。manifest/allowlist/hash/pin/descriptor/symlink/secret/負例を検査し、
  Git tracked mode と snapshot inventory mode（`HALO2_KZG_MIGRATION_FRI_PREFLIGHT_MODE`、
  `HALO2_KZG_MIGRATION_FRI_TRACKED_INVENTORY`、inventory は
  `git ls-files tests/fixtures/halo2_kzg_migration/fri` の 9 paths）を提供。unittest 44 tests OK。
  T12 候補 snapshot（base `f842131` + reviewed 36 paths、candidate patch hash `8818042c...`、
  **候補・履歴**）の T12b/T12c 必須 gate・S3 verify_report/policy/audit_summary・helper/local
  distribution 回帰は全 exit 0（候補値: IPA Bare 1,301,945 B `3501fd77...` / FRI Bare
  1,922,114 B `335b1e16...`、S3 は capability table の各行・evidence §9 参照。`.git` なし
  snapshot では prepared bundle identity に一時 git metadata を要したが source 起因ではない）。
  **T12 正式 committed clean checkout 検証（2026-12-17、commit
  `c98b6cbe95fb03f001ca570d99e1407b01b89d22`）は PASS**（evidence §10）: clone
  `/tmp/opencode/t12-formal/repo` は実 `.git` を持つ full local clone（`git clone
  --no-hardlinks --no-checkout`、remote 削除、detached HEAD）、初期・最終 clean status、
  FRI tracked inventory 9 paths、baseline 1,288 tracked files 不変、`/application` artifact /
  worktree 入力なし・`GIT_DIR`/`GIT_WORK_TREE` workaround なし、固定 toolchain
  （Rust/Cargo 1.99.1、Nim 2.2.12、Wasmer 7.6.0、WASI SDK 35.0+m/LLVM 23.1.6、Python
  3.14.4）、T11 契約 sequential 実行で全必須 gate exit 0。T12a preflight PASS / unittest
  44 tests OK、fixture 9 paths・`.gitignore` 不変。T12b: IPA `nimble testHalo2KzgMigration`
  （1086s）Rust prover 20 / verify-only 14、legacy 117/1/12/3、emit 356 / cross 354、Bare
  final **1,301,875 B** sha256 `4c98dc1c...`（imports 0 / exports 2 / roots 9 / prove stubs 0 /
  forbidden absent、link-only）、manifest negatives 20、supplemental probe 1,276,918 B
  `5f508deb...`; FRI `nimble testHalo2KzgMigrationFri`（506s）preflight PASS before build、
  prover 11 各、interop 3×両方向、verify-only 9 各（determinism runs=2 identical、
  structured_events=9）、manifest negatives 39 / report 15、Bare final **1,921,975 B** sha256
  `c4a3bec2...`（imports 0 / exports 2 / roots 10 / forbidden・getrandom・random_cb absent、
  link-only）; proof interop `--profile all` 1326s `implemented=6/6 directions=9`（groth16-bn254
  WASI producer は明示 unsupported）+ FRI supplement 57s 3×両方向; Plonky3 application 896s
  PASS 20 / SKIP 1（`external-git-consumer` は `PLONKY3_EXTERNAL_GIT_SHA` unset の既存明示
  SKIP、local fresh consumer 実行）・provider Native 17、WASI 200s suites 26/13/17/3/2/3・
  prepared identity strict PASS。T12c S3 永続成果物: IPA archive 17,450,842 B sha256
  `47de5a10...` / manifest 2,977 B `38728d3f...` / final wasm 1,301,875 B `4c98dc1c...` /
  report 6,489 B `57cd883e...` / audit_summary 3,461 B `d5dab89a...` all_checks_pass=true /
  `verify_report: OK symbols=9` / policy `158e59f5...`（defined_symbols_full 602 / nm lines
  924 / undefined 0）; FRI app archive 3,901,316 B `7b5ade40...` / common 11,724,928 B
  `9bf322b7...` / manifest 4,156 B `6c39dd82...` / final wasm 1,921,975 B `c4a3bec2...` /
  report 6,869 B `cd5bc88e...` / audit_summary 3,921 B `1cc14208...` all true /
  `verify_report: OK symbols=10` / policy `e3aaea5f...` / FRI bare audit PASS
  （defined_symbols_full 531 / nm lines 847 / undefined 0） / closure PASS。helper / local
  distribution 13 gates 全 exit 0（test_validate 10、audit modules=69 cases=545 entries=28、
  consolidation+cleanup 22、prepared bundle 30、shared concurrency 10、ci/wasm 78、fail-closed
  ALL PASS、archive split 25 archives/129 roots no BN254、release consumer 3 targets 25/129
  isolated install verification true legacy BN254 rejected、release staging 20 + real 3 targets、
  migration priority PASS（任意 KAT 明示 SKIP）、halo2 IPA codec 14+11、zakura entropy
  3+3+3+3 + 6 targets nm ok）。source integrity / lock: HEAD 不変、clean status、baseline
  1,288 tracked files・FRI 9 paths 不変、ignored generated 31,020 は許可領域のみ、logs に
  `/application/` 参照 0、lock は 0-byte placeholder のみで stale なし `flock_free=yes`。
  正式 PASS により T12a–T12d / T12 はすべて完了、T09–T12 全完了、**#121 最終ローカル受入は
  完了**、**Gate A–D 最終ローカル完了**を最新正式 source commit `c98b6cb` で確認した。
  明示 SKIP / 非対応 / 対象外は `groth16-bn254` WASI producer unsupported、
  `external-git-consumer` SKIP 1、migration priority 任意 KAT SKIP、Bare IPA/FRI link-only
  未実行、および外部監査・本番承認・公開 release・GitHub Actions/macOS/Browser/JS/ICP で、
  いずれも PASS に数えない。詳細は evidence §10 / ADR-0130 §7–§8 / branch rule
  最終現行判定節を参照。Bare Wasm は link-only で未実行、`experimental / 未監査 /
  production-blocked` を維持する。
