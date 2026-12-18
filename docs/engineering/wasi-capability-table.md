# Native / WASI / Bare 対応範囲

正規データは `tests/wasi/inventory.nim` の `CapabilityRows`。
Supported は対象 runner での実行、Build-only は final link と静的検査を示す。
Not verified は実行保証なし。Browser/ICP 実行は対象外。

## Capability table

各行の正規データは `tests/wasi/inventory.nim` の `CapabilityRows` と一致する。

| ID | Profile / feature | Native | WASI | Bare | 参照 |
|---|---|---|---|---|---|
| `default-core` | default/release の標準暗号・AEAD・KDF・署名・field_profile・Plonky2・PEM/PKCS#8/X.509 | Supported | Supported | Build-only (T06) | 詳細は inventory・正規 runner を参照。 |
| `bcrypt` | bcrypt hash/verify/validate/cost | Supported | Supported | Build-only | 詳細は inventory・正規 runner を参照。 |
| `rsa-deterministic` | RSA key DER codec + PKCS#1 v1.5 署名/検証 | Supported | Supported | Build-only (T06) | 詳細は inventory・正規 runner を参照。 |
| `rsa-randomized` | RSA PSS sign、OAEP encrypt、PKCS#1 v1.5 encrypt | Supported | Supported | Build-only | 詳細は inventory・正規 runner を参照。 |
| `bls-deterministic` | BLS12-381 deterministic key/sign/verify/aggregate/pairing/hash-to-G1 | Supported | Supported | Build-only (T06) | 詳細は inventory・正規 runner を参照。 |
| `bls-random-scalar` | `Bls.randomScalar` の entropy | Supported | Supported | Build-only | 詳細は inventory・正規 runner を参照。 |
| `hpke` | HPKE RFC 9180 Base | Supported | Supported | Build-only | 詳細は inventory・正規 runner を参照。 |
| `jwt` | JWT/JWK marker API | Supported | Supported | Build-only | 詳細は inventory・正規 runner を参照。 |
| `lean-pq` | leanSPHINCS / leanXMSS / leanVM（opt-in） | Supported | Unsupported | Unsupported | Native 専用。`ci/test_lean.sh` で検証。 |
| `bn254` | 独立 BN254 standalone（`-d:rustcryptoBn254`、Cargo `minimal,bn254`、archives `bn254` + `bn254_field` + shared `field_profile`/`common`、asset `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz`、Nimble `fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`） | Supported（`testBn254` / `ci/test_native.sh` bn254: 35 cases） | Supported（`nimble testWasi` / `ci/test_wasi_profiles.sh` BN254: 35 cases + Wasmer） | Build-only（`nimble buildWasm` / `ci/build_bare_wasm_profiles.sh`: final link + static validation、実行しない） | 詳細は inventory・正規 runner を参照。 |
| `halo2-kzg-migration-example` | Halo2 KZG/BN254 legacy → Pasta/Vesta IPA external example（`examples/halo2-kzg-migration`、`0x2_1001` single v1 / `0x2_1002` multi v2） | Supported | Supported | Build-only (link-only) | 詳細は inventory・正規 runner を参照。 |
| `halo2-kzg-migration-fri` | Plonky3 external AIR `(10,2)` rev2 migration（`examples/plonky3-external-air`、application profile `plonky3-app` / `plonky3-app-verify-only`、interop profile `halo2-kzg-migration-fri`） | Supported | Supported | Build-only (link-only) | 詳細は inventory・正規 runner を参照。 |
| `plonky3-app` | Generic external Plonky3 application AIR | Supported | Supported | Build-only | 詳細は inventory・正規 runner を参照。 |
| `groth16-bls12381-verifier` | Groth16/BLS12-381 verifier v2 | Supported | Supported | Build-only | 詳細は inventory・正規 runner を参照。 |
| `groth16-bls12381-prover` | Groth16/BLS12-381 experimental prover | Supported | Supported | Unsupported | Bare では CSPRNG を提供せず fail closed。 |
| `zakura` | Zakura/Pasta transparent ZKP（12 built-in、ID12 u128 conservation、T14 transcript trailing 拒否、T15 entropy failure Native/WASI、T17 default multicore/control、T18 k=14 heavy opt-in、T19 weighted budget 1024 units） | Supported | Supported | Build-only | 詳細は inventory・正規 runner を参照。 |
| `zakura-external-example` | consumer-owned external circuits（0x2_0002 two-path-u128 / 0x2_0003 two-path-u128-prf / 0x2_0004 prf） | Supported | Supported | Build-only (link-only) | 詳細は inventory・正規 runner を参照。 |
| `bulletproofs-r1cs-poc` | Bulletproofs R1CS PoC（opt-in） | Supported | Supported | Build-only | 詳細は inventory・正規 runner を参照。 |
| `nim-urandom-entropy` | Nim の鍵生成 entropy (`common.urandomBytes`) | Supported | Supported | Not verified | 詳細は inventory・正規 runner を参照。 |
| `nim-wasi-entry-and-unittest` | WASI entrypoint と unittest exit code | Supported | Supported | Not verified | 詳細は inventory・正規 runner を参照。 |
| `runtime-fixture-io` | fixture の `staticRead` と runtime `readFile` | Supported | Supported | Not verified | 詳細は inventory・正規 runner を参照。 |

## 検証

[runbook](test-platform-runbook.md) と `ci/audit_test_entrypoints.py` を参照する。
BN254 standalone と退役拒否は [独立化契約](bn254-stage-d-inventory.md) を参照する。
旧測定は [整理前の記録](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/wasi-capability-table.md)。
