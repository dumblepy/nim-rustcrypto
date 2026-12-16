## Canonical Native/WASI shared test inventory and capability metadata.
##
## This module intentionally imports no OS-specific modules so the same
## inventory assertions compile and run on Native and wasm32-wasip1. The
## narrative capability table lives in
## docs/engineering/wasi-capability-table.md; unsupported/partial entries here
## must keep an explicit reason and alternative verification.

import std/strutils

type
  TestTarget* = enum
    targetNative, targetWasi, targetBare

  CapabilityStatus* = enum
    capSupported, capPartial, capUnsupported, capBuildOnly, capNotVerified

  TargetCapability* = object
    status*: CapabilityStatus
    reason*: string
    alternative*: string

  CapabilityRow* = object
    id*: string
    profile*: string
    feature*: string
    native*: TargetCapability
    wasi*: TargetCapability
    bare*: TargetCapability

proc parseInventoryLines(text: string): seq[string] =
  for rawLine in text.splitLines:
    let line = rawLine.strip()
    if line.len == 0 or line.startsWith("#"):
      continue
    result.add line

proc cap(status: CapabilityStatus; reason, alternative: string): TargetCapability =
  TargetCapability(status: status, reason: reason, alternative: alternative)

const
  SharedRootModules* = parseInventoryLines(staticRead("root_tests.txt"))
  DefaultSuiteNames* = parseInventoryLines(staticRead("default_suites.txt"))

const
  CapabilityRows* = [
    CapabilityRow(
      id: "default-core",
      profile: "default/release",
      feature: "SHA-2/3, HMAC/HKDF/PBKDF2/scrypt/Argon2, AES-GCM/GCM-SIV, ChaCha20-Poly1305, Ed25519/ECDSA/P-256/P-384, deterministic BLS, field_profile, Plonky2, PEM/PKCS#8/X.509, password-hash",
      native: cap(capSupported,
        "S1 nimble test runs the default suite modules on Linux x86_64.",
        "ci/test_native.sh"),
      wasi: cap(capSupported,
        "S2 same Nim suites run under wasm32-wasip1 + Wasmer 7.6.0; exceptions are listed in separate capability rows.",
        "ci/test_wasi.sh + same tests/*.nim sources"),
      bare: cap(capBuildOnly,
        "S3 is final link/static validation only; T06 link gate owns execution of build probes.",
        "ci/build_wasm.sh (T06); no runtime PASS claim"),
    ),
    CapabilityRow(
      id: "bcrypt",
      profile: "default/release",
      feature: "bcrypt hash/verify/validate/cost",
      native: cap(capSupported,
        "tests/algorithm/test_bcrypt.nim passes 4/4 on Native.",
        "ci/test_native.sh (S1)"),
      wasi: cap(capSupported,
        "Real bcrypt is linked on wasm32-wasip1; wasm stubs are used only for wasm32-unknown-unknown. tests/algorithm/test_bcrypt.nim passes under Wasmer 7.6.0.",
        "ci/test_wasi.sh (S2)"),
      bare: cap(capBuildOnly,
        "S3 build/link only; wasm32-unknown-unknown keeps the explicit entropy-failure stub.",
        "S1 Native/S2 WASI functional verification; S3 not a functionality guarantee"),
    ),
    CapabilityRow(
      id: "rsa-deterministic",
      profile: "default/release",
      feature: "RSA key DER codec + PKCS#1 v1.5 signing/verification",
      native: cap(capSupported,
        "tests/algorithm/test_rsa.nim key normalization and PKCS#1 v1.5 sign/verify pass on Native.",
        "ci/test_native.sh (S1)"),
      wasi: cap(capSupported,
        "Key DER codec and PKCS#1 v1.5 deterministic sign/verify passed under wasm32-wasip1 + Wasmer 7.6.0 (same test_rsa cases).",
        "ci/test_wasi.sh with shared test_rsa deterministic cases"),
      bare: cap(capBuildOnly,
        "S3 link/static validation only.",
        "ci/build_wasm.sh (T06) + Native functional coverage"),
    ),
    CapabilityRow(
      id: "rsa-randomized",
      profile: "default/release",
      feature: "RSA PSS signing, OAEP encryption, PKCS#1 v1.5 encryption",
      native: cap(capSupported,
        "tests/algorithm/test_rsa.nim randomized paths pass on Native.",
        "ci/test_native.sh (S1) test_rsa"),
      wasi: cap(capSupported,
        "wasm32-wasip1 uses the real RSA implementation with getrandom SysRng (WASI random_get); the RANDOM_FAILED stub is limited to wasm32-unknown-unknown. test_rsa and test_jwt pass under Wasmer 7.6.0.",
        "ci/test_wasi.sh (S2)"),
      bare: cap(capBuildOnly,
        "S3 link/static validation only; unknown-unknown keeps the explicit RANDOM_FAILED stub.",
        "S1 Native/S2 WASI functional verification"),
    ),
    CapabilityRow(
      id: "bls-deterministic",
      profile: "default/release",
      feature: "BLS12-381 deterministic from-seed keys, sign/verify, aggregate, pairing, hash-to-G1",
      native: cap(capSupported,
        "test_bls passes on Native.",
        "ci/test_native.sh (S1)"),
      wasi: cap(capSupported,
        "test_bls 10/10 passed under wasm32-wasip1 + Wasmer 7.6.0; no BLS randomScalar call is exercised there.",
        "ci/test_wasi.sh shared test_bls"),
      bare: cap(capBuildOnly,
        "S3 link/static validation only.",
        "ci/build_wasm.sh (T06) + Native functional coverage"),
    ),
    CapabilityRow(
      id: "bls-random-scalar",
      profile: "default/release",
      feature: "Bls.randomScalar OS-backed entropy",
      native: cap(capSupported,
        "Native BLS scalar randomness path is available.",
        "Native/Rust internal tests"),
      wasi: cap(capSupported,
        "wasm32-wasip1 uses OsRng/getrandom (WASI random_get); the RANDOM_FAILED stub is limited to wasm32-unknown-unknown. test_bls random-scalar cases pass under Wasmer 7.6.0.",
        "ci/test_wasi.sh (S2)"),
      bare: cap(capBuildOnly,
        "S3 link/static validation only; entropy unavailable in freestanding probe.",
        "S1 Native/S2 WASI functional/Rust verification"),
    ),
    CapabilityRow(
      id: "hpke",
      profile: "default/release",
      feature: "HPKE RFC 9180 Base (X25519/HKDF-SHA256/ChaCha20-Poly1305)",
      native: cap(capSupported,
        "tests/algorithm/test_hpke.nim passes on Native using staticRead fixture embedding.",
        "ci/test_native.sh (S1)"),
      wasi: cap(capSupported,
        "tests/algorithm/test_hpke.nim embeds fixtures/hpke/base.json via staticRead and passes 3/3 under Wasmer 7.6.0 without preopen (Rust getrandom -> WASI random_get).",
        "ci/test_wasi.sh (S2)"),
      bare: cap(capBuildOnly,
        "S3 link/static validation only.",
        "ci/build_wasm.sh (T06) + Native functional coverage"),
    ),
    CapabilityRow(
      id: "jwt",
      profile: "default/release",
      feature: "JWT/JWK marker API (HS/ES/Ed conversion, RSA-PSS JWK)",
      native: cap(capSupported,
        "tests/test_jwt.nim passes 2/2 on Native.",
        "ci/test_native.sh (S1)"),
      wasi: cap(capSupported,
        "tests/test_jwt.nim passes 2/2 under Wasmer 7.6.0, including the RSA-PSS JWK marker round-trip via the real wasip1 RSA path.",
        "ci/test_wasi.sh --suite roots (S2)"),
      bare: cap(capBuildOnly,
        "S3 link/static validation only.",
        "ci/build_wasm.sh (T06) + Native functional coverage"),
    ),
    CapabilityRow(
      id: "lean-pq",
      profile: "lean",
      feature: "leanSPHINCS / leanXMSS / leanVM (opt-in -d:rustcryptoLean)",
      native: cap(capSupported,
        "ci/test_lean.sh builds archives and runs Rust/Nim lean tests; tests use inline KAT and filesystem state-store cases.",
        "Native ci/test_lean.sh"),
      wasi: cap(capUnsupported,
        "Rust modules are gated #[cfg(all(feature, not(target_arch = \"wasm32\")))]; no lean wasm archives are built; tests/algorithm/test_lean_xmss.nim imports std/posix and uses temp-directory read/write.",
        "Maintain Native-only verification via ci/test_lean.sh; do not add lean to WASI required inventory."),
      bare: cap(capUnsupported,
        "lean is explicitly outside the wasm release matrix.",
        "Native ci/test_lean.sh"),
    ),
    CapabilityRow(
      id: "bn254-legacy",
      profile: "legacy",
      feature: "BN254 curve/proof legacy opt-in (-d:rustcryptoBn254Legacy, Groth16/PLONK/Halo2 BN254)",
      native: cap(capSupported,
        "ci/test_native.sh legacy compiles and runs shared delta wrapper tests/wasi/bn254_legacy_suite.nim (114 cases) with -d:rustcryptoBn254Legacy; ci/test_bn254_legacy_optin.sh retains the bundle/consumer/C header/legacy KAT contracts. Unchanged common/root cases are covered by release standard 240 Native cases. Groth16 prover test is excluded under defined(wasm32).",
        "Native ci/test_native.sh legacy + ci/test_bn254_legacy_optin.sh"),
      wasi: cap(capSupported,
        "ci/test_wasi.sh --source tests/wasi/bn254_legacy_suite.nim --features full,bn254-legacy --profile-label legacy --policy legacy --nim-define rustcryptoBn254Legacy passes 110 tests under Wasmer 7.6.0 via shared delta wrapper (prover-only wasm exclusion remains explicit; unchanged common/root cases are covered by release standard 240 WASI cases).",
        "ci/test_wasi.sh legacy profile (S2)"),
      bare: cap(capBuildOnly,
        "ci/build_wasm.sh links wasm32-unknown-unknown legacy bundle with ci/wasm/bn254_legacy_probe.nim (imports 0, rustcrypto_bn254_g1_validate reachable, 217,884 bytes); build/link only, not executed.",
        "ci/build_wasm.sh legacy profile gate (S3)"),
    ),
    CapabilityRow(
      id: "bn254-field-only",
      profile: "field-only",
      feature: "BN254 field-only + Poseidon/Poseidon2 (-d:rustcryptoBn254FieldOnly)",
      native: cap(capSupported,
        "ci/test_native.sh field-only compiles and runs shared delta wrapper tests/wasi/bn254_field_suite.nim (40 cases) with -d:rustcryptoBn254FieldOnly; ci/test_field_profiles.sh retains the bundle/symbol/consumer separation contracts. Unchanged common/root cases are covered by release standard 240 Native cases.",
        "Native ci/test_native.sh field-only + ci/test_field_profiles.sh"),
      wasi: cap(capSupported,
        "ci/test_wasi.sh --source tests/wasi/bn254_field_suite.nim --features full,bn254-field-only --profile-label field-only --policy field-only --nim-define rustcryptoBn254FieldOnly passes 40 tests under Wasmer 7.6.0 via shared delta wrapper (unchanged common/root cases are covered by release standard 240 WASI cases).",
        "ci/test_wasi.sh field-only profile (S2)"),
      bare: cap(capBuildOnly,
        "ci/build_wasm.sh links wasm32-unknown-unknown field-only bundle with ci/wasm/bn254_field_probe.nim (imports 0, rustcrypto_bn254_field_fr_validate + codec_version reachable, 30,436 bytes); build/link only, not executed.",
        "ci/build_wasm.sh field-only profile gate (S3)"),
    ),
    CapabilityRow(
      id: "plonky3-app",
      profile: "plonky3-app / plonky3-app-verify-only",
      feature: "Generic external Plonky3 application AIR adapter",
      native: cap(capSupported,
        "ci/test_plonky3_application.sh runs test_plonky3_app*.nim with PLONKY3_APP_FIXTURES.",
        "Native ci/test_plonky3_application.sh"),
      wasi: cap(capSupported,
        "ci/test_plonky3_app_wasi.sh generates fixtures, builds wasm32-wasip1 prover/verify-only bundles, and runs typed/provider/coexistence/verify-only suites plus the real AIR 6/8/9 prove/verify smoke under Wasmer 7.6.0 (26+13+9+3+2+3 tests PASS).",
        "ci/test_plonky3_app_wasi.sh (S2)"),
      bare: cap(capBuildOnly,
        "ci/build_wasm.sh links the wasm32-unknown-unknown plonky3-app and plonky3-app-verify-only bundles with ci/wasm/plonky3_app_probe.nim (imports 0, required profile/header/digest symbols, verify-only prover-symbol closure); build/link only, not executed.",
        "ci/build_wasm.sh profile gates (S3)"),
    ),
    CapabilityRow(
      id: "groth16-bls12381-verifier",
      profile: "groth16-bls12381",
      feature: "Groth16/BLS12-381 verifier v2",
      native: cap(capSupported,
        "ci/test_groth16_bls12381.sh verifies canonical v2 vectors and negative rejection.",
        "Native ci/test_groth16_bls12381.sh"),
      wasi: cap(capSupported,
        "ci/test_wasi.sh --source tests/wasi/groth16_bls12381_suite.nim --features full,groth16-bls12381 --profile-label bls-verifier --policy any passes 15 verifier fixture tests under Wasmer 7.6.0; the same fixture verifies on Native.",
        "ci/test_wasi.sh bls-verifier profile (S2)"),
      bare: cap(capBuildOnly,
        "ci/build_wasm.sh links wasm32-unknown-unknown bls-verifier bundle with ci/wasm/groth16_bls12381_verifier_probe.nim and --forbid-symbol-file ci/wasm/verify_only_forbidden_symbols.txt (imports 0, 5 required verifier symbols, forbidden symbol hits 0, 455,558 bytes); build/link only, not executed.",
        "ci/build_wasm.sh bls-verifier profile gate (S3)"),
    ),
    CapabilityRow(
      id: "groth16-bls12381-prover",
      profile: "groth16-bls12381-prover",
      feature: "Groth16/BLS12-381 experimental prover",
      native: cap(capSupported,
        "ci/test_groth16_bls12381.sh runs prover tests; Nim prover profile is experimentally supported on Native.",
        "Native ci/test_groth16_bls12381.sh"),
      wasi: cap(capSupported,
        "ci/test_wasi.sh --source tests/wasi/groth16_bls12381_prover_suite.nim --features full,groth16-bls12381-prover --profile-label bls-prover --policy any --timeout 600 passes 21 prover tests under Wasmer 7.6.0; hostRandom switches to WASI __wasi_random_get.",
        "ci/test_wasi.sh bls-prover profile (S2)"),
      bare: cap(capUnsupported,
        "wasm32-unknown-unknown has no OS/WASI CSPRNG for the prover setup/prove entropy callback; hostRandom fails closed there and the umbrella excludes the prover outside native/WASI.",
        "Native and WASI prover gates; do not claim Bare prover support"),
    ),
    CapabilityRow(
      id: "zakura",
      profile: "zakura",
      feature: "Zakura/Pasta transparent ZKP namespace",
      native: cap(capSupported,
        "ci/test_zakura.sh runs Native Rust core prover 5 / verify-only 2 integration targets, 9 external parser-required targets, Nim prover suite 13 cases (all 12 built-in circuits incl. ID12 u128 conservation) and T15 entropy fault gate; ci/test_zakura_verifyonly.sh runs Native/WASI verify-only suite 9 cases over all 12 fixtures / 60 public files + manifest. Rust lib 146 passed / 1 ignored, verify-only lib 122 passed; T14 transcript trailing is rejected (false/status 8); T15 entropy failure fails closed (RANDOM_FAILED 19, verify-only prove 27); T17 Native default is upstream multicore with RAYON_NUM_THREADS=1 single-worker control; T18 k=14 external profiles are heavy opt-in (ADR-0129, 5s warm p95 is not an SLO); T19 weighted admission is 1024 units with separate 64-handle bound and no RSS guarantee.",
        "Native ci/test_zakura.sh + ci/test_zakura_verifyonly.sh + ci/test_zakura_entropy_fault.sh (S1)"),
      wasi: cap(capSupported,
        "ci/test_wasi.sh --source tests/wasi/zakura_suite.nim --features full,zakura --profile-label zakura --policy any --nim-define rustcryptoZakura passes 13 high-level API test cases under Wasmer 7.6.0 with the same fixtures as Native; verify-only suite passes 9 cases over all 12 built-in fixtures; interop passes 12 cases each direction; external example 3 profiles pass Native/WASI verify-only 63 checks each (15 ABI roots, prove stubs status 27); Native/WASI entropy failure 3 tests and verify-only 3 tests execute in ci/test_zakura_entropy_fault.sh; WASI is a serial build (no threads) and its success does not guarantee Browser/ICP execution.",
        "ci/test_wasi.sh zakura/verify-only profiles (S2) + ci/test_zakura_external_verifyonly.sh + ci/test_zakura_entropy_fault.sh"),
      bare: cap(capBuildOnly,
        "ci/test_zakura_verifyonly_wasm.sh / ci/wasm/zakura_verifyonly_probe.nim links the wasm32-unknown-unknown verify-only bundle with ID12 applicable APIs: imports 0, 19 required Zakura roots, 1,819,567 bytes, verify-only policy/report PASS; external example 3 profiles also final-link verify-only link-only (12 non-prove roots, prove stubs GC'd) and IC canister examples link-only. Build/link only, never executed; historical 7-symbol/75,210-byte probe is superseded.",
        "ci/test_zakura_verifyonly_wasm.sh + ci/test_zakura_external_verifyonly.sh (S3, link-only)"),
    ),
    CapabilityRow(
      id: "bulletproofs-r1cs-poc",
      profile: "bulletproofs-r1cs-poc",
      feature: "Bulletproofs R1CS PoC (-d:rustcryptoBulletproofsR1csPoc)",
      native: cap(capSupported,
        "ci/test_bulletproofs_r1cs.sh covers the opt-in path; tests/optin/test_bulletproofs_r1cs.nim is an explicit opt-in entrypoint and rejects a missing define.",
        "Native ci/test_bulletproofs_r1cs.sh"),
      wasi: cap(capSupported,
        "ci/test_bulletproofs_wasi.sh generates fixtures with the Rust example and runs tests/wasi/bulletproofs_suite.nim under Wasmer 7.6.0 (12 tests PASS) with writable preopen and guest fixture path argument.",
        "ci/test_bulletproofs_wasi.sh (S2)"),
      bare: cap(capBuildOnly,
        "ci/build_wasm.sh links the wasm32-unknown-unknown bulletproofs_r1cs bundle with ci/wasm/bulletproofs_probe.nim (imports 0, required rustcrypto_bulletproofs_r1cs_validate root); build/link only, not executed.",
        "ci/build_wasm.sh bulletproofs_r1cs profile gate (S3)"),
    ),
    CapabilityRow(
      id: "nim-urandom-entropy",
      profile: "default/release",
      feature: "Nim production key generation entropy (common.urandomBytes)",
      native: cap(capSupported,
        "src/rustcrypto/algorithm/common.nim opens /dev/urandom via std/posix; Native randomSecretKey tests pass.",
        "ci/test_native.sh (S1)"),
      wasi: cap(capSupported,
        "common.urandomBytes uses WASI __wasi_random_get for wasm32-wasip1 and the Rust getrandom dependency is configured per target_os (unknown uses js, wasi uses random_get). Random-key tests pass under Wasmer 7.6.0 with no deterministic-seed fallback.",
        "ci/test_wasi.sh (S2); Rust getrandom wasm32-wasip1 imports random_get"),
      bare: cap(capNotVerified,
        "Freestanding S3 link probe does not execute and must not depend on OS entropy.",
        "Build-only symbol/import validation; no runtime entropy claim."),
    ),
    CapabilityRow(
      id: "nim-wasi-entry-and-unittest",
      profile: "default/release",
      feature: "Nim WASI std/unittest entrypoint and exit-code propagation",
      native: cap(capSupported,
        "Nim generated main returns nim_program_result; unittest check failure exits 1 and doAssert failure exits 1 (verified).",
        "ci/test_native.sh fail-closed test summary + native exit code"),
      wasi: cap(capSupported,
        "The ci/test_wasi.sh entry shim builds with --noMain, defines cmdCount/cmdLine/gEnv, calls NimMain, and returns nim_program_result; unittest check failure and doAssert failure both exit 1 under Wasmer (verified).",
        "ci/test_wasi.sh + ci/lib/wasi_toolchain.sh wrapper; T05 runner parses summary and exit status"),
      bare: cap(capNotVerified,
        "S3 never executes the module; freestanding link probe uses explicit exports, not Nim's main.",
        "S3 static link/import validation only."),
    ),
    CapabilityRow(
      id: "runtime-fixture-io",
      profile: "default/release",
      feature: "Fixture loading via staticRead vs runtime readFile",
      native: cap(capSupported,
        "Shared test fixtures use staticRead (compile-time embedding), including test_hpke.nim after migration.",
        "ci/test_native.sh (S1)"),
      wasi: cap(capSupported,
        "All shared-suite fixtures are embedded via staticRead and need no filesystem preopen; the algorithm suite runs with no Wasmer --volume.",
        "ci/test_wasi.sh (S2); no preopen is used"),
      bare: cap(capNotVerified,
        "Freestanding S3 link probe has no file I/O and must not implicitly import host filesystem facilities.",
        "Static link/import allowlist validation."),
    ),
  ]

proc statusFor*(row: CapabilityRow; target: TestTarget): TargetCapability =
  case target
  of targetNative: row.native
  of targetWasi: row.wasi
  of targetBare: row.bare

proc findRow*(rows: openArray[CapabilityRow]; id: string): CapabilityRow =
  for row in rows:
    if row.id == id:
      return row
  raise newException(KeyError, "missing capability row: " & id)

proc validateInventory*(
    rootModules, defaultSuites: openArray[string],
    rows: openArray[CapabilityRow],
): seq[string] =
  ## Return validation errors; an empty inventory is always invalid.
  if rootModules.len == 0:
    result.add "root test module inventory is empty"
  if defaultSuites.len == 0:
    result.add "default suite inventory is empty"
  if rows.len == 0:
    result.add "capability inventory is empty"

  var seenModules: seq[string]
  for module in rootModules:
    if module.len == 0:
      result.add "root test module inventory contains an empty entry"
    elif module in seenModules:
      result.add "duplicate root test module: " & module
    else:
      seenModules.add module

  var seenSuites: seq[string]
  for suite in defaultSuites:
    if suite.len == 0:
      result.add "default suite inventory contains an empty entry"
    elif suite in seenSuites:
      result.add "duplicate default suite: " & suite
    else:
      seenSuites.add suite

  let requiredModules = [
    "tests/test_algorithm.nim",
    "tests/test_bitcoin.nim",
    "tests/test_ethereum.nim",
    "tests/test_jwt.nim",
    "tests/test_lightning.nim",
  ]
  for module in requiredModules:
    if module notin rootModules:
      result.add "missing required root test module: " & module

  let requiredSuites = [
    "sha256", "sha3 and keccak", "hmac", "hkdf", "ed25519", "secp256k1",
    "p256", "p384", "aes-gcm", "chacha20poly1305", "RFC 9180 HPKE Base",
    "shared test inventory",
  ]
  for suite in requiredSuites:
    if suite notin defaultSuites:
      result.add "missing required default suite: " & suite

  let requiredRows = [
    "default-core", "bcrypt", "rsa-randomized", "rsa-deterministic",
    "lean-pq", "hpke", "nim-urandom-entropy", "nim-wasi-entry-and-unittest",
  ]
  var seenIds: seq[string]
  var seenFeatureTargets: seq[string]
  for row in rows:
    if row.id.len == 0:
      result.add "capability row has empty id"
    elif row.id in seenIds:
      result.add "duplicate capability id: " & row.id
    else:
      seenIds.add row.id
    if row.profile.len == 0:
      result.add "capability row '" & row.id & "' has empty profile"
    if row.feature.len == 0:
      result.add "capability row '" & row.id & "' has empty feature"

    for (target, entry) in [
      (targetNative, row.native),
      (targetWasi, row.wasi),
      (targetBare, row.bare),
    ]:
      let key = row.id & "/" & $target
      if key in seenFeatureTargets:
        result.add "duplicate capability target: " & key
      seenFeatureTargets.add key
      if entry.reason.len == 0:
        result.add "capability '" & key & "' has empty reason"
      case entry.status
      of capSupported:
        if entry.alternative.len == 0:
          result.add "supported capability '" & key & "' has empty verification path"
      of capPartial, capUnsupported, capBuildOnly, capNotVerified:
        if entry.alternative.len == 0:
          result.add "non-supported capability '" & key & "' has empty alternative verification"

  for id in requiredRows:
    if id notin seenIds:
      result.add "missing required capability row: " & id
