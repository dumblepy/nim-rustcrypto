## Shared inventory/capability assertions for Native and WASI.
##
## This module is imported by tests/test_algorithm.nim and can also be compiled
## standalone as a minimal shared smoke suite. It only uses std/unittest, pure
## Nim data, and the Nim SHA-256 public API, so the same file runs under Native
## and wasm32-wasip1 without target-specific assertions.

import std/[strutils, unittest]
when defined(rustcryptoBn254):
  import rustcrypto/algorithm/field_profile
else:
  import rustcrypto/algorithm/sha256
import ./inventory

var checksExecuted = 0
var checksFailed = 0

template expectCheck(condition: untyped) =
  block:
    inc checksExecuted
    let ok = (condition)
    if not ok:
      inc checksFailed
    check ok

suite "shared test inventory":
  test "shared root and suite inventories are non-empty and unique":
    let errors = validateInventory(
      SharedRootModules, DefaultSuiteNames, CapabilityRows)
    if errors.len > 0:
      checkpoint(errors.join("; "))
    expectCheck errors.len == 0
    expectCheck SharedRootModules.len > 0
    expectCheck DefaultSuiteNames.len > 0
    expectCheck CapabilityRows.len > 0

  test "empty or incomplete inventories are rejected":
    let emptyErrors = validateInventory([], [], [])
    expectCheck emptyErrors.len >= 3
    expectCheck emptyErrors.join("; ").contains("empty")

    let incompleteErrors = validateInventory(
      ["tests/test_algorithm.nim"], ["sha256"], [])
    expectCheck incompleteErrors.len > 0

  test "required root modules and suite names match the canonical inventory":
    expectCheck "tests/test_algorithm.nim" in SharedRootModules
    expectCheck "tests/test_bitcoin.nim" in SharedRootModules
    expectCheck "tests/test_ethereum.nim" in SharedRootModules
    expectCheck "tests/test_jwt.nim" in SharedRootModules
    expectCheck "tests/test_lightning.nim" in SharedRootModules
    expectCheck "sha256" in DefaultSuiteNames
    expectCheck "RFC 9180 HPKE Base" in DefaultSuiteNames
    expectCheck "shared test inventory" in DefaultSuiteNames

  test "capability statuses do not overclaim WASI or Bare support":
    expectCheck statusFor(findRow(CapabilityRows, "default-core"), targetNative).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "default-core"), targetWasi).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "default-core"), targetBare).status == capBuildOnly

    expectCheck statusFor(findRow(CapabilityRows, "bcrypt"), targetWasi).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "bcrypt"), targetNative).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "rsa-randomized"), targetWasi).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "rsa-deterministic"), targetWasi).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "bls-random-scalar"), targetWasi).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "lean-pq"), targetWasi).status == capUnsupported
    expectCheck statusFor(findRow(CapabilityRows, "groth16-bls12381-prover"), targetWasi).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "groth16-bls12381-prover"), targetBare).status == capUnsupported
    expectCheck statusFor(findRow(CapabilityRows, "bn254"), targetNative).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "bn254"), targetWasi).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "bn254"), targetBare).status == capBuildOnly
    expectCheck statusFor(findRow(CapabilityRows, "groth16-bls12381-verifier"), targetWasi).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "groth16-bls12381-verifier"), targetBare).status == capBuildOnly
    expectCheck statusFor(findRow(CapabilityRows, "zakura"), targetWasi).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "zakura"), targetBare).status == capBuildOnly
    expectCheck statusFor(findRow(CapabilityRows, "plonky3-app"), targetWasi).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "plonky3-app"), targetBare).status == capBuildOnly
    expectCheck statusFor(findRow(CapabilityRows, "bulletproofs-r1cs-poc"), targetWasi).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "bulletproofs-r1cs-poc"), targetBare).status == capBuildOnly
    expectCheck statusFor(findRow(CapabilityRows, "hpke"), targetWasi).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "jwt"), targetWasi).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "nim-urandom-entropy"), targetWasi).status == capSupported
    expectCheck statusFor(findRow(CapabilityRows, "nim-wasi-entry-and-unittest"), targetWasi).status == capSupported

    for row in CapabilityRows:
      if row.wasi.status in {capUnsupported, capNotVerified, capPartial}:
        expectCheck row.wasi.reason.len > 0
        expectCheck row.wasi.alternative.len > 0
      if row.bare.status in {capUnsupported, capNotVerified, capBuildOnly}:
        expectCheck row.bare.reason.len > 0
        expectCheck row.bare.alternative.len > 0

  test "current target is identified by the shared inventory":
    when defined(wasm32):
      expectCheck statusFor(findRow(CapabilityRows, "default-core"), targetWasi).status == capSupported
    else:
      expectCheck statusFor(findRow(CapabilityRows, "default-core"), targetNative).status == capSupported

  test "shared FFI smoke contract links on both targets":
    when defined(rustcryptoBn254):
      var zero: array[32, byte]
      expectCheck FieldProfile.validate(fpBn254FrLegacy, zero)
      expectCheck not FieldProfile.validate(fpBn254FrLegacy, [0xff'u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
    else:
      expectCheck sha256Hex("abc") ==
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

when isMainModule and defined(rustcryptoWasi):
  # Machine-readable summary consumed by ci/test_wasi.sh --source.
  echo "WASI_TESTS_EXECUTED ", checksExecuted
  echo "WASI_TESTS_FAILED ", checksFailed
