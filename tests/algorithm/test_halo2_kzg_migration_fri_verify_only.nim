## Shared Native/WASI verification suite for the Plonky3 FRI migration AIR
## `(10, 2)` under the official `plonky3-app-verify-only` profile.
##
## This module reuses the exact same verification test body, fixture bytes,
## descriptor pin and expected public values as the prover-profile suite. The
## compile-time capability checks below make the absence of every prover entry
## point a compile error instead of a silent skip. The dedicated capability
## case additionally proves repeated verification is deterministic and does
## not depend on a prover/entropy path.

import std/[json, strutils, unittest]
import ../support/test_event_formatter
import ./utils
import "./test_halo2_kzg_migration_fri_support"
import "../../examples/plonky3-external-air/nim/halo2_kzg_migration_fri"
import "../../examples/plonky3-external-air/nim/halo2_kzg_migration_fri_fixture"
import "../../examples/plonky3-external-air/nim/plonky3_app_raw"
import rustcrypto/algorithm/ffi/types
import rustcrypto/algorithm/plonky3_app
import rustcrypto/algorithm/sha256

const
  VerificationSuiteTitle =
    "Halo2KzgMigrationFri verify-only profile and fixture"

when Plonky3AppProverEnabled:
  {.error: "the verify-only FRI suite must not be built with the prover enabled".}

when declared(plonky3AppProveRaw):
  {.error: "verify-only must not declare the raw plonky3AppProveRaw entry point".}

when compiles(providerHasProve(Plonky3ExampleProvider)):
  {.error: "verify-only must not expose the example providerHasProve hook".}

when compiles(providerProve(
    Plonky3ExampleProvider, 0'u32, 0'u32, nil, 0.csize_t, nil, 0.csize_t,
    nil, 0.csize_t, nil
  )):
  {.error: "verify-only must not expose the example providerProve hook".}

when compiles(Plonky3ExampleBackend.prove(
    0'u32, 0'u32, newSeq[byte](1), newSeq[byte](1)
  )):
  {.error: "verify-only must not expose the generic prove entry point".}

when compiles(Halo2KzgMigrationFri.prove(
    newSeq[byte](Halo2KzgMigrationFriWitnessLen),
    newSeq[byte](Halo2KzgMigrationFriPublicBytes),
  )):
  {.error: "verify-only must not expose Halo2KzgMigrationFri.prove".}

include ./test_halo2_kzg_migration_fri_verification_body

suite "Halo2KzgMigrationFri verify-only capability":
  test "prove API is unavailable and repeated verification is entropy-independent":
    check not Plonky3AppProverEnabled
    check not Plonky3ExampleBackend.supportsProve
    let v2Proof = textBytes(Halo2KzgMigrationFriV2ProofText)
    let v2Public = textBytes(Halo2KzgMigrationFriV2PublicText)
    # Repeated verification of the same fixed fixture returns the same
    # acceptance result without any prover or entropy call in the path.
    for _ in 0 ..< 3:
      check Halo2KzgMigrationFri.validatePublicValues(v2Public)
      check Halo2KzgMigrationFri.validateProof(v2Proof)
      check Halo2KzgMigrationFri.verify(v2Proof, v2Public)
      check Halo2KzgMigrationFri.verifyPinned(v2Proof, v2Public)
    # Wrong public values and tampered proof are rejected deterministically.
    let wrongPublic = expectedPublic(@[1'u64, 2'u64, 2'u64, 5'u64])
    let tampered = flipped(v2Proof, v2Proof.len div 2)
    for _ in 0 ..< 3:
      check not Halo2KzgMigrationFri.verify(v2Proof, wrongPublic)
      check verifyRejected(tampered, v2Public)
