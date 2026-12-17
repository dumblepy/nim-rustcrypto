## Shared Native/WASI suite for the Plonky3 FRI migration AIR `(10, 2)`.
##
## The checked-in public-only fixture under
## `tests/fixtures/halo2_kzg_migration/fri` is embedded at compile time, so
## Native and WASI execute exactly the same bytes and expectations without a
## preopen. Synthetic witnesses are constructed in memory only and never
## written, logged or committed.
##
## The descriptor digest pin is the reviewed build-time pin in the
## consumer-owned example module; nothing is approved from a proof envelope or
## from an untrusted inspect result alone.
##
## The eight verification cases are shared with the official verify-only
## profile suite via the included verification body. The fresh-proof cases are
## compiled only when the linked profile has prover support.

import std/[json, strutils, unittest]
import ../support/test_event_formatter
import ./utils
import "./test_halo2_kzg_migration_fri_support"
import "../../examples/plonky3-external-air/nim/halo2_kzg_migration_fri"
import "../../examples/plonky3-external-air/nim/halo2_kzg_migration_fri_fixture"
import rustcrypto/algorithm/ffi/types
import rustcrypto/algorithm/plonky3_app
import rustcrypto/algorithm/sha256

const VerificationSuiteTitle = "Halo2KzgMigrationFri profile and fixture"

when Plonky3AppProverEnabled:
  proc proveRejected(
      witness, expectedValues: openArray[byte]
    ): bool =
    try:
      discard Halo2KzgMigrationFri.prove(witness, expectedValues)
      result = false
    except ValueError:
      result = true

include ./test_halo2_kzg_migration_fri_verification_body

when Plonky3AppProverEnabled:
  suite "Halo2KzgMigrationFri fresh proofs":
    test "proves and verifies boundary starts s=0, s=1 and s=65280":
      for start in [0'u64, 1'u64, 65_280'u64]:
        let witness = witnessBytes(start, 2 * start)
        let fields = @[
          start,
          start + 1,
          2 * start,
          2 * (start + 1),
        ]
        let publicValues = expectedPublic(fields)
        check publicValues.len == Halo2KzgMigrationFriPublicBytes
        check Halo2KzgMigrationFri.validatePublicValues(publicValues)
        let freshProof = Halo2KzgMigrationFri.prove(witness, publicValues)
        check freshProof.asBytes.len > Plonky3AppHeaderLen
        check freshProof.asBytes.len <= Halo2KzgMigrationFriMaxProofBytes
        check Halo2KzgMigrationFri.validateProof(freshProof)
        check Halo2KzgMigrationFri.verify(freshProof.asBytes, publicValues)
        check Halo2KzgMigrationFri.verifyPinned(
          freshProof.asBytes, publicValues
        )
        check Halo2KzgMigrationFri.verify(
          freshProof, publicInputs(publicValues)
        )

    test "rejects s=65281, wrong b_start and malformed witnesses":
      const overflow = 65_281'u64
      let overflowPublic = expectedPublic(@[
        overflow, overflow + 1, 2 * overflow, 2 * (overflow + 1)
      ])
      check Halo2KzgMigrationFri.validatePublicValues(overflowPublic)
      check proveRejected(
        witnessBytes(overflow, 2 * overflow), overflowPublic
      )

      let fixturePublic = expectedPublic(fixturePublicValues())
      # Redundant b_start must equal 2 * s.
      check proveRejected(witnessBytes(1'u64, 3'u64), fixturePublic)
      # Wrong witness lengths.
      check proveRejected(newSeq[byte](0), fixturePublic)
      check proveRejected(witnessBytes(1'u64, 2'u64)[0 ..< 15], fixturePublic)
      check proveRejected(
        witnessBytes(1'u64, 2'u64) & @[0'u8], fixturePublic
      )
      # Non-canonical Goldilocks witness fields.
      var noncanonical = witnessBytes(1'u64, 2'u64)
      setU64Le(noncanonical, 0, GoldilocksModulus)
      check proveRejected(noncanonical, fixturePublic)
      var allOnes = newSeq[byte](Halo2KzgMigrationFriWitnessLen)
      for index in 0 ..< allOnes.len:
        allOnes[index] = 0xFF'u8
      check proveRejected(allOnes, fixturePublic)
      # Honest witness paired with a different statement's public values.
      let otherPublic = expectedPublic(@[2'u64, 3'u64, 4'u64, 6'u64])
      check proveRejected(witnessBytes(1'u64, 2'u64), otherPublic)

    test "prove rejects unbound or noncanonical public envelopes":
      let witness = witnessBytes(1'u64, 2'u64)
      let fixturePublic = expectedPublic(fixturePublicValues())
      let wrongPin = flipped(Halo2KzgMigrationFriDescriptorDigest, 0)
      let unboundPin = Halo2KzgMigrationFri.expectedPublicValues(
        wrongPin, fixturePublicValues()
      )
      check proveRejected(witness, unboundPin)

      var wrongAir = @fixturePublic
      setU32Le(wrongAir, 18, 11'u32)
      check proveRejected(witness, wrongAir)
      var wrongRevision = @fixturePublic
      setU32Le(wrongRevision, 22, 1'u32)
      check proveRejected(witness, wrongRevision)

      let wrongLength = @(fixturePublic[0 ..< fixturePublic.len - 1])
      check proveRejected(witness, wrongLength)
      var noncanonicalPublic = @fixturePublic
      setU64Le(noncanonicalPublic, Plonky3AppHeaderLen, GoldilocksModulus)
      check proveRejected(witness, noncanonicalPublic)

      let threeFields = Plonky3ExampleBackend.encodePublicValues(
        Halo2KzgMigrationFriAirId,
        Halo2KzgMigrationFriAirRevision,
        Halo2KzgMigrationFriDescriptorDigest,
        @[1'u64, 2'u64, 2'u64],
      )
      check proveRejected(witness, threeFields)
