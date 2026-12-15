## Tests for the type-first external Plonky3 application API.
##
## These tests only exercise construction, envelope-shape rejection and the
## pre-FFI input checks. Building or structurally validating a value is not
## cryptographic verification, and this profile remains experimental.
##
## The generic suites use arbitrary consumer-owned AIR identities. The fixed
## DepositLike/SpendLike example adapter is imported explicitly to keep the
## per-AIR typed overload coverage.

import unittest
import ../support/test_event_formatter

import "./utils"
import "../../examples/plonky3-external-air/nim/plonky3_app_example"
import "rustcrypto/algorithm/ffi/types"
import "rustcrypto/algorithm/plonky3_app"

const
  DescriptorDigestLen = 32
  ArbitraryAirId = 0x70000001'u32
  ArbitraryAirRevision = 7'u32
  DepositPublicLen = Plonky3AppHeaderLen + 17 * 8
  SpendPublicLen = Plonky3AppHeaderLen + 27 * 8

let descriptorDigest = newSeq[byte](DescriptorDigestLen)

proc appendU16Le(output: var seq[byte]; value: uint16) =
  output.add byte(value and 0xFF'u16)
  output.add byte((value shr 8) and 0xFF'u16)

proc appendU32Le(output: var seq[byte]; value: uint32) =
  output.add byte(value and 0xFF'u32)
  output.add byte((value shr 8) and 0xFF'u32)
  output.add byte((value shr 16) and 0xFF'u32)
  output.add byte((value shr 24) and 0xFF'u32)

proc fakeProofEnvelope(
    airId, revision: uint32; body: openArray[byte]
  ): seq[byte] =
  ## Builds a header that passes the typed constructor but still needs the
  ## linked Rust decoder and verifier to accept the body.
  result = newSeqOfCap[byte](Plonky3AppHeaderLen + body.len)
  result.add bytesFromString(Plonky3AppProofMagic)
  result.appendU16Le(2'u16)
  result.appendU32Le(Plonky3AppProfileId)
  result.appendU32Le(Plonky3AppProfileRevision)
  result.appendU32Le(airId)
  result.appendU32Le(revision)
  result.add newSeq[byte](DescriptorDigestLen)
  result.appendU32Le(uint32(body.len))
  for value in body:
    result.add value

proc rejectedVerification(action: proc(): bool): bool =
  ## A malformed typed value may either return false or raise ValueError; both
  ## are rejections and neither is cryptographic success.
  try:
    result = not action()
  except ValueError:
    result = true

# These procedures are never called. They only assert that the type-first
# surface remains usable and that both the generic and example byte APIs exist.
proc typedApiCompiles() =
  let proofValue = proof(newSeq[byte](0))
  let publicValue = publicInputs(newSeq[byte](0))
  let digestValue = digest(newSeq[byte](0))
  discard proofValue.asBytes
  discard publicValue.asBytes
  discard digestValue.asBytes
  discard Plonky3ExampleBackend.verify(
    ArbitraryAirId, ArbitraryAirRevision, proofValue, publicValue
  )
  discard Plonky3ExampleBackend.validateProof(
    ArbitraryAirId, ArbitraryAirRevision, proofValue
  )
  discard Plonky3ExampleBackend.validatePublicValues(
    ArbitraryAirId, ArbitraryAirRevision, publicValue
  )
  discard Plonky3DepositLike.verify(proofValue, publicValue)
  discard Plonky3SpendLike.verify(proofValue, publicValue)
  discard Plonky3DepositLikeV2.verify(proofValue, publicValue)
  discard Plonky3SpendLikeV2.verify(proofValue, publicValue)
  discard Plonky3ExampleBackend.validateProof(3'u32, 1'u32, proofValue)
  discard Plonky3DepositLike.validateProof(proofValue)
  discard Plonky3SpendLike.validateProof(proofValue)
  discard Plonky3DepositLikeV2.validateProof(proofValue)
  discard Plonky3SpendLikeV2.validateProof(proofValue)
  discard Plonky3ExampleBackend.validatePublicValues(3'u32, 1'u32, publicValue)
  discard Plonky3DepositLike.validatePublicValues(publicValue)
  discard Plonky3SpendLike.validatePublicValues(publicValue)
  discard Plonky3DepositLikeV2.validatePublicValues(publicValue)
  discard Plonky3SpendLikeV2.validatePublicValues(publicValue)
  when Plonky3AppProverEnabled:
    discard Plonky3ExampleBackend.prove(
      ArbitraryAirId, ArbitraryAirRevision, @[byte 0], @[byte 0]
    )
    discard Plonky3DepositLike.prove(@[byte 0], @[byte 0])
    discard Plonky3SpendLike.prove(@[byte 0], @[byte 0])

suite "typed status contract and constants":
  test "new status codes are distinct from the legacy proof-format code":
    check RustCryptoErrInvalidWitness == 26.cint
    check RustCryptoErrUnsupportedProfile == 27.cint
    check RustCryptoErrResourceLimit == 28.cint
    check RustCryptoErrInvalidWitness != RustCryptoErrInvalidProofFormat
    check RustCryptoErrResourceLimit != RustCryptoErrInvalidProofFormat
    check RustCryptoErrUnsupportedProfile != RustCryptoErrInvalidParameter

  test "rust introspection matches the Nim constants":
    # Rust is the source of truth. A stale archive with a different profile or
    # envelope schema must fail this check instead of silently accepting a
    # mismatched wire format.
    check Plonky3ExampleBackend.abiMatchesRust()
    check Plonky3ExampleBackend.profileId == Plonky3AppProfileId
    check Plonky3ExampleBackend.profileRevision == Plonky3AppProfileRevision
    check Plonky3ExampleBackend.headerLen == Plonky3AppHeaderLen
    check Plonky3ExampleBackend.digestLen == Plonky3AppDigestLen
    check Plonky3ExampleBackend.maxPublicFields == Plonky3AppMaxPublicFields

  test "generic witness cap and example witness lengths are separate":
    check Plonky3AppMaxWitnessLen == 65_536
    check Plonky3DepositLikeWitnessLen == 48
    check Plonky3SpendLikeWitnessLen == 2210

suite "typed constructors validate canonical shape":
  test "empty, oversized and malformed envelopes are rejected":
    expect ValueError:
      discard proof(newSeq[byte](0))
    expect ValueError:
      discard proof(newSeq[byte](Plonky3AppMaxProofLen + 1))
    expect ValueError:
      discard proof(newSeq[byte](Plonky3AppHeaderLen))
    var badProof = fakeProofEnvelope(
      ArbitraryAirId, ArbitraryAirRevision, @[byte 1]
    )
    badProof[0] = byte(ord('X'))
    expect ValueError:
      discard proof(badProof)

    expect ValueError:
      discard publicInputs(newSeq[byte](0))
    expect ValueError:
      discard publicInputs(newSeq[byte](Plonky3AppMaxPublicEnvelopeLen + 1))
    let canonicalPublic = Plonky3ExampleBackend.encodePublicValues(
      ArbitraryAirId, ArbitraryAirRevision, descriptorDigest,
      @[1'u64, 2'u64, 3'u64],
    )
    var badPublic = newSeq[byte](canonicalPublic.len)
    expect ValueError:
      discard publicInputs(badPublic)
    badPublic[0] = byte(ord('R'))
    badPublic[1] = byte(ord('C'))
    badPublic[2] = byte(ord('P'))
    badPublic[3] = byte(ord('3'))
    badPublic[4] = byte(ord('P'))
    badPublic[5] = byte(ord('U'))
    badPublic[6] = byte(ord('B'))
    badPublic[7] = byte(ord('2'))
    expect ValueError:
      discard publicInputs(badPublic)

  test "digest construction rejects wrong lengths and non-canonical limbs":
    expect ValueError:
      discard digest(newSeq[byte](0))
    expect ValueError:
      discard digest(newSeq[byte](Plonky3AppDigestLen - 1))
    expect ValueError:
      discard digest(newSeq[byte](Plonky3AppDigestLen + 1))
    var nonCanonical = newSeq[byte](Plonky3AppDigestLen)
    for index in 0 ..< nonCanonical.len:
      nonCanonical[index] = 0xFF'u8
    expect ValueError:
      discard digest(nonCanonical)
    let zeroDigest = digest(newSeq[byte](Plonky3AppDigestLen))
    check @(zeroDigest.asBytes) == newSeq[byte](Plonky3AppDigestLen)

suite "typed envelopes delegate without skipping checks":
  test "canonical public envelopes round-trip through the typed wrapper":
    let raw = Plonky3ExampleBackend.encodePublicValues(
      ArbitraryAirId, ArbitraryAirRevision, descriptorDigest,
      @[1'u64, 2'u64, 3'u64],
    )
    let typed = publicInputs(raw)
    check typed.asBytes == raw
    # The generic constructor accepts the arbitrary identity; the linked
    # registry still rejects the unknown pair.
    check not Plonky3ExampleBackend.validatePublicValues(
      ArbitraryAirId, ArbitraryAirRevision, typed
    )

  test "example canonical public envelopes keep their exact schema":
    let raw = Plonky3DepositLike.encodePublicValues(
      descriptorDigest, newSeq[uint64](17)
    )
    check raw.len == DepositPublicLen
    let typed = publicInputs(raw)
    check typed.asBytes == raw
    # The digest is not the registered descriptor digest, so the Rust registry
    # still rejects the envelope even though its shape is canonical.
    check not Plonky3DepositLike.validatePublicValues(typed)

  test "canonical proof headers still require a valid body":
    let raw = fakeProofEnvelope(
      ArbitraryAirId, ArbitraryAirRevision, @[byte 0]
    )
    let typed = proof(raw)
    check typed.asBytes == raw
    check not Plonky3ExampleBackend.validateProof(
      ArbitraryAirId, ArbitraryAirRevision, typed
    )
    check rejectedVerification(proc(): bool =
      Plonky3ExampleBackend.verify(
        ArbitraryAirId,
        ArbitraryAirRevision,
        typed,
        publicInputs(
          Plonky3ExampleBackend.encodePublicValues(
            ArbitraryAirId, ArbitraryAirRevision, descriptorDigest,
            @[1'u64, 2'u64, 3'u64],
          )
        ),
      )
    )

  test "example canonical proof headers still require a valid body":
    let raw = fakeProofEnvelope(
      Plonky3AppAirDepositLike, Plonky3AppAirRevision, @[byte 0]
    )
    let typed = proof(raw)
    check typed.asBytes == raw
    check not Plonky3DepositLike.validateProof(typed)
    check rejectedVerification(proc(): bool =
      Plonky3DepositLike.verify(
        typed,
        publicInputs(
          Plonky3DepositLike.encodePublicValues(
            descriptorDigest, newSeq[uint64](17)
          )
        ),
      )
    )

when Plonky3AppProverEnabled:
  suite "typed prove validates inputs before the FFI call":
    test "generic prove rejects empty, oversized and mismatched inputs":
      let arbitraryPublic = Plonky3ExampleBackend.encodePublicValues(
        ArbitraryAirId, ArbitraryAirRevision, descriptorDigest,
        @[1'u64, 2'u64, 3'u64],
      )
      expect ValueError:
        discard Plonky3ExampleBackend.prove(
          ArbitraryAirId,
          ArbitraryAirRevision,
          newSeq[byte](0),
          arbitraryPublic,
        )
      expect ValueError:
        discard Plonky3ExampleBackend.prove(
          ArbitraryAirId,
          ArbitraryAirRevision,
          newSeq[byte](Plonky3AppMaxWitnessLen + 1),
          arbitraryPublic,
        )
      # The public envelope is bound to another AIR identity, so the generic
      # entry point rejects it before the FFI call.
      expect ValueError:
        discard Plonky3ExampleBackend.prove(
          ArbitraryAirId + 1,
          ArbitraryAirRevision,
          newSeq[byte](48),
          arbitraryPublic,
        )

    test "example prove rejects empty and wrong-size witnesses":
      let depositPublic = Plonky3DepositLike.encodePublicValues(
        descriptorDigest, newSeq[uint64](17)
      )
      let spendPublic = Plonky3SpendLike.encodePublicValues(
        descriptorDigest, newSeq[uint64](27)
      )
      expect ValueError:
        discard Plonky3ExampleBackend.prove(
          Plonky3AppAirDepositLike,
          Plonky3AppAirRevision,
          newSeq[byte](0),
          depositPublic,
        )
      expect ValueError:
        discard Plonky3ExampleBackend.prove(
          Plonky3AppAirDepositLike,
          Plonky3AppAirRevision,
          newSeq[byte](Plonky3DepositLikeWitnessLen - 1),
          depositPublic,
        )
      expect ValueError:
        discard Plonky3ExampleBackend.prove(
          Plonky3AppAirSpendLike,
          Plonky3AppAirRevision,
          newSeq[byte](Plonky3AppMaxWitnessLen + 1),
          spendPublic,
        )
      expect ValueError:
        discard Plonky3DepositLike.prove(
          newSeq[byte](Plonky3DepositLikeWitnessLen),
          newSeq[byte](0),
        )
      expect ValueError:
        discard Plonky3SpendLike.prove(
          newSeq[byte](Plonky3SpendLikeWitnessLen),
          newSeq[byte](0),
        )

    test "generic example overloads enforce exact witness and public lengths":
      expect ValueError:
        discard Plonky3DepositLike.prove(
          newSeq[byte](Plonky3DepositLikeWitnessLen - 1),
          Plonky3DepositLike.encodePublicValues(
            descriptorDigest, newSeq[uint64](17)
          ),
        )
      expect ValueError:
        discard Plonky3SpendLike.prove(
          newSeq[byte](Plonky3SpendLikeWitnessLen + 1),
          Plonky3SpendLike.encodePublicValues(
            descriptorDigest, newSeq[uint64](27)
          ),
        )
      expect ValueError:
        discard Plonky3DepositLike.prove(
          newSeq[byte](Plonky3DepositLikeWitnessLen),
          newSeq[byte](DepositPublicLen - 1),
        )
      expect ValueError:
        discard Plonky3DepositLike.prove(
          newSeq[byte](Plonky3DepositLikeWitnessLen),
          newSeq[byte](SpendPublicLen),
        )
      expect ValueError:
        discard Plonky3SpendLike.prove(
          newSeq[byte](Plonky3SpendLikeWitnessLen),
          newSeq[byte](SpendPublicLen - 1),
        )
      expect ValueError:
        discard Plonky3SpendLike.prove(
          newSeq[byte](Plonky3SpendLikeWitnessLen),
          newSeq[byte](DepositPublicLen),
        )

    test "example prove rejects an envelope bound to another AIR":
      let spendPublic = Plonky3SpendLike.encodePublicValues(
        descriptorDigest, newSeq[uint64](27)
      )
      expect ValueError:
        discard Plonky3ExampleBackend.prove(
          Plonky3AppAirDepositLike,
          Plonky3AppAirRevision,
          newSeq[byte](Plonky3DepositLikeWitnessLen),
          spendPublic,
        )
