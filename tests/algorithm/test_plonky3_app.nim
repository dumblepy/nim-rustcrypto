## Tests for the generic external Plonky3 application AIR adapter.
##
## The generic suites use arbitrary AIR ids/revisions and do not rely on the
## fixed example markers. The fixed DepositLike/SpendLike adapter is imported
## explicitly so its schema coverage and fixture-backed verification tests are
## preserved without leaking back into the normal `rustcrypto` export.
##
## Fixture-based positive/negative tests run only when `PLONKY3_APP_FIXTURES`
## points at a directory containing `deposit.proof`, `deposit.public`,
## `spend.proof` and `spend.public`. The fixed application-hash KATs do not
## depend on fixtures and always run.

import std/os
import unittest
import ../support/test_event_formatter

import "./utils"
import "../../examples/plonky3-external-air/nim/plonky3_app_example"
import "rustcrypto/algorithm/plonky3_app"

const
  DescriptorDigestLen = 32
  ## Deliberately unregistered, consumer-owned identity used to prove that the
  ## generic Nim layer does not maintain a fixed AIR table.
  ArbitraryAirId = 0x70000001'u32
  ArbitraryAirRevision = 7'u32
  DepositPublicLen = 62 + 17 * 8
  SpendPublicLen = 62 + 27 * 8
  GoldilocksModulus = 0xFFFF_FFFF_0000_0001'u64
  ## HP-4 fixed application-hash regression vectors; see the
  ## `application hash fixed digests` suite for provenance and profile.
  SpongeDomain42Message1Digest =
    "35e70326dad40ad4c0c51060e1dcc41616fc8b7168c3c86227b162c527acdfdc"
  MerkleLeft1234Right5678Digest =
    "a92ddf7b77eedfb64429f42e96990e09c73c151ee95ce556af63ea7f86a3b888"

let descriptorDigest = newSeq[byte](DescriptorDigestLen)

proc u16At(data: openArray[byte]; offset: int): uint16 =
  uint16(data[offset]) or (uint16(data[offset + 1]) shl 8)

proc u32At(data: openArray[byte]; offset: int): uint32 =
  uint32(data[offset]) or
    (uint32(data[offset + 1]) shl 8) or
    (uint32(data[offset + 2]) shl 16) or
    (uint32(data[offset + 3]) shl 24)

proc setU32At(data: var seq[byte]; offset: int; value: uint32) =
  data[offset] = byte(value and 0xFF'u32)
  data[offset + 1] = byte((value shr 8) and 0xFF'u32)
  data[offset + 2] = byte((value shr 16) and 0xFF'u32)
  data[offset + 3] = byte((value shr 24) and 0xFF'u32)

proc appendU16Le(output: var seq[byte]; value: uint16) =
  output.add byte(value and 0xFF'u16)
  output.add byte((value shr 8) and 0xFF'u16)

proc appendU32Le(output: var seq[byte]; value: uint32) =
  output.add byte(value and 0xFF'u32)
  output.add byte((value shr 8) and 0xFF'u32)
  output.add byte((value shr 16) and 0xFF'u32)
  output.add byte((value shr 24) and 0xFF'u32)

proc appendU64Le(output: var seq[byte]; value: uint64) =
  for index in 0 ..< 8:
    output.add byte((value shr (8 * index)) and 0xFF'u64)

proc goldilocksElements(values: openArray[uint64]): seq[byte] =
  ## Canonical little-endian Goldilocks transport used by the application KATs.
  for value in values:
    result.appendU64Le(value)

proc fakeProofEnvelope(
    airId, revision: uint32; body: openArray[byte]
  ): seq[byte] =
  ## Builds a header that passes the generic typed constructor but still needs
  ## the linked Rust registry to accept the AIR pair and the body.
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

proc rejected(verify: proc(): bool): bool =
  ## Parser helpers are used to treat `ValueError` as a rejection while
  ## still asserting that no exception escapes as success.
  try:
    result = not verify()
  except ValueError:
    result = true

suite "application profile constants":
  test "generic profile and transport constants":
    check Plonky3AppProfileId == 0x5033_0003'u32
    check Plonky3AppProfileRevision == 1'u32
    check Plonky3AppHeaderLen == 62
    check Plonky3AppMaxProofLen == 1_048_576
    check Plonky3AppPublicMagic == "RCP3PUB2"
    check Plonky3AppProofMagic == "RCP3PRF2"
    check Plonky3AppMaxPublicFields == 128
    check Plonky3AppMaxPublicEnvelopeLen == 62 + 128 * 8
    check Plonky3AppSpongeMaxMessageLen == 65_536
    check Plonky3AppMaxWitnessLen == 65_536
    check Plonky3ExampleBackend.publicHeaderLen == 62
    check Plonky3ExampleBackend.maxProofLen == 1_048_576
    check Plonky3ExampleBackend.abiMatchesRust()
    check Plonky3ExampleBackend.supportsSponge
    check Plonky3ExampleBackend.supportsMerkle
    when Plonky3AppProverEnabled:
      check Plonky3ExampleBackend.supportsProve

  test "fixed example constants live in the example adapter":
    check Plonky3AppAirDepositLike == 3'u32
    check Plonky3AppAirSpendLike == 4'u32
    check Plonky3AppAirRevision == 1'u32
    check Plonky3AppRevisionV2 == 2'u32
    check Plonky3DepositLikePublicFieldCount == 17
    check Plonky3SpendLikePublicFieldCount == 27
    check Plonky3DepositLikeWitnessLen == 48
    check Plonky3SpendLikeWitnessLen == 2210

suite "application hash fixed digests":
  ## Self-generated regression vectors. Each expected digest below was produced
  ## by the wrapper implementation (`Plonky3ExampleBackend`) and pinned here to
  ## detect accidental changes; these are not independent upstream vectors.
  ##
  ## Profile: Poseidon2 over Goldilocks, width 12 (rate 8, capacity 4, digest 4
  ## Goldilocks elements = 32 bytes), 8 external + 22 internal rounds, using
  ## Plonky3 p3 0.8.0. A digest is the four little-endian u64 limbs of lanes
  ## 0..3. The sponge uses domain 42; the ordered Merkle compressor uses its
  ## own `p - 1` padding increment, so it is not a normal application domain.

  test "HP-4 sponge domain 42 message [1] matches the fixed digest":
    let digest = Plonky3ExampleBackend.sponge(
      42'u32, goldilocksElements([1'u64])
    )
    check digest.len == Plonky3AppSpongeDigestLen
    check hexOf(digest) == SpongeDomain42Message1Digest

  test "HP-4 merkle left [1,2,3,4] right [5,6,7,8] matches the fixed digest":
    let digest = Plonky3ExampleBackend.merkle(
      goldilocksElements([1'u64, 2'u64, 3'u64, 4'u64]),
      goldilocksElements([5'u64, 6'u64, 7'u64, 8'u64]),
    )
    check digest.len == Plonky3AppMerkleDigestLen
    check hexOf(digest) == MerkleLeft1234Right5678Digest

  test "HP-4 sponge digest is bound to the application domain":
    let message = goldilocksElements([1'u64])
    let domain42 = Plonky3ExampleBackend.sponge(42'u32, message)
    let domain43 = Plonky3ExampleBackend.sponge(43'u32, message)
    check hexOf(domain42) == SpongeDomain42Message1Digest
    check domain43.len == Plonky3AppSpongeDigestLen
    check domain42 != domain43

suite "generic AIR identity handling":
  test "arbitrary unregistered AIR id/revision is structurally accepted":
    let fields = @[1'u64, 2'u64, 3'u64]
    let envelope = Plonky3ExampleBackend.encodePublicValues(
      ArbitraryAirId, ArbitraryAirRevision, descriptorDigest, fields
    )
    check envelope.len == Plonky3AppHeaderLen + 3 * 8
    check u32At(envelope, 18) == ArbitraryAirId
    check u32At(envelope, 22) == ArbitraryAirRevision
    # Nim accepts the envelope shape; the registry decision is delegated.
    let typedPublic = publicInputs(envelope)
    check typedPublic.asBytes == envelope

    let proofBytes = fakeProofEnvelope(
      ArbitraryAirId, ArbitraryAirRevision, @[byte 1]
    )
    let typedProof = proof(proofBytes)
    check typedProof.asBytes == proofBytes

    # The linked Rust registry does not know this pair, so validation is a
    # delegated rejection rather than a Nim-side unknown-AIR error.
    check not Plonky3ExampleBackend.validatePublicValues(
      ArbitraryAirId, ArbitraryAirRevision, envelope
    )
    check not Plonky3ExampleBackend.validatePublicValues(
      ArbitraryAirId, ArbitraryAirRevision, typedPublic
    )
    check not Plonky3ExampleBackend.validateProof(
      ArbitraryAirId, ArbitraryAirRevision, proofBytes
    )
    check not Plonky3ExampleBackend.validateProof(
      ArbitraryAirId, ArbitraryAirRevision, typedProof
    )
    check rejected(proc(): bool =
      Plonky3ExampleBackend.verify(
        ArbitraryAirId, ArbitraryAirRevision, typedProof, typedPublic
      )
    )
    expect ValueError:
      discard Plonky3ExampleBackend.inspect(ArbitraryAirId, ArbitraryAirRevision)

  test "retired application profile identities are rejected":
    let canonical = Plonky3ExampleBackend.encodePublicValues(
      ArbitraryAirId, ArbitraryAirRevision, descriptorDigest,
      @[1'u64, 2'u64, 3'u64],
    )
    # The unmodified envelope keeps the canonical current shape and passes
    # structural construction.
    check publicInputs(canonical).asBytes == canonical

    const retiredIdentities = [
      (0x5033_0002'u32, 1'u32),
      (0x5033_0002'u32, 2'u32),
      (0x5033_0003'u32, 3'u32),
    ]
    for retired in retiredIdentities:
      var mutated = canonical
      setU32At(mutated, 10, retired[0])
      setU32At(mutated, 14, retired[1])
      # Rust rejects the retired identity; a ValueError is also a rejection.
      check rejected(proc(): bool =
        Plonky3ExampleBackend.validatePublicValues(
          ArbitraryAirId, ArbitraryAirRevision, mutated
        )
      )
      # The Nim structural constructor must fail closed before any FFI call.
      check rejected(proc(): bool =
        discard publicInputs(mutated)
        true
      )

    # Changing only the profile id or only the profile revision must also be
    # rejected; the AIR revision remains independent.
    var idOnly = canonical
    setU32At(idOnly, 10, 0x5033_0002'u32)
    check rejected(proc(): bool =
      discard publicInputs(idOnly)
      true
    )
    var revisionOnly = canonical
    setU32At(revisionOnly, 14, 2'u32)
    check rejected(proc(): bool =
      discard publicInputs(revisionOnly)
      true
    )

  test "example AIR identities still reject retired profile identities":
    let canonical = Plonky3DepositLike.encodePublicValues(
      descriptorDigest, newSeq[uint64](17)
    )
    var mutated = canonical
    setU32At(mutated, 10, 0x5033_0002'u32)
    setU32At(mutated, 14, 1'u32)
    check rejected(proc(): bool =
      Plonky3DepositLike.validatePublicValues(mutated)
    )
    check rejected(proc(): bool =
      discard publicInputs(mutated)
      true
    )

suite "unknown AIR, revision and non-canonical inputs":
  test "generic entry points do not pre-filter arbitrary identities":
    # These calls reach Rust (or the generic structural validation) instead of
    # failing in a Nim-side fixed AIR table. `inspect` raises the delegated
    # registry error; `encodePublicValues` succeeds because any pair is
    # structurally valid.
    expect ValueError:
      discard Plonky3ExampleBackend.inspect(99'u32, 1'u32)
    let envelope = Plonky3ExampleBackend.encodePublicValues(
      99'u32, 3'u32, descriptorDigest, @[0'u64]
    )
    check u32At(envelope, 18) == 99'u32
    check u32At(envelope, 22) == 3'u32

  test "non-canonical Goldilocks fields raise without a proof":
    expect ValueError:
      discard Plonky3ExampleBackend.encodePublicValues(
        ArbitraryAirId, ArbitraryAirRevision, descriptorDigest,
        @[GoldilocksModulus],
      )
    var depositFields = newSeq[uint64](17)
    depositFields[0] = GoldilocksModulus
    expect ValueError:
      discard Plonky3DepositLike.encodePublicValues(
        descriptorDigest, depositFields
      )
    var spendFields = newSeq[uint64](27)
    spendFields[26] = GoldilocksModulus
    expect ValueError:
      discard Plonky3SpendLike.encodePublicValues(
        descriptorDigest, spendFields
      )

  test "sponge and merkle reject non-canonical or wrong-length input":
    var nonCanonical = newSeq[byte](8)
    for index in 0 ..< nonCanonical.len:
      nonCanonical[index] = 0xFF'u8
    expect ValueError:
      discard Plonky3ExampleBackend.sponge(1'u32, nonCanonical)
    expect ValueError:
      discard Plonky3ExampleBackend.sponge(1'u32, newSeq[byte](7))
    expect ValueError:
      discard Plonky3ExampleBackend.sponge(
        1'u32, newSeq[byte](Plonky3AppSpongeMaxMessageLen + 8)
      )
    var badDigest = newSeq[byte](32)
    for index in 0 ..< badDigest.len:
      badDigest[index] = 0xFF'u8
    expect ValueError:
      discard Plonky3ExampleBackend.merkle(badDigest, badDigest)
    expect ValueError:
      discard Plonky3ExampleBackend.merkle(newSeq[byte](31), newSeq[byte](32))

  test "empty and oversized inputs are rejected before FFI":
    expect ValueError:
      discard Plonky3DepositLike.verify(
        newSeq[byte](0), newSeq[byte](DepositPublicLen)
      )
    expect ValueError:
      discard Plonky3SpendLike.verify(newSeq[byte](62), newSeq[byte](0))
    expect ValueError:
      discard Plonky3ExampleBackend.verify(
        ArbitraryAirId,
        ArbitraryAirRevision,
        newSeq[byte](0),
        newSeq[byte](DepositPublicLen),
      )
    expect ValueError:
      discard Plonky3ExampleBackend.verify(
        ArbitraryAirId,
        ArbitraryAirRevision,
        newSeq[byte](62),
        newSeq[byte](0),
      )
    expect ValueError:
      discard Plonky3ExampleBackend.verify(
        ArbitraryAirId,
        ArbitraryAirRevision,
        newSeq[byte](Plonky3AppMaxProofLen + 1),
        newSeq[byte](DepositPublicLen),
      )
    expect ValueError:
      discard Plonky3ExampleBackend.verify(
        ArbitraryAirId,
        ArbitraryAirRevision,
        newSeq[byte](62),
        newSeq[byte](Plonky3AppMaxPublicEnvelopeLen + 1),
      )

suite "structural envelope validation":
  test "empty, malformed and out-of-schema envelopes are rejected":
    check not Plonky3ExampleBackend.validateProof(
      ArbitraryAirId, ArbitraryAirRevision, newSeq[byte](0)
    )
    check not Plonky3DepositLike.validateProof(newSeq[byte](0))
    check not Plonky3DepositLike.validateProof(newSeq[byte](62))
    check not Plonky3SpendLike.validateProof(newSeq[byte](62))
    check not Plonky3ExampleBackend.validatePublicValues(
      ArbitraryAirId, ArbitraryAirRevision, newSeq[byte](0)
    )
    check not Plonky3DepositLike.validatePublicValues(newSeq[byte](0))
    check not Plonky3DepositLike.validatePublicValues(newSeq[byte](62))
    check not Plonky3SpendLike.validatePublicValues(newSeq[byte](62))
    check not Plonky3DepositLike.validatePublicValues(newSeq[byte](SpendPublicLen))
    check not Plonky3SpendLike.validatePublicValues(newSeq[byte](DepositPublicLen))
    check not Plonky3ExampleBackend.validateProof(
      99'u32, 1'u32, newSeq[byte](62)
    )
    check not Plonky3ExampleBackend.validatePublicValues(
      3'u32, 2'u32, newSeq[byte](DepositPublicLen)
    )

  test "well-formed header with an unknown descriptor is rejected":
    let fields = newSeq[uint64](17)
    var envelope = Plonky3DepositLike.encodePublicValues(
      descriptorDigest, fields
    )
    check envelope.len == DepositPublicLen
    check not Plonky3DepositLike.validatePublicValues(envelope)
    envelope[0] = byte(ord('X'))
    check not Plonky3DepositLike.validatePublicValues(envelope)
    # The header changed while the payload length stayed canonical.
    check u32At(envelope, 58) == uint32(17 * 8)

suite "RCP3PUB2 public-value encoding":
  test "generic arbitrary AIR envelope has the exact 62-byte header":
    let fields = @[1'u64, 2'u64, 3'u64]
    let envelope = Plonky3ExampleBackend.encodePublicValues(
      ArbitraryAirId, ArbitraryAirRevision, descriptorDigest, fields
    )
    check envelope.len == Plonky3AppHeaderLen + 3 * 8
    check envelope[0 ..< 8] == bytesFromString("RCP3PUB2")
    check u16At(envelope, 8) == 2'u16
    check u32At(envelope, 10) == Plonky3AppProfileId
    check u32At(envelope, 14) == Plonky3AppProfileRevision
    check u32At(envelope, 18) == ArbitraryAirId
    check u32At(envelope, 22) == ArbitraryAirRevision
    check envelope[26 ..< 58] == descriptorDigest
    check u32At(envelope, 58) == uint32(3 * 8)

  test "deposit envelope has the exact 62-byte header":
    let fields = newSeq[uint64](17)
    let envelope = Plonky3DepositLike.encodePublicValues(
      descriptorDigest, fields
    )
    check envelope.len == DepositPublicLen
    check envelope[0 ..< 8] == bytesFromString("RCP3PUB2")
    check u16At(envelope, 8) == 2'u16
    check u32At(envelope, 10) == Plonky3AppProfileId
    check u32At(envelope, 14) == Plonky3AppProfileRevision
    check u32At(envelope, 18) == Plonky3AppAirDepositLike
    check u32At(envelope, 22) == Plonky3AppAirRevision
    check envelope[26 ..< 58] == descriptorDigest
    check u32At(envelope, 58) == uint32(17 * 8)
    check envelope.len == 62 + 8 * 17

  test "spend envelope has the exact 62-byte header":
    let fields = newSeq[uint64](27)
    let envelope = Plonky3SpendLike.encodePublicValues(descriptorDigest, fields)
    check envelope.len == SpendPublicLen
    check envelope[0 ..< 8] == bytesFromString("RCP3PUB2")
    check u16At(envelope, 8) == 2'u16
    check u32At(envelope, 10) == Plonky3AppProfileId
    check u32At(envelope, 14) == Plonky3AppProfileRevision
    check u32At(envelope, 18) == Plonky3AppAirSpendLike
    check u32At(envelope, 22) == Plonky3AppAirRevision
    check envelope[26 ..< 58] == descriptorDigest
    check u32At(envelope, 58) == uint32(27 * 8)

  test "generic overload encodes a bounded field list":
    let fields = newSeq[uint64](128)
    let envelope = Plonky3ExampleBackend.encodePublicValues(
      ArbitraryAirId, ArbitraryAirRevision, descriptorDigest, fields
    )
    check envelope.len == 62 + 8 * 128
    check u32At(envelope, 58) == uint32(128 * 8)

  test "wrong digest length is rejected":
    expect ValueError:
      discard Plonky3ExampleBackend.encodePublicValues(
        ArbitraryAirId,
        ArbitraryAirRevision,
        newSeq[byte](31),
        newSeq[uint64](3),
      )
    expect ValueError:
      discard Plonky3DepositLike.encodePublicValues(
        newSeq[byte](33), newSeq[uint64](17)
      )
    expect ValueError:
      discard Plonky3SpendLike.encodePublicValues(
        newSeq[byte](0), newSeq[uint64](27)
      )

  test "out-of-range field counts are rejected":
    expect ValueError:
      discard Plonky3ExampleBackend.encodePublicValues(
        ArbitraryAirId,
        ArbitraryAirRevision,
        descriptorDigest,
        newSeq[uint64](0),
      )
    expect ValueError:
      discard Plonky3ExampleBackend.encodePublicValues(
        ArbitraryAirId,
        ArbitraryAirRevision,
        descriptorDigest,
        newSeq[uint64](129),
      )
    expect ValueError:
      discard Plonky3DepositLike.encodePublicValues(
        descriptorDigest, newSeq[uint64](16)
      )
    expect ValueError:
      discard Plonky3DepositLike.encodePublicValues(
        descriptorDigest, newSeq[uint64](18)
      )
    expect ValueError:
      discard Plonky3SpendLike.encodePublicValues(
        descriptorDigest, newSeq[uint64](26)
      )
    expect ValueError:
      discard Plonky3SpendLike.encodePublicValues(
        descriptorDigest, newSeq[uint64](28)
      )

  test "non-canonical and non-u16 schema limbs are rejected":
    var depositFields = newSeq[uint64](17)
    depositFields[0] = GoldilocksModulus
    expect ValueError:
      discard Plonky3DepositLike.encodePublicValues(
        descriptorDigest, depositFields
      )
    depositFields[0] = 0'u64
    depositFields[1] = 0x1_0000'u64
    expect ValueError:
      discard Plonky3DepositLike.encodePublicValues(
        descriptorDigest, depositFields
      )
    var spendFields = newSeq[uint64](27)
    spendFields[21] = 0x1_0000'u64
    expect ValueError:
      discard Plonky3SpendLike.encodePublicValues(
        descriptorDigest, spendFields
      )

suite "descriptor inspection":
  test "inspect returns the canonical manifest for both AIRs":
    let deposit = Plonky3DepositLike.inspect()
    check deposit.len > 62
    check deposit[0 ..< 8] == bytesFromString("RCP3AIR2")
    let spend = Plonky3SpendLike.inspect()
    check spend.len > 62
    check spend[0 ..< 8] == bytesFromString("RCP3AIR2")
    check Plonky3ExampleBackend.inspect(3'u32, 1'u32) == deposit
    check Plonky3ExampleBackend.inspect(4'u32, 1'u32) == spend
    let depositV2 = Plonky3DepositLikeV2.inspect()
    let spendV2 = Plonky3SpendLikeV2.inspect()
    check depositV2[0 ..< 8] == bytesFromString("RCP3AIR2")
    check spendV2[0 ..< 8] == bytesFromString("RCP3AIR2")
    check Plonky3ExampleBackend.inspect(3'u32, 2'u32) == depositV2
    check Plonky3ExampleBackend.inspect(4'u32, 2'u32) == spendV2
    check depositV2 != deposit
    check spendV2 != spend

suite "fixture-backed verification":
  let fixtureDir = getEnv("PLONKY3_APP_FIXTURES")
  if fixtureDir.len == 0:
    test "PLONKY3_APP_FIXTURES is required for fixture-backed verification":
      check false
  else:
    test "deposit fixture verifies and tampering is rejected":
      let proof = bytesFromString(readFile(fixtureDir / "deposit.proof"))
      let public = bytesFromString(readFile(fixtureDir / "deposit.public"))
      check public.len == DepositPublicLen
      check Plonky3DepositLike.verify(proof, public)
      check Plonky3ExampleBackend.verify(
        Plonky3AppAirDepositLike, Plonky3AppAirRevision, proof, public
      )
      check Plonky3ExampleBackend.validateProof(
        Plonky3AppAirDepositLike, Plonky3AppAirRevision, proof
      )
      check Plonky3ExampleBackend.validatePublicValues(
        Plonky3AppAirDepositLike, Plonky3AppAirRevision, public
      )
      check Plonky3DepositLike.validateProof(proof)
      check Plonky3DepositLike.validatePublicValues(public)
      check rejected(proc(): bool =
        var altered = proof
        let index = altered.len div 2
        altered[index] = altered[index] xor 1'u8
        Plonky3DepositLike.verify(altered, public)
      )

    test "spend fixture verifies and tampering is rejected":
      let proof = bytesFromString(readFile(fixtureDir / "spend.proof"))
      let public = bytesFromString(readFile(fixtureDir / "spend.public"))
      check public.len == SpendPublicLen
      check Plonky3SpendLike.verify(proof, public)
      check Plonky3SpendLike.validateProof(proof)
      check Plonky3SpendLike.validatePublicValues(public)
      check rejected(proc(): bool =
        var altered = proof
        let index = altered.len div 2
        altered[index] = altered[index] xor 1'u8
        Plonky3SpendLike.verify(altered, public)
      )

    test "deposit_v2 fixture verifies and tampering is rejected":
      let proof = bytesFromString(readFile(fixtureDir / "deposit_v2.proof"))
      let public = bytesFromString(readFile(fixtureDir / "deposit_v2.public"))
      check public.len == DepositPublicLen
      check Plonky3DepositLikeV2.verify(proof, public)
      check Plonky3DepositLikeV2.validateProof(proof)
      check Plonky3DepositLikeV2.validatePublicValues(public)
      check rejected(proc(): bool =
        var altered = proof
        let index = altered.len div 2
        altered[index] = altered[index] xor 1'u8
        Plonky3DepositLikeV2.verify(altered, public)
      )

    test "spend_v2 fixture verifies and tampering is rejected":
      let proof = bytesFromString(readFile(fixtureDir / "spend_v2.proof"))
      let public = bytesFromString(readFile(fixtureDir / "spend_v2.public"))
      check public.len == SpendPublicLen
      check Plonky3SpendLikeV2.verify(proof, public)
      check Plonky3SpendLikeV2.validateProof(proof)
      check Plonky3SpendLikeV2.validatePublicValues(public)
      check rejected(proc(): bool =
        var altered = proof
        let index = altered.len div 2
        altered[index] = altered[index] xor 1'u8
        Plonky3SpendLikeV2.verify(altered, public)
      )
