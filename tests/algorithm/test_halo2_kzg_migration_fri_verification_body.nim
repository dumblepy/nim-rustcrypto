## Shared verification test body for the Plonky3 FRI migration AIR `(10, 2)`.
##
## Included by both the prover-profile shared Native/WASI suite and the
## official `plonky3-app-verify-only` suite. The including module defines
## `VerificationSuiteTitle` (distinct inventory display names) and imports the
## support helpers plus `std/unittest`. The assertions, fixture bytes, pin and
## expected public values are identical across profiles and targets.

suite VerificationSuiteTitle:
  test "profile constants and descriptor pin match the checked-in fixture":
    check Halo2KzgMigrationFriAirId == 10'u32
    check Halo2KzgMigrationFriAirRevision == 2'u32
    check Halo2KzgMigrationFriPublicFieldCount == 4
    check Halo2KzgMigrationFriPublicBytes == 94
    check Halo2KzgMigrationFriWitnessLen == 16
    check Halo2KzgMigrationFriMaxProofBytes == 262_144
    check Halo2KzgMigrationFriDescriptorBytes == 334
    check Halo2KzgMigrationFriDescriptorDigestHex ==
      "614a7cb760bfb3b5c5f579ed7057bf8ddea1864ab8945aaa38c8aadbc0d06eed"
    check Plonky3AppProfileId == 0x5033_0003'u32
    check Plonky3AppProfileRevision == 1'u32
    check Plonky3AppHeaderLen == 62
    check Plonky3ExampleBackend.abiMatchesRust()
    check Plonky3ExampleBackend.profileId == Plonky3AppProfileId
    check Plonky3ExampleBackend.profileRevision == Plonky3AppProfileRevision

    # Manifest is parsed dynamically, and every file hash/byte count is checked
    # against independent constants and the SHA-256 of the embedded bytes.
    check sha256Hex(Halo2KzgMigrationFriManifestJson) == FixtureManifestSha256
    let manifest = parseJson(Halo2KzgMigrationFriManifestJson)
    check manifest["schemaVersion"].getInt() == 1
    check manifest["revision"].getStr() == "halo2-kzg-migration-fri-fixtures-v1"
    check manifest["current_air_revision"].getInt() == 2
    check manifest["witness_policy"].getStr().len > 0
    check manifest.hasKey("entries")
    let entries = manifest["entries"]
    check entries.kind == JObject and entries.len == 2
    check entries["v1"]["role"].getStr() == "historical"
    check entries["v2"]["role"].getStr() == "current"
    checkFixtureEntry(
      entries["v1"],
      1,
      FixtureV1DigestHex,
      FixtureV1ProofSha256,
      FixtureV1PublicSha256,
      FixtureV1DescriptorSha256,
      FixtureV1DigestFileSha256,
    )
    checkFixtureEntry(
      entries["v2"],
      2,
      Halo2KzgMigrationFriDescriptorDigestHex,
      FixtureV2ProofSha256,
      FixtureV2PublicSha256,
      FixtureV2DescriptorSha256,
      FixtureV2DigestFileSha256,
    )

    let descriptor = Halo2KzgMigrationFri.inspect()
    check descriptor.len == Halo2KzgMigrationFriDescriptorBytes
    check descriptor == fixtureFileBytes("v2/fixture.descriptor")
    check descriptor[0 ..< 8] == textBytes("RCP3AIR2")
    check readU32Le(descriptor, 8) == Plonky3AppProfileId
    check readU32Le(descriptor, 12) == Plonky3AppProfileRevision
    check readU32Le(descriptor, 16) == Halo2KzgMigrationFriAirId
    check readU32Le(descriptor, 20) == Halo2KzgMigrationFriAirRevision
    check sha256Hex(asString(descriptor)) ==
      Halo2KzgMigrationFriDescriptorDigestHex
    check Halo2KzgMigrationFri.validateDescriptorManifest(descriptor)
    check Halo2KzgMigrationFri.validateDescriptorManifest(
      descriptor, bytesFromHex(Halo2KzgMigrationFriDescriptorDigestHex)
    )
    check fixtureFileText("v2/fixture.descriptor.sha256") ==
      Halo2KzgMigrationFriDescriptorDigestHex & "\n"

  test "honest v2 fixture validates and verifies through the typed API":
    let fixtureProof = textBytes(Halo2KzgMigrationFriV2ProofText)
    let fixturePublic = textBytes(Halo2KzgMigrationFriV2PublicText)
    let expected = expectedPublic(fixturePublicValues())
    check fixtureProof.len == 168_755
    check fixturePublic.len == Halo2KzgMigrationFriPublicBytes
    check expected == fixturePublic
    check readU16Le(fixturePublic, 8) == 2'u16
    check readU32Le(fixturePublic, 18) == Halo2KzgMigrationFriAirId
    check readU32Le(fixturePublic, 22) == Halo2KzgMigrationFriAirRevision
    check readU32Le(fixtureProof, 18) == Halo2KzgMigrationFriAirId
    check readU32Le(fixtureProof, 22) == Halo2KzgMigrationFriAirRevision
    check fixtureProof[0 ..< 8] == textBytes("RCP3PRF2")

    check Halo2KzgMigrationFri.validatePublicValues(fixturePublic)
    check Halo2KzgMigrationFri.validatePublicValues(
      publicInputs(fixturePublic)
    )
    check Halo2KzgMigrationFri.validateProof(fixtureProof)
    check Halo2KzgMigrationFri.validateProof(proof(fixtureProof))
    check Halo2KzgMigrationFri.verify(fixtureProof, fixturePublic)
    check Halo2KzgMigrationFri.verifyPinned(fixtureProof, fixturePublic)
    check Halo2KzgMigrationFri.verifyPinned(
      fixtureProof,
      fixturePublic,
      bytesFromHex(Halo2KzgMigrationFriDescriptorDigestHex),
    )
    check Halo2KzgMigrationFri.verify(
      proof(fixtureProof), publicInputs(expected)
    )
    discard Halo2KzgMigrationFri.inspect()

  test "descriptor validation rejects relabel, schema and limit mutations":
    let descriptor = Halo2KzgMigrationFri.inspect()
    # Mutations that also carry a matching recomputed digest must still fail
    # the independent profile/AIR/schema/limit validation.
    proc rejectsWithOwnDigest(mutated: openArray[byte]): bool =
      let digest = bytesFromHex(sha256Hex(asString(mutated)))
      if Halo2KzgMigrationFri.validateDescriptorManifest(mutated, digest):
        return false
      not Halo2KzgMigrationFri.validateDescriptorManifest(mutated)

    var wrongProfile = @descriptor
    setU32Le(wrongProfile, 8, 0x5033_0002'u32)
    check rejectsWithOwnDigest(wrongProfile)
    var wrongProfileRev = @descriptor
    setU32Le(wrongProfileRev, 12, 2'u32)
    check rejectsWithOwnDigest(wrongProfileRev)
    var wrongAir = @descriptor
    setU32Le(wrongAir, 16, 11'u32)
    check rejectsWithOwnDigest(wrongAir)
    var wrongRevision = @descriptor
    setU32Le(wrongRevision, 20, 1'u32)
    check rejectsWithOwnDigest(wrongRevision)
    var wrongSchema = @descriptor
    # Rename `instance1_value1` to `instance1_value2` (same length).
    let schemaOffset = 228 + 3 * 18 + 2
    wrongSchema[schemaOffset + 15] = byte(ord('2'))
    check rejectsWithOwnDigest(wrongSchema)
    var wrongSchemaOrder = @descriptor
    wrongSchemaOrder[228 + 2] = byte(ord('x'))
    check rejectsWithOwnDigest(wrongSchemaOrder)
    var wrongPublicCount = @descriptor
    setU32Le(wrongPublicCount, 164, 3'u32)
    check rejectsWithOwnDigest(wrongPublicCount)
    var wrongWitnessLimit = @descriptor
    setU32Le(wrongWitnessLimit, 204, 15'u32)
    check rejectsWithOwnDigest(wrongWitnessLimit)
    var wrongPublicLimit = @descriptor
    setU32Le(wrongPublicLimit, 208, 95'u32)
    check rejectsWithOwnDigest(wrongPublicLimit)
    var wrongProofLimit = @descriptor
    setU32Le(wrongProofLimit, 212, 524_288'u32)
    check rejectsWithOwnDigest(wrongProofLimit)
    var wrongNextRows = @descriptor
    setU32Le(wrongNextRows, 192, 1'u32)
    check rejectsWithOwnDigest(wrongNextRows)
    var truncated = @(descriptor[0 ..< descriptor.len - 1])
    check not Halo2KzgMigrationFri.validateDescriptorManifest(truncated)
    var trailing = @descriptor
    trailing.add 0'u8
    check not Halo2KzgMigrationFri.validateDescriptorManifest(trailing)

    # Relabeling the expected pin, or relabeling a proof/public digest field,
    # is rejected independently of the proof contents.
    let wrongPin = flipped(Halo2KzgMigrationFriDescriptorDigest, 0)
    let fixtureProof = textBytes(Halo2KzgMigrationFriV2ProofText)
    let fixturePublic = textBytes(Halo2KzgMigrationFriV2PublicText)
    check not Halo2KzgMigrationFri.validateDescriptorManifest(
      descriptor, wrongPin
    )
    var badPin = false
    try:
      discard Halo2KzgMigrationFri.verifyPinned(
        fixtureProof, fixturePublic, wrongPin
      )
    except ValueError:
      badPin = true
    check badPin
    check verifyRaises(flipped(fixtureProof, 26), fixturePublic)
    check verifyRaises(fixtureProof, flipped(fixturePublic, 26))

  test "rejects the historical v1 fixture proof, public and descriptor":
    let v1Proof = textBytes(Halo2KzgMigrationFriV1ProofText)
    let v1Public = textBytes(Halo2KzgMigrationFriV1PublicText)
    let v1Descriptor = textBytes(Halo2KzgMigrationFriV1DescriptorText)
    let v2Proof = textBytes(Halo2KzgMigrationFriV2ProofText)
    let v2Public = textBytes(Halo2KzgMigrationFriV2PublicText)
    check v1Proof.len == 147_179
    check v1Public.len == 94
    check readU32Le(v1Proof, 22) == 1'u32
    check readU32Le(v1Public, 22) == 1'u32
    check not Halo2KzgMigrationFri.validateProof(v1Proof)
    check not Halo2KzgMigrationFri.validatePublicValues(v1Public)
    check verifyRaises(v1Proof, v1Public)
    check verifyRaises(v1Proof, v2Public)
    check verifyRaises(v2Proof, v1Public)
    check not Halo2KzgMigrationFri.validateDescriptorManifest(v1Descriptor)
    check not Halo2KzgMigrationFri.validateDescriptorManifest(
      v1Descriptor, bytesFromHex(FixtureV1DigestHex)
    )
    var unsupported = false
    try:
      discard Plonky3ExampleBackend.inspect(10'u32, 1'u32)
    except ValueError:
      unsupported = true
    check unsupported
    check not Plonky3ExampleBackend.validateProof(
      10'u32, 1'u32, v2Proof
    )

  test "rejects legacy KZG and IPA artifacts without reinterpretation":
    let v2Proof = textBytes(Halo2KzgMigrationFriV2ProofText)
    let v2Public = textBytes(Halo2KzgMigrationFriV2PublicText)
    for legacyText in [LegacyKzgV1Hex, LegacyKzgMultiHex]:
      let legacy = parseLegacyFixture(legacyText)
      check startsWithMagic(legacy.params, "RCH2P1")
      check startsWithMagic(legacy.vk, "RCH2V1")
      check startsWithMagic(legacy.instances, "RCH2I1")
      check not startsWithMagic(legacy.proof, "RCP3PRF2")
      check not Halo2KzgMigrationFri.validateProof(legacy.proof)
      check not Halo2KzgMigrationFri.validatePublicValues(legacy.instances)
      check verifyRaises(legacy.proof, v2Public)
      check verifyRaises(legacy.params, v2Public)
      check verifyRaises(legacy.vk, v2Public)
      check verifyRaises(v2Proof, legacy.instances)
      check verifyRaises(legacy.proof, legacy.instances)
      check verifyRejected(legacy.proof, v2Public)

    for ipa in [
        (textBytes(IpaMultiProofText), textBytes(IpaMultiInstancesText)),
        (textBytes(IpaSingleProofText), textBytes(IpaSingleInstancesText)),
      ]:
      check startsWithMagic(ipa[0], "RCZKURPF")
      check startsWithMagic(ipa[1], "RCZKURIN")
      check not Halo2KzgMigrationFri.validateProof(ipa[0])
      check not Halo2KzgMigrationFri.validatePublicValues(ipa[1])
      check verifyRaises(ipa[0], v2Public)
      check verifyRaises(v2Proof, ipa[1])
      check verifyRejected(ipa[0], ipa[1])

  test "rejects another AIR proof and unsupported AIR or revision":
    let v2Proof = textBytes(Halo2KzgMigrationFriV2ProofText)
    let v2Public = textBytes(Halo2KzgMigrationFriV2PublicText)
    let body = @(v2Proof[Plonky3AppHeaderLen ..< v2Proof.len])

    # Build a proof envelope for an existing different AIR (DepositLike 3/1)
    # with the correct descriptor digest but a non-Deposit proof body.
    let depositDescriptor = Plonky3ExampleBackend.inspect(3'u32, 1'u32)
    let depositDigest = bytesFromHex(
      sha256Hex(asString(depositDescriptor))
    )
    let otherAirProof = buildEnvelope(
      "RCP3PRF2", 3'u32, 1'u32, depositDigest, body
    )
    check otherAirProof.len == v2Proof.len
    check not Halo2KzgMigrationFri.validateProof(otherAirProof)
    check verifyRaises(otherAirProof, v2Public)
    check not Plonky3ExampleBackend.validateProof(
      Halo2KzgMigrationFriAirId,
      Halo2KzgMigrationFriAirRevision,
      otherAirProof,
    )

    # Wrong AIR id/revision in the proof or public envelope is malformed for
    # this consumer API, not cryptographic success.
    var wrongAirProof = @v2Proof
    setU32Le(wrongAirProof, 18, 11'u32)
    setU32Le(wrongAirProof, 22, 3'u32)
    check not Halo2KzgMigrationFri.validateProof(wrongAirProof)
    check verifyRaises(wrongAirProof, v2Public)

    var wrongRevisionProof = @v2Proof
    setU32Le(wrongRevisionProof, 22, 1'u32)
    check not Halo2KzgMigrationFri.validateProof(wrongRevisionProof)
    check verifyRaises(wrongRevisionProof, v2Public)

    var wrongAirPublic = @v2Public
    setU32Le(wrongAirPublic, 18, 11'u32)
    check not Halo2KzgMigrationFri.validatePublicValues(wrongAirPublic)
    check verifyRaises(v2Proof, wrongAirPublic)

    var wrongRevisionPublic = @v2Public
    setU32Le(wrongRevisionPublic, 22, 1'u32)
    check not Halo2KzgMigrationFri.validatePublicValues(wrongRevisionPublic)
    check verifyRaises(v2Proof, wrongRevisionPublic)

  test "distinguishes valid-but-false public values from malformed envelopes":
    let v2Proof = textBytes(Halo2KzgMigrationFriV2ProofText)
    let v2Public = textBytes(Halo2KzgMigrationFriV2PublicText)
    check Halo2KzgMigrationFri.validateProof(v2Proof)
    check Halo2KzgMigrationFri.validatePublicValues(v2Public)
    check Halo2KzgMigrationFri.verify(v2Proof, v2Public)

    # Every one of the four flattened public fields is independently bound.
    # The wrong values stay structurally canonical and therefore return false
    # (cryptographic failure), not a malformed-envelope exception.
    for wrongFields in [
        @[0'u64, 2'u64, 2'u64, 4'u64],
        @[1'u64, 3'u64, 2'u64, 4'u64],
        @[1'u64, 2'u64, 3'u64, 4'u64],
        @[1'u64, 2'u64, 2'u64, 5'u64],
      ]:
      let wrongPublic = expectedPublic(wrongFields)
      check wrongPublic.len == Halo2KzgMigrationFriPublicBytes
      check Halo2KzgMigrationFri.validatePublicValues(wrongPublic)
      check not Halo2KzgMigrationFri.verify(v2Proof, wrongPublic)
      check not Halo2KzgMigrationFri.verifyPinned(v2Proof, wrongPublic)

    # Column/field order mismatch remains structurally canonical, so it is
    # valid-but-false rather than malformed.
    let swappedColumns = expectedPublic(@[2'u64, 4'u64, 1'u64, 2'u64])
    check Halo2KzgMigrationFri.validatePublicValues(swappedColumns)
    check not Halo2KzgMigrationFri.verify(v2Proof, swappedColumns)

    # Canonical public body mutation (same length, valid field) is false.
    var mutatedBody = @v2Public
    setU64Le(mutatedBody, Plonky3AppHeaderLen + 3 * 8, 5'u64)
    check Halo2KzgMigrationFri.validatePublicValues(mutatedBody)
    check not Halo2KzgMigrationFri.verify(v2Proof, mutatedBody)

    # Count and length mismatches are malformed.
    let pin = bytesFromHex(Halo2KzgMigrationFriDescriptorDigestHex)
    let threeFields = Plonky3ExampleBackend.encodePublicValues(
      Halo2KzgMigrationFriAirId,
      Halo2KzgMigrationFriAirRevision,
      pin,
      @[1'u64, 2'u64, 2'u64],
    )
    let fiveFields = Plonky3ExampleBackend.encodePublicValues(
      Halo2KzgMigrationFriAirId,
      Halo2KzgMigrationFriAirRevision,
      pin,
      @[1'u64, 2'u64, 2'u64, 4'u64, 6'u64],
    )
    for malformedPublic in [
        threeFields,
        fiveFields,
        @(v2Public[0 ..< v2Public.len - 1]),
        @v2Public & @[0'u8],
      ]:
      check not Halo2KzgMigrationFri.validatePublicValues(malformedPublic)
      check verifyRaises(v2Proof, malformedPublic)

    # Non-canonical Goldilocks public field.
    var noncanonicalPublic = @v2Public
    setU64Le(noncanonicalPublic, Plonky3AppHeaderLen, GoldilocksModulus)
    check not Halo2KzgMigrationFri.validatePublicValues(noncanonicalPublic)
    check verifyRaises(v2Proof, noncanonicalPublic)
    var fieldRejected = false
    try:
      discard expectedPublic(@[GoldilocksModulus, 2'u64, 2'u64, 4'u64])
    except ValueError:
      fieldRejected = true
    check fieldRejected

    # Proof descriptor digest relabel and proof AIR/rev relabel are malformed.
    check not Halo2KzgMigrationFri.validateProof(flipped(v2Proof, 26))
    check verifyRaises(flipped(v2Proof, 26), v2Public)
    var wrongRevisionProof = @v2Proof
    setU32Le(wrongRevisionProof, 22, 1'u32)
    check verifyRaises(wrongRevisionProof, v2Public)

  test "rejects tampered, trailing, truncated and oversized proofs":
    let v2Proof = textBytes(Halo2KzgMigrationFriV2ProofText)
    let v2Public = textBytes(Halo2KzgMigrationFriV2PublicText)

    # Tampered payload: cryptographic rejection (false or ValueError), never
    # acceptance. Both a middle byte and the final byte are covered.
    check verifyRejected(flipped(v2Proof, v2Proof.len div 2), v2Public)
    check verifyRejected(flipped(v2Proof, v2Proof.len - 1), v2Public)

    # Trailing/truncated/oversized/empty envelopes are malformed.
    let trailing = @v2Proof & @[0'u8]
    let truncated = @(v2Proof[0 ..< v2Proof.len - 1])
    let emptyProof = newSeq[byte](0)
    let oversized = newSeq[byte](Halo2KzgMigrationFriMaxProofBytes + 1)
    let badMagic = flipped(v2Proof, 0)
    for malformed in [trailing, truncated, emptyProof, oversized, badMagic]:
      check not Halo2KzgMigrationFri.validateProof(malformed)
      check verifyRaises(malformed, v2Public)
      check verifyRejected(malformed, v2Public)
