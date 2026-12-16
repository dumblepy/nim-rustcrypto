## High-level Zakura/Pasta ZKP namespace tests.
##
## These tests exercise the public type-first API only.  They require the
## separately built `zakura` archive, so build/sync it first and run with
## `-d:rustcryptoZakura`.

import std/[unittest, strutils]
import ../support/test_event_formatter

import rustcrypto/algorithm/zakura

proc smallField(value: byte): array[32, byte] =
  ## Canonical big-endian `Fp` encoding of a small unsigned value.
  ##
  ## Values below the Pasta modulus fit in the final byte, so the first 31
  ## bytes are zero.  This deliberately avoids implementing field arithmetic.
  for index in 0 ..< 31:
    result[index] = 0
  result[31] = value

suite "Zakura":
  test "profile and circuit shapes match the reviewed profile":
    let info = Zakura.profileInfo()
    check info.profileId == 1'u32
    check info.codecVersion == 1'u32
    check info.minK == 8'u32
    check info.maxK == 15'u32
    check info.maxWitnessLen == 1024'u32 * 1024'u32
    check info.maxProofLen == 1024'u32 * 1024'u32
    # prepare | prove | verify | verifyPinned
    check (info.capabilities and 1'u32) != 0'u32
    check (info.capabilities and 2'u32) != 0'u32
    check (info.capabilities and 4'u32) != 0'u32
    check (info.capabilities and 8'u32) != 0'u32
    # Strict public params artifacts are supported.
    check (info.capabilities and ZakuraCapParamsArtifact) != 0'u32
    # Prepared key artifacts are not part of the first integration.
    check (info.capabilities and 16'u32) == 0'u32

    check fieldLen() == 32'u32
    check digestLen() == 32'u32

    check ord(zcCubic) == 1
    check ord(zcPoseidonPreimage) == 2
    check ord(zcRangeU64) == 3
    check ord(zcValueConservation) == 4

    let cubic = Zakura.circuitInfo(zcCubic)
    check cubic.circuitId == 1'u32
    check cubic.circuitVersion == 1'u32
    check cubic.minK == 8'u32
    check cubic.maxK == 15'u32
    check cubic.witnessLen == 32'u32
    check cubic.instanceColumns == 1'u32
    check cubic.instanceValues == 1'u32

    let preimage = Zakura.circuitInfo(zcPoseidonPreimage)
    check preimage.circuitId == 2'u32
    check preimage.circuitVersion == 1'u32
    check preimage.witnessLen == 64'u32
    check preimage.instanceColumns == 1'u32
    check preimage.instanceValues == 1'u32

    let range = Zakura.circuitInfo(zcRangeU64)
    check range.circuitId == 3'u32
    check range.circuitVersion == 1'u32
    check range.witnessLen == 8'u32
    check range.instanceColumns == 1'u32
    check range.instanceValues == 1'u32

    let conservation = Zakura.circuitInfo(zcValueConservation)
    check conservation.circuitId == 4'u32
    check conservation.circuitVersion == 1'u32
    check conservation.minK == 9'u32
    check conservation.maxK == 15'u32
    check conservation.witnessLen == 32'u32
    check conservation.instanceColumns == 1'u32
    check conservation.instanceValues == 2'u32

    let rangeU128 = Zakura.circuitInfo(zcRangeU128)
    check rangeU128.circuitId == 6'u32
    check rangeU128.circuitVersion == 1'u32
    check rangeU128.minK == 9'u32
    check rangeU128.maxK == 15'u32
    check rangeU128.witnessLen == 16'u32
    check rangeU128.instanceColumns == 1'u32
    check rangeU128.instanceValues == 1'u32

    let conditional = Zakura.circuitInfo(zcConditionalSelect)
    check conditional.circuitId == 7'u32
    check conditional.witnessLen == 96'u32
    check conditional.instanceValues == 1'u32

    let equality = Zakura.circuitInfo(zcEqualityNonzero)
    check equality.circuitId == 8'u32
    check equality.witnessLen == 96'u32
    check equality.instanceValues == 2'u32

    let note = Zakura.circuitInfo(zcNoteCommitment)
    check note.circuitId == 9'u32
    check note.witnessLen == 72'u32
    check note.instanceValues == 3'u32

    let nullifierInfo = Zakura.circuitInfo(zcNullifier)
    check nullifierInfo.circuitId == 10'u32
    check nullifierInfo.witnessLen == 64'u32
    check nullifierInfo.instanceValues == 2'u32

    let arbitraryMerkle = Zakura.circuitInfo(zcArbitraryDepthMerkle)
    check arbitraryMerkle.circuitId == 11'u32
    check arbitraryMerkle.witnessLen == 1089'u32
    check arbitraryMerkle.instanceValues == 2'u32

    let merkle = Zakura.circuitInfo(zcMerkleMembership)
    check merkle.circuitId == 5'u32
    check merkle.circuitVersion == 1'u32
    check merkle.minK == 11'u32
    check merkle.maxK == 15'u32
    check merkle.witnessLen == 32'u32 + 32'u32 * 32'u32 + 32'u32
    check merkle.instanceColumns == 1'u32
    check merkle.instanceValues == 1'u32

  test "cubic roundtrip at k=8 and tamper/negative paths":
    let x = smallField(3)
    for index in 0 ..< 31:
      check x[index] == 0'u8
    check x[31] == 3'u8

    let keys = Zakura.prepare(zcCubic, k = 8)
    defer:
      keys.release()

    let instances = Zakura.encodeInstances(zcCubic, 8, [Zakura.cubicOutput(x)])
    let witness = Zakura.fieldWitness(x)
    let proof = Zakura.prove(keys, witness, instances)

    check proof.bytes.len > 0
    check Zakura.verify(keys, proof, instances) == true
    check Zakura.verifyPinned(keys, keys.vkDigest(), proof, instances) == true

    # Good envelopes are structurally accepted.
    Zakura.validateProof(proof)
    Zakura.validateInstances(instances)

    # Params digests are deterministic across the typedesc and handle APIs.
    check keys.paramsDigest() == Zakura.paramsDigest(8)

    # Public params artifact validates, pins and roundtrips to the params digest.
    let artifact = Zakura.paramsArtifact(8)
    check artifact.len > 64
    let artifactDigest = Zakura.validateParamsArtifact(artifact)
    check artifactDigest == keys.paramsDigest()
    Zakura.loadParamsArtifact(artifact, artifactDigest)
    var wrongArtifactDigest = artifactDigest.toBytes()
    wrongArtifactDigest[0] = wrongArtifactDigest[0] xor 1'u8
    expect ZakuraError:
      Zakura.loadParamsArtifact(artifact, ZakuraDigest(wrongArtifactDigest))
    var tamperedArtifact = artifact
    tamperedArtifact[^1] = tamperedArtifact[^1] xor 1'u8
    expect ZakuraError:
      discard Zakura.validateParamsArtifact(tamperedArtifact)
    expect ZakuraError:
      Zakura.loadParamsArtifact(tamperedArtifact, artifactDigest)
    let truncatedArtifact = artifact[0 ..< artifact.len - 1]
    expect ZakuraError:
      discard Zakura.validateParamsArtifact(truncatedArtifact)
    expect ZakuraError:
      Zakura.loadParamsArtifact(truncatedArtifact, artifactDigest)
    # Without the experimental orbits archive this is a documented no-op.
    check keys.prepareZeroChecks() == false

    # The digest renders as lowercase hex and roundtrips to the raw bytes.
    let vkHex = $keys.vkDigest()
    check vkHex.len == 64
    let vkBytes = keys.vkDigest().toBytes()
    for index in 0 ..< vkBytes.len:
      check parseHexInt(vkHex[2 * index .. 2 * index + 1]) == int(vkBytes[index])

    # A tampered proof must verify as false, not raise.
    var tamperedBytes = newSeq[byte](proof.bytes.len)
    for index in 0 ..< proof.bytes.len:
      tamperedBytes[index] = proof.bytes[index]
    tamperedBytes[^1] = tamperedBytes[^1] xor 1'u8
    let tampered = ZakuraProof(bytes: tamperedBytes)
    check Zakura.verify(keys, tampered, instances) == false
    check Zakura.verifyPinned(keys, keys.vkDigest(), tampered, instances) == false

    # A proof about x=3 must not verify against the x=4 statement.
    let wrongInstances =
      Zakura.encodeInstances(zcCubic, 8, [Zakura.cubicOutput(smallField(4))])
    check Zakura.verify(keys, proof, wrongInstances) == false
    check Zakura.verifyPinned(keys, keys.vkDigest(), proof, wrongInstances) == false

    # A mismatched pinned VK digest is an error, not a verification failure.
    var wrongVkBytes = keys.vkDigest().toBytes()
    wrongVkBytes[0] = wrongVkBytes[0] xor 1'u8
    expect ZakuraError:
      discard Zakura.verifyPinned(
        keys, ZakuraDigest(wrongVkBytes), proof, instances
      )

  test "Poseidon preimage roundtrip at k=8":
    let first = smallField(7)
    let second = smallField(11)
    let digest = Zakura.poseidonPreimageDigest([first, second])

    let keys = Zakura.prepare(zcPoseidonPreimage, k = 8)
    defer:
      keys.release()

    let instances = Zakura.encodeInstances(zcPoseidonPreimage, 8, [digest])
    let witness = Zakura.preimageWitness(first, second)
    check witness.len == 64
    let proof = Zakura.prove(keys, witness, instances)

    check proof.bytes.len > 0
    check Zakura.verify(keys, proof, instances) == true
    check Zakura.verifyPinned(keys, keys.vkDigest(), proof, instances) == true

  test "u64 range roundtrip at k=8":
    let amount = 1_234_567_890'u64
    let field = Zakura.u64ToField(amount)
    check Zakura.fieldToU64(field) == amount

    let keys = Zakura.prepare(zcRangeU64, k = 8)
    defer:
      keys.release()

    let instances = Zakura.encodeInstances(zcRangeU64, 8, [field])
    let witness = Zakura.u64Witness(amount)
    check witness.len == 8
    let proof = Zakura.prove(keys, witness, instances)

    check proof.bytes.len > 0
    check Zakura.verify(keys, proof, instances) == true
    check Zakura.verifyPinned(keys, keys.vkDigest(), proof, instances) == true

  test "value conservation roundtrip at k=9":
    let keys = Zakura.prepare(zcValueConservation, k = 9)
    defer:
      keys.release()

    # Witness schema: in0 | in1 | out0 | out1, each little-endian u64.
    var witness: seq[byte]
    for value in [10'u64, 20'u64, 5'u64, 25'u64]:
      for byteValue in Zakura.u64Witness(value):
        witness.add byteValue
    check witness.len == 32

    let instances = Zakura.encodeInstances(
      zcValueConservation,
      9,
      [Zakura.u64ToField(30'u64), Zakura.u64ToField(0x5a4b3c2d'u64)],
    )
    let proof = Zakura.prove(keys, witness, instances)

    check proof.bytes.len > 0
    check Zakura.verify(keys, proof, instances) == true
    check Zakura.verifyPinned(keys, keys.vkDigest(), proof, instances) == true


  test "u128 range roundtrip at k=9":
    # (1 << 100) + 0x12345678: low = 0x12345678, high = 1 << 36.
    let low = 0x12345678'u64
    let high = 1'u64 shl 36
    let field = Zakura.u128ToField(low, high)
    let witness = Zakura.u128Witness(low, high)
    check witness.len == 16

    let keys = Zakura.prepare(zcRangeU128, k = 9)
    defer:
      keys.release()

    let instances = Zakura.encodeInstances(zcRangeU128, 9, [field])
    let proof = Zakura.prove(keys, witness, instances)
    check Zakura.verify(keys, proof, instances) == true
    check Zakura.verifyPinned(keys, keys.vkDigest(), proof, instances) == true

  test "depth-32 Merkle membership roundtrip at k=11":
    let leaf = smallField(0x12)
    var siblings: array[32, array[32, byte]]
    var directions: array[32, byte]
    for index in 0 ..< 32:
      siblings[index] = smallField(byte(index + 7))
      directions[index] = byte(index mod 2)
    let root = Zakura.merkleRoot(leaf, siblings, directions)
    let witness = Zakura.merkleWitness(leaf, siblings, directions)
    check witness.len == 32 + 32 * 32 + 32

    let keys = Zakura.prepare(zcMerkleMembership, k = 11)
    defer:
      keys.release()

    let instances = Zakura.encodeInstances(zcMerkleMembership, 11, [root])
    let proof = Zakura.prove(keys, witness, instances)
    check Zakura.verify(keys, proof, instances) == true
    check Zakura.verifyPinned(keys, keys.vkDigest(), proof, instances) == true

    # Flipping a direction bit changes the statement; the honest root rejects.
    var badWitness = witness
    badWitness[^1] = badWitness[^1] xor 1'u8
    let badProof = Zakura.prove(keys, badWitness, instances)
    check Zakura.verify(keys, badProof, instances) == false

  test "conditional select and equality/nonzero roundtrip at k=8":
    let conditionalKeys = Zakura.prepare(zcConditionalSelect, k = 8)
    defer:
      conditionalKeys.release()
    let conditionalWitness = Zakura.conditionalSelectWitness(
      Zakura.u64ToField(3'u64), Zakura.u64ToField(7'u64), 1'u8
    )
    let conditionalInstances = Zakura.encodeInstances(
      zcConditionalSelect, 8, [Zakura.u64ToField(7'u64)]
    )
    let conditionalProof = Zakura.prove(
      conditionalKeys, conditionalWitness, conditionalInstances
    )
    check Zakura.verify(conditionalKeys, conditionalProof, conditionalInstances) == true

    let equalityKeys = Zakura.prepare(zcEqualityNonzero, k = 8)
    defer:
      equalityKeys.release()
    # a = 1, b = 1, inv = 1 -> equal and nonzero.
    let equalityWitness = Zakura.equalityNonzeroWitness(
      Zakura.u64ToField(1'u64), Zakura.u64ToField(1'u64), Zakura.u64ToField(1'u64)
    )
    let equalityInstances = Zakura.encodeInstances(
      zcEqualityNonzero, 8, [Zakura.u64ToField(1'u64), Zakura.u64ToField(1'u64)]
    )
    let equalityProof = Zakura.prove(equalityKeys, equalityWitness, equalityInstances)
    check Zakura.verify(equalityKeys, equalityProof, equalityInstances) == true

  test "note commitment and nullifier roundtrip at k=8":
    let domain = Zakura.u64ToField(0x5a4b'u64)
    let owner = Zakura.u64ToField(0x1234_5678'u64)
    let randomness = Zakura.u64ToField(0x99'u64)
    let amount = 42'u64
    let commitment = Zakura.noteCommitment(domain, amount, owner, randomness)
    let noteKeys = Zakura.prepare(zcNoteCommitment, k = 8)
    defer:
      noteKeys.release()
    let noteWitness = Zakura.noteCommitmentWitness(amount, owner, randomness)
    let noteInstances = Zakura.encodeInstances(
      zcNoteCommitment, 8, [owner, domain, commitment]
    )
    let noteProof = Zakura.prove(noteKeys, noteWitness, noteInstances)
    check Zakura.verify(noteKeys, noteProof, noteInstances) == true

    let ownerSecret = Zakura.u64ToField(0xabcd'u64)
    let nullifierValue = Zakura.nullifier(domain, commitment, ownerSecret)
    let nullifierKeys = Zakura.prepare(zcNullifier, k = 8)
    defer:
      nullifierKeys.release()
    let nullifierWitnessValue = Zakura.nullifierWitness(commitment, ownerSecret)
    let nullifierInstances = Zakura.encodeInstances(
      zcNullifier, 8, [domain, nullifierValue]
    )
    let nullifierProof = Zakura.prove(
      nullifierKeys, nullifierWitnessValue, nullifierInstances
    )
    check Zakura.verify(nullifierKeys, nullifierProof, nullifierInstances) == true

  test "arbitrary-depth Merkle roundtrip at k=11":
    let depth = 3'u8
    let leaf = Zakura.u64ToField(0x77'u64)
    var siblings: array[32, array[32, byte]]
    var directions: array[32, byte]
    for index in 0 ..< 32:
      siblings[index] = Zakura.u64ToField(uint64(index + 11))
      directions[index] = 0'u8
    siblings[0] = Zakura.u64ToField(11'u64)
    siblings[1] = Zakura.u64ToField(12'u64)
    siblings[2] = Zakura.u64ToField(13'u64)
    directions[0] = 1'u8
    directions[2] = 1'u8
    let root = Zakura.arbitraryMerkleRoot(leaf, siblings, directions, uint32(depth))
    let witness = Zakura.arbitraryMerkleWitness(depth, leaf, siblings, directions)
    check witness.len == 1 + 32 + 32 * 32 + 32

    let keys = Zakura.prepare(zcArbitraryDepthMerkle, k = 11)
    defer:
      keys.release()
    let instances = Zakura.encodeInstances(
      zcArbitraryDepthMerkle, 11, [root, Zakura.u64ToField(uint64(depth))]
    )
    let proof = Zakura.prove(keys, witness, instances)
    check Zakura.verify(keys, proof, instances) == true

  test "released handles raise and invalid k is rejected":
    let keys = Zakura.prepare(zcCubic, k = 8)
    var released = false
    defer:
      if not released:
        keys.release()

    let x = smallField(3)
    let instances = Zakura.encodeInstances(zcCubic, 8, [Zakura.cubicOutput(x)])
    let witness = Zakura.fieldWitness(x)
    let proof = Zakura.prove(keys, witness, instances)

    keys.release()
    released = true

    expect ZakuraError:
      discard Zakura.prove(keys, witness, instances)
    expect ZakuraError:
      discard Zakura.verify(keys, proof, instances)
    # Second release of the same handle.
    expect ZakuraError:
      keys.release()

    # The profile minimum is 8.
    expect ZakuraError:
      discard Zakura.prepare(zcCubic, k = 7)
