## Shared Native/WASI verify-only suite for the opt-in Zakura/Pasta profile.
##
## The same source, embedded fixtures and assertions run on Native and
## wasm32-wasip1/wasmer.  It requires the `zakura-verify-only` archive: the
## proving path is compiled out and must fail closed with an unsupported error.

import std/[unittest, strutils]
import ../support/test_event_formatter
import rustcrypto/algorithm/zakura

const
  CubicProofFixture = staticRead("../fixtures/zakura/cubic.proof")
  CubicInstancesFixture = staticRead("../fixtures/zakura/cubic.instances")
  CubicVkDigestFixture = staticRead("../fixtures/zakura/cubic.vk_digest")
  CubicParamsDigestFixture = staticRead("../fixtures/zakura/cubic.params_digest")
  CubicParamsArtifactFixture =
    staticRead("../fixtures/zakura/cubic.params.artifact")
  U128ProofFixture = staticRead("../fixtures/zakura/u128_conservation.proof")
  U128InstancesFixture =
    staticRead("../fixtures/zakura/u128_conservation.instances")
  U128VkDigestFixture =
    staticRead("../fixtures/zakura/u128_conservation.vk_digest")
  U128ParamsDigestFixture =
    staticRead("../fixtures/zakura/u128_conservation.params_digest")
  U128ParamsArtifactFixture =
    staticRead("../fixtures/zakura/u128_conservation.params.artifact")

proc embeddedBytes(data: string): seq[byte] =
  ## Copies raw fixture bytes without treating NUL bytes as terminators.
  result = newSeq[byte](data.len)
  for index in 0 ..< data.len:
    result[index] = byte(data[index])

proc parseDigestFixture(text: string): ZakuraDigest =
  let trimmed = text.strip()
  if trimmed.len != 64:
    raise newException(ValueError, "fixture digest must be 64 hex chars")
  var bytes: array[32, byte]
  for index in 0 ..< 32:
    let pair = trimmed[2 * index .. 2 * index + 1]
    bytes[index] = byte(parseHexInt(pair))
  ZakuraDigest(bytes)

proc fixtureProof(): ZakuraProof =
  ZakuraProof(bytes: embeddedBytes(CubicProofFixture))

proc fixtureInstances(): ZakuraInstances =
  ZakuraInstances(bytes: embeddedBytes(CubicInstancesFixture))

proc fixtureVkDigest(): ZakuraDigest =
  parseDigestFixture(CubicVkDigestFixture)

proc fixtureParamsDigest(): ZakuraDigest =
  parseDigestFixture(CubicParamsDigestFixture)

proc fixtureParamsArtifact(): seq[byte] =
  embeddedBytes(CubicParamsArtifactFixture)

proc u128FixtureProof(): ZakuraProof =
  ZakuraProof(bytes: embeddedBytes(U128ProofFixture))

proc u128FixtureInstances(): ZakuraInstances =
  ZakuraInstances(bytes: embeddedBytes(U128InstancesFixture))

proc u128FixtureVkDigest(): ZakuraDigest =
  parseDigestFixture(U128VkDigestFixture)

proc u128FixtureParamsDigest(): ZakuraDigest =
  parseDigestFixture(U128ParamsDigestFixture)

proc u128FixtureParamsArtifact(): seq[byte] =
  embeddedBytes(U128ParamsArtifactFixture)

suite "Zakura verify-only":
  test "profile reports verify-only capability without prove":
    let info = Zakura.profileInfo()
    check info.profileId == 1'u32
    check info.codecVersion == 1'u32
    check (info.capabilities and ZakuraCapPrepare) != 0'u32
    check (info.capabilities and ZakuraCapVerify) != 0'u32
    check (info.capabilities and ZakuraCapVerifyPinned) != 0'u32
    check (info.capabilities and ZakuraCapParamsArtifact) != 0'u32
    check (info.capabilities and ZakuraCapProve) == 0'u32

  test "prepared verifier keys match pinned fixture identity":
    let keys = Zakura.prepare(zcCubic, k = 8)
    defer:
      keys.release()
    check keys.vkDigest() == fixtureVkDigest()
    check keys.paramsDigest() == fixtureParamsDigest()

    let u128Keys = Zakura.prepare(zcU128Conservation, k = 11)
    defer:
      u128Keys.release()
    let u128Info = Zakura.circuitInfo(zcU128Conservation)
    check u128Info.circuitId == 12'u32
    check u128Info.circuitVersion == 1'u32
    check u128Info.minK == 11'u32
    check u128Info.witnessLen == 96'u32
    check u128Info.instanceValues == 4'u32
    check u128Keys.vkDigest() == u128FixtureVkDigest()
    check u128Keys.paramsDigest() == u128FixtureParamsDigest()

  test "fixture proof verifies pinned and tampered proof is rejected":
    let keys = Zakura.prepare(zcCubic, k = 8)
    defer:
      keys.release()
    let vkDigest = fixtureVkDigest()
    let proof = fixtureProof()
    let instances = fixtureInstances()

    Zakura.validateProof(proof)
    Zakura.validateInstances(instances)
    check Zakura.verifyPinned(keys, vkDigest, proof, instances) == true
    check Zakura.verify(keys, proof, instances) == true

    var tamperedBytes = proof.bytes
    tamperedBytes[^1] = tamperedBytes[^1] xor 1'u8
    let tampered = ZakuraProof(bytes: tamperedBytes)
    check Zakura.verify(keys, tampered, instances) == false
    check Zakura.verifyPinned(keys, vkDigest, tampered, instances) == false

    let u128Keys = Zakura.prepare(zcU128Conservation, k = 11)
    defer:
      u128Keys.release()
    let u128VkDigest = u128FixtureVkDigest()
    let u128Proof = u128FixtureProof()
    let u128Instances = u128FixtureInstances()
    Zakura.validateProof(u128Proof)
    Zakura.validateInstances(u128Instances)
    check Zakura.verifyPinned(
      u128Keys, u128VkDigest, u128Proof, u128Instances
    ) == true
    check Zakura.verify(u128Keys, u128Proof, u128Instances) == true
    var tamperedU128Bytes = u128Proof.bytes
    tamperedU128Bytes[^1] = tamperedU128Bytes[^1] xor 1'u8
    let tamperedU128 = ZakuraProof(bytes: tamperedU128Bytes)
    check Zakura.verify(u128Keys, tamperedU128, u128Instances) == false
    check Zakura.verifyPinned(
      u128Keys, u128VkDigest, tamperedU128, u128Instances
    ) == false

  test "wrong public instances and wrong pinned digest are rejected":
    let keys = Zakura.prepare(zcCubic, k = 8)
    defer:
      keys.release()
    let vkDigest = fixtureVkDigest()
    let proof = fixtureProof()
    let instances = fixtureInstances()

    let x4 = Zakura.u64ToField(4'u64)
    let wrongInstances =
      Zakura.encodeInstances(zcCubic, 8, [Zakura.cubicOutput(x4)])
    check Zakura.verify(keys, proof, wrongInstances) == false
    check Zakura.verifyPinned(keys, vkDigest, proof, wrongInstances) == false

    var wrongVkBytes = vkDigest.toBytes()
    wrongVkBytes[0] = wrongVkBytes[0] xor 1'u8
    var raised = false
    try:
      discard Zakura.verifyPinned(
        keys, ZakuraDigest(wrongVkBytes), proof, instances
      )
    except ZakuraError as error:
      raised = true
      # RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
      check error.code == 23
    check raised

    let u128Keys = Zakura.prepare(zcU128Conservation, k = 11)
    defer:
      u128Keys.release()
    let u128VkDigest = u128FixtureVkDigest()
    let u128Proof = u128FixtureProof()
    let u128Instances = u128FixtureInstances()
    let totalIn = Zakura.u128ToField(18'u64, 0'u64)
    let totalOut = Zakura.u128ToField(18'u64, 0'u64)
    let wrongDomain = Zakura.u64ToField(0x5a4b3c2e'u64)
    let commitment = Zakura.u128ConservationCommitment(
      Zakura.u64ToField(0x5a4b3c2d'u64),
      7'u64, 0'u64, 11'u64, 0'u64, 5'u64, 0'u64, 13'u64, 0'u64,
    )
    let wrongU128Instances = Zakura.encodeInstances(
      zcU128Conservation, 11, [totalIn, totalOut, wrongDomain, commitment]
    )
    check wrongU128Instances != u128Instances
    check Zakura.verify(u128Keys, u128Proof, wrongU128Instances) == false
    check Zakura.verifyPinned(
      u128Keys, u128VkDigest, u128Proof, wrongU128Instances
    ) == false

    var wrongU128VkBytes = u128VkDigest.toBytes()
    wrongU128VkBytes[0] = wrongU128VkBytes[0] xor 1'u8
    var u128Raised = false
    try:
      discard Zakura.verifyPinned(
        u128Keys, ZakuraDigest(wrongU128VkBytes), u128Proof, u128Instances
      )
    except ZakuraError as error:
      u128Raised = true
      # RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
      check error.code == 23
    check u128Raised

  test "verify-only prove raises unsupported capability":
    let keys = Zakura.prepare(zcCubic, k = 8)
    defer:
      keys.release()
    let x = Zakura.u64ToField(3'u64)
    let instances = Zakura.encodeInstances(zcCubic, 8, [Zakura.cubicOutput(x)])
    let witness = Zakura.fieldWitness(x)
    var raised = false
    try:
      discard Zakura.prove(keys, witness, instances)
    except ZakuraError as error:
      raised = true
      # RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
      check error.code == 27
    check raised

  test "params artifact validates and loads pinned":
    let artifact = fixtureParamsArtifact()
    let expectedDigest = fixtureParamsDigest()
    check artifact.len > 64

    let digest = Zakura.validateParamsArtifact(artifact)
    check digest == expectedDigest
    Zakura.loadParamsArtifact(artifact, digest)

    var wrongDigest = digest.toBytes()
    wrongDigest[0] = wrongDigest[0] xor 1'u8
    var wrongRaised = false
    try:
      Zakura.loadParamsArtifact(artifact, ZakuraDigest(wrongDigest))
    except ZakuraError:
      wrongRaised = true
    check wrongRaised

    var tampered = artifact
    tampered[^1] = tampered[^1] xor 1'u8
    var validateRaised = false
    try:
      discard Zakura.validateParamsArtifact(tampered)
    except ZakuraError:
      validateRaised = true
    check validateRaised
    var loadRaised = false
    try:
      Zakura.loadParamsArtifact(tampered, digest)
    except ZakuraError:
      loadRaised = true
    check loadRaised

    let u128Artifact = u128FixtureParamsArtifact()
    let u128ExpectedDigest = u128FixtureParamsDigest()
    check u128Artifact.len > 64
    let u128Digest = Zakura.validateParamsArtifact(u128Artifact)
    check u128Digest == u128ExpectedDigest
    Zakura.loadParamsArtifact(u128Artifact, u128Digest)

    var u128WrongDigest = u128Digest.toBytes()
    u128WrongDigest[0] = u128WrongDigest[0] xor 1'u8
    var u128WrongRaised = false
    try:
      Zakura.loadParamsArtifact(u128Artifact, ZakuraDigest(u128WrongDigest))
    except ZakuraError:
      u128WrongRaised = true
    check u128WrongRaised

    var u128Tampered = u128Artifact
    u128Tampered[^1] = u128Tampered[^1] xor 1'u8
    var u128ValidateRaised = false
    try:
      discard Zakura.validateParamsArtifact(u128Tampered)
    except ZakuraError:
      u128ValidateRaised = true
    check u128ValidateRaised
    var u128LoadRaised = false
    try:
      Zakura.loadParamsArtifact(u128Tampered, u128Digest)
    except ZakuraError:
      u128LoadRaised = true
    check u128LoadRaised
    let u128Truncated = u128Artifact[0 ..< u128Artifact.len - 1]
    var u128TruncatedRaised = false
    try:
      discard Zakura.validateParamsArtifact(u128Truncated)
    except ZakuraError:
      u128TruncatedRaised = true
    check u128TruncatedRaised
