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
