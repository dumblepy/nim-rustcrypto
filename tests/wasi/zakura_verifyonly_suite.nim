## Shared Native/WASI verify-only suite for the opt-in Zakura/Pasta profile.
##
## The same source, embedded fixtures and assertions run on Native and
## wasm32-wasip1/wasmer.  It requires the `zakura-verify-only` archive: the
## proving path is compiled out and must fail closed with an unsupported error.
##
## The reviewed synthetic public fixtures live under
## `tests/fixtures/zakura/verifyonly/` (all 12 built-in circuits) with a pin
## manifest.  Witness/PK/secret material is never stored.  The historical
## cubic/u128 fixtures remain covered by the original cases above/below.

import std/[json, strutils, unittest]
import ../support/test_event_formatter
import rustcrypto/algorithm/zakura
import rustcrypto/algorithm/sha256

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

  VerifyonlyManifestFixture =
    staticRead("../fixtures/zakura/verifyonly/manifest.json")
  VoCubicProofFixture =
    staticRead("../fixtures/zakura/verifyonly/cubic.proof")
  VoCubicInstancesFixture =
    staticRead("../fixtures/zakura/verifyonly/cubic.instances")
  VoCubicVkDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/cubic.vk_digest")
  VoCubicParamsDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/cubic.params_digest")
  VoCubicParamsArtifactFixture =
    staticRead("../fixtures/zakura/verifyonly/cubic.params.artifact")
  VoPoseidonProofFixture =
    staticRead("../fixtures/zakura/verifyonly/poseidon_preimage.proof")
  VoPoseidonInstancesFixture =
    staticRead("../fixtures/zakura/verifyonly/poseidon_preimage.instances")
  VoPoseidonVkDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/poseidon_preimage.vk_digest")
  VoPoseidonParamsDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/poseidon_preimage.params_digest")
  VoPoseidonParamsArtifactFixture =
    staticRead("../fixtures/zakura/verifyonly/poseidon_preimage.params.artifact")
  VoRangeU64ProofFixture =
    staticRead("../fixtures/zakura/verifyonly/range_u64.proof")
  VoRangeU64InstancesFixture =
    staticRead("../fixtures/zakura/verifyonly/range_u64.instances")
  VoRangeU64VkDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/range_u64.vk_digest")
  VoRangeU64ParamsDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/range_u64.params_digest")
  VoRangeU64ParamsArtifactFixture =
    staticRead("../fixtures/zakura/verifyonly/range_u64.params.artifact")
  VoValueConservationProofFixture =
    staticRead("../fixtures/zakura/verifyonly/value_conservation.proof")
  VoValueConservationInstancesFixture =
    staticRead("../fixtures/zakura/verifyonly/value_conservation.instances")
  VoValueConservationVkDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/value_conservation.vk_digest")
  VoValueConservationParamsDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/value_conservation.params_digest")
  VoValueConservationParamsArtifactFixture =
    staticRead("../fixtures/zakura/verifyonly/value_conservation.params.artifact")
  VoMerkleProofFixture =
    staticRead("../fixtures/zakura/verifyonly/merkle_membership.proof")
  VoMerkleInstancesFixture =
    staticRead("../fixtures/zakura/verifyonly/merkle_membership.instances")
  VoMerkleVkDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/merkle_membership.vk_digest")
  VoMerkleParamsDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/merkle_membership.params_digest")
  VoMerkleParamsArtifactFixture =
    staticRead("../fixtures/zakura/verifyonly/merkle_membership.params.artifact")
  VoRangeU128ProofFixture =
    staticRead("../fixtures/zakura/verifyonly/range_u128.proof")
  VoRangeU128InstancesFixture =
    staticRead("../fixtures/zakura/verifyonly/range_u128.instances")
  VoRangeU128VkDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/range_u128.vk_digest")
  VoRangeU128ParamsDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/range_u128.params_digest")
  VoRangeU128ParamsArtifactFixture =
    staticRead("../fixtures/zakura/verifyonly/range_u128.params.artifact")
  VoConditionalProofFixture =
    staticRead("../fixtures/zakura/verifyonly/conditional_select.proof")
  VoConditionalInstancesFixture =
    staticRead("../fixtures/zakura/verifyonly/conditional_select.instances")
  VoConditionalVkDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/conditional_select.vk_digest")
  VoConditionalParamsDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/conditional_select.params_digest")
  VoConditionalParamsArtifactFixture =
    staticRead("../fixtures/zakura/verifyonly/conditional_select.params.artifact")
  VoEqualityProofFixture =
    staticRead("../fixtures/zakura/verifyonly/equality_nonzero.proof")
  VoEqualityInstancesFixture =
    staticRead("../fixtures/zakura/verifyonly/equality_nonzero.instances")
  VoEqualityVkDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/equality_nonzero.vk_digest")
  VoEqualityParamsDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/equality_nonzero.params_digest")
  VoEqualityParamsArtifactFixture =
    staticRead("../fixtures/zakura/verifyonly/equality_nonzero.params.artifact")
  VoNoteProofFixture =
    staticRead("../fixtures/zakura/verifyonly/note_commitment.proof")
  VoNoteInstancesFixture =
    staticRead("../fixtures/zakura/verifyonly/note_commitment.instances")
  VoNoteVkDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/note_commitment.vk_digest")
  VoNoteParamsDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/note_commitment.params_digest")
  VoNoteParamsArtifactFixture =
    staticRead("../fixtures/zakura/verifyonly/note_commitment.params.artifact")
  VoNullifierProofFixture =
    staticRead("../fixtures/zakura/verifyonly/nullifier.proof")
  VoNullifierInstancesFixture =
    staticRead("../fixtures/zakura/verifyonly/nullifier.instances")
  VoNullifierVkDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/nullifier.vk_digest")
  VoNullifierParamsDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/nullifier.params_digest")
  VoNullifierParamsArtifactFixture =
    staticRead("../fixtures/zakura/verifyonly/nullifier.params.artifact")
  VoArbitraryMerkleProofFixture =
    staticRead("../fixtures/zakura/verifyonly/arbitrary_depth_merkle.proof")
  VoArbitraryMerkleInstancesFixture =
    staticRead("../fixtures/zakura/verifyonly/arbitrary_depth_merkle.instances")
  VoArbitraryMerkleVkDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/arbitrary_depth_merkle.vk_digest")
  VoArbitraryMerkleParamsDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/arbitrary_depth_merkle.params_digest")
  VoArbitraryMerkleParamsArtifactFixture =
    staticRead("../fixtures/zakura/verifyonly/arbitrary_depth_merkle.params.artifact")
  VoU128ProofFixture =
    staticRead("../fixtures/zakura/verifyonly/u128_conservation.proof")
  VoU128InstancesFixture =
    staticRead("../fixtures/zakura/verifyonly/u128_conservation.instances")
  VoU128VkDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/u128_conservation.vk_digest")
  VoU128ParamsDigestFixture =
    staticRead("../fixtures/zakura/verifyonly/u128_conservation.params_digest")
  VoU128ParamsArtifactFixture =
    staticRead("../fixtures/zakura/verifyonly/u128_conservation.params.artifact")

  ExpectedVerifyonlyCircuitCount = 12
  VerifyonlyFixtureRevision = "zakura-verifyonly-fixtures-v1"

type
  VerifyonlyFixture = object
    name: string
    circuit: ZakuraCircuit
    circuitId: uint32
    k: uint32
    proof: string
    instances: string
    vkDigest: string
    paramsDigest: string
    paramsArtifact: string

const VerifyonlyFixtures: array[ExpectedVerifyonlyCircuitCount, VerifyonlyFixture] = [
  VerifyonlyFixture(
    name: "cubic", circuit: zcCubic, circuitId: 1'u32, k: 8'u32,
    proof: VoCubicProofFixture, instances: VoCubicInstancesFixture,
    vkDigest: VoCubicVkDigestFixture, paramsDigest: VoCubicParamsDigestFixture,
    paramsArtifact: VoCubicParamsArtifactFixture),
  VerifyonlyFixture(
    name: "poseidon_preimage", circuit: zcPoseidonPreimage,
    circuitId: 2'u32, k: 8'u32,
    proof: VoPoseidonProofFixture, instances: VoPoseidonInstancesFixture,
    vkDigest: VoPoseidonVkDigestFixture,
    paramsDigest: VoPoseidonParamsDigestFixture,
    paramsArtifact: VoPoseidonParamsArtifactFixture),
  VerifyonlyFixture(
    name: "range_u64", circuit: zcRangeU64, circuitId: 3'u32, k: 8'u32,
    proof: VoRangeU64ProofFixture, instances: VoRangeU64InstancesFixture,
    vkDigest: VoRangeU64VkDigestFixture,
    paramsDigest: VoRangeU64ParamsDigestFixture,
    paramsArtifact: VoRangeU64ParamsArtifactFixture),
  VerifyonlyFixture(
    name: "value_conservation", circuit: zcValueConservation,
    circuitId: 4'u32, k: 9'u32,
    proof: VoValueConservationProofFixture,
    instances: VoValueConservationInstancesFixture,
    vkDigest: VoValueConservationVkDigestFixture,
    paramsDigest: VoValueConservationParamsDigestFixture,
    paramsArtifact: VoValueConservationParamsArtifactFixture),
  VerifyonlyFixture(
    name: "merkle_membership", circuit: zcMerkleMembership,
    circuitId: 5'u32, k: 11'u32,
    proof: VoMerkleProofFixture, instances: VoMerkleInstancesFixture,
    vkDigest: VoMerkleVkDigestFixture, paramsDigest: VoMerkleParamsDigestFixture,
    paramsArtifact: VoMerkleParamsArtifactFixture),
  VerifyonlyFixture(
    name: "range_u128", circuit: zcRangeU128, circuitId: 6'u32, k: 9'u32,
    proof: VoRangeU128ProofFixture, instances: VoRangeU128InstancesFixture,
    vkDigest: VoRangeU128VkDigestFixture,
    paramsDigest: VoRangeU128ParamsDigestFixture,
    paramsArtifact: VoRangeU128ParamsArtifactFixture),
  VerifyonlyFixture(
    name: "conditional_select", circuit: zcConditionalSelect,
    circuitId: 7'u32, k: 8'u32,
    proof: VoConditionalProofFixture, instances: VoConditionalInstancesFixture,
    vkDigest: VoConditionalVkDigestFixture,
    paramsDigest: VoConditionalParamsDigestFixture,
    paramsArtifact: VoConditionalParamsArtifactFixture),
  VerifyonlyFixture(
    name: "equality_nonzero", circuit: zcEqualityNonzero,
    circuitId: 8'u32, k: 8'u32,
    proof: VoEqualityProofFixture, instances: VoEqualityInstancesFixture,
    vkDigest: VoEqualityVkDigestFixture,
    paramsDigest: VoEqualityParamsDigestFixture,
    paramsArtifact: VoEqualityParamsArtifactFixture),
  VerifyonlyFixture(
    name: "note_commitment", circuit: zcNoteCommitment,
    circuitId: 9'u32, k: 8'u32,
    proof: VoNoteProofFixture, instances: VoNoteInstancesFixture,
    vkDigest: VoNoteVkDigestFixture, paramsDigest: VoNoteParamsDigestFixture,
    paramsArtifact: VoNoteParamsArtifactFixture),
  VerifyonlyFixture(
    name: "nullifier", circuit: zcNullifier, circuitId: 10'u32, k: 8'u32,
    proof: VoNullifierProofFixture, instances: VoNullifierInstancesFixture,
    vkDigest: VoNullifierVkDigestFixture,
    paramsDigest: VoNullifierParamsDigestFixture,
    paramsArtifact: VoNullifierParamsArtifactFixture),
  VerifyonlyFixture(
    name: "arbitrary_depth_merkle", circuit: zcArbitraryDepthMerkle,
    circuitId: 11'u32, k: 11'u32,
    proof: VoArbitraryMerkleProofFixture,
    instances: VoArbitraryMerkleInstancesFixture,
    vkDigest: VoArbitraryMerkleVkDigestFixture,
    paramsDigest: VoArbitraryMerkleParamsDigestFixture,
    paramsArtifact: VoArbitraryMerkleParamsArtifactFixture),
  VerifyonlyFixture(
    name: "u128_conservation", circuit: zcU128Conservation,
    circuitId: 12'u32, k: 11'u32,
    proof: VoU128ProofFixture, instances: VoU128InstancesFixture,
    vkDigest: VoU128VkDigestFixture, paramsDigest: VoU128ParamsDigestFixture,
    paramsArtifact: VoU128ParamsArtifactFixture),
]

proc embeddedBytes(data: string): seq[byte] =
  ## Copies raw fixture bytes without treating NUL bytes as terminators.
  result = newSeq[byte](data.len)
  for index in 0 ..< data.len:
    result[index] = byte(data[index])

proc bytesToString(data: openArray[byte]): string =
  result = newString(data.len)
  for index, value in data:
    result[index] = char(value)

proc appendInternalTrailing(payload: seq[byte]; extra: byte): seq[byte] =
  ## Appends a byte inside the transcript payload and updates `proof_len` so
  ## the outer envelope remains structurally canonical.
  if payload.len < 32 or bytesToString(payload[0 ..< 8]) != "RCZKURPF":
    raise newException(ValueError, "invalid proof envelope magic or header")
  let proofLen =
    (int(payload[28]) shl 24) or (int(payload[29]) shl 16) or
    (int(payload[30]) shl 8) or int(payload[31])
  if 32 + proofLen != payload.len:
    raise newException(ValueError, "proof envelope length mismatch")
  result = payload
  result.add extra
  let newLen = uint32(proofLen + 1)
  result[28] = byte((newLen shr 24) and 0xff'u32)
  result[29] = byte((newLen shr 16) and 0xff'u32)
  result[30] = byte((newLen shr 8) and 0xff'u32)
  result[31] = byte(newLen and 0xff'u32)

proc mutateBe32(source: seq[byte]; offset: int; value: uint32): seq[byte] =
  result = source
  result[offset] = byte((value shr 24) and 0xff'u32)
  result[offset + 1] = byte((value shr 16) and 0xff'u32)
  result[offset + 2] = byte((value shr 8) and 0xff'u32)
  result[offset + 3] = byte(value and 0xff'u32)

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

proc verifyonlyManifest(): JsonNode =
  result = parseJson(VerifyonlyManifestFixture)
  if result.kind != JObject:
    raise newException(ValueError, "verify-only manifest must be a JSON object")

proc rejectedVerify(
    keys: ZakuraPreparedKeys;
    proof: ZakuraProof;
    instances: ZakuraInstances;
): bool =
  try:
    result = not Zakura.verify(keys, proof, instances)
  except ZakuraError, ValueError:
    result = true

proc rejectedVerifyPinned(
    keys: ZakuraPreparedKeys;
    digest: ZakuraDigest;
    proof: ZakuraProof;
    instances: ZakuraInstances;
): bool =
  try:
    result = not Zakura.verifyPinned(keys, digest, proof, instances)
  except ZakuraError, ValueError:
    result = true

proc mutatedCanonicalInstances(instances: ZakuraInstances): ZakuraInstances =
  ## Produces a different, structurally canonical instances envelope by
  ## flipping payload bytes from the end until field validation accepts it.
  for offset in countdown(instances.bytes.len - 1, 0):
    var candidate = instances.bytes
    candidate[offset] = candidate[offset] xor 1'u8
    if candidate == instances.bytes:
      continue
    let wrapped = ZakuraInstances(bytes: candidate)
    try:
      Zakura.validateInstances(wrapped)
      return wrapped
    except ZakuraError, ValueError:
      discard
  raise newException(
    ValueError, "unable to construct canonical mutated public instances")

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

  test "internal transcript trailing bytes are rejected":
    let keys = Zakura.prepare(zcCubic, k = 8)
    defer:
      keys.release()
    let vkDigest = fixtureVkDigest()
    let proof = fixtureProof()
    let instances = fixtureInstances()
    Zakura.validateProof(proof)
    check Zakura.verify(keys, proof, instances) == true
    check Zakura.verifyPinned(keys, vkDigest, proof, instances) == true
    let trailing = ZakuraProof(bytes: appendInternalTrailing(proof.bytes, 0'u8))
    check trailing.bytes.len == proof.bytes.len + 1
    Zakura.validateProof(trailing)
    check Zakura.verify(keys, trailing, instances) == false
    check Zakura.verifyPinned(keys, vkDigest, trailing, instances) == false

    let u128Keys = Zakura.prepare(zcU128Conservation, k = 11)
    defer:
      u128Keys.release()
    let u128VkDigest = u128FixtureVkDigest()
    let u128Proof = u128FixtureProof()
    let u128Instances = u128FixtureInstances()
    Zakura.validateProof(u128Proof)
    check Zakura.verify(u128Keys, u128Proof, u128Instances) == true
    check Zakura.verifyPinned(
      u128Keys, u128VkDigest, u128Proof, u128Instances
    ) == true
    let u128Trailing = ZakuraProof(
      bytes: appendInternalTrailing(u128Proof.bytes, 0'u8)
    )
    check u128Trailing.bytes.len == u128Proof.bytes.len + 1
    Zakura.validateProof(u128Trailing)
    check Zakura.verify(u128Keys, u128Trailing, u128Instances) == false
    check Zakura.verifyPinned(
      u128Keys, u128VkDigest, u128Trailing, u128Instances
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

  test "all 12 built-in verify-only fixture manifest pins match circuit identities":
    let manifest = verifyonlyManifest()
    check manifest["schema_version"].getInt == 1
    check manifest["kind"].getStr == "zakura-verifyonly-fixtures"
    check manifest["profile"].getStr == "zakura"
    check manifest["profile_id"].getInt == 1
    check manifest["codec_version"].getInt == 1
    check manifest["fixture_revision"].getStr == VerifyonlyFixtureRevision
    let witnessPolicy = manifest["witness_policy"].getStr.toLowerAscii()
    check witnessPolicy.contains("witness")
    check witnessPolicy.contains("no witness") or
      witnessPolicy.contains("secret")
    let regenNote =
      manifest["proof_regeneration_note"].getStr.toLowerAscii()
    check regenNote.contains("random") and regenNote.contains("proof")

    let circuits = manifest["circuits"]
    check circuits.kind == JObject
    check circuits.len == ExpectedVerifyonlyCircuitCount
    check VerifyonlyFixtures.len == ExpectedVerifyonlyCircuitCount
    check ZakuraMaxCircuitId == 12'u32

    var seenIds = newSeq[bool](int(ZakuraMaxCircuitId) + 1)
    for fixture in VerifyonlyFixtures:
      check circuits.hasKey(fixture.name)
      let node = circuits[fixture.name]
      check int(fixture.circuit) == int(fixture.circuitId)
      check node["circuit_id"].getInt == int(fixture.circuitId)
      check node["circuit_version"].getInt == 1
      check node["k"].getInt == int(fixture.k)
      check int(fixture.circuitId) >= 1 and
        int(fixture.circuitId) <= int(ZakuraMaxCircuitId)
      if int(fixture.circuitId) <= int(ZakuraMaxCircuitId):
        check seenIds[int(fixture.circuitId)] == false
        seenIds[int(fixture.circuitId)] = true

      let info = Zakura.circuitInfo(fixture.circuit)
      check info.circuitId == fixture.circuitId
      check info.circuitVersion == 1'u32
      check fixture.k >= info.minK and fixture.k <= info.maxK

      let proofBytes = embeddedBytes(fixture.proof)
      let instanceBytes = embeddedBytes(fixture.instances)
      let artifactBytes = embeddedBytes(fixture.paramsArtifact)
      check node["proof"]["file"].getStr == fixture.name & ".proof"
      check node["proof"]["bytes"].getInt == proofBytes.len
      check node["proof"]["sha256"].getStr ==
        sha256Hex(fixture.proof)
      check node["instances"]["file"].getStr == fixture.name & ".instances"
      check node["instances"]["bytes"].getInt == instanceBytes.len
      check node["instances"]["sha256"].getStr ==
        sha256Hex(fixture.instances)
      check node["params_artifact"]["file"].getStr ==
        fixture.name & ".params.artifact"
      check node["params_artifact"]["bytes"].getInt == artifactBytes.len
      check node["params_artifact"]["sha256"].getStr ==
        sha256Hex(fixture.paramsArtifact)
      check node["vk_digest_file"]["file"].getStr ==
        fixture.name & ".vk_digest"
      check node["vk_digest_file"]["bytes"].getInt == fixture.vkDigest.len
      check node["vk_digest_file"]["sha256"].getStr ==
        sha256Hex(fixture.vkDigest)
      check node["params_digest_file"]["file"].getStr ==
        fixture.name & ".params_digest"
      check node["params_digest_file"]["bytes"].getInt ==
        fixture.paramsDigest.len
      check node["params_digest_file"]["sha256"].getStr ==
        sha256Hex(fixture.paramsDigest)
      check node["vk_digest"].getStr ==
        $parseDigestFixture(fixture.vkDigest)
      check node["params_digest"].getStr ==
        $parseDigestFixture(fixture.paramsDigest)
      check proofBytes.len >= 32 and
        bytesToString(proofBytes[0 ..< 8]) == "RCZKURPF"
      check instanceBytes.len >= 32 and
        bytesToString(instanceBytes[0 ..< 8]) == "RCZKURIN"
      check artifactBytes.len > 64

    for circuitId in 1 .. int(ZakuraMaxCircuitId):
      check seenIds[circuitId] == true

  test "all 12 built-in verify-only fixtures verify with prepare, params pins and negatives":
    let manifest = verifyonlyManifest()
    let circuitsNode = manifest["circuits"]
    check circuitsNode.len == ExpectedVerifyonlyCircuitCount

    let profile = Zakura.profileInfo()
    check profile.profileId == 1'u32
    check profile.codecVersion == 1'u32
    check (profile.capabilities and ZakuraCapPrepare) != 0'u32
    check (profile.capabilities and ZakuraCapVerify) != 0'u32
    check (profile.capabilities and ZakuraCapVerifyPinned) != 0'u32
    check (profile.capabilities and ZakuraCapParamsArtifact) != 0'u32
    check (profile.capabilities and ZakuraCapProve) == 0'u32

    # A single small prepared handle used as the cross-profile wrong key.
    let wrongProfileKeys = Zakura.prepare(zcCubic, k = 8)
    defer:
      wrongProfileKeys.release()

    for fixture in VerifyonlyFixtures:
      let node = circuitsNode[fixture.name]
      let vkDigest = parseDigestFixture(node["vk_digest"].getStr)
      let paramsDigest =
        parseDigestFixture(node["params_digest"].getStr)
      let proof = ZakuraProof(bytes: embeddedBytes(fixture.proof))
      let instances = ZakuraInstances(bytes: embeddedBytes(fixture.instances))
      let artifact = embeddedBytes(fixture.paramsArtifact)

      let info = Zakura.circuitInfo(fixture.circuit)
      check info.circuitId == fixture.circuitId
      check info.circuitVersion == 1'u32
      check fixture.k >= info.minK and fixture.k <= info.maxK

      let keys = Zakura.prepare(fixture.circuit, k = fixture.k)
      check keys.handle != 0'u64
      check keys.vkDigest() == vkDigest
      check keys.paramsDigest() == paramsDigest
      check Zakura.paramsDigest(fixture.k) == paramsDigest
      Zakura.validateVkPinned(keys, vkDigest)

      # Public params artifact strict validation/load and negative pins.
      check Zakura.validateParamsArtifact(artifact) == paramsDigest
      Zakura.loadParamsArtifact(artifact, paramsDigest)
      var wrongParamsBytes = paramsDigest.toBytes()
      wrongParamsBytes[0] = wrongParamsBytes[0] xor 1'u8
      var wrongParamsRaised = false
      try:
        Zakura.loadParamsArtifact(artifact, ZakuraDigest(wrongParamsBytes))
      except ZakuraError:
        wrongParamsRaised = true
      check wrongParamsRaised
      var tamperedArtifact = artifact
      tamperedArtifact[^1] = tamperedArtifact[^1] xor 1'u8
      var tamperedValidateRaised = false
      try:
        discard Zakura.validateParamsArtifact(tamperedArtifact)
      except ZakuraError:
        tamperedValidateRaised = true
      check tamperedValidateRaised
      var tamperedLoadRaised = false
      try:
        Zakura.loadParamsArtifact(tamperedArtifact, paramsDigest)
      except ZakuraError:
        tamperedLoadRaised = true
      check tamperedLoadRaised

      # Positive independent verification against the manifest pins.
      Zakura.validateProof(proof)
      Zakura.validateInstances(instances)
      check Zakura.verify(keys, proof, instances) == true
      check Zakura.verifyPinned(keys, vkDigest, proof, instances) == true

      # Tampered proof.
      var tamperedProofBytes = proof.bytes
      tamperedProofBytes[^1] = tamperedProofBytes[^1] xor 1'u8
      let tamperedProof = ZakuraProof(bytes: tamperedProofBytes)
      check Zakura.verify(keys, tamperedProof, instances) == false
      check Zakura.verifyPinned(
        keys, vkDigest, tamperedProof, instances
      ) == false

      # Wrong expected public instances (canonical but different statement).
      let wrongInstances = mutatedCanonicalInstances(instances)
      check wrongInstances != instances
      check Zakura.verify(keys, proof, wrongInstances) == false
      check Zakura.verifyPinned(
        keys, vkDigest, proof, wrongInstances
      ) == false

      # Wrong pinned VK digest must raise INVALID_VERIFYING_KEY (23).
      var wrongVkBytes = vkDigest.toBytes()
      wrongVkBytes[0] = wrongVkBytes[0] xor 1'u8
      var wrongVkRaised = false
      try:
        discard Zakura.verifyPinned(
          keys, ZakuraDigest(wrongVkBytes), proof, instances
        )
      except ZakuraError as error:
        wrongVkRaised = error.code == 23
      check wrongVkRaised

      # T14: the internal trailing transcript is structurally valid but fails
      # cryptographic verification (including full payload consumption).
      let trailing = ZakuraProof(
        bytes: appendInternalTrailing(proof.bytes, 0'u8)
      )
      check trailing.bytes.len == proof.bytes.len + 1
      Zakura.validateProof(trailing)
      check Zakura.verify(keys, trailing, instances) == false
      check Zakura.verifyPinned(
        keys, vkDigest, trailing, instances
      ) == false

      # Wrong-profile fixture rejection: a proof claiming another reviewed
      # circuit id (or profile) is rejected by these prepared keys.  For all
      # non-cubic circuits the cubic keys are also a wrong-profile handle.
      let nextCircuitId =
        if fixture.circuitId == 12'u32: 1'u32 else: fixture.circuitId + 1'u32
      let wrongProfileProof = ZakuraProof(
        bytes: mutateBe32(proof.bytes, 16, nextCircuitId)
      )
      check rejectedVerify(keys, wrongProfileProof, instances) == true
      check rejectedVerifyPinned(
        keys, vkDigest, wrongProfileProof, instances
      ) == true
      let wrongProfileIdProof = ZakuraProof(
        bytes: mutateBe32(proof.bytes, 12, 2'u32)
      )
      check rejectedVerify(keys, wrongProfileIdProof, instances) == true
      if fixture.circuit != zcCubic:
        check rejectedVerify(wrongProfileKeys, proof, instances) == true
        check rejectedVerifyPinned(
          wrongProfileKeys, vkDigest, proof, instances
        ) == true

      # Verify-only prove rejection per circuit (UNSUPPORTED_PROFILE 27).
      var proveRaised = false
      try:
        discard Zakura.prove(keys, @[0'u8], instances)
      except ZakuraError as error:
        proveRaised = error.code == 27
      check proveRaised

      # Explicit release, stale handle rejection and double-release rejection.
      let releasedHandle = keys.handle
      check releasedHandle != 0'u64
      var releaseOk = false
      try:
        keys.release()
        releaseOk = true
      except ZakuraError:
        releaseOk = false
      check releaseOk

      var staleVerify = false
      try:
        discard Zakura.verify(keys, proof, instances)
      except ZakuraError as error:
        staleVerify = error.code == 15
      check staleVerify
      var stalePinned = false
      try:
        discard Zakura.verifyPinned(keys, vkDigest, proof, instances)
      except ZakuraError as error:
        stalePinned = error.code == 15
      check stalePinned
      var staleDigest = false
      try:
        discard keys.vkDigest()
      except ZakuraError as error:
        staleDigest = error.code == 15
      check staleDigest
      var doubleRelease = false
      try:
        keys.release()
      except ZakuraError as error:
        doubleRelease = error.code == 15
      check doubleRelease
