## Native <-> WASI fresh Zakura proof exchange for all reviewed built-in circuits.
##
## Producer and verifier compile from this same Nim source. Prepared keys are
## process-local handles, so the consumer prepares the same deterministic keys
## locally. Tracked file: tests/fixtures/zakura/interop_expected.json pins the
## reviewed wire-independent identity (VK/params digests, public instances
## digest and params artifact digest) for every circuit. The consumer requires
## those pins to match its locally prepared keys and independently constructed
## instances BEFORE trusting an exchanged proof. Witness bytes never leave the
## producer process or get written to the exchange directory/logs.
import std/[json, os, strutils, unittest]
import ../wasi/summary_formatter
import rustcrypto/algorithm/zakura
import rustcrypto/algorithm/sha256

const
  ExpectedFixture = staticRead("../fixtures/zakura/interop_expected.json")
  ExpectedCircuitCount = 12

proc smallField(value: byte): array[32, byte] =
  result[31] = value

proc asString(bytes: openArray[byte]): string =
  result = newString(bytes.len)
  for index, value in bytes:
    result[index] = char(value)

proc readBytes(path: string): seq[byte] =
  let text = readFile(path)
  if text.len == 0:
    raise newException(ValueError, "empty exchange artifact: " & path)
  result = newSeq[byte](text.len)
  for index, value in text:
    result[index] = byte(value)

proc parseHexDigest(hex: string, label: string): ZakuraDigest =
  let trimmed = hex.strip()
  if trimmed.len != 64:
    raise newException(ValueError, "invalid digest length for " & label)
  var bytes: array[32, byte]
  for index in 0 ..< 32:
    bytes[index] = byte(parseHexInt(trimmed[2 * index .. 2 * index + 1]))
  ZakuraDigest(bytes)

proc parseDigest(path: string): ZakuraDigest =
  parseHexDigest(readFile(path), path)

proc addAll(dest: var seq[byte], src: openArray[byte]) =
  for value in src:
    dest.add value

type
  Case = object
    name: string
    circuit: ZakuraCircuit
    k: uint32
    witness: seq[byte]
    instances: ZakuraInstances
    wrongInstances: ZakuraInstances

  ExpectedCircuit = object
    circuitId: uint32
    circuitVersion: uint32
    k: uint32
    vkDigest: ZakuraDigest
    paramsDigest: ZakuraDigest
    instancesSha256: string
    instancesBytes: int
    paramsArtifactSha256: string
    paramsArtifactBytes: int

proc buildCase(name: string): Case =
  result.name = name
  case name
  of "cubic":
    let x = smallField(3)
    result.circuit = zcCubic
    result.k = 8'u32
    result.witness.addAll(Zakura.fieldWitness(x))
    result.instances = Zakura.encodeInstances(
      zcCubic, 8, [Zakura.cubicOutput(x)]
    )
    result.wrongInstances = Zakura.encodeInstances(
      zcCubic, 8, [Zakura.cubicOutput(smallField(4))]
    )
  of "poseidon_preimage":
    let first = smallField(7)
    let second = smallField(11)
    result.circuit = zcPoseidonPreimage
    result.k = 8'u32
    result.witness.addAll(Zakura.preimageWitness(first, second))
    result.instances = Zakura.encodeInstances(
      zcPoseidonPreimage, 8, [Zakura.poseidonPreimageDigest([first, second])]
    )
    result.wrongInstances = Zakura.encodeInstances(
      zcPoseidonPreimage, 8,
      [Zakura.poseidonPreimageDigest([first, smallField(12)])]
    )
  of "range_u64":
    let amount = 1_234_567_890'u64
    result.circuit = zcRangeU64
    result.k = 8'u32
    result.witness.addAll(Zakura.u64Witness(amount))
    result.instances = Zakura.encodeInstances(
      zcRangeU64, 8, [Zakura.u64ToField(amount)]
    )
    result.wrongInstances = Zakura.encodeInstances(
      zcRangeU64, 8, [Zakura.u64ToField(amount + 1'u64)]
    )
  of "value_conservation":
    result.circuit = zcValueConservation
    result.k = 9'u32
    for value in [10'u64, 20'u64, 5'u64, 25'u64]:
      result.witness.addAll(Zakura.u64Witness(value))
    result.instances = Zakura.encodeInstances(
      zcValueConservation, 9,
      [Zakura.u64ToField(30'u64), Zakura.u64ToField(0x5a4b3c2d'u64)]
    )
    result.wrongInstances = Zakura.encodeInstances(
      zcValueConservation, 9,
      [Zakura.u64ToField(31'u64), Zakura.u64ToField(0x5a4b3c2d'u64)]
    )
  of "merkle_membership":
    let leaf = smallField(0x12)
    var siblings: array[32, array[32, byte]]
    var directions: array[32, byte]
    for index in 0 ..< 32:
      siblings[index] = smallField(byte(index + 7))
      directions[index] = byte(index mod 2)
    let root = Zakura.merkleRoot(leaf, siblings, directions)
    let witness = Zakura.merkleWitness(leaf, siblings, directions)
    result.circuit = zcMerkleMembership
    result.k = 11'u32
    result.witness.addAll(witness)
    result.instances = Zakura.encodeInstances(zcMerkleMembership, 11, [root])
    result.wrongInstances = Zakura.encodeInstances(
      zcMerkleMembership, 11,
      [Zakura.merkleRoot(smallField(0x13), siblings, directions)]
    )
  of "range_u128":
    let low = 0x12345678'u64
    let high = 1'u64 shl 36
    let field = Zakura.u128ToField(low, high)
    let witness = Zakura.u128Witness(low, high)
    result.circuit = zcRangeU128
    result.k = 9'u32
    result.witness.addAll(witness)
    result.instances = Zakura.encodeInstances(zcRangeU128, 9, [field])
    result.wrongInstances = Zakura.encodeInstances(
      zcRangeU128, 9, [Zakura.u128ToField(low + 1'u64, high)]
    )
  of "conditional_select":
    let a = Zakura.u64ToField(3'u64)
    let b = Zakura.u64ToField(7'u64)
    let witness = Zakura.conditionalSelectWitness(a, b, 1'u8)
    result.circuit = zcConditionalSelect
    result.k = 8'u32
    result.witness.addAll(witness)
    result.instances = Zakura.encodeInstances(zcConditionalSelect, 8, [b])
    result.wrongInstances = Zakura.encodeInstances(zcConditionalSelect, 8, [a])
  of "equality_nonzero":
    let one = Zakura.u64ToField(1'u64)
    let witness = Zakura.equalityNonzeroWitness(one, one, one)
    result.circuit = zcEqualityNonzero
    result.k = 8'u32
    result.witness.addAll(witness)
    result.instances = Zakura.encodeInstances(
      zcEqualityNonzero, 8, [one, one]
    )
    result.wrongInstances = Zakura.encodeInstances(
      zcEqualityNonzero, 8, [one, Zakura.u64ToField(0'u64)]
    )
  of "note_commitment":
    let domain = Zakura.u64ToField(0x5a4b'u64)
    let owner = Zakura.u64ToField(0x1234_5678'u64)
    let randomness = Zakura.u64ToField(0x99'u64)
    let amount = 42'u64
    let commitment = Zakura.noteCommitment(domain, amount, owner, randomness)
    let witness = Zakura.noteCommitmentWitness(amount, owner, randomness)
    result.circuit = zcNoteCommitment
    result.k = 8'u32
    result.witness.addAll(witness)
    result.instances = Zakura.encodeInstances(
      zcNoteCommitment, 8, [owner, domain, commitment]
    )
    let wrongDomain = Zakura.u64ToField(0x5a4c'u64)
    result.wrongInstances = Zakura.encodeInstances(
      zcNoteCommitment, 8, [owner, wrongDomain, commitment]
    )
  of "nullifier":
    let domain = Zakura.u64ToField(0x5a4b'u64)
    let commitment = Zakura.noteCommitment(
      domain,
      42'u64,
      Zakura.u64ToField(0x1234_5678'u64),
      Zakura.u64ToField(0x99'u64),
    )
    let ownerSecret = Zakura.u64ToField(0xabcd'u64)
    let nullifierValue = Zakura.nullifier(domain, commitment, ownerSecret)
    let witness = Zakura.nullifierWitness(commitment, ownerSecret)
    result.circuit = zcNullifier
    result.k = 8'u32
    result.witness.addAll(witness)
    result.instances = Zakura.encodeInstances(
      zcNullifier, 8, [domain, nullifierValue]
    )
    result.wrongInstances = Zakura.encodeInstances(
      zcNullifier, 8,
      [Zakura.u64ToField(0x5a4c'u64), nullifierValue]
    )
  of "arbitrary_depth_merkle":
    let depth = 3'u8
    let leaf = Zakura.u64ToField(0x77'u64)
    var siblings: array[32, array[32, byte]]
    var directions: array[32, byte]
    for index in 0 ..< 32:
      siblings[index] = Zakura.u64ToField(uint64(index + 11))
      directions[index] = 0'u8
    directions[0] = 1'u8
    directions[2] = 1'u8
    let root = Zakura.arbitraryMerkleRoot(
      leaf, siblings, directions, uint32(depth)
    )
    let witness = Zakura.arbitraryMerkleWitness(
      depth, leaf, siblings, directions
    )
    result.circuit = zcArbitraryDepthMerkle
    result.k = 11'u32
    result.witness.addAll(witness)
    result.instances = Zakura.encodeInstances(
      zcArbitraryDepthMerkle, 11, [root, Zakura.u64ToField(uint64(depth))]
    )
    let wrongRoot = Zakura.arbitraryMerkleRoot(
      Zakura.u64ToField(0x78'u64), siblings, directions, uint32(depth)
    )
    result.wrongInstances = Zakura.encodeInstances(
      zcArbitraryDepthMerkle, 11,
      [wrongRoot, Zakura.u64ToField(uint64(depth))]
    )
  of "u128_conservation":
    let domain = Zakura.u64ToField(0x5a4b3c2d'u64)
    let totalIn = Zakura.u128ToField(18'u64, 0'u64)
    let totalOut = Zakura.u128ToField(18'u64, 0'u64)
    let commitment = Zakura.u128ConservationCommitment(
      domain,
      7'u64, 0'u64, 11'u64, 0'u64, 5'u64, 0'u64, 13'u64, 0'u64,
    )
    let witness = Zakura.u128ConservationWitness(
      domain,
      7'u64, 0'u64, 11'u64, 0'u64, 5'u64, 0'u64, 13'u64, 0'u64,
    )
    result.circuit = zcU128Conservation
    result.k = 11'u32
    result.witness.addAll(witness)
    result.instances = Zakura.encodeInstances(
      zcU128Conservation, 11, [totalIn, totalOut, domain, commitment]
    )
    result.wrongInstances = Zakura.encodeInstances(
      zcU128Conservation, 11,
      [totalIn, totalOut, Zakura.u64ToField(0x5a4b3c2e'u64), commitment]
    )
  else:
    raise newException(ValueError, "unknown Zakura interop case: " & name)

proc loadExpected(name: string): ExpectedCircuit =
  let root = parseJson(ExpectedFixture)
  if root["schema_version"].getInt != 1:
    raise newException(ValueError, "interop expected fixture schema mismatch")
  if root["profile"].getStr != "zakura":
    raise newException(ValueError, "interop expected fixture profile mismatch")
  if root["profile_id"].getInt != 1 or root["codec_version"].getInt != 1:
    raise newException(ValueError, "interop expected fixture header mismatch")
  let circuits = root["circuits"]
  if circuits.kind != JObject or circuits.len != ExpectedCircuitCount:
    raise newException(ValueError, "interop expected fixture circuit set mismatch")
  if not circuits.hasKey(name):
    raise newException(ValueError, "interop expected fixture missing: " & name)
  let node = circuits[name]
  result.circuitId = uint32(node["circuit_id"].getInt)
  result.circuitVersion = uint32(node["circuit_version"].getInt)
  result.k = uint32(node["k"].getInt)
  result.vkDigest = parseHexDigest(node["vk_digest"].getStr, name & ".vk_digest")
  result.paramsDigest =
    parseHexDigest(node["params_digest"].getStr, name & ".params_digest")
  result.instancesSha256 = node["instances_sha256"].getStr
  result.instancesBytes = node["instances_bytes"].getInt
  result.paramsArtifactSha256 = node["params_artifact_sha256"].getStr
  result.paramsArtifactBytes = node["params_artifact_bytes"].getInt
  if result.instancesSha256.len != 64 or result.paramsArtifactSha256.len != 64:
    raise newException(ValueError, "interop expected fixture hash length mismatch")

proc verifyExpectedShape(data: Case; pin: ExpectedCircuit) =
  let info = Zakura.circuitInfo(data.circuit)
  doAssert info.circuitId == pin.circuitId
  doAssert info.circuitVersion == pin.circuitVersion
  doAssert data.k == pin.k
  doAssert data.instances.bytes.len == pin.instancesBytes
  doAssert sha256Hex(asString(data.instances.bytes)) == pin.instancesSha256

proc rejectedVerify(
    keys: ZakuraPreparedKeys;
    proof: ZakuraProof;
    instances: ZakuraInstances;
): bool =
  try:
    result = not Zakura.verify(keys, proof, instances)
  except ZakuraError, ValueError:
    result = true

proc rejectedPinnedError(
    keys: ZakuraPreparedKeys;
    digest: ZakuraDigest;
    proof: ZakuraProof;
    instances: ZakuraInstances;
): bool =
  try:
    discard Zakura.verifyPinned(keys, digest, proof, instances)
    result = false
  except ZakuraError as error:
    # RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    result = error.code == 23
  except ValueError:
    result = true

proc rejectedPinnedValue(
    keys: ZakuraPreparedKeys;
    digest: ZakuraDigest;
    proof: ZakuraProof;
    instances: ZakuraInstances;
): bool =
  try:
    discard Zakura.verifyPinned(keys, digest, proof, instances)
    result = false
  except ZakuraError, ValueError:
    result = true

proc rejectedValidateProof(proof: ZakuraProof): bool =
  try:
    Zakura.validateProof(proof)
    result = false
  except ZakuraError, ValueError:
    result = true

proc rejectedValidateInstances(instances: ZakuraInstances): bool =
  try:
    Zakura.validateInstances(instances)
    result = false
  except ZakuraError, ValueError:
    result = true

proc mutateBe32(source: seq[byte]; offset: int; value: uint32): seq[byte] =
  result = source
  result[offset] = byte((value shr 24) and 0xff'u32)
  result[offset + 1] = byte((value shr 16) and 0xff'u32)
  result[offset + 2] = byte((value shr 8) and 0xff'u32)
  result[offset + 3] = byte(value and 0xff'u32)

proc appendInternalTrailing(payload: seq[byte]; extra: byte): seq[byte] =
  ## Appends a byte inside the transcript payload and updates `proof_len` so
  ## the outer envelope remains structurally canonical.
  if payload.len < 32 or asString(payload[0 ..< 8]) != "RCZKURPF":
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

proc wrongKeyFor(
    circuit: ZakuraCircuit;
    k: uint32,
): tuple[circuit: ZakuraCircuit, k: uint32] =
  if circuit == zcCubic:
    (circuit: zcRangeU64, k: 9'u32)
  else:
    (circuit: zcCubic, k: 8'u32)

disableParamFiltering()
doAssert paramCount() == 1, "expected a dedicated exchange directory"
let exchangeDir = paramStr(1)
doAssert dirExists(exchangeDir)
doAssert EventTarget.len > 0

when defined(rustcryptoInteropProducer):
  proc exercise(name: string) =
    let info = Zakura.profileInfo()
    doAssert info.profileId == 1'u32
    doAssert info.codecVersion == 1'u32
    let data = buildCase(name)
    let pin = loadExpected(name)
    verifyExpectedShape(data, pin)

    let keys = Zakura.prepare(data.circuit, k = data.k)
    defer:
      keys.release()
    doAssert keys.vkDigest() == pin.vkDigest
    doAssert keys.paramsDigest() == pin.paramsDigest
    doAssert keys.paramsDigest() == Zakura.paramsDigest(data.k)

    let artifact = Zakura.paramsArtifact(data.k)
    doAssert artifact.len == pin.paramsArtifactBytes
    doAssert sha256Hex(asString(artifact)) == pin.paramsArtifactSha256
    doAssert Zakura.validateParamsArtifact(artifact) == pin.paramsDigest
    Zakura.loadParamsArtifact(artifact, pin.paramsDigest)

    let proof = Zakura.prove(keys, data.witness, data.instances)
    doAssert proof.bytes.len > 0
    Zakura.validateProof(proof)
    Zakura.validateInstances(data.instances)
    doAssert Zakura.verify(keys, proof, data.instances)
    doAssert Zakura.verifyPinned(keys, pin.vkDigest, proof, data.instances)
    doAssert rejectedVerify(keys, proof, data.wrongInstances)
    var tamperedBytes = proof.bytes
    tamperedBytes[^1] = tamperedBytes[^1] xor 1'u8
    doAssert rejectedVerify(keys, ZakuraProof(bytes: tamperedBytes), data.instances)
    let internalTrailing =
      ZakuraProof(bytes: appendInternalTrailing(proof.bytes, 0'u8))
    doAssert internalTrailing.bytes.len == proof.bytes.len + 1
    Zakura.validateProof(internalTrailing)
    doAssert not Zakura.verify(keys, internalTrailing, data.instances)
    doAssert not Zakura.verifyPinned(
      keys, pin.vkDigest, internalTrailing, data.instances
    )
    writeFile(exchangeDir / (name & ".proof"), asString(proof.bytes))
    writeFile(
      exchangeDir / (name & ".instances"), asString(data.instances.bytes)
    )
    writeFile(exchangeDir / (name & ".vkdigest"), $keys.vkDigest())
    writeFile(exchangeDir / (name & ".paramsdigest"), $keys.paramsDigest())
    writeFile(
      exchangeDir / (name & ".params.artifact"), asString(artifact)
    )
else:
  proc exercise(name: string) =
    let info = Zakura.profileInfo()
    doAssert info.profileId == 1'u32
    doAssert info.codecVersion == 1'u32
    let data = buildCase(name)
    let pin = loadExpected(name)
    verifyExpectedShape(data, pin)

    let exchangedProof = ZakuraProof(
      bytes: readBytes(exchangeDir / (name & ".proof"))
    )
    let exchangedInstances = ZakuraInstances(
      bytes: readBytes(exchangeDir / (name & ".instances"))
    )
    let exchangedVk = parseDigest(exchangeDir / (name & ".vkdigest"))
    let exchangedParams = parseDigest(exchangeDir / (name & ".paramsdigest"))
    let exchangedArtifact =
      readBytes(exchangeDir / (name & ".params.artifact"))
    doAssert exchangedVk == pin.vkDigest
    doAssert exchangedParams == pin.paramsDigest
    doAssert exchangedInstances == data.instances
    doAssert sha256Hex(asString(exchangedInstances.bytes)) ==
      pin.instancesSha256
    doAssert exchangedArtifact.len == pin.paramsArtifactBytes
    doAssert sha256Hex(asString(exchangedArtifact)) ==
      pin.paramsArtifactSha256

    let keys = Zakura.prepare(data.circuit, k = data.k)
    defer:
      keys.release()
    # Trusted identity comes from the reviewed fixture, not the exchanged
    # digest sidecars. Check the local prepared keys BEFORE verifying proof.
    doAssert keys.vkDigest() == pin.vkDigest
    doAssert keys.paramsDigest() == pin.paramsDigest
    Zakura.validateVkPinned(keys, pin.vkDigest)
    doAssert Zakura.validateParamsArtifact(exchangedArtifact) == pin.paramsDigest
    Zakura.loadParamsArtifact(exchangedArtifact, pin.paramsDigest)

    Zakura.validateProof(exchangedProof)
    Zakura.validateInstances(exchangedInstances)
    doAssert Zakura.verifyPinned(
      keys, pin.vkDigest, exchangedProof, exchangedInstances
    )
    doAssert Zakura.verify(keys, exchangedProof, exchangedInstances)

    # Negative: tampered, truncated, trailing and malformed proof envelopes.
    var tamperedProofBytes = exchangedProof.bytes
    tamperedProofBytes[^1] = tamperedProofBytes[^1] xor 1'u8
    let tamperedProof = ZakuraProof(bytes: tamperedProofBytes)
    doAssert rejectedVerify(keys, tamperedProof, exchangedInstances)
    let truncatedProof = ZakuraProof(
      bytes: exchangedProof.bytes[0 ..< exchangedProof.bytes.len - 1]
    )
    doAssert rejectedValidateProof(truncatedProof)
    doAssert rejectedVerify(keys, truncatedProof, exchangedInstances)
    var trailingProofBytes = exchangedProof.bytes
    trailingProofBytes.add 0'u8
    let trailingProof = ZakuraProof(bytes: trailingProofBytes)
    doAssert rejectedValidateProof(trailingProof)
    doAssert rejectedVerify(keys, trailingProof, exchangedInstances)
    let internalTrailing = ZakuraProof(
      bytes: appendInternalTrailing(exchangedProof.bytes, 0'u8)
    )
    doAssert internalTrailing.bytes.len == exchangedProof.bytes.len + 1
    Zakura.validateProof(internalTrailing)
    doAssert not Zakura.verify(keys, internalTrailing, exchangedInstances)
    doAssert not Zakura.verifyPinned(
      keys, pin.vkDigest, internalTrailing, exchangedInstances
    )
    var malformedProofBytes = exchangedProof.bytes
    malformedProofBytes[0] = malformedProofBytes[0] xor 1'u8
    let malformedProof = ZakuraProof(bytes: malformedProofBytes)
    doAssert rejectedValidateProof(malformedProof)
    doAssert rejectedVerify(keys, malformedProof, exchangedInstances)

    # Negative: wrong public statement and malformed/truncated instances.
    doAssert rejectedVerify(keys, exchangedProof, data.wrongInstances)
    let truncatedInstances = ZakuraInstances(
      bytes: exchangedInstances.bytes[0 ..< exchangedInstances.bytes.len - 1]
    )
    doAssert rejectedValidateInstances(truncatedInstances)
    doAssert rejectedVerify(keys, exchangedProof, truncatedInstances)
    var trailingInstancesBytes = exchangedInstances.bytes
    trailingInstancesBytes.add 0'u8
    let trailingInstances = ZakuraInstances(bytes: trailingInstancesBytes)
    doAssert rejectedValidateInstances(trailingInstances)
    doAssert rejectedVerify(keys, exchangedProof, trailingInstances)
    var malformedInstancesBytes = exchangedInstances.bytes
    malformedInstancesBytes[0] = malformedInstancesBytes[0] xor 1'u8
    let malformedInstances = ZakuraInstances(bytes: malformedInstancesBytes)
    doAssert rejectedValidateInstances(malformedInstances)
    doAssert rejectedVerify(keys, exchangedProof, malformedInstances)

    # Negative: wrong pinned VK digest must raise INVALID_VERIFYING_KEY.
    var wrongDigestBytes = pin.vkDigest.toBytes()
    wrongDigestBytes[0] = wrongDigestBytes[0] xor 1'u8
    let wrongDigest = ZakuraDigest(wrongDigestBytes)
    doAssert rejectedPinnedError(
      keys, wrongDigest, exchangedProof, exchangedInstances
    )

    # Negative: envelope version/profile/circuit/version/k mutations.
    let wrongCircuitId =
      if data.circuit == zcCubic: 3'u32 else: 1'u32
    let wrongK = if data.k == 15'u32: 14'u32 else: data.k + 1'u32
    for (offset, value) in [
      (8, 2'u32),               # codec version
      (12, 2'u32),              # profile
      (16, wrongCircuitId),     # circuit id
      (20, 2'u32),              # circuit version
      (24, wrongK),             # k
    ]:
      let mutatedProof = ZakuraProof(
        bytes: mutateBe32(exchangedProof.bytes, offset, value)
      )
      if offset == 8 or offset == 12:
        # Codec version/profile are rejected by the structural parser.
        doAssert rejectedValidateProof(mutatedProof)
      doAssert rejectedVerify(keys, mutatedProof, exchangedInstances)
      let mutatedInstances = ZakuraInstances(
        bytes: mutateBe32(exchangedInstances.bytes, offset, value)
      )
      if offset == 8 or offset == 12 or offset == 20:
        doAssert rejectedValidateInstances(mutatedInstances)
      doAssert rejectedVerify(keys, exchangedProof, mutatedInstances)

    # Negative: mismatched prepared key (different circuit and/or k).
    let wrongSpec = wrongKeyFor(data.circuit, data.k)
    let wrongKeys = Zakura.prepare(wrongSpec.circuit, k = wrongSpec.k)
    defer:
      wrongKeys.release()
    doAssert wrongKeys.vkDigest() != pin.vkDigest
    doAssert rejectedPinnedValue(
      wrongKeys, pin.vkDigest, exchangedProof, exchangedInstances
    )
    doAssert rejectedVerify(wrongKeys, exchangedProof, exchangedInstances)
    doAssert rejectedValidateProof(exchangedProof) == false
    doAssert rejectedValidateInstances(exchangedInstances) == false

suite "Zakura proof exchange":
  test "cubic":
    exercise("cubic")
  test "poseidon_preimage":
    exercise("poseidon_preimage")
  test "range_u64":
    exercise("range_u64")
  test "value_conservation":
    exercise("value_conservation")
  test "merkle_membership":
    exercise("merkle_membership")
  test "range_u128":
    exercise("range_u128")
  test "conditional_select":
    exercise("conditional_select")
  test "equality_nonzero":
    exercise("equality_nonzero")
  test "note_commitment":
    exercise("note_commitment")
  test "nullifier":
    exercise("nullifier")
  test "arbitrary_depth_merkle":
    exercise("arbitrary_depth_merkle")
  test "u128_conservation":
    exercise("u128_conservation")
