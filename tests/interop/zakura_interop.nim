## Native <-> WASI fresh Zakura proof exchange for reviewed built-in circuits.
##
## Producer and verifier compile from this same Nim source. Prepared keys are
## process-local handles, so the consumer prepares the same deterministic keys
## locally, independently checks the exchanged VK/params digests and verifies
## the fresh proof/instances. Witness bytes never leave the producer process or
## get written to the exchange directory/logs.
import std/[os, strutils, unittest]
import ../wasi/summary_formatter
import rustcrypto/algorithm/zakura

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

proc parseDigest(path: string): ZakuraDigest =
  let hex = readFile(path).strip()
  if hex.len != 64:
    raise newException(ValueError, "invalid digest length in " & path)
  var bytes: array[32, byte]
  for index in 0 ..< 32:
    bytes[index] = byte(parseHexInt(hex[2 * index .. 2 * index + 1]))
  ZakuraDigest(bytes)

type
  Case = object
    name: string
    circuit: ZakuraCircuit
    k: uint32
    witness: seq[byte]
    instances: ZakuraInstances
    wrongInstances: ZakuraInstances

proc buildCase(name: string): Case =
  result.name = name
  case name
  of "cubic":
    let x = smallField(3)
    result.circuit = zcCubic
    result.k = 8'u32
    let witness = Zakura.fieldWitness(x)
    for value in witness:
      result.witness.add value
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
    let witness = Zakura.preimageWitness(first, second)
    for value in witness:
      result.witness.add value
    result.instances = Zakura.encodeInstances(
      zcPoseidonPreimage, 8, [Zakura.poseidonPreimageDigest([first, second])]
    )
    result.wrongInstances = Zakura.encodeInstances(
      zcPoseidonPreimage, 8, [Zakura.poseidonPreimageDigest([first, smallField(12)])]
    )
  of "value_conservation":
    result.circuit = zcValueConservation
    result.k = 9'u32
    for value in [10'u64, 20'u64, 5'u64, 25'u64]:
      let encoded = Zakura.u64Witness(value)
      for item in encoded:
        result.witness.add item
    result.instances = Zakura.encodeInstances(
      zcValueConservation,
      9,
      [Zakura.u64ToField(30'u64), Zakura.u64ToField(0x5a4b3c2d'u64)],
    )
    result.wrongInstances = Zakura.encodeInstances(
      zcValueConservation,
      9,
      [Zakura.u64ToField(31'u64), Zakura.u64ToField(0x5a4b3c2d'u64)],
    )
  else:
    raise newException(ValueError, "unknown Zakura interop case: " & name)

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
  except ZakuraError:
    result = true

proc wrongKeyFor(circuit: ZakuraCircuit; k: uint32): tuple[circuit: ZakuraCircuit, k: uint32] =
  if circuit == zcCubic:
    (circuit: zcRangeU64, k: 8'u32)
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
    let keys = Zakura.prepare(data.circuit, k = data.k)
    defer:
      keys.release()
    let proof = Zakura.prove(keys, data.witness, data.instances)
    doAssert proof.bytes.len > 0
    Zakura.validateProof(proof)
    Zakura.validateInstances(data.instances)
    doAssert Zakura.verify(keys, proof, data.instances)
    doAssert Zakura.verifyPinned(keys, keys.vkDigest(), proof, data.instances)
    doAssert keys.paramsDigest() == Zakura.paramsDigest(data.k)
    doAssert rejectedVerify(keys, proof, data.wrongInstances)
    var tamperedBytes = proof.bytes
    tamperedBytes[^1] = tamperedBytes[^1] xor 1'u8
    doAssert rejectedVerify(keys, ZakuraProof(bytes: tamperedBytes), data.instances)
    writeFile(exchangeDir / (name & ".proof"), asString(proof.bytes))
    writeFile(exchangeDir / (name & ".instances"), asString(data.instances.bytes))
    writeFile(exchangeDir / (name & ".vkdigest"), $keys.vkDigest())
    writeFile(exchangeDir / (name & ".paramsdigest"), $keys.paramsDigest())
else:
  proc exercise(name: string) =
    let info = Zakura.profileInfo()
    doAssert info.profileId == 1'u32
    doAssert info.codecVersion == 1'u32
    let data = buildCase(name)
    let proof = ZakuraProof(bytes: readBytes(exchangeDir / (name & ".proof")))
    let instances = ZakuraInstances(
      bytes: readBytes(exchangeDir / (name & ".instances"))
    )
    let approvedVk = parseDigest(exchangeDir / (name & ".vkdigest"))
    let approvedParams = parseDigest(exchangeDir / (name & ".paramsdigest"))
    doAssert instances == data.instances
    Zakura.validateProof(proof)
    Zakura.validateInstances(instances)
    doAssert data.instances == instances
    let keys = Zakura.prepare(data.circuit, k = data.k)
    defer:
      keys.release()
    doAssert keys.vkDigest() == approvedVk
    doAssert keys.paramsDigest() == approvedParams
    doAssert Zakura.verify(keys, proof, instances)
    doAssert Zakura.verifyPinned(keys, approvedVk, proof, instances)

    # Negative: tampered proof body, truncated proof, wrong public statement.
    var tamperedBytes = proof.bytes
    tamperedBytes[^1] = tamperedBytes[^1] xor 1'u8
    doAssert rejectedVerify(keys, ZakuraProof(bytes: tamperedBytes), instances)
    doAssert rejectedVerify(
      keys, ZakuraProof(bytes: proof.bytes[0 ..< proof.bytes.len - 1]), instances
    )
    doAssert rejectedVerify(keys, proof, data.wrongInstances)

    # Negative: mismatched pinned VK digest and mismatched prepared key/profile.
    var wrongDigestBytes = approvedVk.toBytes()
    wrongDigestBytes[0] = wrongDigestBytes[0] xor 1'u8
    let wrongDigest = ZakuraDigest(wrongDigestBytes)
    doAssert rejectedPinnedError(keys, wrongDigest, proof, instances)
    let wrongSpec = wrongKeyFor(data.circuit, data.k)
    let wrongKeys = Zakura.prepare(wrongSpec.circuit, k = wrongSpec.k)
    defer:
      wrongKeys.release()
    doAssert wrongKeys.vkDigest() != approvedVk
    doAssert rejectedPinnedError(wrongKeys, approvedVk, proof, instances)
    doAssert rejectedVerify(wrongKeys, proof, instances)

suite "Zakura proof exchange":
  test "cubic":
    exercise("cubic")
  test "poseidon_preimage":
    exercise("poseidon_preimage")
  test "value_conservation":
    exercise("value_conservation")
