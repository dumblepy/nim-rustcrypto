## Native <-> WASI fresh Halo2 IPA/BN254 proof exchange.
##
## Keys are deterministic transparent IPA params from (circuitId, k); the
## producer proves fresh with OS CSPRNG blinding on both Native and WASI. The
## exchange carries only public VK/proof/instances bytes.
import std/[os, strutils, unittest]
import ../wasi/summary_formatter
import rustcrypto/algorithm/[bn254, ffi, halo2_ipa, poseidon2]

const IpaInstancesHeaderLen = 12

proc fr(value: int): Bn254Fr =
  fromHexFr("00".repeat(31) & toHex(value, 2))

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

proc rejected(
    verifyingKey, proof, publicInstances: openArray[byte]
): bool =
  try:
    result = not Halo2IpaBn254.verify(
      verifyingKey, proof, publicInstances
    )
  except ValueError:
    result = true

type
  Case = object
    name: string
    circuitId: uint32
    k: uint32
    witness: seq[byte]
    instances: seq[byte]
    wrongInstances: seq[byte]

proc concatFields(inputs: openArray[Bn254Fr]): seq[byte] =
  for input in inputs:
    for value in input:
      result.add value

proc buildCase(name: string): Case =
  result.name = name
  case name
  of "cubic":
    result.circuitId = Halo2IpaBn254CircuitCubic
    result.k = 8'u32
    result.witness = concatFields([fr(3)])
    result.instances = encodePublicInstances([fr(35)])
    result.wrongInstances = encodePublicInstances([fr(36)])
  of "poseidon2":
    let inputs = [fr(1), fr(2), fr(3)]
    let digest = Poseidon2Bn254.hash(inputs)
    result.circuitId = poseidon2HashCircuitId(3)
    result.k = 8'u32
    result.witness = concatFields(inputs)
    result.instances = encodePoseidon2HashInstances(inputs, digest)
    result.wrongInstances = block:
      var mutated = result.instances
      mutated[IpaInstancesHeaderLen + 4 + Bn254FrLen - 1] =
        mutated[IpaInstancesHeaderLen + 4 + Bn254FrLen - 1] xor 1'u8
      mutated
  else:
    raise newException(ValueError, "unknown Halo2 IPA interop case: " & name)

disableParamFiltering()
doAssert EventTarget.len > 0
doAssert paramCount() == 1, "expected a dedicated exchange directory"
let exchangeDir = paramStr(1)
doAssert dirExists(exchangeDir)

when defined(rustcryptoInteropProducer):
  proc exercise(name: string) =
    let data = buildCase(name)
    let keys = Halo2IpaBn254.prepare(data.circuitId, data.k)
    doAssert Halo2IpaBn254.validateVerifyingKey(keys.verifyingKey)
    doAssert Halo2IpaBn254.validateProvingKey(keys.provingKey)
    let proof = Halo2IpaBn254.prove(
      keys.provingKey, data.witness, data.instances
    )
    doAssert Halo2IpaBn254.validateProof(proof)
    doAssert Halo2IpaBn254.validatePublicInstances(data.instances)
    doAssert Halo2IpaBn254.verify(keys.verifyingKey, proof, data.instances)
    doAssert rejected(keys.verifyingKey, proof, data.wrongInstances)
    writeFile(exchangeDir / (name & ".vk"), asString(keys.verifyingKey))
    writeFile(exchangeDir / (name & ".proof"), asString(proof))
    writeFile(exchangeDir / (name & ".instances"), asString(data.instances))
else:
  proc exercise(name: string) =
    let data = buildCase(name)
    let vk = readBytes(exchangeDir / (name & ".vk"))
    let proof = readBytes(exchangeDir / (name & ".proof"))
    let instances = readBytes(exchangeDir / (name & ".instances"))
    doAssert instances == data.instances
    doAssert Halo2IpaBn254.validateVerifyingKey(vk)
    doAssert Halo2IpaBn254.validateProof(proof)
    doAssert Halo2IpaBn254.validatePublicInstances(instances)
    doAssert Halo2IpaBn254.verify(vk, proof, instances)

    # Negative: wrong public instances, tampered/truncated proof.
    doAssert rejected(vk, proof, data.wrongInstances)
    var tampered = proof
    tampered[^1] = tampered[^1] xor 1'u8
    doAssert rejected(vk, tampered, instances)
    doAssert rejected(vk, proof[0 ..< proof.len - 1], instances)

    # Negative: mismatched circuit/VK and invalid/reserved circuit id profile.
    let otherName = if name == "cubic": "poseidon2" else: "cubic"
    let otherVk = readBytes(exchangeDir / (otherName & ".vk"))
    doAssert Halo2IpaBn254.validateVerifyingKey(otherVk)
    doAssert rejected(otherVk, proof, instances)
    var badCircuitId = vk
    badCircuitId[8] = 0'u8
    badCircuitId[9] = 0'u8
    badCircuitId[10] = 0'u8
    badCircuitId[11] = 2'u8
    doAssert not Halo2IpaBn254.validateVerifyingKey(badCircuitId)
    doAssert rejected(badCircuitId, proof, instances)

suite "Halo2 IPA BN254 proof exchange":
  test "cubic":
    exercise("cubic")
  test "poseidon2":
    exercise("poseidon2")
