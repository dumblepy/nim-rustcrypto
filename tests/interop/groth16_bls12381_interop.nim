## Cross-runtime proof exchange. Producer and verifier compile from this same
## source, but only the producer links the opt-in proving API. The fixtures
## are freshly generated test data, never exported witnesses or proving keys.
import std/[os, strutils, unittest]
import ../wasi/summary_formatter
import rustcrypto/algorithm/[groth16_bls12381, sha256]
when defined(rustcryptoInteropProducer):
  import rustcrypto/algorithm/groth16_bls12381_prover

const
  PoseidonHex = "6d6f8106657f1f4d7babcbaf436a9d7669c04e726e5896d89317d9833e5fa9be"
  MerkleHex = "7380346e644c7ac0783d8c80ce7bd2aa8697742d434e40db5966eb552faf78d6"
  PrfHex = "5085d7ca2c1e620672c2da442fd6c6b2181d660231c7ac75eebac0dd305a9048"

proc fr(n: int): Groth16Bls12381Fr =
  Groth16Bls12381.parseFrHex("00".repeat(31) & toHex(n, 2))

proc expected(name: string): Groth16Bls12381Fr =
  case name
  of "square": fr(9)
  of "poseidon": Groth16Bls12381.parseFrHex(PoseidonHex)
  of "merkle32": Groth16Bls12381.parseFrHex(MerkleHex)
  of "prf": Groth16Bls12381.parseFrHex(PrfHex)
  else: raise newException(ValueError, "unknown test case")

proc asString(bytes: openArray[byte]): string =
  result = newString(bytes.len)
  for i, b in bytes: result[i] = char(b)

proc readBytes(path: string; maxLen: int): seq[byte] =
  let data = readFile(path)
  doAssert data.len > 0 and data.len <= maxLen
  result = newSeq[byte](data.len)
  for i, c in data: result[i] = byte(c)

proc rejected(vk, proof: openArray[byte]; input: Groth16Bls12381Fr): bool =
  try:
    result = not Groth16Bls12381.verify(vk, proof, [input])
  except ValueError:
    result = true

disableParamFiltering()
doAssert paramCount() == 1, "expected a dedicated exchange directory"
let exchangeDir = paramStr(1)
doAssert dirExists(exchangeDir)
doAssert EventTarget.len > 0
doAssert sha256Hex("abc") ==
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

when defined(rustcryptoInteropProducer):
  proc statement(name: string): tuple[circuit: Groth16Bls12381Circuit,
      witness: seq[Groth16Bls12381Fr]] =
    case name
    of "square":
      result.circuit = Groth16Bls12381Prover.circuit(1, 1)
      let secret = result.circuit.privateInput(0)
      let output = result.circuit.mul(secret, secret)
      result.circuit.enforceEqual(output, result.circuit.publicInput(0))
      result.witness = @[fr(3)]
    of "poseidon":
      result.circuit = Groth16Bls12381Prover.circuit(1, 2)
      let output = result.circuit.poseidon(
        result.circuit.privateInput(0), result.circuit.privateInput(1))
      result.circuit.enforceEqual(output, result.circuit.publicInput(0))
      result.witness = @[fr(1), fr(2)]
    of "merkle32":
      result.circuit = Groth16Bls12381Prover.circuit(1, 65)
      var siblings, directions: array[Groth16Bls12381MerkleDepth, Groth16Bls12381Wire]
      for i in 0 ..< Groth16Bls12381MerkleDepth:
        siblings[i] = result.circuit.privateInput(1 + i)
        directions[i] = result.circuit.privateInput(1 + Groth16Bls12381MerkleDepth + i)
      let output = result.circuit.merkleRoot32(
        result.circuit.privateInput(0), siblings, directions)
      result.circuit.enforceEqual(output, result.circuit.publicInput(0))
      result.witness.add(fr(7))
      for i in 0 ..< Groth16Bls12381MerkleDepth:
        result.witness.add(fr(100 + i))
      for i in 0 ..< Groth16Bls12381MerkleDepth:
        result.witness.add(fr(if i mod 3 == 0: 1 else: 0))
    of "prf":
      result.circuit = Groth16Bls12381Prover.circuit(1, 3)
      let output = result.circuit.prf(result.circuit.privateInput(0),
        result.circuit.privateInput(1), result.circuit.privateInput(2))
      result.circuit.enforceEqual(output, result.circuit.publicInput(0))
      result.witness = @[fr(2), fr(1), fr(3)]
    else: raise newException(ValueError, "unknown test case")

  proc exercise(name: string) =
    var data = statement(name)
    defer: Groth16Bls12381Prover.clearWitness(data.witness)
    let input = expected(name)
    let keys = Groth16Bls12381Prover.setup(data.circuit)
    doAssert Groth16Bls12381.validateVerifyingKey(keys.verifyingKey)
    var proof: array[Groth16Bls12381ProofLen, byte]
    if name == "prf":
      var prepared = Groth16Bls12381Prover.prepare(data.circuit, keys.provingKey)
      try:
        proof = Groth16Bls12381Prover.prove(prepared, data.circuit, [input], data.witness)
      finally:
        Groth16Bls12381Prover.release(prepared)
      doAssert prepared.handle == 0
      var releasedRejected = false
      try:
        discard Groth16Bls12381Prover.prove(prepared, data.circuit, [input], data.witness)
      except ValueError:
        releasedRejected = true
      doAssert releasedRejected
    else:
      proof = Groth16Bls12381Prover.prove(data.circuit, keys.provingKey, [input], data.witness)
    doAssert Groth16Bls12381.validateProof(proof)
    doAssert Groth16Bls12381.verify(keys.verifyingKey, proof, [input])
    doAssert rejected(keys.verifyingKey, proof, fr(0))
    writeFile(exchangeDir / (name & ".vk"), asString(keys.verifyingKey))
    writeFile(exchangeDir / (name & ".proof"), asString(proof))
    writeFile(exchangeDir / (name & ".public"), frToHex(input))
else:
  proc exercise(name: string) =
    let vk = readBytes(exchangeDir / (name & ".vk"), Groth16Bls12381VkMaxLen)
    let proof = readBytes(exchangeDir / (name & ".proof"), Groth16Bls12381ProofLen)
    let input = Groth16Bls12381.parseFrHex(readFile(exchangeDir / (name & ".public")))
    doAssert input == expected(name)
    doAssert Groth16Bls12381.validateVerifyingKey(vk)
    doAssert Groth16Bls12381.validateProof(proof)
    doAssert Groth16Bls12381.verify(vk, proof, [input])
    doAssert rejected(vk, proof, fr(0))
    var tampered = readBytes(exchangeDir / (name & ".proof"), Groth16Bls12381ProofLen)
    tampered[^1] = tampered[^1] xor 1'u8
    doAssert rejected(vk, tampered, input)
    doAssert rejected(vk, proof[0 ..< proof.len - 1], input)
    var wrongProfile = readBytes(exchangeDir / (name & ".proof"), Groth16Bls12381ProofLen)
    wrongProfile[0] = wrongProfile[0] xor 1'u8
    doAssert rejected(vk, wrongProfile, input)
    let otherName = if name == "square": "poseidon" else: "square"
    let otherVk = readBytes(exchangeDir / (otherName & ".vk"), Groth16Bls12381VkMaxLen)
    doAssert Groth16Bls12381.validateVerifyingKey(otherVk)
    doAssert Groth16Bls12381.vkDigest(vk) != Groth16Bls12381.vkDigest(otherVk)
    doAssert rejected(otherVk, proof, input)

suite "Groth16 BLS12-381 proof exchange":
  test "square":
    check Groth16Bls12381.profileId() == Groth16Bls12381ProfileId
    check Groth16Bls12381.codecVersion() == Groth16Bls12381CodecVersion
    exercise("square")
  test "poseidon":
    exercise("poseidon")
  test "merkle32":
    exercise("merkle32")
  test "prf":
    exercise("prf")
