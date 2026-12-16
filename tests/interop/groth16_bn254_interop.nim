## Native producer -> WASI verifier fresh Groth16/BN254 proof exchange.
##
## The WASI Nim prover is deliberately unavailable (src/rustcrypto.nim gates
## groth16_prover behind `not defined(wasm32)` and the legacy prover uses
## std/sysrand), so only the Native->WASI direction is implemented. The
## verifier still independently decodes and rejects tampered/truncated proofs,
## wrong public inputs and mismatched verifying keys.
import std/[os, strutils, unittest]
import ../wasi/summary_formatter
import rustcrypto/algorithm/[bn254, groth16, poseidon]
when defined(rustcryptoInteropProducer):
  when defined(wasm32):
    {.error: "Groth16/BN254 legacy prover is Native-only; WASI produces no proofs".}
  import rustcrypto/algorithm/groth16_prover

proc fr(value: int): Bn254Fr =
  fromHexFr("00".repeat(31) & toHex(value, 2))

proc expected(name: string): Bn254Fr =
  case name
  of "square":
    fr(9)
  of "poseidon":
    PoseidonBn254.hash([fr(1), fr(2)])
  else:
    raise newException(ValueError, "unknown Groth16/BN254 interop case: " & name)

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
    verifyingKey, proof: openArray[byte]; publicInputs: openArray[Bn254Fr]
): bool =
  try:
    result = not Groth16Bn254.verify(verifyingKey, proof, publicInputs)
  except ValueError:
    result = true

disableParamFiltering()
doAssert EventTarget.len > 0
doAssert paramCount() == 1, "expected a dedicated exchange directory"
let exchangeDir = paramStr(1)
doAssert dirExists(exchangeDir)

when defined(rustcryptoInteropProducer):
  proc statement(name: string): tuple[
      circuit: Groth16Circuit,
      witness: seq[Bn254Fr],
      publicInputs: seq[Bn254Fr],
  ] =
    let input = expected(name)
    result.publicInputs = @[input]
    case name
    of "square":
      result.circuit = Groth16Bn254Prover.circuit(1, 1)
      let secret = result.circuit.privateInput(0)
      let squared = result.circuit.mul(secret, secret)
      result.circuit.enforceEqual(squared, result.circuit.publicInput(0))
      result.witness = @[fr(3)]
    of "poseidon":
      result.circuit = Groth16Bn254Prover.circuit(1, 2)
      let output = result.circuit.poseidon([
        result.circuit.privateInput(0), result.circuit.privateInput(1)
      ])
      result.circuit.enforceEqual(output, result.circuit.publicInput(0))
      result.witness = @[fr(1), fr(2)]
    else:
      raise newException(ValueError, "unknown Groth16/BN254 interop case: " & name)

  proc exercise(name: string) =
    var data = statement(name)
    defer:
      Groth16Bn254Prover.clearWitness(data.witness)
    let keys = Groth16Bn254Prover.setup(data.circuit)
    let proof = Groth16Bn254Prover.prove(
      data.circuit, keys.provingKey, data.publicInputs, data.witness
    )
    doAssert Groth16Bn254.validateVerifyingKey(keys.verifyingKey)
    doAssert Groth16Bn254.validateProof(proof)
    doAssert Groth16Bn254.verify(keys.verifyingKey, proof, data.publicInputs)
    doAssert rejected(keys.verifyingKey, proof, [fr(0)])
    writeFile(exchangeDir / (name & ".vk"), asString(keys.verifyingKey))
    writeFile(exchangeDir / (name & ".proof"), asString(proof))
    writeFile(exchangeDir / (name & ".public"), frToHex(data.publicInputs[0]))
else:
  proc exercise(name: string) =
    let vk = readBytes(exchangeDir / (name & ".vk"))
    let proof = readBytes(exchangeDir / (name & ".proof"))
    let input = fromHexFr(readFile(exchangeDir / (name & ".public")).strip())
    doAssert input == expected(name)
    doAssert Groth16Bn254.validateVerifyingKey(vk)
    doAssert Groth16Bn254.validateProof(proof)
    doAssert Groth16Bn254.verify(vk, proof, [input])

    # Negative: wrong public input, tampered/truncated proof, tampered VK.
    doAssert rejected(vk, proof, [fr(0)])
    var tampered = proof
    tampered[^1] = tampered[^1] xor 1'u8
    doAssert rejected(vk, tampered, [input])
    doAssert rejected(vk, proof[0 ..< proof.len - 1], [input])
    var wrongProfile = proof
    wrongProfile[0] = wrongProfile[0] xor 1'u8
    doAssert rejected(vk, wrongProfile, [input])
    var tamperedVk = vk
    tamperedVk[0] = tamperedVk[0] xor 1'u8
    doAssert rejected(tamperedVk, proof, [input])
    let otherName = if name == "square": "poseidon" else: "square"
    let otherVk = readBytes(exchangeDir / (otherName & ".vk"))
    doAssert Groth16Bn254.validateVerifyingKey(otherVk)
    doAssert rejected(otherVk, proof, [input])

suite "Groth16 BN254 proof exchange":
  test "square":
    exercise("square")
  test "poseidon":
    exercise("poseidon")
