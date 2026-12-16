## Native <-> WASI fresh Bulletproofs R1CS proof exchange.
##
## The shared Rust example generates deterministic circuit/public/context
## fixtures and a transient witness directory. Producers re-prove with fresh
## OS randomness and write only the proof; consumers never receive the witness.
import std/[os, unittest]
import ../wasi/summary_formatter
import rustcrypto/algorithm/bulletproofs_r1cs

when not defined(rustcryptoBulletproofsR1csPoc):
  {.error: "Bulletproofs R1CS interop requires -d:rustcryptoBulletproofsR1csPoc".}

const producerMode = defined(rustcryptoInteropProducer)

proc bytes(path: string): seq[byte] =
  let encoded = readFile(path)
  result = newSeq[byte](encoded.len)
  for index, value in encoded:
    result[index] = byte(value)

proc asString(encoded: openArray[byte]): string =
  result = newString(encoded.len)
  for index, value in encoded:
    result[index] = char(value)

proc elements[T](path: string): seq[T] =
  let encoded = bytes(path)
  if encoded.len mod 32 != 0:
    raise newException(ValueError, "invalid scalar fixture length: " & path)
  result = newSeq[T](encoded.len div 32)
  if encoded.len > 0:
    copyMem(addr result[0], unsafeAddr encoded[0], encoded.len)

proc scalar(value: int): array[32, byte] =
  doAssert value >= 0 and value < 256
  result[0] = byte(value)

proc publicInput(value: int): BulletproofsR1csPublicInput =
  BulletproofsR1csPublicInput(scalar(value))

type
  Case = object
    name: string
    circuitPath: string
    publicPath: string
    witnessPath: string
    contextPath: string

proc caseFor(name: string): Case =
  result.name = name
  case name
  of "composite":
    result.circuitPath = "circuit.bin"
    result.publicPath = "public.bin"
    result.witnessPath = "witness.bin"
    result.contextPath = "context.bin"
  of "range128":
    result.circuitPath = "range128.bin"
    result.publicPath = "range128-public.bin"
    result.witnessPath = "range128-witness.bin"
    result.contextPath = "range128-context.bin"
  else:
    raise newException(ValueError, "unknown Bulletproofs interop case: " & name)

proc rejected(
    circuit: BulletproofsR1csCircuit;
    publicInputs: openArray[BulletproofsR1csPublicInput];
    context: openArray[byte];
    encoding: openArray[byte];
): bool =
  try:
    let proof = BulletproofsR1cs.loadProof(encoding)
    result = not BulletproofsR1cs.verify(circuit, publicInputs, context, proof)
  except BulletproofsR1csError:
    result = true

proc verifyCase(name: string; fixtureDir, exchangeDir: string) =
  let spec = caseFor(name)
  let circuitBytes = bytes(fixtureDir / spec.circuitPath)
  doAssert circuitBytes.len > 0
  let circuit = BulletproofsR1cs.loadCircuit(circuitBytes)
  let publicInputs =
    elements[BulletproofsR1csPublicInput](fixtureDir / spec.publicPath)
  let context = bytes(fixtureDir / spec.contextPath)
  doAssert context.len > 0
  doAssert BulletproofsR1cs.validatePublicInputs(publicInputs)

  when producerMode:
    let witness =
      elements[BulletproofsR1csWitness](fixtureDir / spec.witnessPath)
    let proof = BulletproofsR1csProver.prove(
      circuit, publicInputs, witness, context
    )
    let encoded = proof.toBytes
    doAssert encoded.len == BulletproofsR1cs.requiredProofLen(circuit)
    doAssert BulletproofsR1cs.validateProof(encoded)
    doAssert BulletproofsR1cs.verify(circuit, publicInputs, context, proof)
    var tampered = encoded
    tampered[^1] = tampered[^1] xor 0xFF'u8
    doAssert rejected(circuit, publicInputs, context, tampered)
    writeFile(exchangeDir / (name & ".proof"), asString(encoded))
  else:
    let proofBytes = bytes(exchangeDir / (name & ".proof"))
    doAssert proofBytes.len > 0
    let proof = BulletproofsR1cs.loadProof(proofBytes)
    doAssert proof.toBytes == proofBytes
    doAssert BulletproofsR1cs.verify(circuit, publicInputs, context, proof)

    # Negative: tampered proof body, truncated proof, circuit-id mismatch.
    var tampered = proofBytes
    tampered[^1] = tampered[^1] xor 0xFF'u8
    doAssert rejected(circuit, publicInputs, context, tampered)
    doAssert rejected(
      circuit, publicInputs, context, proofBytes[0 ..< proofBytes.len - 1]
    )
    var tamperedId = proofBytes
    tamperedId[7] = tamperedId[7] xor 0xFF'u8
    doAssert BulletproofsR1cs.validateProof(tamperedId)
    doAssert rejected(circuit, publicInputs, context, tamperedId)

    # Negative: wrong public statement and wrong application context binding.
    var wrongPublic = publicInputs
    if wrongPublic.len > 0:
      wrongPublic[0] = publicInput(43)
      doAssert BulletproofsR1cs.validatePublicInputs(wrongPublic)
    else:
      wrongPublic = @[publicInput(1)]
    doAssert rejected(circuit, wrongPublic, context, proofBytes)
    var changedContext = context
    changedContext[0] = changedContext[0] xor 1'u8
    doAssert rejected(circuit, publicInputs, changedContext, proofBytes)

disableParamFiltering()
doAssert EventTarget.len > 0
doAssert paramCount() == 2, "expected exchange and fixture directories"
let exchangeDir = paramStr(1)
let fixtureDir = paramStr(2)
doAssert dirExists(exchangeDir)
doAssert dirExists(fixtureDir)

suite "Bulletproofs R1CS proof exchange":
  test "composite":
    verifyCase("composite", fixtureDir, exchangeDir)
  test "range128":
    verifyCase("range128", fixtureDir, exchangeDir)
