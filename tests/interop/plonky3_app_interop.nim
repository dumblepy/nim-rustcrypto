## Native <-> WASI fresh Plonky3 application proof exchange.
##
## Producers use the prover bundle and deterministic shared AIR fixtures plus
## ephemeral witness test data. Consumers use the same Nim source with the
## verify-only bundle (or prover bundle) and independently verify the exchanged
## fresh proof and public envelope. Witnesses are never written to the exchange
## directory or logs.
import std/[os, unittest]
import ../wasi/summary_formatter
import rustcrypto/algorithm/plonky3_app
import "../../examples/plonky3-external-air/nim/plonky3_app_example"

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

proc rejected(action: proc(): bool): bool =
  try:
    result = not action()
  except ValueError:
    result = true

proc checkProfile() =
  doAssert Plonky3AppProfileId == 0x5033_0003'u32
  doAssert Plonky3AppProfileRevision == 1'u32
  doAssert Plonky3AppHeaderLen == 62
  doAssert Plonky3ExampleBackend.profileId == Plonky3AppProfileId
  doAssert Plonky3ExampleBackend.profileRevision == Plonky3AppProfileRevision
  doAssert Plonky3ExampleBackend.abiMatchesRust()
  doAssert Plonky3ExampleBackend.supportsSponge
  doAssert Plonky3ExampleBackend.supportsMerkle

disableParamFiltering()
doAssert EventTarget.len > 0

when defined(rustcryptoInteropProducer):
  doAssert paramCount() == 3, "expected exchange, fixture and witness directories"
  let exchangeDir = paramStr(1)
  let fixtureDir = paramStr(2)
  let witnessDir = paramStr(3)
  doAssert dirExists(exchangeDir)
  doAssert dirExists(fixtureDir)
  doAssert dirExists(witnessDir)
  when not Plonky3AppProverEnabled:
    {.error: "Plonky3 interop producer requires the plonky3-app prover bundle".}

  template runCase(T: typedesc; name: string) =
    let expected = readBytes(fixtureDir / (name & ".public"))
    let witness = readBytes(witnessDir / (name & ".witness"))
    doAssert Plonky3ExampleBackend.supportsProve
    let proof = T.prove(witness, expected)
    doAssert proof.asBytes.len > 0
    doAssert T.validateProof(proof.asBytes)
    doAssert T.validatePublicValues(expected)
    doAssert T.verify(proof.asBytes, expected)
    let wrong = block:
      var mutated = expected
      mutated[62] = mutated[62] xor 1'u8
      mutated
    doAssert rejected(proc(): bool = T.verify(proof.asBytes, wrong))
    var tampered = proof.asBytes
    tampered[tampered.len div 2] = tampered[tampered.len div 2] xor 1'u8
    doAssert rejected(proc(): bool = T.verify(tampered, expected))
    writeFile(exchangeDir / (name & ".proof"), asString(proof.asBytes))
    writeFile(exchangeDir / (name & ".public"), asString(expected))
else:
  doAssert paramCount() == 2, "expected exchange and fixture directories"
  let exchangeDir = paramStr(1)
  let fixtureDir = paramStr(2)
  doAssert dirExists(exchangeDir)
  doAssert dirExists(fixtureDir)
  when Plonky3AppProverEnabled:
    doAssert Plonky3ExampleBackend.supportsProve
  else:
    doAssert not Plonky3ExampleBackend.supportsProve

  template runCase(T: typedesc; name: string) =
    let expected = readBytes(fixtureDir / (name & ".public"))
    let exchangedPublic = readBytes(exchangeDir / (name & ".public"))
    doAssert exchangedPublic == expected
    let proof = readBytes(exchangeDir / (name & ".proof"))
    doAssert T.validateProof(proof)
    doAssert T.validatePublicValues(expected)
    doAssert T.verify(proof, expected)
    doAssert T.inspect().len > 0

    # Negative: tampered proof, truncated proof, wrong public value.
    var tampered = proof
    tampered[tampered.len div 2] = tampered[tampered.len div 2] xor 1'u8
    doAssert rejected(proc(): bool = T.verify(tampered, expected))
    doAssert rejected(proc(): bool = T.verify(proof[0 ..< proof.len - 1], expected))
    var wrongPublic = expected
    wrongPublic[62] = wrongPublic[62] xor 1'u8
    doAssert rejected(proc(): bool = T.verify(proof, wrongPublic))

    # Negative: wrong application profile identity and wrong AIR revision.
    var wrongProfile = expected
    wrongProfile[10] = wrongProfile[10] xor 1'u8
    doAssert rejected(proc(): bool = T.verify(proof, wrongProfile))
    var wrongAir = expected
    wrongAir[18] = wrongAir[18] xor 1'u8
    doAssert rejected(proc(): bool = T.verify(proof, wrongAir))

suite "Plonky3 application proof exchange":
  test "spend_u128":
    checkProfile()
    runCase(Plonky3SpendU128, "spend_u128")
  test "spend_u128_prf":
    checkProfile()
    runCase(Plonky3SpendU128Prf, "spend_u128_prf")
  test "prf_unit":
    checkProfile()
    runCase(Plonky3PrfUnit, "prf_unit")
