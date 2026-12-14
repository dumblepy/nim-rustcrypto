## Native Nim C ABI smoke for the P2 single-PRF circuit (`0x2_0004`).
##
## Reads `prf-unit-witness.bin` and `prf-unit-instances.bin` from an artifact
## directory produced by the Node/Worker smoke, then runs prepare -> prove ->
## verify/verifyPinned and the negative cases through the consumer staticlib.
##
## Usage:
##   nim c -r --path:src -d:rustcryptoZakura \
##     examples/zakura-external-circuit/nim/smoke_prf_unit.nim <fixture-dir>

import std/[os, strutils]

import ./zakura_external_prf_unit

proc readBytes(path: string): seq[byte] =
  let text = readFile(path)
  result = newSeq[byte](text.len)
  if text.len > 0:
    copyMem(addr result[0], unsafeAddr text[0], text.len)

proc flipped(bytes: seq[byte], index: int): seq[byte] =
  result = bytes
  result[index] = result[index] xor 1'u8

proc main() =
  if paramCount() < 1:
    quit("usage: smoke_prf_unit <fixture-dir>", 2)
  let directory = paramStr(1)
  let witness = readBytes(directory / "prf-unit-witness.bin")
  let instances = readBytes(directory / "prf-unit-instances.bin")
  doAssert witness.len == ZakuraPrfUnitWitnessLen,
    "witness length " & $witness.len
  doAssert instances.len == 36 + ZakuraPrfUnitPublicValues * ZakuraPrfUnitFieldLen,
    "instances length " & $instances.len

  var prepared = ZakuraExternalPrfUnit.prepare()
  let handle = prepared.handle
  let digest = prepared.vkDigest()
  doAssert digest.len == 32, "vk digest length"
  let encoded = ZakuraExternalPrfUnit.encodeInstances(instances[36 .. ^1])
  doAssert encoded == instances, "instances envelope differs"
  let proof = ZakuraExternalPrfUnit.prove(prepared, witness, instances)
  doAssert proof.len > 0, "empty proof"
  doAssert ZakuraExternalPrfUnit.verify(prepared, proof, instances),
    "honest proof rejected"
  doAssert ZakuraExternalPrfUnit.verifyPinned(prepared, digest, proof, instances),
    "honest pinned proof rejected"

  let wrongPublic = flipped(instances, instances.len - 1)
  doAssert not ZakuraExternalPrfUnit.verify(prepared, proof, wrongPublic),
    "wrong public accepted"

  let tamperedProof = flipped(proof, proof.len div 2)
  var tamperedRejected = false
  try:
    tamperedRejected = not ZakuraExternalPrfUnit.verify(prepared, tamperedProof, instances)
  except ZakuraPrfUnitError:
    tamperedRejected = true
  doAssert tamperedRejected, "tampered proof accepted"

  let wrongDigest = flipped(digest, 0)
  var pinRejected = false
  try:
    discard ZakuraExternalPrfUnit.verifyPinned(prepared, wrongDigest, proof, instances)
  except ZakuraPrfUnitError as error:
    pinRejected = error.status == 23
  doAssert pinRejected, "wrong VK digest accepted"

  prepared.release()
  doAssert releaseStatus(handle) != 0, "double release was accepted"

  echo "circuit_id=0x", toHex(ZakuraPrfUnitCircuitId)
  echo "k=", ZakuraPrfUnitK
  echo "witness_bytes=", witness.len
  echo "public_bytes=", instances.len
  echo "proof_bytes=", proof.len
  echo "honest=verify"
  echo "pinned=verify"
  echo "wrong_public=reject"
  echo "tampered_proof=reject"
  echo "wrong_vk=reject"
  echo "double_release=reject"
  echo "nim_external_prf_unit=PASS"

main()
