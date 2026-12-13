## Native Nim C ABI smoke for the P2 external PRF circuit.
##
## Reads `witness.bin` and `instances.bin` from a fixture directory produced by
## the Node/Worker smoke, then runs prepare -> prove -> verify/verifyPinned and
## the negative cases through the consumer staticlib.
##
## Usage:
##   nim c -r --path:src -d:rustcryptoZakura \
##     examples/zakura-external-circuit/nim/smoke.nim <fixture-dir>

import std/[os, strutils]

import ./zakura_external_prf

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
    quit("usage: smoke <fixture-dir>", 2)
  let directory = paramStr(1)
  let witness = readBytes(directory / "witness.bin")
  let instances = readBytes(directory / "instances.bin")
  doAssert witness.len == ZakuraExternalWitnessLen,
    "witness length " & $witness.len
  doAssert instances.len == 36 + ZakuraExternalPublicValues * ZakuraExternalFieldLen,
    "instances length " & $instances.len

  var prepared = ZakuraExternalPrf.prepare()
  let handle = prepared.handle
  let digest = prepared.vkDigest()
  doAssert digest.len == ZakuraExternalFieldLen, "vk digest length"
  let proof = ZakuraExternalPrf.prove(prepared, witness, instances)
  doAssert proof.len > 0, "empty proof"
  doAssert ZakuraExternalPrf.verify(prepared, proof, instances),
    "honest proof rejected"
  doAssert ZakuraExternalPrf.verifyPinned(prepared, digest, proof, instances),
    "honest pinned proof rejected"

  let wrongPublic = flipped(instances, instances.len - 1)
  doAssert not ZakuraExternalPrf.verify(prepared, proof, wrongPublic),
    "wrong public accepted"

  let tamperedProof = flipped(proof, proof.len div 2)
  var tamperedRejected = false
  try:
    tamperedRejected = not ZakuraExternalPrf.verify(prepared, tamperedProof, instances)
  except ZakuraExternalError:
    tamperedRejected = true
  doAssert tamperedRejected, "tampered proof accepted"

  let wrongDigest = flipped(digest, 0)
  var pinRejected = false
  try:
    discard ZakuraExternalPrf.verifyPinned(prepared, wrongDigest, proof, instances)
  except ZakuraExternalError as error:
    pinRejected = error.status == 23
  doAssert pinRejected, "wrong VK digest accepted"

  prepared.release()
  doAssert releaseStatus(handle) != 0, "double release was accepted"

  echo "circuit_id=", ZakuraExternalCircuitId
  echo "k=", ZakuraExternalK
  echo "witness_bytes=", witness.len
  echo "public_bytes=", instances.len
  echo "proof_bytes=", proof.len
  echo "honest=verify"
  echo "pinned=verify"
  echo "wrong_public=reject"
  echo "tampered_proof=reject"
  echo "wrong_vk=reject"
  echo "double_release=reject"
  echo "nim_external_prf=PASS"

main()
