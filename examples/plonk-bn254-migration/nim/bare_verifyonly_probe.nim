## Freestanding Bare Wasm final-link probe for the consumer-owned PLONK/BN254
## -> Pasta IPA migration verify-only profile (`wasm32-unknown-unknown`).
## Link-only compatibility; never executed in Browser/Node/Wasmer.

import std/os

import ./plonk_bn254_migration_link
import ./plonk_bn254_migration

const
  FixtureDir = currentSourcePath.parentDir / "../../../tests/fixtures/plonk_bn254_migration"
  AddProofText = staticRead(FixtureDir / "add_v1.proof")
  AddInstancesText = staticRead(FixtureDir / "add_v1.instances")
  AddVkText = staticRead(FixtureDir / "add_v1.vk_digest")
  MulAddProofText = staticRead(FixtureDir / "mul_add_v1.proof")
  MulAddInstancesText = staticRead(FixtureDir / "mul_add_v1.instances")
  MulAddVkText = staticRead(FixtureDir / "mul_add_v1.vk_digest")
  U128ProofText = staticRead(FixtureDir / "u128_conservation_v1.proof")
  U128InstancesText = staticRead(FixtureDir / "u128_conservation_v1.instances")
  U128VkText = staticRead(FixtureDir / "u128_conservation_v1.vk_digest")

proc embeddedBytes(data: string): seq[byte] =
  result = newSeq[byte](data.len)
  if data.len > 0:
    copyMem(addr result[0], unsafeAddr data[0], data.len)

proc hexNibble(c: char): int =
  if c >= '0' and c <= '9': ord(c) - ord('0')
  elif c >= 'a' and c <= 'f': ord(c) - ord('a') + 10
  elif c >= 'A' and c <= 'F': ord(c) - ord('A') + 10
  else: -1

proc decodeHex(text: string): seq[byte] =
  var limit = text.len
  while limit > 0 and text[limit - 1] in {'\n', '\r', ' ', '\t'}:
    dec limit
  if limit mod 2 != 0:
    return @[]
  result = newSeq[byte](limit div 2)
  for index in 0 ..< result.len:
    let high = hexNibble(text[2 * index])
    let low = hexNibble(text[2 * index + 1])
    if high < 0 or low < 0:
      return @[]
    result[index] = byte((high shl 4) or low)

proc nim_probe_plonk_bn254_migration_verifyonly*(): cint {.
    exportc: "nim_probe_plonk_bn254_migration_verifyonly", cdecl.} =
  let addProof = embeddedBytes(AddProofText)
  let addInstances = embeddedBytes(AddInstancesText)
  let addVk = decodeHex(AddVkText)
  let mulProof = embeddedBytes(MulAddProofText)
  let mulInstances = embeddedBytes(MulAddInstancesText)
  let mulVk = decodeHex(MulAddVkText)
  let u128Proof = embeddedBytes(U128ProofText)
  let u128Instances = embeddedBytes(U128InstancesText)
  let u128Vk = decodeHex(U128VkText)

  var addPrepared = PlonkBn254AddIpa.prepare(PlonkBn254AddK)
  let addVerified = PlonkBn254AddIpa.verify(addPrepared, addProof, addInstances)
  let addPinned = PlonkBn254AddIpa.verifyPinned(
    addPrepared, addVk, addProof, addInstances)
  let addEncoded = PlonkBn254AddIpa.encodeInstances(
    addInstances[36 ..< addInstances.len], PlonkBn254AddK)
  PlonkBn254AddIpa.release(addPrepared)

  var mulPrepared = PlonkBn254MulAddIpa.prepare(PlonkBn254MulAddK)
  let mulVerified = PlonkBn254MulAddIpa.verify(mulPrepared, mulProof, mulInstances)
  let mulPinned = PlonkBn254MulAddIpa.verifyPinned(
    mulPrepared, mulVk, mulProof, mulInstances)
  let mulEncoded = PlonkBn254MulAddIpa.encodeInstances(
    mulInstances[36 ..< mulInstances.len], PlonkBn254MulAddK)
  PlonkBn254MulAddIpa.release(mulPrepared)

  var u128Prepared = PlonkBn254U128ConservationIpa.prepare(PlonkBn254U128K)
  let u128Verified = PlonkBn254U128ConservationIpa.verify(
    u128Prepared, u128Proof, u128Instances)
  let u128Pinned = PlonkBn254U128ConservationIpa.verifyPinned(
    u128Prepared, u128Vk, u128Proof, u128Instances)
  let u128Encoded = PlonkBn254U128ConservationIpa.encodeInstances(
    u128Instances[40 ..< u128Instances.len], PlonkBn254U128K)
  PlonkBn254U128ConservationIpa.release(u128Prepared)

  result = cint(
    ord(addVerified) + ord(addPinned) +
      ord(addEncoded.len == addInstances.len) +
      ord(mulVerified) + ord(mulPinned) +
      ord(mulEncoded.len == mulInstances.len) +
      ord(u128Verified) + ord(u128Pinned) +
      ord(u128Encoded.len == u128Instances.len) +
      addVk.len + mulVk.len + u128Vk.len +
      addEncoded.len + mulEncoded.len + u128Encoded.len +
      ord(addPrepared.handle == 0'u64) +
      ord(mulPrepared.handle == 0'u64) +
      ord(u128Prepared.handle == 0'u64)
  )
