## Freestanding Bare Wasm Nim consumer probe for the consumer-owned Pasta/IPA
## migration verify-only profile (`wasm32-unknown-unknown`).
##
## Build compatibility only: the module is linked and statically validated, and
## is NEVER executed in Browser/Node/Wasmer/PocketIC.  The probe references the
## fixed checked-in public fixtures/pins and calls the Nim type-first wrappers
## for single (`0x2_1001` v1) and multi (`0x2_1002` v2) `prepare`, `verify`,
## `verifyPinned`, `encodeInstances` and `release`.  Calls are retained in the
## exported function so section GC keeps the eight verifier roots plus the
## shared release root and drops the unreferenced `_prove` ABI stubs.

import std/os

import ./halo2_kzg_migration_link
import ./halo2_kzg_single
import ./halo2_kzg_multi

const
  FixtureDir = currentSourcePath.parentDir / "../../../tests/fixtures/halo2_kzg_migration"
  SingleProofText = staticRead(FixtureDir / "single_v1.proof")
  SingleInstancesText = staticRead(FixtureDir / "single_v1.instances")
  SingleVkDigestText = staticRead(FixtureDir / "single_v1.vk_digest")
  MultiProofText = staticRead(FixtureDir / "multi_v2.proof")
  MultiInstancesText = staticRead(FixtureDir / "multi_v2.instances")
  MultiVkDigestText = staticRead(FixtureDir / "multi_v2.vk_digest")

proc embeddedBytes(data: string): seq[byte] =
  result = newSeq[byte](data.len)
  if data.len > 0:
    copyMem(addr result[0], unsafeAddr data[0], data.len)

proc hexNibble(c: char): int =
  if c >= '0' and c <= '9':
    ord(c) - ord('0')
  elif c >= 'a' and c <= 'f':
    ord(c) - ord('a') + 10
  elif c >= 'A' and c <= 'F':
    ord(c) - ord('A') + 10
  else:
    -1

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

proc nim_probe_halo2_kzg_migration_verifyonly*(): cint {.
    exportc: "nim_probe_halo2_kzg_migration_verifyonly", cdecl.} =
  let singleProof = embeddedBytes(SingleProofText)
  let singleInstances = embeddedBytes(SingleInstancesText)
  let singleVkDigest = decodeHex(SingleVkDigestText)
  let multiProof = embeddedBytes(MultiProofText)
  let multiInstances = embeddedBytes(MultiInstancesText)
  let multiVkDigest = decodeHex(MultiVkDigestText)

  # Public values are the tail of the canonical RCZKURIN fixture envelope
  # (single: header 32 B + 4 B count + 32 B value; multi: 32 + 2*4 + 4*32).
  let singleValues =
    if singleInstances.len > 36: singleInstances[36 ..< singleInstances.len]
    else: @[]
  let multiValues =
    if multiInstances.len > 40: multiInstances[40 ..< multiInstances.len]
    else: @[]

  var singlePrepared = Halo2KzgSingle.prepare(Halo2KzgSingleK)
  let singleVerified =
    Halo2KzgSingle.verify(singlePrepared, singleProof, singleInstances)
  let singlePinned = Halo2KzgSingle.verifyPinned(
    singlePrepared, singleVkDigest, singleProof, singleInstances)
  let singleEncoded = Halo2KzgSingle.encodeInstances(
    singleValues, Halo2KzgSingleK)
  let singlePinBytes = singleVkDigest.len + singleProof.len + singleInstances.len
  Halo2KzgSingle.release(singlePrepared)

  var multiPrepared = Halo2KzgMulti.prepare(Halo2KzgMultiK)
  let multiVerified =
    Halo2KzgMulti.verify(multiPrepared, multiProof, multiInstances)
  let multiPinned = Halo2KzgMulti.verifyPinned(
    multiPrepared, multiVkDigest, multiProof, multiInstances)
  let multiEncoded = Halo2KzgMulti.encodeInstances(
    multiValues, Halo2KzgMultiK)
  let multiPinBytes = multiVkDigest.len + multiProof.len + multiInstances.len
  Halo2KzgMulti.release(multiPrepared)

  result = cint(
    ord(singleVerified) + ord(singlePinned) +
      ord(singleEncoded.len == singleInstances.len) +
      ord(multiVerified) + ord(multiPinned) +
      ord(multiEncoded.len == multiInstances.len) +
      singlePinBytes + multiPinBytes +
      singleEncoded.len + multiEncoded.len +
      ord(singlePrepared.handle == 0'u64) +
      ord(multiPrepared.handle == 0'u64)
  )
