## Raw + high-level Nim bindings for the consumer-owned P2 single-PRF circuit
## (`0x2_0004`, k=8).
##
## This module wraps the five generated C ABI roots:
##
## `zakura_external_prf_unit_prepare/prove/verify/verify_pinned/instances`.
##
## The composite `0x2_0003` roots live in `zakura_external_prf.nim`; both
## profiles share the same consumer staticlib and process-local handle table but
## handles and instances are not interchangeable.

import ./zakura_external_prf_link

proc zakuraReleaseRaw*(handle: uint64): cint {.
  cdecl, importc: "rustcrypto_zakura_release".}

proc zakuraHandleDigestRaw(
  handle: uint64,
  kind: uint32,
  outBytes: ptr uint8,
  outCap: csize_t,
  outLen: ptr csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_handle_digest".}

const
  ZakuraPrfUnitCircuitId* = 0x2_0004'u32
  ZakuraPrfUnitCircuitVersion* = 1'u32
  ZakuraPrfUnitK* = 8'u32
  ZakuraPrfUnitWitnessLen* = 96
  ZakuraPrfUnitPublicValues* = 1
  ZakuraPrfUnitFieldLen* = 32
  ZakuraPrfUnitMaxProofLen* = 1_048_576

type
  ZakuraPrfUnitError* = object of ZakuraExternalConsumerError

  ZakuraPrfUnitPrepared* = object
    handle*: uint64

  ZakuraExternalPrfUnit* = object
    ## Type-first namespace for the `0x2_0004` circuit.

proc statusName(status: cint): string =
  case status
  of 0: "ok"
  of 1: "null-output"
  of 2: "output-too-short"
  of 3: "null-input-with-data"
  of 8: "verification-failed"
  of 9: "invalid-length"
  of 15: "invalid-parameter"
  of 19: "random-failed"
  of 20: "invalid-field-element"
  of 22: "invalid-proof-format"
  of 23: "invalid-verifying-key"
  of 24: "invalid-public-input-count"
  of 25: "invalid-circuit-data"
  of 26: "invalid-witness"
  of 27: "unsupported-profile"
  of 28: "resource-limit"
  of 32: "version-mismatch"
  else: "status-" & $status

proc raiseStatus(status: cint, operation: string) {.noinline.} =
  var error = newException(ZakuraPrfUnitError,
    operation & " failed: " & statusName(status))
  error.status = status
  raise error

proc zakuraPrfUnitPrepareRaw(k: uint32, handleOut: ptr uint64): cint {.
  cdecl, importc: "zakura_external_prf_unit_prepare".}

proc zakuraPrfUnitProveRaw(
  handle: uint64,
  witness: ptr uint8,
  witnessLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
  proofOut: ptr uint8,
  proofCap: csize_t,
  proofLen: ptr csize_t,
): cint {.cdecl, importc: "zakura_external_prf_unit_prove".}

proc zakuraPrfUnitVerifyRaw(
  handle: uint64,
  proof: ptr uint8,
  proofLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
): cint {.cdecl, importc: "zakura_external_prf_unit_verify".}

proc zakuraPrfUnitVerifyPinnedRaw(
  handle: uint64,
  vkDigest: ptr uint8,
  vkDigestLen: csize_t,
  proof: ptr uint8,
  proofLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
): cint {.cdecl, importc: "zakura_external_prf_unit_verify_pinned".}

proc zakuraPrfUnitInstancesRaw(
  k: uint32,
  value: ptr uint8,
  valueLen: csize_t,
  outBytes: ptr uint8,
  outCap: csize_t,
  outLen: ptr csize_t,
): cint {.cdecl, importc: "zakura_external_prf_unit_instances".}

proc bytesPtr(bytes: seq[byte]): ptr uint8 =
  if bytes.len == 0: nil else: unsafeAddr bytes[0]

proc encodeInstances*(value: seq[byte], k: uint32 = ZakuraPrfUnitK): seq[byte] =
  ## Encodes one canonical 32-byte big-endian `Fp` value into the canonical
  ## `RCZKURIN` envelope through the C ABI.
  if value.len != ZakuraPrfUnitFieldLen:
    raiseStatus(9, "instances value") # invalid-length
  var length: csize_t
  let sized = zakuraPrfUnitInstancesRaw(
    k, bytesPtr(value), csize_t(value.len), nil, 0, addr length)
  if sized notin [0.cint, 1.cint]:
    raiseStatus(sized, "instances sizing")
  result = newSeq[byte](int(length))
  let status = zakuraPrfUnitInstancesRaw(
    k, bytesPtr(value), csize_t(value.len),
    bytesPtr(result), csize_t(result.len), addr length)
  if status != 0:
    raiseStatus(status, "instances")
  result.setLen(int(length))

proc prepare*(k: uint32 = ZakuraPrfUnitK): ZakuraPrfUnitPrepared =
  var handle: uint64
  let status = zakuraPrfUnitPrepareRaw(k, addr handle)
  if status != 0:
    raiseStatus(status, "prepare")
  ZakuraPrfUnitPrepared(handle: handle)

proc vkDigest*(prepared: ZakuraPrfUnitPrepared): seq[byte] =
  ## 32-byte pinned verifying-key digest (DigestKind::VerifyingKey == 1).
  var length: csize_t
  let sized = zakuraHandleDigestRaw(prepared.handle, 1'u32, nil, 0, addr length)
  if sized notin [0.cint, 1.cint]:
    raiseStatus(sized, "vkDigest sizing")
  result = newSeq[byte](int(length))
  let status = zakuraHandleDigestRaw(
    prepared.handle, 1'u32, bytesPtr(result), csize_t(result.len), addr length)
  if status != 0:
    raiseStatus(status, "vkDigest")
  result.setLen(int(length))

proc paramsDigest*(prepared: ZakuraPrfUnitPrepared): seq[byte] =
  ## 32-byte deterministic params digest (DigestKind::Params == 0).
  var length: csize_t
  let sized = zakuraHandleDigestRaw(prepared.handle, 0'u32, nil, 0, addr length)
  if sized notin [0.cint, 1.cint]:
    raiseStatus(sized, "paramsDigest sizing")
  result = newSeq[byte](int(length))
  let status = zakuraHandleDigestRaw(
    prepared.handle, 0'u32, bytesPtr(result), csize_t(result.len), addr length)
  if status != 0:
    raiseStatus(status, "paramsDigest")
  result.setLen(int(length))

proc release*(prepared: var ZakuraPrfUnitPrepared) =
  ## Releases through the shared core entry point. A second release returns a
  ## non-zero status instead of panicking.
  if prepared.handle == 0:
    raiseStatus(15, "release")
  discard zakuraReleaseRaw(prepared.handle)
  prepared.handle = 0

proc releaseStatus*(handle: uint64): cint =
  zakuraReleaseRaw(handle)

proc prove*(
  prepared: ZakuraPrfUnitPrepared,
  witness: seq[byte],
  instances: seq[byte],
): seq[byte] =
  if witness.len != ZakuraPrfUnitWitnessLen:
    raiseStatus(9, "prove witness")
  var length: csize_t
  let sized = zakuraPrfUnitProveRaw(
    prepared.handle, bytesPtr(witness), csize_t(witness.len),
    bytesPtr(instances), csize_t(instances.len), nil, 0, addr length)
  if sized notin [0.cint, 1.cint]:
    raiseStatus(sized, "prove sizing")
  result = newSeq[byte](int(length))
  let status = zakuraPrfUnitProveRaw(
    prepared.handle, bytesPtr(witness), csize_t(witness.len),
    bytesPtr(instances), csize_t(instances.len),
    bytesPtr(result), csize_t(result.len), addr length)
  if status != 0:
    raiseStatus(status, "prove")
  result.setLen(int(length))

proc verify*(
  prepared: ZakuraPrfUnitPrepared,
  proof: seq[byte],
  instances: seq[byte],
): bool =
  let status = zakuraPrfUnitVerifyRaw(
    prepared.handle, bytesPtr(proof), csize_t(proof.len),
    bytesPtr(instances), csize_t(instances.len))
  case status
  of 0: result = true
  of 8: result = false
  else: raiseStatus(status, "verify")

proc verifyPinned*(
  prepared: ZakuraPrfUnitPrepared,
  vkDigest: seq[byte],
  proof: seq[byte],
  instances: seq[byte],
): bool =
  let status = zakuraPrfUnitVerifyPinnedRaw(
    prepared.handle, bytesPtr(vkDigest), csize_t(vkDigest.len),
    bytesPtr(proof), csize_t(proof.len),
    bytesPtr(instances), csize_t(instances.len))
  case status
  of 0: result = true
  of 8: result = false
  else: raiseStatus(status, "verifyPinned")

# Type-first high-level surface (SYW-API-001).
proc prepare*(namespace: typedesc[ZakuraExternalPrfUnit],
              k: uint32 = ZakuraPrfUnitK): ZakuraPrfUnitPrepared =
  zakura_external_prf_unit.prepare(k)

proc prove*(namespace: typedesc[ZakuraExternalPrfUnit],
            prepared: ZakuraPrfUnitPrepared,
            witness: seq[byte], instances: seq[byte]): seq[byte] =
  zakura_external_prf_unit.prove(prepared, witness, instances)

proc verify*(namespace: typedesc[ZakuraExternalPrfUnit],
             prepared: ZakuraPrfUnitPrepared,
             proof: seq[byte], instances: seq[byte]): bool =
  zakura_external_prf_unit.verify(prepared, proof, instances)

proc verifyPinned*(namespace: typedesc[ZakuraExternalPrfUnit],
                   prepared: ZakuraPrfUnitPrepared,
                   vkDigest: seq[byte], proof: seq[byte],
                   instances: seq[byte]): bool =
  zakura_external_prf_unit.verifyPinned(prepared, vkDigest, proof, instances)

proc encodeInstances*(namespace: typedesc[ZakuraExternalPrfUnit],
                      value: seq[byte],
                      k: uint32 = ZakuraPrfUnitK): seq[byte] =
  zakura_external_prf_unit.encodeInstances(value, k)
