## Raw + high-level Nim bindings for the consumer-owned external circuit
## `0x2_0002` (`two-path-u128`, k=14..=15, four public values).
##
## This module wraps the five generated C ABI roots:
##
## `zakura_external_two_path_u128_prepare/prove/verify/verify_pinned/instances`.
##
## The composite `0x2_0003` roots live in `zakura_external_prf.nim`; the single
## PRF `0x2_0004` roots live in `zakura_external_prf_unit.nim`.  All three
## profiles share the same consumer staticlib and process-local handle table,
## but their roots and handles are not interchangeable.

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
  ZakuraExternalTwoPathU128CircuitId* = 0x2_0002'u32
  ZakuraExternalTwoPathU128CircuitVersion* = 1'u32
  ZakuraExternalTwoPathU128K* = 14'u32
  ZakuraExternalTwoPathU128WitnessLen* = 2256
  ZakuraExternalTwoPathU128PublicValues* = 4
  ZakuraExternalTwoPathU128FieldLen* = 32
  ZakuraExternalTwoPathU128MaxProofLen* = 1_048_576

type
  ZakuraExternalTwoPathU128Error* = object of ZakuraExternalConsumerError

  ZakuraExternalTwoPathU128Prepared* = object
    handle*: uint64

  ZakuraExternalTwoPathU128* = object
    ## Type-first namespace for the `0x2_0002` circuit.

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
  var error = newException(ZakuraExternalTwoPathU128Error,
    operation & " failed: " & statusName(status))
  error.status = status
  raise error

proc zakuraTwoPathU128PrepareRaw(k: uint32, handleOut: ptr uint64): cint {.
  cdecl, importc: "zakura_external_two_path_u128_prepare".}

proc zakuraTwoPathU128ProveRaw(
  handle: uint64,
  witness: ptr uint8,
  witnessLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
  proofOut: ptr uint8,
  proofCap: csize_t,
  proofLen: ptr csize_t,
): cint {.cdecl, importc: "zakura_external_two_path_u128_prove".}

proc zakuraTwoPathU128VerifyRaw(
  handle: uint64,
  proof: ptr uint8,
  proofLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
): cint {.cdecl, importc: "zakura_external_two_path_u128_verify".}

proc zakuraTwoPathU128VerifyPinnedRaw(
  handle: uint64,
  vkDigest: ptr uint8,
  vkDigestLen: csize_t,
  proof: ptr uint8,
  proofLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
): cint {.cdecl, importc: "zakura_external_two_path_u128_verify_pinned".}

proc zakuraTwoPathU128InstancesRaw(
  k: uint32,
  values: ptr uint8,
  valuesLen: csize_t,
  outBytes: ptr uint8,
  outCap: csize_t,
  outLen: ptr csize_t,
): cint {.cdecl, importc: "zakura_external_two_path_u128_instances".}

proc bytesPtr(bytes: seq[byte]): ptr uint8 =
  if bytes.len == 0: nil else: unsafeAddr bytes[0]

proc encodeInstances*(values: seq[byte],
                      k: uint32 = ZakuraExternalTwoPathU128K): seq[byte] =
  ## Encodes four packed canonical 32-byte big-endian `Fp` values through the
  ## C ABI.  The output is the canonical `RCZKURIN` envelope.
  if values.len != ZakuraExternalTwoPathU128PublicValues *
      ZakuraExternalTwoPathU128FieldLen:
    raiseStatus(9, "instances values")
  var length: csize_t
  let sized = zakuraTwoPathU128InstancesRaw(
    k, bytesPtr(values), csize_t(values.len), nil, 0, addr length)
  if sized notin [0.cint, 1.cint]:
    raiseStatus(sized, "instances sizing")
  result = newSeq[byte](int(length))
  let status = zakuraTwoPathU128InstancesRaw(
    k, bytesPtr(values), csize_t(values.len),
    bytesPtr(result), csize_t(result.len), addr length)
  if status != 0:
    raiseStatus(status, "instances")
  result.setLen(int(length))

proc prepare*(k: uint32 = ZakuraExternalTwoPathU128K):
    ZakuraExternalTwoPathU128Prepared =
  var handle: uint64
  let status = zakuraTwoPathU128PrepareRaw(k, addr handle)
  if status != 0:
    raiseStatus(status, "prepare")
  ZakuraExternalTwoPathU128Prepared(handle: handle)

proc vkDigest*(prepared: ZakuraExternalTwoPathU128Prepared): seq[byte] =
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

proc paramsDigest*(prepared: ZakuraExternalTwoPathU128Prepared): seq[byte] =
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

proc release*(prepared: var ZakuraExternalTwoPathU128Prepared) =
  if prepared.handle == 0:
    raiseStatus(15, "release")
  discard zakuraReleaseRaw(prepared.handle)
  prepared.handle = 0

proc releaseStatus*(handle: uint64): cint =
  zakuraReleaseRaw(handle)

proc prove*(
  prepared: ZakuraExternalTwoPathU128Prepared,
  witness: seq[byte],
  instances: seq[byte],
): seq[byte] =
  if witness.len != ZakuraExternalTwoPathU128WitnessLen:
    raiseStatus(9, "prove witness")
  var length: csize_t
  let sized = zakuraTwoPathU128ProveRaw(
    prepared.handle, bytesPtr(witness), csize_t(witness.len),
    bytesPtr(instances), csize_t(instances.len), nil, 0, addr length)
  if sized notin [0.cint, 1.cint]:
    raiseStatus(sized, "prove sizing")
  result = newSeq[byte](int(length))
  let status = zakuraTwoPathU128ProveRaw(
    prepared.handle, bytesPtr(witness), csize_t(witness.len),
    bytesPtr(instances), csize_t(instances.len),
    bytesPtr(result), csize_t(result.len), addr length)
  if status != 0:
    raiseStatus(status, "prove")
  result.setLen(int(length))

proc verify*(
  prepared: ZakuraExternalTwoPathU128Prepared,
  proof: seq[byte],
  instances: seq[byte],
): bool =
  let status = zakuraTwoPathU128VerifyRaw(
    prepared.handle, bytesPtr(proof), csize_t(proof.len),
    bytesPtr(instances), csize_t(instances.len))
  case status
  of 0: result = true
  of 8: result = false
  else: raiseStatus(status, "verify")

proc verifyPinned*(
  prepared: ZakuraExternalTwoPathU128Prepared,
  vkDigest: seq[byte],
  proof: seq[byte],
  instances: seq[byte],
): bool =
  let status = zakuraTwoPathU128VerifyPinnedRaw(
    prepared.handle, bytesPtr(vkDigest), csize_t(vkDigest.len),
    bytesPtr(proof), csize_t(proof.len),
    bytesPtr(instances), csize_t(instances.len))
  case status
  of 0: result = true
  of 8: result = false
  else: raiseStatus(status, "verifyPinned")

# Type-first high-level surface (SYW-API-001).
proc prepare*(namespace: typedesc[ZakuraExternalTwoPathU128],
              k: uint32 = ZakuraExternalTwoPathU128K):
    ZakuraExternalTwoPathU128Prepared =
  zakura_external_two_path_u128.prepare(k)

proc prove*(namespace: typedesc[ZakuraExternalTwoPathU128],
            prepared: ZakuraExternalTwoPathU128Prepared,
            witness: seq[byte], instances: seq[byte]): seq[byte] =
  zakura_external_two_path_u128.prove(prepared, witness, instances)

proc verify*(namespace: typedesc[ZakuraExternalTwoPathU128],
             prepared: ZakuraExternalTwoPathU128Prepared,
             proof: seq[byte], instances: seq[byte]): bool =
  zakura_external_two_path_u128.verify(prepared, proof, instances)

proc verifyPinned*(namespace: typedesc[ZakuraExternalTwoPathU128],
                   prepared: ZakuraExternalTwoPathU128Prepared,
                   vkDigest: seq[byte], proof: seq[byte],
                   instances: seq[byte]): bool =
  zakura_external_two_path_u128.verifyPinned(prepared, vkDigest, proof, instances)

proc encodeInstances*(namespace: typedesc[ZakuraExternalTwoPathU128],
                      values: seq[byte],
                      k: uint32 = ZakuraExternalTwoPathU128K): seq[byte] =
  zakura_external_two_path_u128.encodeInstances(values, k)
