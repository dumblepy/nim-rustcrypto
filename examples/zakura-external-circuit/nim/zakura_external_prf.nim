## Raw + high-level Nim bindings for the consumer-owned P2 external circuit.
##
## The circuit stays a compile-time Rust `ApprovedCircuit`; this module only
## wraps the five generated C ABI roots:
##
## `zakura_external_prf_prepare/prove/verify/verify_pinned/instances`.
##
## The core `rustcrypto_zakura_release` entry point comes from the normal
## manifest-linked core archive.  Caller buffers are owned by Nim; Rust only
## borrows inputs and writes outputs.

import ./zakura_external_prf_link

# A Rust `staticlib` is self-contained: it already contains the `rustcrypto-ffi`
# zakura objects it was built from.  Linking the separate prebuilt core archive
# in addition would duplicate every core C ABI root (and the two compilations
# use different crate disambiguators), so the consumer manifest above is the
# single method-specific archive for this Nim consumer.  The core manifest and
# `src/rustcrypto` stay untouched.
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
  ZakuraExternalCircuitId* = 0x2_0003'u32
  ZakuraExternalCircuitVersion* = 1'u32
  ZakuraExternalK* = 14'u32
  ZakuraExternalWitnessLen* = 2320
  ZakuraExternalPublicValues* = 6
  ZakuraExternalFieldLen* = 32
  ZakuraExternalMaxProofLen* = 1_048_576

type
  ZakuraExternalError* = object of ZakuraExternalConsumerError

  ZakuraExternalPrepared* = object
    handle*: uint64

  ZakuraExternalPrf* = object
    ## Type-first namespace for the external PRF circuit.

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
  var error = newException(ZakuraExternalError,
    operation & " failed: " & statusName(status))
  error.status = status
  raise error

proc zakuraExternalPrfPrepareRaw(k: uint32, handleOut: ptr uint64): cint {.
  cdecl, importc: "zakura_external_prf_prepare".}

proc zakuraExternalPrfProveRaw(
  handle: uint64,
  witness: ptr uint8,
  witnessLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
  proofOut: ptr uint8,
  proofCap: csize_t,
  proofLen: ptr csize_t,
): cint {.cdecl, importc: "zakura_external_prf_prove".}

proc zakuraExternalPrfVerifyRaw(
  handle: uint64,
  proof: ptr uint8,
  proofLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
): cint {.cdecl, importc: "zakura_external_prf_verify".}

proc zakuraExternalPrfVerifyPinnedRaw(
  handle: uint64,
  vkDigest: ptr uint8,
  vkDigestLen: csize_t,
  proof: ptr uint8,
  proofLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
): cint {.cdecl, importc: "zakura_external_prf_verify_pinned".}

proc zakuraExternalPrfInstancesRaw(
  k: uint32,
  values: ptr uint8,
  valuesLen: csize_t,
  outBytes: ptr uint8,
  outCap: csize_t,
  outLen: ptr csize_t,
): cint {.cdecl, importc: "zakura_external_prf_instances".}

proc bytesPtr(bytes: seq[byte]): ptr uint8 =
  if bytes.len == 0: nil else: unsafeAddr bytes[0]

proc encodeInstances*(values: seq[byte], k: uint32 = ZakuraExternalK): seq[byte] =
  ## Encodes six packed canonical 32-byte big-endian `Fp` values through the
  ## C ABI.  The output is the canonical `RCZKURIN` envelope.
  if values.len != ZakuraExternalPublicValues * ZakuraExternalFieldLen:
    raiseStatus(9, "instances values") # invalid-length
  var length: csize_t
  let sized = zakuraExternalPrfInstancesRaw(
    k, bytesPtr(values), csize_t(values.len), nil, 0, addr length)
  if sized notin [0.cint, 1.cint]:
    raiseStatus(sized, "instances sizing")
  result = newSeq[byte](int(length))
  let status = zakuraExternalPrfInstancesRaw(
    k, bytesPtr(values), csize_t(values.len),
    bytesPtr(result), csize_t(result.len), addr length)
  if status != 0:
    raiseStatus(status, "instances")
  result.setLen(int(length))

proc prepare*(k: uint32 = ZakuraExternalK): ZakuraExternalPrepared =
  var handle: uint64
  let status = zakuraExternalPrfPrepareRaw(k, addr handle)
  if status != 0:
    raiseStatus(status, "prepare")
  ZakuraExternalPrepared(handle: handle)

proc vkDigest*(prepared: ZakuraExternalPrepared): seq[byte] =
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

proc paramsDigest*(prepared: ZakuraExternalPrepared): seq[byte] =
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

proc release*(prepared: var ZakuraExternalPrepared) =
  ## Releases through the core manifest-linked entry point.  A second release
  ## returns a non-zero status (invalid parameter) instead of panicking.
  if prepared.handle == 0:
    raiseStatus(15, "release")
  discard zakuraReleaseRaw(prepared.handle)
  prepared.handle = 0

proc releaseStatus*(handle: uint64): cint =
  ## Exposed for the double-release negative test.
  zakuraReleaseRaw(handle)

proc prove*(
  prepared: ZakuraExternalPrepared,
  witness: seq[byte],
  instances: seq[byte],
): seq[byte] =
  if witness.len != ZakuraExternalWitnessLen:
    raiseStatus(9, "prove witness")
  var length: csize_t
  let sized = zakuraExternalPrfProveRaw(
    prepared.handle, bytesPtr(witness), csize_t(witness.len),
    bytesPtr(instances), csize_t(instances.len), nil, 0, addr length)
  if sized notin [0.cint, 1.cint]:
    raiseStatus(sized, "prove sizing")
  result = newSeq[byte](int(length))
  let status = zakuraExternalPrfProveRaw(
    prepared.handle, bytesPtr(witness), csize_t(witness.len),
    bytesPtr(instances), csize_t(instances.len),
    bytesPtr(result), csize_t(result.len), addr length)
  if status != 0:
    raiseStatus(status, "prove")
  result.setLen(int(length))

proc verify*(
  prepared: ZakuraExternalPrepared,
  proof: seq[byte],
  instances: seq[byte],
): bool =
  let status = zakuraExternalPrfVerifyRaw(
    prepared.handle, bytesPtr(proof), csize_t(proof.len),
    bytesPtr(instances), csize_t(instances.len))
  case status
  of 0: result = true
  of 8: result = false
  else: raiseStatus(status, "verify")

proc verifyPinned*(
  prepared: ZakuraExternalPrepared,
  vkDigest: seq[byte],
  proof: seq[byte],
  instances: seq[byte],
): bool =
  let status = zakuraExternalPrfVerifyPinnedRaw(
    prepared.handle, bytesPtr(vkDigest), csize_t(vkDigest.len),
    bytesPtr(proof), csize_t(proof.len),
    bytesPtr(instances), csize_t(instances.len))
  case status
  of 0: result = true
  of 8: result = false
  else: raiseStatus(status, "verifyPinned")

# Type-first high-level surface (SYW-API-001): `ZakuraExternalPrf.prepare`,
# `.prove`, `.verify`, `.verifyPinned`, `.encodeInstances`.
proc prepare*(namespace: typedesc[ZakuraExternalPrf],
              k: uint32 = ZakuraExternalK): ZakuraExternalPrepared =
  zakura_external_prf.prepare(k)

proc prove*(namespace: typedesc[ZakuraExternalPrf],
            prepared: ZakuraExternalPrepared,
            witness: seq[byte], instances: seq[byte]): seq[byte] =
  zakura_external_prf.prove(prepared, witness, instances)

proc verify*(namespace: typedesc[ZakuraExternalPrf],
             prepared: ZakuraExternalPrepared,
             proof: seq[byte], instances: seq[byte]): bool =
  zakura_external_prf.verify(prepared, proof, instances)

proc verifyPinned*(namespace: typedesc[ZakuraExternalPrf],
                   prepared: ZakuraExternalPrepared,
                   vkDigest: seq[byte], proof: seq[byte],
                   instances: seq[byte]): bool =
  zakura_external_prf.verifyPinned(prepared, vkDigest, proof, instances)

proc encodeInstances*(namespace: typedesc[ZakuraExternalPrf],
                      values: seq[byte],
                      k: uint32 = ZakuraExternalK): seq[byte] =
  zakura_external_prf.encodeInstances(values, k)
