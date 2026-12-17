## Raw + high-level type-first Nim bindings for the consumer-owned Pasta/IPA
## migration circuit `0x2_1001` (`single`, k=8..=10, one public value).
##
## The circuit stays a compile-time Rust `ApprovedCircuit`; this module wraps
## the five generated C ABI roots:
## `zakura_halo2_kzg_single_{prepare,prove,verify,verify_pinned,instances}`.
## Caller buffers are owned by Nim; Rust only borrows inputs and writes
## outputs.  Status codes are raised as exceptions carrying `status`.

import ./halo2_kzg_migration_link

proc zakuraReleaseRaw*(handle: uint64): cint {.
  cdecl, importc: "rustcrypto_zakura_release".}

proc zakuraHandleDigestRaw(
  handle: uint64,
  kind: uint32,
  outBytes: ptr uint8,
  outCap: csize_t,
  outLen: ptr csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_handle_digest".}

proc zakuraHalo2KzgSinglePrepareRaw(k: uint32, handleOut: ptr uint64): cint {.
  cdecl, importc: "zakura_halo2_kzg_single_prepare".}

proc zakuraHalo2KzgSingleProveRaw*(
  handle: uint64,
  witness: ptr uint8,
  witnessLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
  proofOut: ptr uint8,
  proofCap: csize_t,
  proofLen: ptr csize_t,
): cint {.cdecl, importc: "zakura_halo2_kzg_single_prove".}

proc zakuraHalo2KzgSingleVerifyRaw(
  handle: uint64,
  proof: ptr uint8,
  proofLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
): cint {.cdecl, importc: "zakura_halo2_kzg_single_verify".}

proc zakuraHalo2KzgSingleVerifyPinnedRaw(
  handle: uint64,
  vkDigest: ptr uint8,
  vkDigestLen: csize_t,
  proof: ptr uint8,
  proofLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
): cint {.cdecl, importc: "zakura_halo2_kzg_single_verify_pinned".}

proc zakuraHalo2KzgSingleInstancesRaw(
  k: uint32,
  values: ptr uint8,
  valuesLen: csize_t,
  outBytes: ptr uint8,
  outCap: csize_t,
  outLen: ptr csize_t,
): cint {.cdecl, importc: "zakura_halo2_kzg_single_instances".}

const
  Halo2KzgSingleCircuitId* = 0x2_1001'u32
  Halo2KzgSingleCircuitVersion* = 1'u32
  Halo2KzgSingleK* = 8'u32
  Halo2KzgSingleKMin* = 8'u32
  Halo2KzgSingleKMax* = 10'u32
  Halo2KzgSingleWitnessLen* = 32
  Halo2KzgSinglePublicValues* = 1
  Halo2KzgSingleFieldLen* = 32
  Halo2KzgSingleInstancesLen* = 68
  Halo2KzgSingleProofLen* = 1280
  Halo2KzgSingleMaxProofLen* = 1_048_576
  Halo2KzgSingleInstanceColumns* = [1]

type
  Halo2KzgSingleError* = object of Halo2KzgMigrationError

  Halo2KzgSinglePrepared* = object
    handle*: uint64

  Halo2KzgSingle* = object
    ## Type-first namespace for the `0x2_1001` migrated single circuit.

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
  var error = newException(Halo2KzgSingleError,
    operation & " failed: " & statusName(status))
  error.status = status
  raise error

proc bytesPtr(bytes: seq[byte]): ptr uint8 =
  if bytes.len == 0: nil else: unsafeAddr bytes[0]

proc prepareImpl(k: uint32): Halo2KzgSinglePrepared =
  var handle: uint64
  let status = zakuraHalo2KzgSinglePrepareRaw(k, addr handle)
  if status != 0:
    raiseStatus(status, "prepare")
  Halo2KzgSinglePrepared(handle: handle)

proc proveImpl(prepared: Halo2KzgSinglePrepared,
               witness, instances: seq[byte]): seq[byte] =
  when defined(halo2KzgMigrationVerifyOnly):
    # Verify-only profile: the C ABI prove root is an unconditional
    # unsupported stub (status 27).  No witness length/canonicality check,
    # decoding, zeroization, output allocation, or entropy request occurs;
    # the raw stub is called with a null output so the status is observed
    # without any partial output write.
    var length: csize_t = 0
    let status = zakuraHalo2KzgSingleProveRaw(
      prepared.handle, bytesPtr(witness), csize_t(witness.len),
      bytesPtr(instances), csize_t(instances.len), nil, 0, addr length)
    if status == 0:
      raiseStatus(25, "prove unsupported stub unexpectedly succeeded")
    raiseStatus(status, "prove")
    result = @[]
  else:
    if witness.len != Halo2KzgSingleWitnessLen:
      raiseStatus(9, "prove witness")
    var length: csize_t
    let sized = zakuraHalo2KzgSingleProveRaw(
      prepared.handle, bytesPtr(witness), csize_t(witness.len),
      bytesPtr(instances), csize_t(instances.len), nil, 0, addr length)
    if sized notin [0.cint, 1.cint]:
      raiseStatus(sized, "prove sizing")
    result = newSeq[byte](int(length))
    let status = zakuraHalo2KzgSingleProveRaw(
      prepared.handle, bytesPtr(witness), csize_t(witness.len),
      bytesPtr(instances), csize_t(instances.len),
      bytesPtr(result), csize_t(result.len), addr length)
    if status != 0:
      raiseStatus(status, "prove")
    result.setLen(int(length))

proc verifyImpl(prepared: Halo2KzgSinglePrepared,
                proof, instances: seq[byte]): bool =
  let status = zakuraHalo2KzgSingleVerifyRaw(
    prepared.handle, bytesPtr(proof), csize_t(proof.len),
    bytesPtr(instances), csize_t(instances.len))
  case status
  of 0: result = true
  of 8: result = false
  else: raiseStatus(status, "verify")

proc verifyPinnedImpl(prepared: Halo2KzgSinglePrepared,
                      vkDigest, proof, instances: seq[byte]): bool =
  let status = zakuraHalo2KzgSingleVerifyPinnedRaw(
    prepared.handle, bytesPtr(vkDigest), csize_t(vkDigest.len),
    bytesPtr(proof), csize_t(proof.len),
    bytesPtr(instances), csize_t(instances.len))
  case status
  of 0: result = true
  of 8: result = false
  else: raiseStatus(status, "verifyPinned")

proc encodeInstancesImpl(values: seq[byte], k: uint32): seq[byte] =
  if values.len != Halo2KzgSinglePublicValues * Halo2KzgSingleFieldLen:
    raiseStatus(9, "instances values")
  var length: csize_t
  let sized = zakuraHalo2KzgSingleInstancesRaw(
    k, bytesPtr(values), csize_t(values.len), nil, 0, addr length)
  if sized notin [0.cint, 1.cint]:
    raiseStatus(sized, "instances sizing")
  result = newSeq[byte](int(length))
  let status = zakuraHalo2KzgSingleInstancesRaw(
    k, bytesPtr(values), csize_t(values.len),
    bytesPtr(result), csize_t(result.len), addr length)
  if status != 0:
    raiseStatus(status, "instances")
  result.setLen(int(length))

proc vkDigest*(prepared: Halo2KzgSinglePrepared): seq[byte] =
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

proc paramsDigest*(prepared: Halo2KzgSinglePrepared): seq[byte] =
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

proc releaseImpl(prepared: var Halo2KzgSinglePrepared) =
  if prepared.handle == 0:
    raiseStatus(15, "release")
  let handle = prepared.handle
  prepared.handle = 0
  let status = zakuraReleaseRaw(handle)
  if status != 0:
    raiseStatus(status, "release")

proc releaseStatusImpl(handle: uint64): cint =
  ## Exposed through the typedesc surface for double-release/stale tests.
  zakuraReleaseRaw(handle)

# Type-first high-level surface (SYW-API-001).
proc prepare*(T: typedesc[Halo2KzgSingle],
              k: uint32 = Halo2KzgSingleK): Halo2KzgSinglePrepared =
  prepareImpl(k)

proc prove*(T: typedesc[Halo2KzgSingle],
            prepared: Halo2KzgSinglePrepared,
            witness: seq[byte], instances: seq[byte]): seq[byte] =
  proveImpl(prepared, witness, instances)

proc verify*(T: typedesc[Halo2KzgSingle],
             prepared: Halo2KzgSinglePrepared,
             proof: seq[byte], instances: seq[byte]): bool =
  verifyImpl(prepared, proof, instances)

proc verifyPinned*(T: typedesc[Halo2KzgSingle],
                   prepared: Halo2KzgSinglePrepared,
                   vkDigest: seq[byte], proof: seq[byte],
                   instances: seq[byte]): bool =
  verifyPinnedImpl(prepared, vkDigest, proof, instances)

proc encodeInstances*(T: typedesc[Halo2KzgSingle],
                      values: seq[byte],
                      k: uint32 = Halo2KzgSingleK): seq[byte] =
  encodeInstancesImpl(values, k)

proc release*(T: typedesc[Halo2KzgSingle],
              prepared: var Halo2KzgSinglePrepared) =
  releaseImpl(prepared)

proc releaseStatus*(T: typedesc[Halo2KzgSingle], handle: uint64): cint =
  releaseStatusImpl(handle)
