## Raw + high-level type-first Nim bindings for the consumer-owned Pasta/IPA
## migration circuit `0x2_1002` revision 2 (`multi`, common 256-row statement
## with 16-bit range constraints, k=10..=12, two columns of two public values
## each).
##
## The circuit stays a compile-time Rust `ApprovedCircuit`; this module wraps
## the five generated C ABI roots:
## `zakura_halo2_kzg_multi_{prepare,prove,verify,verify_pinned,instances}`.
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

proc zakuraHalo2KzgMultiPrepareRaw(k: uint32, handleOut: ptr uint64): cint {.
  cdecl, importc: "zakura_halo2_kzg_multi_prepare".}

proc zakuraHalo2KzgMultiProveRaw*(
  handle: uint64,
  witness: ptr uint8,
  witnessLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
  proofOut: ptr uint8,
  proofCap: csize_t,
  proofLen: ptr csize_t,
): cint {.cdecl, importc: "zakura_halo2_kzg_multi_prove".}

proc zakuraHalo2KzgMultiVerifyRaw(
  handle: uint64,
  proof: ptr uint8,
  proofLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
): cint {.cdecl, importc: "zakura_halo2_kzg_multi_verify".}

proc zakuraHalo2KzgMultiVerifyPinnedRaw(
  handle: uint64,
  vkDigest: ptr uint8,
  vkDigestLen: csize_t,
  proof: ptr uint8,
  proofLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
): cint {.cdecl, importc: "zakura_halo2_kzg_multi_verify_pinned".}

proc zakuraHalo2KzgMultiInstancesRaw(
  k: uint32,
  values: ptr uint8,
  valuesLen: csize_t,
  outBytes: ptr uint8,
  outCap: csize_t,
  outLen: ptr csize_t,
): cint {.cdecl, importc: "zakura_halo2_kzg_multi_instances".}

const
  Halo2KzgMultiCircuitId* = 0x2_1002'u32
  Halo2KzgMultiCircuitVersion* = 2'u32
  Halo2KzgMultiK* = 10'u32
  Halo2KzgMultiKMin* = 10'u32
  Halo2KzgMultiKMax* = 12'u32
  Halo2KzgMultiWitnessLen* = 32
  Halo2KzgMultiPublicValues* = 4
  Halo2KzgMultiFieldLen* = 32
  Halo2KzgMultiInstancesLen* = 168
  Halo2KzgMultiProofLen* = 3008
  Halo2KzgMultiMaxProofLen* = 1_048_576
  Halo2KzgMultiInstanceColumns* = [2, 2]

type
  Halo2KzgMultiError* = object of Halo2KzgMigrationError

  Halo2KzgMultiPrepared* = object
    handle*: uint64

  Halo2KzgMulti* = object
    ## Type-first namespace for the `0x2_1002` revision-2 migrated multi circuit.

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
  var error = newException(Halo2KzgMultiError,
    operation & " failed: " & statusName(status))
  error.status = status
  raise error

proc bytesPtr(bytes: seq[byte]): ptr uint8 =
  if bytes.len == 0: nil else: unsafeAddr bytes[0]

proc prepareImpl(k: uint32): Halo2KzgMultiPrepared =
  var handle: uint64
  let status = zakuraHalo2KzgMultiPrepareRaw(k, addr handle)
  if status != 0:
    raiseStatus(status, "prepare")
  Halo2KzgMultiPrepared(handle: handle)

proc proveImpl(prepared: Halo2KzgMultiPrepared,
               witness, instances: seq[byte]): seq[byte] =
  when defined(halo2KzgMigrationVerifyOnly):
    # Verify-only profile: the C ABI prove root is an unconditional
    # unsupported stub (status 27).  No witness length/canonicality check,
    # decoding, zeroization, output allocation, or entropy request occurs;
    # the raw stub is called with a null output so the status is observed
    # without any partial output write.
    var length: csize_t = 0
    let status = zakuraHalo2KzgMultiProveRaw(
      prepared.handle, bytesPtr(witness), csize_t(witness.len),
      bytesPtr(instances), csize_t(instances.len), nil, 0, addr length)
    if status == 0:
      raiseStatus(25, "prove unsupported stub unexpectedly succeeded")
    raiseStatus(status, "prove")
    result = @[]
  else:
    if witness.len != Halo2KzgMultiWitnessLen:
      raiseStatus(9, "prove witness")
    var length: csize_t
    let sized = zakuraHalo2KzgMultiProveRaw(
      prepared.handle, bytesPtr(witness), csize_t(witness.len),
      bytesPtr(instances), csize_t(instances.len), nil, 0, addr length)
    if sized notin [0.cint, 1.cint]:
      raiseStatus(sized, "prove sizing")
    result = newSeq[byte](int(length))
    let status = zakuraHalo2KzgMultiProveRaw(
      prepared.handle, bytesPtr(witness), csize_t(witness.len),
      bytesPtr(instances), csize_t(instances.len),
      bytesPtr(result), csize_t(result.len), addr length)
    if status != 0:
      raiseStatus(status, "prove")
    result.setLen(int(length))

proc verifyImpl(prepared: Halo2KzgMultiPrepared,
                proof, instances: seq[byte]): bool =
  let status = zakuraHalo2KzgMultiVerifyRaw(
    prepared.handle, bytesPtr(proof), csize_t(proof.len),
    bytesPtr(instances), csize_t(instances.len))
  case status
  of 0: result = true
  of 8: result = false
  else: raiseStatus(status, "verify")

proc verifyPinnedImpl(prepared: Halo2KzgMultiPrepared,
                      vkDigest, proof, instances: seq[byte]): bool =
  let status = zakuraHalo2KzgMultiVerifyPinnedRaw(
    prepared.handle, bytesPtr(vkDigest), csize_t(vkDigest.len),
    bytesPtr(proof), csize_t(proof.len),
    bytesPtr(instances), csize_t(instances.len))
  case status
  of 0: result = true
  of 8: result = false
  else: raiseStatus(status, "verifyPinned")

proc encodeInstancesImpl(values: seq[byte], k: uint32): seq[byte] =
  if values.len != Halo2KzgMultiPublicValues * Halo2KzgMultiFieldLen:
    raiseStatus(9, "instances values")
  var length: csize_t
  let sized = zakuraHalo2KzgMultiInstancesRaw(
    k, bytesPtr(values), csize_t(values.len), nil, 0, addr length)
  if sized notin [0.cint, 1.cint]:
    raiseStatus(sized, "instances sizing")
  result = newSeq[byte](int(length))
  let status = zakuraHalo2KzgMultiInstancesRaw(
    k, bytesPtr(values), csize_t(values.len),
    bytesPtr(result), csize_t(result.len), addr length)
  if status != 0:
    raiseStatus(status, "instances")
  result.setLen(int(length))

proc vkDigest*(prepared: Halo2KzgMultiPrepared): seq[byte] =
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

proc paramsDigest*(prepared: Halo2KzgMultiPrepared): seq[byte] =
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

proc releaseImpl(prepared: var Halo2KzgMultiPrepared) =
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
proc prepare*(T: typedesc[Halo2KzgMulti],
              k: uint32 = Halo2KzgMultiK): Halo2KzgMultiPrepared =
  prepareImpl(k)

proc prove*(T: typedesc[Halo2KzgMulti],
            prepared: Halo2KzgMultiPrepared,
            witness: seq[byte], instances: seq[byte]): seq[byte] =
  proveImpl(prepared, witness, instances)

proc verify*(T: typedesc[Halo2KzgMulti],
             prepared: Halo2KzgMultiPrepared,
             proof: seq[byte], instances: seq[byte]): bool =
  verifyImpl(prepared, proof, instances)

proc verifyPinned*(T: typedesc[Halo2KzgMulti],
                   prepared: Halo2KzgMultiPrepared,
                   vkDigest: seq[byte], proof: seq[byte],
                   instances: seq[byte]): bool =
  verifyPinnedImpl(prepared, vkDigest, proof, instances)

proc encodeInstances*(T: typedesc[Halo2KzgMulti],
                      values: seq[byte],
                      k: uint32 = Halo2KzgMultiK): seq[byte] =
  encodeInstancesImpl(values, k)

proc release*(T: typedesc[Halo2KzgMulti],
              prepared: var Halo2KzgMultiPrepared) =
  releaseImpl(prepared)

proc releaseStatus*(T: typedesc[Halo2KzgMulti], handle: uint64): cint =
  releaseStatusImpl(handle)
