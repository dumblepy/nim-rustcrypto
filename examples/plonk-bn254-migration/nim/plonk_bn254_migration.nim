## Type-first Nim bindings for the three consumer-owned Pasta/IPA migration
## circuits:
##   * `PlonkBn254AddIpa` (`0x2_2001`, k=8..=10, one public value `c`)
##   * `PlonkBn254MulAddIpa` (`0x2_2002`, k=8..=10, one public value `c`)
##   * `PlonkBn254U128ConservationIpa` (`0x2_2003`, k=9..=11, `[total_in,total_out]`)
##
## The circuit profiles and C ABI roots stay compile-time fixed in Rust.  The
## caller owns all buffers; handles are process-local and released through the
## shared `rustcrypto_zakura_release` root.

import ./plonk_bn254_migration_link

proc zakuraReleaseRaw*(handle: uint64): cint {.
  cdecl, importc: "rustcrypto_zakura_release".}
proc zakuraHandleDigestRaw(
  handle: uint64,
  kind: uint32,
  outBytes: ptr uint8,
  outCap: csize_t,
  outLen: ptr csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_handle_digest".}

# Add (0x2_2001)
proc addPrepareRaw(k: uint32, handleOut: ptr uint64): cint {.
  cdecl, importc: "zakura_plonk_bn254_add_prepare".}
proc addProveRaw(handle: uint64, witness: ptr uint8, witnessLen: csize_t,
  instances: ptr uint8, instancesLen: csize_t,
  proofOut: ptr uint8, proofCap: csize_t, proofLen: ptr csize_t): cint {.
  cdecl, importc: "zakura_plonk_bn254_add_prove".}
proc addVerifyRaw(handle: uint64, proof: ptr uint8, proofLen: csize_t,
  instances: ptr uint8, instancesLen: csize_t): cint {.
  cdecl, importc: "zakura_plonk_bn254_add_verify".}
proc addVerifyPinnedRaw(handle: uint64, vkDigest: ptr uint8,
  vkDigestLen: csize_t, proof: ptr uint8, proofLen: csize_t,
  instances: ptr uint8, instancesLen: csize_t): cint {.
  cdecl, importc: "zakura_plonk_bn254_add_verify_pinned".}
proc addInstancesRaw(k: uint32, values: ptr uint8, valuesLen: csize_t,
  outBytes: ptr uint8, outCap: csize_t, outLen: ptr csize_t): cint {.
  cdecl, importc: "zakura_plonk_bn254_add_instances".}

# MulAdd (0x2_2002)
proc mulAddPrepareRaw(k: uint32, handleOut: ptr uint64): cint {.
  cdecl, importc: "zakura_plonk_bn254_mul_add_prepare".}
proc mulAddProveRaw(handle: uint64, witness: ptr uint8, witnessLen: csize_t,
  instances: ptr uint8, instancesLen: csize_t,
  proofOut: ptr uint8, proofCap: csize_t, proofLen: ptr csize_t): cint {.
  cdecl, importc: "zakura_plonk_bn254_mul_add_prove".}
proc mulAddVerifyRaw(handle: uint64, proof: ptr uint8, proofLen: csize_t,
  instances: ptr uint8, instancesLen: csize_t): cint {.
  cdecl, importc: "zakura_plonk_bn254_mul_add_verify".}
proc mulAddVerifyPinnedRaw(handle: uint64, vkDigest: ptr uint8,
  vkDigestLen: csize_t, proof: ptr uint8, proofLen: csize_t,
  instances: ptr uint8, instancesLen: csize_t): cint {.
  cdecl, importc: "zakura_plonk_bn254_mul_add_verify_pinned".}
proc mulAddInstancesRaw(k: uint32, values: ptr uint8, valuesLen: csize_t,
  outBytes: ptr uint8, outCap: csize_t, outLen: ptr csize_t): cint {.
  cdecl, importc: "zakura_plonk_bn254_mul_add_instances".}

# U128 conservation (0x2_2003)
proc u128PrepareRaw(k: uint32, handleOut: ptr uint64): cint {.
  cdecl, importc: "zakura_plonk_bn254_u128_prepare".}
proc u128ProveRaw(handle: uint64, witness: ptr uint8, witnessLen: csize_t,
  instances: ptr uint8, instancesLen: csize_t,
  proofOut: ptr uint8, proofCap: csize_t, proofLen: ptr csize_t): cint {.
  cdecl, importc: "zakura_plonk_bn254_u128_prove".}
proc u128VerifyRaw(handle: uint64, proof: ptr uint8, proofLen: csize_t,
  instances: ptr uint8, instancesLen: csize_t): cint {.
  cdecl, importc: "zakura_plonk_bn254_u128_verify".}
proc u128VerifyPinnedRaw(handle: uint64, vkDigest: ptr uint8,
  vkDigestLen: csize_t, proof: ptr uint8, proofLen: csize_t,
  instances: ptr uint8, instancesLen: csize_t): cint {.
  cdecl, importc: "zakura_plonk_bn254_u128_verify_pinned".}
proc u128InstancesRaw(k: uint32, values: ptr uint8, valuesLen: csize_t,
  outBytes: ptr uint8, outCap: csize_t, outLen: ptr csize_t): cint {.
  cdecl, importc: "zakura_plonk_bn254_u128_instances".}

const
  PlonkBn254AddCircuitId* = 0x2_2001'u32
  PlonkBn254MulAddCircuitId* = 0x2_2002'u32
  PlonkBn254U128CircuitId* = 0x2_2003'u32
  PlonkBn254CircuitVersion* = 1'u32
  PlonkBn254AddK* = 8'u32
  PlonkBn254MulAddK* = 8'u32
  PlonkBn254U128K* = 9'u32
  PlonkBn254FieldLen* = 32
  PlonkBn254WitnessLen* = 64

  PlonkBn254AddInstancesLen* = 68
  PlonkBn254MulAddInstancesLen* = 68
  PlonkBn254U128InstancesLen* = 100

type
  PlonkBn254CircuitKind* = enum
    pbkAdd
    pbkMulAdd
    pbkU128

  PlonkBn254MigrationPrepared* = object
    kind*: PlonkBn254CircuitKind
    handle*: uint64

  PlonkBn254AddIpa* = object
  PlonkBn254MulAddIpa* = object
  PlonkBn254U128ConservationIpa* = object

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
  var error = newException(PlonkBn254MigrationError,
    operation & " failed: " & statusName(status))
  error.status = status
  raise error

proc bytesPtr(bytes: seq[byte]): ptr uint8 =
  if bytes.len == 0: nil else: unsafeAddr bytes[0]

proc prepare*(kind: PlonkBn254CircuitKind, k: uint32): PlonkBn254MigrationPrepared =
  var handle: uint64
  let status = case kind
    of pbkAdd: addPrepareRaw(k, addr handle)
    of pbkMulAdd: mulAddPrepareRaw(k, addr handle)
    of pbkU128: u128PrepareRaw(k, addr handle)
  if status != 0:
    raiseStatus(status, "prepare")
  PlonkBn254MigrationPrepared(kind: kind, handle: handle)

proc prove*(prepared: PlonkBn254MigrationPrepared,
            witness, instances: seq[byte]): seq[byte] =
  when defined(plonkBn254MigrationVerifyOnly):
    var length: csize_t = 0
    let status = case prepared.kind
      of pbkAdd: addProveRaw(prepared.handle, bytesPtr(witness),
        csize_t(witness.len), bytesPtr(instances), csize_t(instances.len),
        nil, 0, addr length)
      of pbkMulAdd: mulAddProveRaw(prepared.handle, bytesPtr(witness),
        csize_t(witness.len), bytesPtr(instances), csize_t(instances.len),
        nil, 0, addr length)
      of pbkU128: u128ProveRaw(prepared.handle, bytesPtr(witness),
        csize_t(witness.len), bytesPtr(instances), csize_t(instances.len),
        nil, 0, addr length)
    if status == 0:
      raiseStatus(25, "prove unsupported stub unexpectedly succeeded")
    raiseStatus(status, "prove")
    result = @[]
  else:
    var length: csize_t
    let sized = case prepared.kind
      of pbkAdd: addProveRaw(prepared.handle, bytesPtr(witness),
        csize_t(witness.len), bytesPtr(instances), csize_t(instances.len),
        nil, 0, addr length)
      of pbkMulAdd: mulAddProveRaw(prepared.handle, bytesPtr(witness),
        csize_t(witness.len), bytesPtr(instances), csize_t(instances.len),
        nil, 0, addr length)
      of pbkU128: u128ProveRaw(prepared.handle, bytesPtr(witness),
        csize_t(witness.len), bytesPtr(instances), csize_t(instances.len),
        nil, 0, addr length)
    if sized notin [0.cint, 1.cint]:
      raiseStatus(sized, "prove sizing")
    result = newSeq[byte](int(length))
    let status = case prepared.kind
      of pbkAdd: addProveRaw(prepared.handle, bytesPtr(witness),
        csize_t(witness.len), bytesPtr(instances), csize_t(instances.len),
        bytesPtr(result), csize_t(result.len), addr length)
      of pbkMulAdd: mulAddProveRaw(prepared.handle, bytesPtr(witness),
        csize_t(witness.len), bytesPtr(instances), csize_t(instances.len),
        bytesPtr(result), csize_t(result.len), addr length)
      of pbkU128: u128ProveRaw(prepared.handle, bytesPtr(witness),
        csize_t(witness.len), bytesPtr(instances), csize_t(instances.len),
        bytesPtr(result), csize_t(result.len), addr length)
    if status != 0:
      raiseStatus(status, "prove")
    result.setLen(int(length))

proc verify*(prepared: PlonkBn254MigrationPrepared,
             proof, instances: seq[byte]): bool =
  let status = case prepared.kind
    of pbkAdd: addVerifyRaw(prepared.handle, bytesPtr(proof),
      csize_t(proof.len), bytesPtr(instances), csize_t(instances.len))
    of pbkMulAdd: mulAddVerifyRaw(prepared.handle, bytesPtr(proof),
      csize_t(proof.len), bytesPtr(instances), csize_t(instances.len))
    of pbkU128: u128VerifyRaw(prepared.handle, bytesPtr(proof),
      csize_t(proof.len), bytesPtr(instances), csize_t(instances.len))
  case status
  of 0: result = true
  of 8: result = false
  else: raiseStatus(status, "verify")

proc verifyPinned*(prepared: PlonkBn254MigrationPrepared,
                   vkDigest, proof, instances: seq[byte]): bool =
  let status = case prepared.kind
    of pbkAdd: addVerifyPinnedRaw(prepared.handle, bytesPtr(vkDigest),
      csize_t(vkDigest.len), bytesPtr(proof), csize_t(proof.len),
      bytesPtr(instances), csize_t(instances.len))
    of pbkMulAdd: mulAddVerifyPinnedRaw(prepared.handle, bytesPtr(vkDigest),
      csize_t(vkDigest.len), bytesPtr(proof), csize_t(proof.len),
      bytesPtr(instances), csize_t(instances.len))
    of pbkU128: u128VerifyPinnedRaw(prepared.handle, bytesPtr(vkDigest),
      csize_t(vkDigest.len), bytesPtr(proof), csize_t(proof.len),
      bytesPtr(instances), csize_t(instances.len))
  case status
  of 0: result = true
  of 8: result = false
  else: raiseStatus(status, "verifyPinned")

proc encodeInstances*(kind: PlonkBn254CircuitKind, k: uint32,
                      values: seq[byte]): seq[byte] =
  let expectedValues = case kind
    of pbkAdd, pbkMulAdd: PlonkBn254FieldLen
    of pbkU128: 2 * PlonkBn254FieldLen
  if values.len != expectedValues:
    raiseStatus(9, "instances values")
  var length: csize_t
  let sized = case kind
    of pbkAdd: addInstancesRaw(k, bytesPtr(values), csize_t(values.len),
      nil, 0, addr length)
    of pbkMulAdd: mulAddInstancesRaw(k, bytesPtr(values), csize_t(values.len),
      nil, 0, addr length)
    of pbkU128: u128InstancesRaw(k, bytesPtr(values), csize_t(values.len),
      nil, 0, addr length)
  if sized notin [0.cint, 1.cint]:
    raiseStatus(sized, "instances sizing")
  result = newSeq[byte](int(length))
  let status = case kind
    of pbkAdd: addInstancesRaw(k, bytesPtr(values), csize_t(values.len),
      bytesPtr(result), csize_t(result.len), addr length)
    of pbkMulAdd: mulAddInstancesRaw(k, bytesPtr(values), csize_t(values.len),
      bytesPtr(result), csize_t(result.len), addr length)
    of pbkU128: u128InstancesRaw(k, bytesPtr(values), csize_t(values.len),
      bytesPtr(result), csize_t(result.len), addr length)
  if status != 0:
    raiseStatus(status, "instances")
  result.setLen(int(length))

proc vkDigest*(prepared: PlonkBn254MigrationPrepared): seq[byte] =
  var length: csize_t
  let sized = zakuraHandleDigestRaw(prepared.handle, 1'u32, nil, 0, addr length)
  if sized notin [0.cint, 1.cint]:
    raiseStatus(sized, "vkDigest sizing")
  result = newSeq[byte](int(length))
  let status = zakuraHandleDigestRaw(prepared.handle, 1'u32,
    bytesPtr(result), csize_t(result.len), addr length)
  if status != 0:
    raiseStatus(status, "vkDigest")
  result.setLen(int(length))

proc release*(prepared: var PlonkBn254MigrationPrepared) =
  if prepared.handle == 0:
    raiseStatus(15, "release")
  let handle = prepared.handle
  prepared.handle = 0
  let status = zakuraReleaseRaw(handle)
  if status != 0:
    raiseStatus(status, "release")

proc releaseStatus*(handle: uint64): cint =
  zakuraReleaseRaw(handle)

# Type-first wrappers.
proc prepare*(T: typedesc[PlonkBn254AddIpa],
              k: uint32 = PlonkBn254AddK): PlonkBn254MigrationPrepared =
  prepare(pbkAdd, k)
proc prepare*(T: typedesc[PlonkBn254MulAddIpa],
              k: uint32 = PlonkBn254MulAddK): PlonkBn254MigrationPrepared =
  prepare(pbkMulAdd, k)
proc prepare*(T: typedesc[PlonkBn254U128ConservationIpa],
              k: uint32 = PlonkBn254U128K): PlonkBn254MigrationPrepared =
  prepare(pbkU128, k)

proc prove*(T: typedesc[PlonkBn254AddIpa],
            prepared: PlonkBn254MigrationPrepared,
            witness, instances: seq[byte]): seq[byte] =
  prove(prepared, witness, instances)
proc prove*(T: typedesc[PlonkBn254MulAddIpa],
            prepared: PlonkBn254MigrationPrepared,
            witness, instances: seq[byte]): seq[byte] =
  prove(prepared, witness, instances)
proc prove*(T: typedesc[PlonkBn254U128ConservationIpa],
            prepared: PlonkBn254MigrationPrepared,
            witness, instances: seq[byte]): seq[byte] =
  prove(prepared, witness, instances)

proc verify*(T: typedesc[PlonkBn254AddIpa],
             prepared: PlonkBn254MigrationPrepared,
             proof, instances: seq[byte]): bool =
  verify(prepared, proof, instances)
proc verify*(T: typedesc[PlonkBn254MulAddIpa],
             prepared: PlonkBn254MigrationPrepared,
             proof, instances: seq[byte]): bool =
  verify(prepared, proof, instances)
proc verify*(T: typedesc[PlonkBn254U128ConservationIpa],
             prepared: PlonkBn254MigrationPrepared,
             proof, instances: seq[byte]): bool =
  verify(prepared, proof, instances)

proc verifyPinned*(T: typedesc[PlonkBn254AddIpa],
                   prepared: PlonkBn254MigrationPrepared,
                   vkDigest, proof, instances: seq[byte]): bool =
  verifyPinned(prepared, vkDigest, proof, instances)
proc verifyPinned*(T: typedesc[PlonkBn254MulAddIpa],
                   prepared: PlonkBn254MigrationPrepared,
                   vkDigest, proof, instances: seq[byte]): bool =
  verifyPinned(prepared, vkDigest, proof, instances)
proc verifyPinned*(T: typedesc[PlonkBn254U128ConservationIpa],
                   prepared: PlonkBn254MigrationPrepared,
                   vkDigest, proof, instances: seq[byte]): bool =
  verifyPinned(prepared, vkDigest, proof, instances)

proc encodeInstances*(T: typedesc[PlonkBn254AddIpa], values: seq[byte],
                      k: uint32 = PlonkBn254AddK): seq[byte] =
  encodeInstances(pbkAdd, k, values)
proc encodeInstances*(T: typedesc[PlonkBn254MulAddIpa], values: seq[byte],
                      k: uint32 = PlonkBn254MulAddK): seq[byte] =
  encodeInstances(pbkMulAdd, k, values)
proc encodeInstances*(T: typedesc[PlonkBn254U128ConservationIpa],
                      values: seq[byte],
                      k: uint32 = PlonkBn254U128K): seq[byte] =
  encodeInstances(pbkU128, k, values)

proc release*(T: typedesc[PlonkBn254AddIpa],
              prepared: var PlonkBn254MigrationPrepared) =
  release(prepared)
proc release*(T: typedesc[PlonkBn254MulAddIpa],
              prepared: var PlonkBn254MigrationPrepared) =
  release(prepared)
proc release*(T: typedesc[PlonkBn254U128ConservationIpa],
              prepared: var PlonkBn254MigrationPrepared) =
  release(prepared)
