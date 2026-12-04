## Raw C ABI declarations for the `lean_vm` archive.
##
## The archive is opt-in (`lean-vm`, native only in this release) and link
## registration comes from the manifest-aware resolver. This module only
## declares the ABI; see `rustcrypto/algorithm/lean_vm` for the safe wrapper.

import ./link

# `nim check` does not execute `staticExec`, which the manifest resolver uses.
# Skip link registration while only checking semantics; `nim c`/`nim r` and
# release builds register the archive normally.
when not defined(nimcheck):
  linkRustCryptoArchive("lean_vm")

type
  ## Opaque Rust-owned aggregate handle. Nim never dereferences it and never
  ## frees Rust memory directly: `leanVmDestroyRaw` is the only release path.
  LeanVmProofHandleRaw* = distinct pointer

proc isNil*(handle: LeanVmProofHandleRaw): bool {.inline.} =
  ## True for a null handle (a closed proof or an FFI failure placeholder).
  cast[pointer](handle).isNil

proc leanVmProtocolVersionRaw*(): uint32 {.
  cdecl, importc: "rustcrypto_lean_vm_protocol_version".}
proc leanVmMaxChildrenRaw*(): csize_t {.
  cdecl, importc: "rustcrypto_lean_vm_max_children".}
proc leanVmMaxProofLenRaw*(): csize_t {.
  cdecl, importc: "rustcrypto_lean_vm_max_proof_len".}
proc leanVmSetupRaw*(threads: csize_t): cint {.
  cdecl, importc: "rustcrypto_lean_vm_setup".}
proc leanVmSetLowMemoryRaw*(on: cint) {.
  cdecl, importc: "rustcrypto_lean_vm_set_low_memory".}

proc leanVmAggregateRaw*(
    children: ptr LeanVmProofHandleRaw,
    childCount: csize_t,
    xmss: ptr uint8,
    xmssCount: csize_t,
    sphincs: ptr uint8,
    sphincsCount: csize_t,
    outHandle: ptr LeanVmProofHandleRaw,
  ): cint {.cdecl, importc: "rustcrypto_lean_vm_aggregate".}

proc leanVmMergeRaw*(
    children: ptr LeanVmProofHandleRaw,
    childCount: csize_t,
    outHandle: ptr LeanVmProofHandleRaw,
  ): cint {.cdecl, importc: "rustcrypto_lean_vm_merge".}

proc leanVmVerifyRaw*(
    proof: ptr uint8,
    proofLen: csize_t,
    xmssClaims: ptr uint8,
    xmssCount: csize_t,
    sphincsClaims: ptr uint8,
    sphincsCount: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_vm_verify".}

proc leanVmFromBytesRaw*(
    proof: ptr uint8,
    proofLen: csize_t,
    xmssClaims: ptr uint8,
    xmssCount: csize_t,
    sphincsClaims: ptr uint8,
    sphincsCount: csize_t,
    outHandle: ptr LeanVmProofHandleRaw,
  ): cint {.cdecl, importc: "rustcrypto_lean_vm_from_bytes".}

proc leanVmProofSizeRaw*(
    handle: LeanVmProofHandleRaw,
    outSize: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_vm_proof_size".}

proc leanVmProofToBytesRaw*(
    handle: LeanVmProofHandleRaw,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_vm_proof_to_bytes".}

proc leanVmXmssClaimCountRaw*(
    handle: LeanVmProofHandleRaw,
    outCount: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_vm_xmss_claim_count".}

proc leanVmSphincsClaimCountRaw*(
    handle: LeanVmProofHandleRaw,
    outCount: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_vm_sphincs_claim_count".}

proc leanVmXmssClaimsRaw*(
    handle: LeanVmProofHandleRaw,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_vm_xmss_claims".}

proc leanVmSphincsClaimsRaw*(
    handle: LeanVmProofHandleRaw,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_vm_sphincs_claims".}

proc leanVmDestroyRaw*(handle: LeanVmProofHandleRaw) {.
  cdecl, importc: "rustcrypto_lean_vm_destroy".}
