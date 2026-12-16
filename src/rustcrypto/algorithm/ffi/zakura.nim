## Raw C ABI declarations for the optional `zakura` archive.
##
## Handles are process-local `uint64` values bounded to 64 live+pending slots;
## prepare reserves before keygen, failures/unwinds release the reservation, the
## 65th slot returns RESOURCE_LIMIT (28), and stale/released handles return
## INVALID_PARAMETER (15).  Params artifact validate/load reject malformed or
## non-generator artifacts (INVALID_CIRCUIT_DATA = 25); load additionally
## requires the independent expected digest before mutating the cache.
##
## Link registration comes from the manifest-aware resolver.  The archive is
## only present in bundles built with `--features full,zakura`; importing this
## module without such a bundle fails closed in the resolver.

import ./link

linkRustCryptoArchive("zakura")

type
  ZakuraProfileInfoRaw* = object
    profileId*: uint32
    codecVersion*: uint32
    minK*: uint32
    maxK*: uint32
    maxWitnessLen*: uint32
    maxProofLen*: uint32
    capabilities*: uint32

  ZakuraCircuitInfoRaw* = object
    circuitId*: uint32
    circuitVersion*: uint32
    minK*: uint32
    maxK*: uint32
    witnessLen*: uint32
    instanceColumns*: uint32
    instanceValues*: uint32

proc zakuraProfileInfoRaw*(outInfo: ptr ZakuraProfileInfoRaw): cint {.
  cdecl, importc: "rustcrypto_zakura_profile_info".}

proc zakuraCircuitInfoRaw*(
  circuitId: uint32,
  outInfo: ptr ZakuraCircuitInfoRaw,
): cint {.cdecl, importc: "rustcrypto_zakura_circuit_info".}

proc zakuraCircuitCountRaw*(): uint32 {.
  cdecl, importc: "rustcrypto_zakura_circuit_count".}

proc zakuraCircuitInfoAtRaw*(
  index: uint32,
  outInfo: ptr ZakuraCircuitInfoRaw,
): cint {.cdecl, importc: "rustcrypto_zakura_circuit_info_at".}

proc zakuraPrepareRaw*(
  circuitId: uint32,
  circuitVersion: uint32,
  k: uint32,
  handleOut: ptr uint64,
): cint {.cdecl, importc: "rustcrypto_zakura_prepare".}

proc zakuraReleaseRaw*(handle: uint64): cint {.
  cdecl, importc: "rustcrypto_zakura_release".}

proc zakuraHandleDigestRaw*(
  handle: uint64,
  kind: uint32,
  outBytes: ptr uint8,
  outCap: csize_t,
  outLen: ptr csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_handle_digest".}

proc zakuraParamsDigestRaw*(
  k: uint32,
  outBytes: ptr uint8,
  outCap: csize_t,
  outLen: ptr csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_params_digest".}

proc zakuraParamsArtifactRaw*(
  k: uint32,
  outBytes: ptr uint8,
  outCap: csize_t,
  outLen: ptr csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_params_artifact".}

proc zakuraParamsArtifactValidateRaw*(
  input: ptr uint8,
  inputLen: csize_t,
  outDigest: ptr uint8,
  outDigestCap: csize_t,
  outDigestLen: ptr csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_params_artifact_validate".}

proc zakuraParamsArtifactLoadRaw*(
  input: ptr uint8,
  inputLen: csize_t,
  expectedDigest: ptr uint8,
  expectedDigestLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_params_artifact_load".}

proc zakuraPrepareZeroChecksRaw*(handle: uint64): cint {.
  cdecl, importc: "rustcrypto_zakura_prepare_zero_checks".}

proc zakuraProveRaw*(
  handle: uint64,
  witness: ptr uint8,
  witnessLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
  proofOut: ptr uint8,
  proofCap: csize_t,
  proofLen: ptr csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_prove".}

proc zakuraVerifyRaw*(
  handle: uint64,
  proof: ptr uint8,
  proofLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_verify".}

proc zakuraVerifyPinnedRaw*(
  handle: uint64,
  vkDigest: ptr uint8,
  vkDigestLen: csize_t,
  proof: ptr uint8,
  proofLen: csize_t,
  instances: ptr uint8,
  instancesLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_verify_pinned".}

proc zakuraVkValidatePinnedRaw*(
  handle: uint64,
  vkDigest: ptr uint8,
  vkDigestLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_vk_validate_pinned".}

proc zakuraProofValidateRaw*(
  proof: ptr uint8,
  proofLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_proof_validate".}

proc zakuraInstancesValidateRaw*(
  instances: ptr uint8,
  instancesLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_instances_validate".}

proc zakuraEncodeInstancesRaw*(
  circuitId: uint32,
  circuitVersion: uint32,
  k: uint32,
  values: ptr uint8,
  valuesLen: csize_t,
  outBytes: ptr uint8,
  outCap: csize_t,
  outLen: ptr csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_encode_instances".}

proc zakuraCubicOutputRaw*(
  input: ptr uint8,
  inputLen: csize_t,
  outBytes: ptr uint8,
): cint {.cdecl, importc: "rustcrypto_zakura_cubic_output".}

proc zakuraPoseidonPreimageDigestRaw*(
  input: ptr uint8,
  inputLen: csize_t,
  outBytes: ptr uint8,
): cint {.cdecl, importc: "rustcrypto_zakura_poseidon_preimage_digest".}

proc zakuraNoteCommitmentRaw*(
  domain: ptr uint8,
  domainLen: csize_t,
  amount: uint64,
  owner: ptr uint8,
  ownerLen: csize_t,
  randomness: ptr uint8,
  randomnessLen: csize_t,
  outBytes: ptr uint8,
): cint {.cdecl, importc: "rustcrypto_zakura_note_commitment".}

proc zakuraNullifierRaw*(
  domain: ptr uint8,
  domainLen: csize_t,
  commitment: ptr uint8,
  commitmentLen: csize_t,
  ownerSecret: ptr uint8,
  ownerSecretLen: csize_t,
  outBytes: ptr uint8,
): cint {.cdecl, importc: "rustcrypto_zakura_nullifier".}

proc zakuraArbitraryMerkleRootRaw*(
  leaf: ptr uint8,
  leafLen: csize_t,
  siblings: ptr uint8,
  siblingsLen: csize_t,
  directions: ptr uint8,
  directionsLen: csize_t,
  depth: uint32,
  outBytes: ptr uint8,
): cint {.cdecl, importc: "rustcrypto_zakura_arbitrary_merkle_root".}

proc zakuraMerkleRootRaw*(
  leaf: ptr uint8,
  leafLen: csize_t,
  siblings: ptr uint8,
  siblingsLen: csize_t,
  directions: ptr uint8,
  directionsLen: csize_t,
  outBytes: ptr uint8,
): cint {.cdecl, importc: "rustcrypto_zakura_merkle_root".}

proc zakuraU64ToFieldRaw*(value: uint64, outBytes: ptr uint8): cint {.
  cdecl, importc: "rustcrypto_zakura_u64_to_field".}

proc zakuraU128ToFieldRaw*(
  input: ptr uint8,
  inputLen: csize_t,
  outBytes: ptr uint8,
): cint {.cdecl, importc: "rustcrypto_zakura_u128_to_field".}

proc zakuraFieldToU64Raw*(
  input: ptr uint8,
  inputLen: csize_t,
  outValue: ptr uint64,
): cint {.cdecl, importc: "rustcrypto_zakura_field_to_u64".}

proc zakuraFieldLenRaw*(): uint32 {.
  cdecl, importc: "rustcrypto_zakura_field_len".}

proc zakuraDigestLenRaw*(): uint32 {.
  cdecl, importc: "rustcrypto_zakura_digest_len".}

const
  ZakuraCapPrepare* = 1'u32 shl 0
  ZakuraCapProve* = 1'u32 shl 1
  ZakuraCapVerify* = 1'u32 shl 2
  ZakuraCapVerifyPinned* = 1'u32 shl 3
  ZakuraCapKeyArtifacts* = 1'u32 shl 4
  ZakuraCapParamsArtifact* = 1'u32 shl 5
