## Zakura: an independent transparent ZKP namespace.
##
## This is the high-level, type-first API.  It never exposes raw pointers,
## lengths, or the upstream key representation.  The Rust side owns the
## canonical Pasta `Fp` encoding, circuits, transcript and IPA verification;
## Nim only marshals bounded byte buffers.
##
## **Scope:** the Vesta/IPA profile with 12 reviewed built-in circuits
## (cubic, Poseidon preimage, range lookup, Merkle, composite, note/nullifier
## helpers and u128 conservation with a domain-bound statement commitment).
## Prepared keys live in process-local handles because upstream
## `zakura-halo2-proofs` 4.0.0 has no public VK/PK wire format; public params
## have a strict `RCZKURPS` artifact.  Browser WASM, Udon/Bento adapters and
## ICP verifier packaging are tracked in `docs/adr/ADR-0127-zakura-pasta-migration.md`.
##
## **Not the BN254 Halo2 IPA API:** proofs, keys, fields and wire magic are not
## interchangeable with `rustcrypto/algorithm/halo2_ipa`.

import ./ffi/types
import ./ffi/zakura
import ./common

type
  Zakura* = object
    ## Marker namespace type.  Use `Zakura.prepare(...)` etc.

  ZakuraCircuit* = enum
    ## Reviewed built-in circuits.  Ids are part of the wire format.
    zcCubic = 1
    zcPoseidonPreimage = 2
    zcRangeU64 = 3
    zcValueConservation = 4
    zcMerkleMembership = 5
    zcRangeU128 = 6
    zcConditionalSelect = 7
    zcEqualityNonzero = 8
    zcNoteCommitment = 9
    zcNullifier = 10
    zcArbitraryDepthMerkle = 11
    zcU128Conservation = 12

  ZakuraProfileInfo* = object
    profileId*: uint32
    codecVersion*: uint32
    minK*: uint32
    maxK*: uint32
    maxWitnessLen*: uint32
    maxProofLen*: uint32
    capabilities*: uint32

  ZakuraCircuitInfo* = object
    circuitId*: uint32
    circuitVersion*: uint32
    minK*: uint32
    maxK*: uint32
    witnessLen*: uint32
    instanceColumns*: uint32
    instanceValues*: uint32

  ZakuraPreparedKeys* = object
    ## Opaque process-local prepared keys.  Call `release` explicitly.
    handle*: uint64

  ZakuraProof* = object
    ## Canonical `RCZKURPF` proof envelope.
    bytes*: seq[byte]

  ZakuraInstances* = object
    ## Canonical `RCZKURIN` public-instances envelope.
    bytes*: seq[byte]

  ZakuraDigest* = distinct array[32, byte]

  ZakuraError* = object of CatchableError
    ## Raised for malformed envelopes, unsupported profiles and backend errors.
    code*: cint

const
  ZakuraFieldLen* = 32
  ZakuraDigestLen* = 32
  ZakuraMerkleDepth* = 32
  ZakuraU128ConservationWitnessLen* = 96
  ZakuraU128ConservationDomainTag* = "RCZP-U128-CONSV1"
  ZakuraMaxCircuitId* = 12'u32
  ZakuraExternalCircuitIdBase* = 0x1_0000'u32
  ZakuraCapPrepare* = 1'u32 shl 0
  ZakuraCapProve* = 1'u32 shl 1
  ZakuraCapVerify* = 1'u32 shl 2
  ZakuraCapVerifyPinned* = 1'u32 shl 3
  ZakuraCapKeyArtifacts* = 1'u32 shl 4
  ZakuraCapParamsArtifact* = 1'u32 shl 5

proc statusName(status: cint): string =
  case status
  of RustCryptoOk: "ok"
  of RustCryptoErrVerificationFailed: "verification failed"
  of RustCryptoErrInvalidLength: "invalid length"
  of RustCryptoErrInvalidWitness: "invalid witness"
  of RustCryptoErrInvalidProofFormat: "invalid proof format"
  of RustCryptoErrInvalidPublicInputCount: "invalid public input count"
  of RustCryptoErrInvalidFieldElement: "invalid field element"
  of RustCryptoErrInvalidVerifyingKey: "verifying key pin mismatch"
  of RustCryptoErrVersionMismatch: "version mismatch"
  of RustCryptoErrUnsupportedProfile: "unsupported capability or profile"
  of RustCryptoErrInvalidParameter: "invalid parameter or stale handle"
  of RustCryptoErrInvalidCircuitData: "invalid circuit data"
  of RustCryptoErrResourceLimit: "resource limit"
  of RustCryptoErrRandomFailed: "entropy failure"
  of RustCryptoErrPanic: "internal panic"
  else: "error " & $status

proc raiseStatus(status: cint) {.noreturn.} =
  var error = newException(ZakuraError, "zakura: " & statusName(status))
  error.code = status
  raise error

proc checkStatus(status: cint) =
  if status != RustCryptoOk:
    raiseStatus(status)

proc `$`*(digest: ZakuraDigest): string =
  bytesToHexString(array[32, byte](digest))

proc toBytes*(digest: ZakuraDigest): array[32, byte] =
  array[32, byte](digest)

proc `==`*(left, right: ZakuraDigest): bool =
  array[32, byte](left) == array[32, byte](right)

proc `$`*(proof: ZakuraProof): string =
  bytesToHexString(proof.bytes)

proc toBytes*(proof: ZakuraProof): seq[byte] =
  proof.bytes

proc `==`*(left, right: ZakuraProof): bool =
  left.bytes == right.bytes

proc `$`*(instances: ZakuraInstances): string =
  bytesToHexString(instances.bytes)

proc toBytes*(instances: ZakuraInstances): seq[byte] =
  instances.bytes

proc `==`*(left, right: ZakuraInstances): bool =
  left.bytes == right.bytes

proc fieldLen*(): uint32 =
  zakuraFieldLenRaw()

proc digestLen*(): uint32 =
  zakuraDigestLenRaw()

proc profileInfo*(Z: typedesc[Zakura]): ZakuraProfileInfo =
  ## Returns the compiled profile metadata and capability bitmask.
  var raw: ZakuraProfileInfoRaw
  checkStatus(zakuraProfileInfoRaw(addr raw))
  ZakuraProfileInfo(
    profileId: raw.profileId,
    codecVersion: raw.codecVersion,
    minK: raw.minK,
    maxK: raw.maxK,
    maxWitnessLen: raw.maxWitnessLen,
    maxProofLen: raw.maxProofLen,
    capabilities: raw.capabilities
  )

proc circuitInfo*(Z: typedesc[Zakura], circuit: ZakuraCircuit): ZakuraCircuitInfo =
  ## Returns the reviewed shape for a built-in circuit.
  var raw: ZakuraCircuitInfoRaw
  checkStatus(zakuraCircuitInfoRaw(uint32(ord(circuit)), addr raw))
  ZakuraCircuitInfo(
    circuitId: raw.circuitId,
    circuitVersion: raw.circuitVersion,
    minK: raw.minK,
    maxK: raw.maxK,
    witnessLen: raw.witnessLen,
    instanceColumns: raw.instanceColumns,
    instanceValues: raw.instanceValues
  )

proc prepare*(
    Z: typedesc[Zakura],
    circuit: ZakuraCircuit,
    k: uint32,
    circuitVersion: uint32 = 0,
  ): ZakuraPreparedKeys =
  ## Deterministic key generation for a reviewed built-in circuit.
  ##
  ## `circuitVersion = 0` selects the profile's reviewed version (currently 1).
  ## The returned handle is process-local and must be released explicitly.
  ## Prepare reserves one of at most 64 live+pending handle slots before params
  ## generation/keygen; failure or unwind releases the reservation and the 65th
  ## handle raises a ResourceLimit ZakuraError (RUSTCRYPTO_ERR_RESOURCE_LIMIT).
  var version = circuitVersion
  if version == 0:
    version = Z.circuitInfo(circuit).circuitVersion
  var handle: uint64
  checkStatus(
    zakuraPrepareRaw(uint32(ord(circuit)), version, k, addr handle)
  )
  ZakuraPreparedKeys(handle: handle)

proc release*(keys: ZakuraPreparedKeys) =
  ## Releases a prepared-key handle.  Releasing twice or using a stale handle
  ## raises (INVALID_PARAMETER).  An Arc snapshot already retained by an
  ## in-flight prove/verify operation remains valid until that operation ends.
  checkStatus(zakuraReleaseRaw(keys.handle))

proc handleDigest(keys: ZakuraPreparedKeys, kind: uint32): ZakuraDigest =
  var length: csize_t
  let first = zakuraHandleDigestRaw(keys.handle, kind, nil, 0, addr length)
  if first != RustCryptoErrNullOutput:
    checkStatus(first)
  if length != csize_t(ZakuraDigestLen):
    raise newException(ZakuraError, "zakura: unexpected digest length")
  var digest: array[32, byte]
  var written: csize_t
  checkStatus(
    zakuraHandleDigestRaw(
      keys.handle, kind, cast[ptr uint8](addr digest[0]), length, addr written
    )
  )
  if written != csize_t(ZakuraDigestLen):
    raise newException(ZakuraError, "zakura: digest write mismatch")
  ZakuraDigest(digest)

proc vkDigest*(keys: ZakuraPreparedKeys): ZakuraDigest =
  ## Pinned verifying-key digest for `verifyPinned`.
  keys.handleDigest(1)

proc paramsDigest*(keys: ZakuraPreparedKeys): ZakuraDigest =
  ## Deterministic URS/params digest.
  keys.handleDigest(0)

proc pkDigest*(keys: ZakuraPreparedKeys): ZakuraDigest =
  ## Proving-key descriptor digest.
  keys.handleDigest(2)

proc paramsDigest*(Z: typedesc[Zakura], k: uint32): ZakuraDigest =
  ## Deterministic URS/params digest for `k` (may generate params).
  var length: csize_t
  let first = zakuraParamsDigestRaw(k, nil, 0, addr length)
  if first != RustCryptoErrNullOutput:
    checkStatus(first)
  var digest: array[32, byte]
  var written: csize_t
  checkStatus(
    zakuraParamsDigestRaw(
      k, cast[ptr uint8](addr digest[0]), csize_t(ZakuraDigestLen), addr written
    )
  )
  ZakuraDigest(digest)

proc paramsArtifact*(Z: typedesc[Zakura], k: uint32): seq[byte] =
  ## Encodes the strict public params artifact (`RCZKURPS`) for `k`.
  ##
  ## The header is 64 bytes followed by the upstream `Params::write` body.
  ## The returned bytes are public values and are caller-owned.  The body is
  ## deterministic `Params::new(k)` output pinned by the canonical digest table
  ## (profile=1, derivation=1, upstream encoding=1, k=8..15).
  var length: csize_t
  let first = zakuraParamsArtifactRaw(k, nil, 0, addr length)
  if first != RustCryptoErrNullOutput:
    checkStatus(first)
  if length == 0:
    raise newException(ZakuraError, "zakura: empty params artifact sizing")
  var output = newSeq[byte](length)
  var written: csize_t
  checkStatus(
    zakuraParamsArtifactRaw(
      k, cast[ptr uint8](addr output[0]), length, addr written
    )
  )
  if written == 0 or written > length:
    raise newException(ZakuraError, "zakura: params artifact write mismatch")
  output.setLen(written)
  result = output

proc validateParamsArtifact*(
    Z: typedesc[Zakura], artifact: openArray[byte]
): ZakuraDigest =
  ## Strictly validates a public params artifact and returns its params digest.
  ##
  ## Rejects malformed/truncated/trailing/noncanonical artifacts and also
  ## syntactically self-consistent non-generator point sequences such as a
  ## permuted canonical body with recomputed body SHA-256 (INVALID_CIRCUIT_DATA).
  var length: csize_t
  let first = zakuraParamsArtifactValidateRaw(
    if artifact.len == 0: nil else: cast[ptr uint8](unsafeAddr artifact[0]),
    csize_t(artifact.len),
    nil,
    0,
    addr length,
  )
  if first != RustCryptoErrNullOutput:
    checkStatus(first)
  if length != csize_t(ZakuraDigestLen):
    raise newException(ZakuraError, "zakura: unexpected params digest length")
  var digest: array[32, byte]
  var written: csize_t
  checkStatus(
    zakuraParamsArtifactValidateRaw(
      if artifact.len == 0: nil else: cast[ptr uint8](unsafeAddr artifact[0]),
      csize_t(artifact.len),
      cast[ptr uint8](addr digest[0]),
      length,
      addr written,
    )
  )
  if written != csize_t(ZakuraDigestLen):
    raise newException(ZakuraError, "zakura: params digest write mismatch")
  ZakuraDigest(digest)

proc loadParamsArtifact*(
    Z: typedesc[Zakura],
    artifact: openArray[byte],
    expectedDigest: ZakuraDigest,
) =
  ## Strictly validates and pins a public params artifact into the cache.
  ##
  ## `expectedDigest` must come from an independently approved manifest, never
  ## from the artifact itself.  Non-generator/noncanonical artifacts and wrong
  ## pins raise without mutating the cache or any prepared handle.  The cache is
  ## bounded by count 4 and 16 MiB of serialized body bytes (not RSS/PK/VK/Arc
  ## heap); eviction is LRU and does not change trust decisions.
  let expected = expectedDigest.toBytes()
  checkStatus(
    zakuraParamsArtifactLoadRaw(
      if artifact.len == 0: nil else: cast[ptr uint8](unsafeAddr artifact[0]),
      csize_t(artifact.len),
      cast[ptr uint8](unsafeAddr expected[0]),
      csize_t(expected.len),
    )
  )

proc encodeInstances*(
    Z: typedesc[Zakura],
    circuit: ZakuraCircuit,
    k: uint32,
    values: openArray[array[32, byte]],
    circuitVersion: uint32 = 0,
  ): ZakuraInstances =
  ## Encodes canonical public instances for a built-in circuit.
  ##
  ## `values` are canonical 32-byte big-endian `Fp` encodings.  Use
  ## `Zakura.cubicOutput`, `Zakura.poseidonPreimageDigest` or
  ## `Zakura.u64ToField` to build them without implementing field arithmetic.
  var version = circuitVersion
  if version == 0:
    version = Z.circuitInfo(circuit).circuitVersion
  var packed = newSeq[byte](values.len * ZakuraFieldLen)
  for index, value in values:
    for byteIndex in 0 ..< ZakuraFieldLen:
      packed[index * ZakuraFieldLen + byteIndex] = value[byteIndex]
  var length: csize_t
  let first = zakuraEncodeInstancesRaw(
    uint32(ord(circuit)),
    version,
    k,
    if packed.len == 0: nil else: cast[ptr uint8](addr packed[0]),
    csize_t(packed.len),
    nil,
    0,
    addr length,
  )
  if first != RustCryptoErrNullOutput:
    checkStatus(first)
  var output = newSeq[byte](length)
  var written: csize_t
  checkStatus(
    zakuraEncodeInstancesRaw(
      uint32(ord(circuit)),
      version,
      k,
      if packed.len == 0: nil else: cast[ptr uint8](addr packed[0]),
      csize_t(packed.len),
      if output.len == 0: nil else: cast[ptr uint8](addr output[0]),
      csize_t(output.len),
      addr written,
    )
  )
  output.setLen(written)
  ZakuraInstances(bytes: output)

proc prepareZeroChecks*(keys: ZakuraPreparedKeys): bool =
  ## Arms upstream's prepared zero-check cache for this handle.
  ##
  ## Returns `true` if upstream built/cached a prepared check, `false` when the
  ## backend declines or the `orbits` feature is off. Prepared arming is a
  ## performance probe, not a security or correctness requirement.
  let status = zakuraPrepareZeroChecksRaw(keys.handle)
  if status == 1:
    true
  elif status == 0:
    false
  else:
    raiseStatus(status)

proc prove*(
    Z: typedesc[Zakura],
    keys: ZakuraPreparedKeys,
    witness: openArray[byte],
    instances: ZakuraInstances,
  ): ZakuraProof =
  ## Creates a zero-knowledge proof for the prepared circuit.
  ##
  ## The witness is secret.  It is copied into Rust-owned RAII storage and
  ## zeroized on success/error/unwind; the caller's Nim buffer is separate and
  ## remains the caller's responsibility.  Entropy failure raises RandomFailed
  ## (RUSTCRYPTO_ERR_RANDOM_FAILED) with no fixed-seed/time fallback.  In a
  ## verify-only build this raises UnsupportedCapability before any prover work.
  var length: csize_t
  let first = zakuraProveRaw(
    keys.handle,
    if witness.len == 0: nil else: cast[ptr uint8](unsafeAddr witness[0]),
    csize_t(witness.len),
    if instances.bytes.len == 0: nil else: cast[ptr uint8](unsafeAddr instances.bytes[0]),
    csize_t(instances.bytes.len),
    nil,
    0,
    addr length,
  )
  if first != RustCryptoErrNullOutput:
    checkStatus(first)
  var output = newSeq[byte](length)
  var written: csize_t
  checkStatus(
    zakuraProveRaw(
      keys.handle,
      if witness.len == 0: nil else: cast[ptr uint8](unsafeAddr witness[0]),
      csize_t(witness.len),
      if instances.bytes.len == 0: nil else: cast[ptr uint8](unsafeAddr instances.bytes[0]),
      csize_t(instances.bytes.len),
      if output.len == 0: nil else: cast[ptr uint8](addr output[0]),
      csize_t(output.len),
      addr written,
    )
  )
  output.setLen(written)
  ZakuraProof(bytes: output)

proc verify*(
    Z: typedesc[Zakura],
    keys: ZakuraPreparedKeys,
    proof: ZakuraProof,
    instances: ZakuraInstances,
  ): bool =
  ## Verifies with a trusted prepared key.  Returns `false` for an invalid
  ## proof and raises for malformed input or backend errors.
  ##
  ## The handle's trusted descriptor snapshot is retained for the operation;
  ## verify/verifyPinned do not require OS entropy and keep the same 64-handle
  ## lifecycle bound (including verify-only builds).
  let status = zakuraVerifyRaw(
    keys.handle,
    if proof.bytes.len == 0: nil else: cast[ptr uint8](unsafeAddr proof.bytes[0]),
    csize_t(proof.bytes.len),
    if instances.bytes.len == 0: nil else: cast[ptr uint8](unsafeAddr instances.bytes[0]),
    csize_t(instances.bytes.len),
  )
  if status == RustCryptoOk:
    true
  elif status == RustCryptoErrVerificationFailed:
    false
  else:
    raiseStatus(status)

proc verifyPinned*(
    Z: typedesc[Zakura],
    keys: ZakuraPreparedKeys,
    approvedVkDigest: ZakuraDigest,
    proof: ZakuraProof,
    instances: ZakuraInstances,
  ): bool =
  ## Recommended verifier entry point: the VK digest must match the
  ## independently approved value before any proof work is accepted.
  ##
  ## Approved identity combines the trusted descriptor pin (built-in profile or
  ## compile-time external profile including circuit digest), the pinned
  ## canonical params digest, and the unchanged v1 VK digest.  The handle must
  ## belong to the caller's expected descriptor; verify/verifyPinned do not
  ## require entropy and do not mutate cache/handle state.  A wrong pin raises
  ## VerifyingKeyMismatch; a tampered proof returns false.
  let digest = approvedVkDigest.toBytes()
  let status = zakuraVerifyPinnedRaw(
    keys.handle,
    cast[ptr uint8](unsafeAddr digest[0]),
    csize_t(digest.len),
    if proof.bytes.len == 0: nil else: cast[ptr uint8](unsafeAddr proof.bytes[0]),
    csize_t(proof.bytes.len),
    if instances.bytes.len == 0: nil else: cast[ptr uint8](unsafeAddr instances.bytes[0]),
    csize_t(instances.bytes.len),
  )
  if status == RustCryptoOk:
    true
  elif status == RustCryptoErrVerificationFailed:
    false
  else:
    raiseStatus(status)

proc validateVkPinned*(
    Z: typedesc[Zakura],
    keys: ZakuraPreparedKeys,
    approvedVkDigest: ZakuraDigest,
  ) =
  ## Validates the VK pin without verifying a proof.
  let digest = approvedVkDigest.toBytes()
  checkStatus(
    zakuraVkValidatePinnedRaw(
      keys.handle, cast[ptr uint8](unsafeAddr digest[0]), csize_t(digest.len)
    )
  )

proc validateProof*(Z: typedesc[Zakura], proof: ZakuraProof) =
  ## Validates the proof envelope structure only.
  checkStatus(
    zakuraProofValidateRaw(
      if proof.bytes.len == 0: nil else: cast[ptr uint8](unsafeAddr proof.bytes[0]),
      csize_t(proof.bytes.len),
    )
  )

proc validateInstances*(Z: typedesc[Zakura], instances: ZakuraInstances) =
  ## Validates the instances envelope structure only.
  checkStatus(
    zakuraInstancesValidateRaw(
      if instances.bytes.len == 0: nil else: cast[ptr uint8](unsafeAddr instances.bytes[0]),
      csize_t(instances.bytes.len),
    )
  )

proc cubicOutput*(
    Z: typedesc[Zakura], x: array[32, byte]
  ): array[32, byte] =
  ## Computes the public cubic output `x^3 + x + 5` using the upstream field.
  var input = x
  checkStatus(
    zakuraCubicOutputRaw(
      cast[ptr uint8](addr input[0]), csize_t(input.len), cast[ptr uint8](addr result[0])
    )
  )

proc poseidonPreimageDigest*(
    Z: typedesc[Zakura], preimage: openArray[array[32, byte]]
  ): array[32, byte] =
  ## Computes the upstream Pasta Poseidon digest of a two-field preimage.
  if preimage.len != 2:
    raise newException(ValueError, "zakura: Poseidon preimage requires 2 fields")
  var input: array[64, byte]
  for index, value in preimage:
    for byteIndex in 0 ..< ZakuraFieldLen:
      input[index * ZakuraFieldLen + byteIndex] = value[byteIndex]
  checkStatus(
    zakuraPoseidonPreimageDigestRaw(
      cast[ptr uint8](addr input[0]), csize_t(input.len), cast[ptr uint8](addr result[0])
    )
  )

proc merkleRoot*(
    Z: typedesc[Zakura],
    leaf: array[32, byte],
    siblings: openArray[array[32, byte]],
    directions: openArray[byte],
  ): array[32, byte] =
  ## Computes the depth-32 Poseidon Merkle root using the upstream hash.
  if siblings.len != ZakuraMerkleDepth or directions.len != ZakuraMerkleDepth:
    raise newException(ValueError, "zakura: Merkle path requires depth 32")
  for direction in directions:
    if direction != 0'u8 and direction != 1'u8:
      raise newException(ValueError, "zakura: Merkle direction must be 0 or 1")
  var leafBytes = leaf
  var siblingBytes: array[ZakuraMerkleDepth * ZakuraFieldLen, byte]
  for index, sibling in siblings:
    for byteIndex in 0 ..< ZakuraFieldLen:
      siblingBytes[index * ZakuraFieldLen + byteIndex] = sibling[byteIndex]
  var directionBytes: array[ZakuraMerkleDepth, byte]
  for index, direction in directions:
    directionBytes[index] = direction
  checkStatus(
    zakuraMerkleRootRaw(
      cast[ptr uint8](addr leafBytes[0]),
      csize_t(leafBytes.len),
      cast[ptr uint8](addr siblingBytes[0]),
      csize_t(siblingBytes.len),
      cast[ptr uint8](addr directionBytes[0]),
      csize_t(directionBytes.len),
      cast[ptr uint8](addr result[0])
    )
  )

proc merkleWitness*(
    Z: typedesc[Zakura],
    leaf: array[32, byte],
    siblings: openArray[array[32, byte]],
    directions: openArray[byte],
  ): seq[byte] =
  ## Builds the `leaf || siblings || directions` witness for depth 32.
  if siblings.len != ZakuraMerkleDepth or directions.len != ZakuraMerkleDepth:
    raise newException(ValueError, "zakura: Merkle path requires depth 32")
  result = newSeq[byte](ZakuraFieldLen + ZakuraMerkleDepth * ZakuraFieldLen + ZakuraMerkleDepth)
  for index in 0 ..< ZakuraFieldLen:
    result[index] = leaf[index]
  for pathIndex, sibling in siblings:
    let start = ZakuraFieldLen + pathIndex * ZakuraFieldLen
    for byteIndex in 0 ..< ZakuraFieldLen:
      result[start + byteIndex] = sibling[byteIndex]
  let directionStart = ZakuraFieldLen + ZakuraMerkleDepth * ZakuraFieldLen
  for index, direction in directions:
    if direction != 0'u8 and direction != 1'u8:
      raise newException(ValueError, "zakura: Merkle direction must be 0 or 1")
    result[directionStart + index] = direction

proc u64ToField*(Z: typedesc[Zakura], value: uint64): array[32, byte] =
  ## Encodes a u64 as the canonical public `Fp` value.
  checkStatus(zakuraU64ToFieldRaw(value, cast[ptr uint8](addr result[0])))

proc noteCommitment*(
    Z: typedesc[Zakura],
    domain: array[32, byte],
    amount: uint64,
    owner: array[32, byte],
    randomness: array[32, byte],
  ): array[32, byte] =
  ## Computes `Poseidon(domain, amount, owner, randomness)` via upstream.
  var domainBytes = domain
  var ownerBytes = owner
  var randomnessBytes = randomness
  checkStatus(
    zakuraNoteCommitmentRaw(
      cast[ptr uint8](addr domainBytes[0]),
      csize_t(domainBytes.len),
      amount,
      cast[ptr uint8](addr ownerBytes[0]),
      csize_t(ownerBytes.len),
      cast[ptr uint8](addr randomnessBytes[0]),
      csize_t(randomnessBytes.len),
      cast[ptr uint8](addr result[0])
    )
  )

proc nullifier*(
    Z: typedesc[Zakura],
    domain: array[32, byte],
    commitment: array[32, byte],
    ownerSecret: array[32, byte],
  ): array[32, byte] =
  ## Computes `Poseidon(domain, commitment, ownerSecret)` via upstream.
  var domainBytes = domain
  var commitmentBytes = commitment
  var secretBytes = ownerSecret
  checkStatus(
    zakuraNullifierRaw(
      cast[ptr uint8](addr domainBytes[0]),
      csize_t(domainBytes.len),
      cast[ptr uint8](addr commitmentBytes[0]),
      csize_t(commitmentBytes.len),
      cast[ptr uint8](addr secretBytes[0]),
      csize_t(secretBytes.len),
      cast[ptr uint8](addr result[0])
    )
  )

proc arbitraryMerkleRoot*(
    Z: typedesc[Zakura],
    leaf: array[32, byte],
    siblings: openArray[array[32, byte]],
    directions: openArray[byte],
    depth: uint32,
  ): array[32, byte] =
  ## Computes a depth-`depth` Merkle root with zero padding up to 32 levels.
  if siblings.len != ZakuraMerkleDepth or directions.len != ZakuraMerkleDepth:
    raise newException(ValueError, "zakura: arbitrary Merkle path requires 32 slots")
  if depth == 0 or depth > uint32(ZakuraMerkleDepth):
    raise newException(ValueError, "zakura: Merkle depth must be 1..32")
  for direction in directions:
    if direction != 0'u8 and direction != 1'u8:
      raise newException(ValueError, "zakura: Merkle direction must be 0 or 1")
  var leafBytes = leaf
  var siblingBytes: array[ZakuraMerkleDepth * ZakuraFieldLen, byte]
  for index, sibling in siblings:
    for byteIndex in 0 ..< ZakuraFieldLen:
      siblingBytes[index * ZakuraFieldLen + byteIndex] = sibling[byteIndex]
  var directionBytes: array[ZakuraMerkleDepth, byte]
  for index, direction in directions:
    directionBytes[index] = direction
  checkStatus(
    zakuraArbitraryMerkleRootRaw(
      cast[ptr uint8](addr leafBytes[0]),
      csize_t(leafBytes.len),
      cast[ptr uint8](addr siblingBytes[0]),
      csize_t(siblingBytes.len),
      cast[ptr uint8](addr directionBytes[0]),
      csize_t(directionBytes.len),
      depth,
      cast[ptr uint8](addr result[0])
    )
  )

proc conditionalSelectWitness*(
    Z: typedesc[Zakura],
    a, b: array[32, byte],
    bit: byte,
  ): array[96, byte] =
  ## `a || b || bit` witness for `zcConditionalSelect`.
  if bit > 1:
    raise newException(ValueError, "zakura: select bit must be 0 or 1")
  for index in 0 ..< ZakuraFieldLen:
    result[index] = a[index]
    result[ZakuraFieldLen + index] = b[index]
  # Canonical big-endian encoding: 0/1 lives in the last byte.
  result[2 * ZakuraFieldLen + ZakuraFieldLen - 1] = bit

proc equalityNonzeroWitness*(
    Z: typedesc[Zakura],
    a, b, inverse: array[32, byte],
  ): array[96, byte] =
  ## `a || b || inv` witness for `zcEqualityNonzero`.
  for index in 0 ..< ZakuraFieldLen:
    result[index] = a[index]
    result[ZakuraFieldLen + index] = b[index]
    result[2 * ZakuraFieldLen + index] = inverse[index]

proc noteCommitmentWitness*(
    Z: typedesc[Zakura],
    amount: uint64,
    owner: array[32, byte],
    randomness: array[32, byte],
  ): array[72, byte] =
  ## `amount(LE u64) || owner || randomness` witness for `zcNoteCommitment`.
  let amountBytes = Zakura.u64Witness(amount)
  for index in 0 ..< 8:
    result[index] = amountBytes[index]
  for index in 0 ..< ZakuraFieldLen:
    result[8 + index] = owner[index]
    result[8 + ZakuraFieldLen + index] = randomness[index]

proc nullifierWitness*(
    Z: typedesc[Zakura],
    commitment: array[32, byte],
    ownerSecret: array[32, byte],
  ): array[64, byte] =
  ## `commitment || ownerSecret` witness for `zcNullifier`.
  for index in 0 ..< ZakuraFieldLen:
    result[index] = commitment[index]
    result[ZakuraFieldLen + index] = ownerSecret[index]

proc arbitraryMerkleWitness*(
    Z: typedesc[Zakura],
    depth: byte,
    leaf: array[32, byte],
    siblings: openArray[array[32, byte]],
    directions: openArray[byte],
  ): seq[byte] =
  ## `depth || leaf || 32 siblings || 32 directions` witness.
  if depth == 0 or depth > byte(ZakuraMerkleDepth):
    raise newException(ValueError, "zakura: Merkle depth must be 1..32")
  if siblings.len != ZakuraMerkleDepth or directions.len != ZakuraMerkleDepth:
    raise newException(ValueError, "zakura: arbitrary Merkle path requires 32 slots")
  result = newSeq[byte](1 + ZakuraFieldLen + ZakuraMerkleDepth * ZakuraFieldLen + ZakuraMerkleDepth)
  result[0] = depth
  for index in 0 ..< ZakuraFieldLen:
    result[1 + index] = leaf[index]
  let siblingsStart = 1 + ZakuraFieldLen
  for pathIndex, sibling in siblings:
    let start = siblingsStart + pathIndex * ZakuraFieldLen
    for byteIndex in 0 ..< ZakuraFieldLen:
      result[start + byteIndex] = sibling[byteIndex]
  let directionStart = siblingsStart + ZakuraMerkleDepth * ZakuraFieldLen
  for index, direction in directions:
    if direction != 0'u8 and direction != 1'u8:
      raise newException(ValueError, "zakura: Merkle direction must be 0 or 1")
    result[directionStart + index] = direction

proc u128Witness*(Z: typedesc[Zakura], low, high: uint64): array[16, byte] =
  ## Little-endian u128 witness (`low` is the least-significant 64 bits).
  for index in 0 ..< 8:
    result[index] = byte((low shr (8 * index)) and 0xff'u64)
    result[8 + index] = byte((high shr (8 * index)) and 0xff'u64)

proc u128ToField*(Z: typedesc[Zakura], low, high: uint64): array[32, byte] =
  ## Encodes a u128 given as two 64-bit halves as the canonical public `Fp`.
  var input = Zakura.u128Witness(low, high)
  checkStatus(
    zakuraU128ToFieldRaw(
      cast[ptr uint8](addr input[0]), csize_t(input.len), cast[ptr uint8](addr result[0])
    )
  )

proc fieldToU64*(Z: typedesc[Zakura], value: array[32, byte]): uint64 =
  ## Decodes a canonical `Fp` value if it fits in u64.
  var input = value
  checkStatus(
    zakuraFieldToU64Raw(
      cast[ptr uint8](addr input[0]), csize_t(input.len), addr result
    )
  )

proc u64Witness*(Z: typedesc[Zakura], value: uint64): array[8, byte] =
  ## Little-endian u64 witness for the range/value circuits.
  for index in 0 ..< 8:
    result[index] = byte((value shr (8 * index)) and 0xff'u64)

proc fieldWitness*(Z: typedesc[Zakura], value: array[32, byte]): array[32, byte] =
  ## Canonical field witness for the cubic circuit.
  value

proc preimageWitness*(
    Z: typedesc[Zakura], first, second: array[32, byte]
  ): array[64, byte] =
  ## Canonical two-field witness for the Poseidon preimage circuit.
  for index in 0 ..< ZakuraFieldLen:
    result[index] = first[index]
    result[ZakuraFieldLen + index] = second[index]

proc u128ConservationDomainTag*(Z: typedesc[Zakura]): array[32, byte] =
  ## Canonical 32-byte big-endian `Fp` encoding of the fixed ASCII tag
  ## `RCZP-U128-CONSV1` interpreted as a big-endian u128 (16 leading zero bytes).
  for index in 0 ..< 16:
    result[16 + index] = byte(ord(ZakuraU128ConservationDomainTag[index]))

proc u128ConservationWitness*(
    Z: typedesc[Zakura],
    domain: array[32, byte],
    in0Low, in0High, in1Low, in1High,
    out0Low, out0High, out1Low, out1High: uint64,
  ): array[96, byte] =
  ## Witness for `zcU128Conservation`:
  ## `in0(16B LE) || in1(16B LE) || out0(16B LE) || out1(16B LE) || domain(32B BE)`.
  let in0 = Zakura.u128Witness(in0Low, in0High)
  let in1 = Zakura.u128Witness(in1Low, in1High)
  let out0 = Zakura.u128Witness(out0Low, out0High)
  let out1 = Zakura.u128Witness(out1Low, out1High)
  for index in 0 ..< 16:
    result[index] = in0[index]
    result[16 + index] = in1[index]
    result[32 + index] = out0[index]
    result[48 + index] = out1[index]
  for index in 0 ..< ZakuraFieldLen:
    result[64 + index] = domain[index]

proc addU128Parts(
    lowA, highA, lowB, highB: uint64
  ): tuple[low, high: uint64] =
  let low = lowA + lowB
  let carry = if low < lowA: 1'u64 else: 0'u64
  let highPartial = highA + highB
  let carryA = highPartial < highA
  let high = highPartial + carry
  let carryB = high < highPartial
  if carryA or carryB:
    raise newException(ValueError, "zakura: u128 conservation total overflow")
  (low, high)

proc u128ConservationCommitment*(
    Z: typedesc[Zakura],
    domain: array[32, byte],
    in0Low, in0High, in1Low, in1High,
    out0Low, out0High, out1Low, out1High: uint64,
  ): array[32, byte] =
  ## Domain-bound statement commitment for `zcU128Conservation`.
  ##
  ## Approved Pasta Poseidon arity-2 (`ConstantLength<2>`) chain over the fixed
  ## framing: `P(tag, domain)`, then totals `in0+in1`, `out0+out1`, then
  ## `in0`, `in1`, `out0`, `out1`.  `tag` is the canonical `Fp` encoding of
  ## ASCII `RCZP-U128-CONSV1`; totals must fit in u128.
  let (totalInLow, totalInHigh) =
    addU128Parts(in0Low, in0High, in1Low, in1High)
  let (totalOutLow, totalOutHigh) =
    addU128Parts(out0Low, out0High, out1Low, out1High)
  let h0 = Zakura.poseidonPreimageDigest(
    [Zakura.u128ConservationDomainTag(), domain]
  )
  let h1 = Zakura.poseidonPreimageDigest(
    [h0, Zakura.u128ToField(totalInLow, totalInHigh)]
  )
  let h2 = Zakura.poseidonPreimageDigest(
    [h1, Zakura.u128ToField(totalOutLow, totalOutHigh)]
  )
  let h3 = Zakura.poseidonPreimageDigest([h2, Zakura.u128ToField(in0Low, in0High)])
  let h4 = Zakura.poseidonPreimageDigest([h3, Zakura.u128ToField(in1Low, in1High)])
  let h5 = Zakura.poseidonPreimageDigest(
    [h4, Zakura.u128ToField(out0Low, out0High)]
  )
  Zakura.poseidonPreimageDigest([h5, Zakura.u128ToField(out1Low, out1High)])
