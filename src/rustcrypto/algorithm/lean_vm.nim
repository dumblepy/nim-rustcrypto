## leanVM: recursive aggregation of leanSPHINCS and leanXMSS signatures.
##
## An aggregate proof attests a set of `(public key, message)` claims.  The
## claims travel separately from the proof, exactly as in the pinned upstream
## (leanVM rev `22bd46a`, tag `bindings-v0.20.0`):
##
## - `toBytes` returns the upstream `AggregateProof` wire bytes only;
## - claims are packed as 64-byte `public_key || message` records;
## - `verify` returns `false` for a well-formed proof that does not attest the
##   supplied claims, and raises `ValueError` for malformed input, resource
##   limits or API misuse;
## - `fromBytes` verifies before returning a `LeanVmVerifiedAggregate`, so an
##   untrusted byte string can never become a verified value directly.
##
## Claims are canonicalized by the Rust layer: sorted by public key then
## message, with duplicates collapsed.  Aggregate rejects an empty input.
##
## **Experimental:** upstream marks leanVM as not production-ready.  The proof
## bytes carry no profile or protocol-version tag, so only the pinned profile is
## supported; do not mix proofs from a different upstream revision.
##
## **Lifetime:** proof and verified handles are non-copyable Rust-owned objects.
## `close` (or the destructor) releases them; `verify` does not consume its
## argument.

import ./ffi/types
import ./ffi/lean_vm
import ./common
import ./lean_sphincs
import ./lean_xmss

type
  LeanVM* = object

  LeanSphincsClaim* = object
    publicKey*: LeanSphincsPublicKey
    message*: LeanSphincsMessageDigest

  LeanXmssClaim* = object
    publicKey*: LeanXmssPublicKey
    message*: LeanXmssMessageDigest

  LeanSphincsSignedMessage* = object
    claim*: LeanSphincsClaim
    signature*: LeanSphincsSignature

  LeanXmssSignedMessage* = object
    claim*: LeanXmssClaim
    signature*: LeanXmssSignature

  LeanVmAggregateProof* = object
    ## Opaque Rust-owned handle; `default`/`nil` means closed.
    handle: LeanVmProofHandleRaw

  LeanVmVerifiedAggregate* = object
    ## Opaque Rust-owned handle produced only by a successful verification.
    handle: LeanVmProofHandleRaw

# ---------------------------------------------------------------------------
# Non-copyable handle lifecycle
# ---------------------------------------------------------------------------

proc close*(proof: var LeanVmAggregateProof) =
  ## Releases the Rust proof handle.  Idempotent, including after a failed call.
  if not proof.handle.isNil:
    leanVmDestroyRaw(proof.handle)
    proof.handle = default(LeanVmProofHandleRaw)

proc close*(verified: var LeanVmVerifiedAggregate) =
  ## Releases the Rust verified-aggregate handle.  Idempotent.
  if not verified.handle.isNil:
    leanVmDestroyRaw(verified.handle)
    verified.handle = default(LeanVmProofHandleRaw)

proc `=destroy`(proof: var LeanVmAggregateProof) =
  close(proof)

proc `=destroy`(verified: var LeanVmVerifiedAggregate) =
  close(verified)

proc `=copy`(
    dest: var LeanVmAggregateProof;
    src: LeanVmAggregateProof;
  ) {.error: "LeanVmAggregateProof is non-copyable; move it or use close".}

proc `=copy`(
    dest: var LeanVmVerifiedAggregate;
    src: LeanVmVerifiedAggregate;
  ) {.error: "LeanVmVerifiedAggregate is non-copyable; move it or use close".}

# ---------------------------------------------------------------------------
# Process-wide setup / metadata
# ---------------------------------------------------------------------------

proc setup*(T: type LeanVM; threads: int = 0) =
  ## Initializes the upstream prover pool once per process.  `threads = 0`
  ## selects one thread per physical core.  A later call with a different
  ## count (including the default after an explicit count) raises `ValueError`;
  ## repeating the same count is a no-op.
  if threads < 0:
    raise newException(ValueError, "LeanVM.setup: threads must be >= 0")
  raiseRustCryptoStatus(
    leanVmSetupRaw(csize_t(threads)), "rustcrypto_lean_vm_setup")

proc setLowMemory*(T: type LeanVM; on: bool) =
  ## Trades proving speed for lower peak memory on the upstream prover.
  leanVmSetLowMemoryRaw(if on: 1.cint else: 0.cint)

proc protocolVersion*(T: type LeanVM): uint32 =
  ## The pinned upstream leanVM protocol version (`PROTOCOL_VERSION`).
  leanVmProtocolVersionRaw()

proc maxChildren*(T: type LeanVM): int =
  ## Maximum number of child proofs accepted by `aggregate`/`merge` (16).
  int(leanVmMaxChildrenRaw())

proc maxProofLen*(T: type LeanVM): int =
  ## Maximum accepted aggregate-proof encoding length (64 MiB).
  int(leanVmMaxProofLenRaw())

# ---------------------------------------------------------------------------
# Record packing
# ---------------------------------------------------------------------------

proc packXmssSigned(
    messages: openArray[LeanXmssSignedMessage]
  ): seq[byte] =
  result = newSeqOfCap[byte](messages.len * LeanVmXmssRecordLen)
  for message in messages:
    result.add(array[LeanXmssPublicKeyLen, byte](message.claim.publicKey))
    result.add(array[LeanXmssMessageDigestLen, byte](message.claim.message))
    result.add(array[LeanXmssSignatureLen, byte](message.signature))

proc packSphincsSigned(
    messages: openArray[LeanSphincsSignedMessage]
  ): seq[byte] =
  result = newSeqOfCap[byte](messages.len * LeanVmSphincsRecordLen)
  for message in messages:
    result.add(array[LeanSphincsPublicKeyLen, byte](message.claim.publicKey))
    result.add(array[LeanSphincsMessageDigestLen, byte](message.claim.message))
    result.add(array[LeanSphincsSignatureLen, byte](message.signature))

proc packXmssClaims(claims: openArray[LeanXmssClaim]): seq[byte] =
  result = newSeqOfCap[byte](claims.len * LeanVmClaimLen)
  for claim in claims:
    result.add(array[LeanXmssPublicKeyLen, byte](claim.publicKey))
    result.add(array[LeanXmssMessageDigestLen, byte](claim.message))

proc packSphincsClaims(claims: openArray[LeanSphincsClaim]): seq[byte] =
  result = newSeqOfCap[byte](claims.len * LeanVmClaimLen)
  for claim in claims:
    result.add(array[LeanSphincsPublicKeyLen, byte](claim.publicKey))
    result.add(array[LeanSphincsMessageDigestLen, byte](claim.message))

proc decodeXmssClaim(record: openArray[byte]): LeanXmssClaim =
  var publicKey: array[LeanXmssPublicKeyLen, byte]
  var message: array[LeanXmssMessageDigestLen, byte]
  for i in 0 ..< LeanXmssPublicKeyLen:
    publicKey[i] = record[i]
  for i in 0 ..< LeanXmssMessageDigestLen:
    message[i] = record[LeanXmssPublicKeyLen + i]
  LeanXmssClaim(
    publicKey: LeanXmssPublicKey(publicKey),
    message: LeanXmssMessageDigest(message),
  )

proc decodeSphincsClaim(record: openArray[byte]): LeanSphincsClaim =
  var publicKey: array[LeanSphincsPublicKeyLen, byte]
  var message: array[LeanSphincsMessageDigestLen, byte]
  for i in 0 ..< LeanSphincsPublicKeyLen:
    publicKey[i] = record[i]
  for i in 0 ..< LeanSphincsMessageDigestLen:
    message[i] = record[LeanSphincsPublicKeyLen + i]
  LeanSphincsClaim(
    publicKey: LeanSphincsPublicKey(publicKey),
    message: LeanSphincsMessageDigest(message),
  )

# ---------------------------------------------------------------------------
# Proof serialization / claims access
# ---------------------------------------------------------------------------

proc proofBytes(proof: LeanVmAggregateProof): seq[byte] =
  if proof.handle.isNil:
    raise newException(ValueError, "LeanVM: aggregate proof is closed")
  var size: csize_t
  var status = leanVmProofSizeRaw(proof.handle, addr size)
  raiseRustCryptoStatus(status, "rustcrypto_lean_vm_proof_size")
  if size > csize_t(LeanVmMaxProofLen):
    raise newException(ValueError, "LeanVM: proof exceeds the size limit")
  result = newSeq[byte](int(size))
  if result.len == 0:
    return
  status = leanVmProofToBytesRaw(
    proof.handle, bytesPtr(result), csize_t(result.len))
  raiseRustCryptoStatus(status, "rustcrypto_lean_vm_proof_to_bytes")

proc toBytes*(proof: LeanVmAggregateProof): seq[byte] =
  ## The proof-only upstream wire encoding (claims travel separately).
  proofBytes(proof)

proc xmssClaims*(
    verified: LeanVmVerifiedAggregate
  ): seq[LeanXmssClaim] =
  ## The proven leanXMSS claims, strictly sorted by public key then message.
  if verified.handle.isNil:
    raise newException(ValueError, "LeanVM: verified aggregate is closed")
  var count: csize_t
  var status = leanVmXmssClaimCountRaw(verified.handle, addr count)
  raiseRustCryptoStatus(status, "rustcrypto_lean_vm_xmss_claim_count")
  if count == 0:
    return @[]
  var buffer = newSeq[byte](int(count) * LeanVmClaimLen)
  status = leanVmXmssClaimsRaw(
    verified.handle, bytesPtr(buffer), csize_t(buffer.len))
  raiseRustCryptoStatus(status, "rustcrypto_lean_vm_xmss_claims")
  result = newSeqOfCap[LeanXmssClaim](int(count))
  for index in 0 ..< int(count):
    result.add(decodeXmssClaim(
      buffer[index * LeanVmClaimLen ..< (index + 1) * LeanVmClaimLen]))

proc sphincsClaims*(
    verified: LeanVmVerifiedAggregate
  ): seq[LeanSphincsClaim] =
  ## The proven leanSPHINCS claims, strictly sorted by public key then message.
  if verified.handle.isNil:
    raise newException(ValueError, "LeanVM: verified aggregate is closed")
  var count: csize_t
  var status = leanVmSphincsClaimCountRaw(verified.handle, addr count)
  raiseRustCryptoStatus(status, "rustcrypto_lean_vm_sphincs_claim_count")
  if count == 0:
    return @[]
  var buffer = newSeq[byte](int(count) * LeanVmClaimLen)
  status = leanVmSphincsClaimsRaw(
    verified.handle, bytesPtr(buffer), csize_t(buffer.len))
  raiseRustCryptoStatus(status, "rustcrypto_lean_vm_sphincs_claims")
  result = newSeqOfCap[LeanSphincsClaim](int(count))
  for index in 0 ..< int(count):
    result.add(decodeSphincsClaim(
      buffer[index * LeanVmClaimLen ..< (index + 1) * LeanVmClaimLen]))

# ---------------------------------------------------------------------------
# Aggregate / verify / merge
# ---------------------------------------------------------------------------

proc aggregate*(
    T: type LeanVM;
    xmss: openArray[LeanXmssSignedMessage];
    sphincs: openArray[LeanSphincsSignedMessage];
  ): LeanVmAggregateProof =
  ## Proves every supplied raw signature as one aggregate.  Raw signatures are
  ## verified before proving.  An empty aggregate raises `ValueError`.
  if xmss.len == 0 and sphincs.len == 0:
    raise newException(ValueError, "LeanVM.aggregate: empty aggregate")
  let xmssBytes = packXmssSigned(xmss)
  let sphincsBytes = packSphincsSigned(sphincs)
  var handle: LeanVmProofHandleRaw
  let status = leanVmAggregateRaw(
    nil,
    0,
    bytesPtr(xmssBytes),
    csize_t(xmss.len),
    bytesPtr(sphincsBytes),
    csize_t(sphincs.len),
    addr handle,
  )
  raiseRustCryptoStatus(status, "rustcrypto_lean_vm_aggregate")
  result = LeanVmAggregateProof(handle: handle)

proc verify*(
    T: type LeanVM;
    proof: LeanVmAggregateProof;
    xmssClaims: openArray[LeanXmssClaim];
    sphincsClaims: openArray[LeanSphincsClaim];
  ): bool =
  ## Whether the proof attests exactly these claims.  Returns `false` for a
  ## well-formed proof with wrong/missing/extra claims.  Malformed proofs and
  ## resource-limit violations raise `ValueError`.  Does not consume `proof`.
  if proof.handle.isNil:
    raise newException(ValueError, "LeanVM.verify: aggregate proof is closed")
  let bytes = proofBytes(proof)
  let xmssBytes = packXmssClaims(xmssClaims)
  let sphincsBytes = packSphincsClaims(sphincsClaims)
  let status = leanVmVerifyRaw(
    bytesPtr(bytes),
    csize_t(bytes.len),
    bytesPtr(xmssBytes),
    csize_t(xmssClaims.len),
    bytesPtr(sphincsBytes),
    csize_t(sphincsClaims.len),
  )
  case status
  of RustCryptoOk:
    result = true
  of RustCryptoErrVerificationFailed:
    result = false
  else:
    raiseRustCryptoStatus(status, "rustcrypto_lean_vm_verify")

proc verifyAggregate*(
    T: type LeanVM;
    proof: LeanVmAggregateProof;
    xmssClaims: openArray[LeanXmssClaim];
    sphincsClaims: openArray[LeanSphincsClaim];
  ): LeanVmVerifiedAggregate =
  ## Verifies `proof` and returns a verified handle only on success.  The input
  ## proof is not consumed.
  if proof.handle.isNil:
    raise newException(
      ValueError, "LeanVM.verifyAggregate: aggregate proof is closed")
  let bytes = proofBytes(proof)
  let xmssBytes = packXmssClaims(xmssClaims)
  let sphincsBytes = packSphincsClaims(sphincsClaims)
  var handle: LeanVmProofHandleRaw
  let status = leanVmFromBytesRaw(
    bytesPtr(bytes),
    csize_t(bytes.len),
    bytesPtr(xmssBytes),
    csize_t(xmssClaims.len),
    bytesPtr(sphincsBytes),
    csize_t(sphincsClaims.len),
    addr handle,
  )
  case status
  of RustCryptoOk:
    result = LeanVmVerifiedAggregate(handle: handle)
  of RustCryptoErrVerificationFailed:
    raise newException(
      ValueError, "LeanVM.verifyAggregate: proof does not attest the claims")
  else:
    raiseRustCryptoStatus(status, "rustcrypto_lean_vm_from_bytes")

proc fromBytes*(
    T: type LeanVM;
    bytes: openArray[byte];
    xmssClaims: openArray[LeanXmssClaim];
    sphincsClaims: openArray[LeanSphincsClaim];
  ): LeanVmVerifiedAggregate =
  ## Decodes and verifies proof-only bytes before returning a verified handle.
  ## Never returns an unverified value from untrusted bytes.
  let xmssBytes = packXmssClaims(xmssClaims)
  let sphincsBytes = packSphincsClaims(sphincsClaims)
  var handle: LeanVmProofHandleRaw
  let status = leanVmFromBytesRaw(
    bytesPtr(bytes),
    csize_t(bytes.len),
    bytesPtr(xmssBytes),
    csize_t(xmssClaims.len),
    bytesPtr(sphincsBytes),
    csize_t(sphincsClaims.len),
    addr handle,
  )
  case status
  of RustCryptoOk:
    result = LeanVmVerifiedAggregate(handle: handle)
  of RustCryptoErrVerificationFailed:
    raise newException(
      ValueError, "LeanVM.fromBytes: proof does not attest the claims")
  else:
    raiseRustCryptoStatus(status, "rustcrypto_lean_vm_from_bytes")

proc merge*(
    T: type LeanVM;
    children: openArray[LeanVmVerifiedAggregate];
  ): LeanVmAggregateProof =
  ## Recursively merges verified child aggregates into one proof.  Rejects an
  ## empty list and more than `LeanVM.maxChildren` children (`ValueError`).
  if children.len == 0:
    raise newException(ValueError, "LeanVM.merge: no children")
  if children.len > maxChildren(LeanVM):
    raise newException(
      ValueError,
      "LeanVM.merge: " & $children.len & " children exceeds the maximum of " &
        $maxChildren(LeanVM),
    )
  var handles = newSeq[LeanVmProofHandleRaw](children.len)
  for index in 0 ..< children.len:
    if children[index].handle.isNil:
      raise newException(ValueError, "LeanVM.merge: child aggregate is closed")
    handles[index] = children[index].handle
  var handle: LeanVmProofHandleRaw
  let status = leanVmMergeRaw(
    cast[ptr LeanVmProofHandleRaw](addr handles[0]),
    csize_t(handles.len),
    addr handle,
  )
  raiseRustCryptoStatus(status, "rustcrypto_lean_vm_merge")
  result = LeanVmAggregateProof(handle: handle)
