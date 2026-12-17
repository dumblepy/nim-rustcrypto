## Generic typed adapter for externally registered Plonky3 application AIRs.
##
## This module is intentionally consumer-driven: it knows the application
## profile identity and the transport limits, but it does not know any
## concrete AIR id, AIR revision, public-value schema or witness layout.
## Callers pass the AIR id and revision they expect, and the linked Rust
## registry (built by the consumer) decides whether that pair is registered.
##
## Profile identity cutover: the current identity `0x5033_0003` revision 1
## replaces the retired `0x5033_0002` revision 1, `0x5033_0002` revision 2 and
## `0x5033_0003` revision 3 identities. Old proofs, public-value envelopes and
## fixtures are incompatible and are rejected; no fallback or migration is
## provided. The AIR revision is independent of the profile revision and is
## never validated by this module beyond the profile header.
##
## Proofs and public-value envelopes are canonical byte strings with the
## `RCP3PRF2` and `RCP3PUB2` magics and a 62-byte application header. The
## application profile is separate from the legacy `Plonky3Stark` profile and
## from its `RCP3PRF1`/`RCP3PUB1` wire format.
##
## This profile is experimental and has not been independently audited.
## Structural validation only checks encoding and shape; it is not proof
## verification. Do not use this profile for mainnet asset custody.
##
## The type-first surface distinguishes `Plonky3Proof`, `Plonky3PublicInputs`
## and `Plonky3Digest` and provides generic `prove`, `verify`, `validateProof`
## and `validatePublicValues` entry points through `Plonky3Backend[P]`.
## Constructing or validating a value never performs cryptographic
## verification, and the byte-buffer overloads remain available for low-level
## callers.
##
## The C ABI prefix and archive are selected by the consumer through a
## compile-time provider type. Importing this module alone does not pull any
## consumer AIR, fixed symbol prefix or archive into an unrelated link closure.
## The required and optional provider hooks are documented in
## `plonky3_app_provider`.
##
## The fixed DepositLike/SpendLike example adapter lives outside the library
## package in `examples/plonky3-external-air/nim/`. That example package owns
## its raw `rustcrypto_plonky3_app_*` declarations, archive selection and
## provider hooks; the library package does not import or export them.

import std/strutils

import ./common
import ./ffi/types
import ./plonky3_app_provider

export plonky3_app_provider

const
  ## Envelope magics.
  Plonky3AppPublicMagic* = "RCP3PUB2"
  Plonky3AppProofMagic* = "RCP3PRF2"

  ## Canonical transport sizes.
  Plonky3AppSpongeDigestLen* = 32
  Plonky3AppSpongeMaxMessageLen* = 65_536
  Plonky3AppMerkleDigestLen* = 32

  ## Generic hard cap for any canonical application witness. Concrete AIR
  ## schemas are usually much smaller; consumers with typed schemas must
  ## validate their own limb layout and exact length before calling `prove`.
  Plonky3AppMaxWitnessLen* = 65_536

  Plonky3GoldilocksModulus = 0xFFFF_FFFF_0000_0001'u64

  ## The prover entry point is absent from verify-only bundles. Consumers of a
  ## verify-only archive select a profile whose name ends in `-verify-only`
  ## (for example `plonky3-app-verify-only` or
  ## `plonky3-fresh-consumer-verify-only`); the proving API is then not
  ## compiled, so it cannot accidentally reference a missing symbol.
  plonky3AppBuildProfile {.strdefine: "rustCryptoProfile".} = "plonky3-app"
  Plonky3AppProverEnabled* =
    not plonky3AppBuildProfile.endsWith("-verify-only")

type
  ## A generic backend instantiated with a consumer-owned compile-time
  ## provider type.
  ##
  ## `P` is a namespace for the hooks documented in `plonky3_app_provider`.
  ## The type carries no runtime state.
  Plonky3Backend*[P] = object
  ## A canonical `RCP3PRF2` application proof envelope.
  ##
  ## The distinct type prevents a proof from being passed where public inputs
  ## or an arbitrary byte buffer is expected. Construct it with `proof`.
  Plonky3Proof* = distinct seq[byte]
  ## A canonical `RCP3PUB2` application public-value envelope.
  ##
  ## Construct it with `publicInputs`. The distinct type does not make the
  ## values trusted; the application must still derive them independently.
  Plonky3PublicInputs* = distinct seq[byte]
  ## A canonical four-field Goldilocks digest (32 bytes).
  ##
  ## Construct it with `digest`; construction rejects wrong lengths and
  ## non-canonical field limbs.
  Plonky3Digest* = distinct array[Plonky3AppDigestLen, byte]

proc appendU16Le(output: var seq[byte]; value: uint16) =
  output.add byte(value and 0xFF'u16)
  output.add byte((value shr 8) and 0xFF'u16)

proc appendU32Le(output: var seq[byte]; value: uint32) =
  output.add byte(value and 0xFF'u32)
  output.add byte((value shr 8) and 0xFF'u32)
  output.add byte((value shr 16) and 0xFF'u32)
  output.add byte((value shr 24) and 0xFF'u32)

proc readLeU16(data: openArray[byte]; offset: int): uint16 =
  for index in 0 ..< 2:
    result = result or (uint16(data[offset + index]) shl (index * 8))

proc readLeU32(data: openArray[byte]; offset: int): uint32 =
  for index in 0 ..< 4:
    result = result or (uint32(data[offset + index]) shl (index * 8))

proc readLeU64(data: openArray[byte]; offset: int): uint64 =
  for index in 0 ..< 8:
    result = result or (uint64(data[offset + index]) shl (index * 8))

proc requireCanonicalField(value: uint64; operation: string) =
  if value >= Plonky3GoldilocksModulus:
    raise newException(
      ValueError, operation & ": non-canonical Goldilocks element"
    )

proc requireCanonicalDigest(data: openArray[byte]; operation: string) =
  if data.len != Plonky3AppDigestLen:
    raise newException(
      ValueError,
      operation & ": expected " & $Plonky3AppDigestLen & " bytes, got " & $data.len,
    )
  var offset = 0
  while offset < data.len:
    requireCanonicalField(readLeU64(data, offset), operation)
    offset += 8

proc publicEnvelopeLen(fieldCount: int): int =
  Plonky3AppHeaderLen + fieldCount * 8

proc checkCanonicalEnvelope(
    data: openArray[byte]; magic: string; operation: string
  ) =
  ## Checks the parts of the 62-byte application header that are common to all
  ## consumers: magic, version, profile identity and the declared body length.
  ##
  ## The AIR id/revision at offsets 18/22 are deliberately not validated here.
  ## The linked consumer registry decides which AIR pairs exist; the Rust FFI
  ## rejects unknown pairs. Old profile identities are rejected before any
  ## body decode. This is structural validation only.
  if data.len < Plonky3AppHeaderLen:
    raise newException(
      ValueError,
      operation & ": envelope is shorter than the " & $Plonky3AppHeaderLen &
        "-byte header",
    )
  for index in 0 ..< 8:
    if data[index] != byte(ord(magic[index])):
      raise newException(ValueError, operation & ": bad envelope magic")
  if readLeU16(data, 8) != 2'u16:
    raise newException(ValueError, operation & ": unsupported envelope version")
  if readLeU32(data, 10) != Plonky3AppProfileId or
      readLeU32(data, 14) != Plonky3AppProfileRevision:
    raise newException(ValueError, operation & ": unsupported profile")
  let bodyLen = int(readLeU32(data, 58))
  if bodyLen == 0:
    raise newException(ValueError, operation & ": empty envelope body")
  if bodyLen != data.len - Plonky3AppHeaderLen:
    raise newException(
      ValueError, operation & ": envelope body length does not match the header"
    )

proc checkProofInput(
    proof: openArray[byte]; maxProofLen: int; operation: string
  ) =
  if proof.len == 0:
    raise newException(ValueError, operation & ": empty proof")
  if proof.len > maxProofLen:
    raise newException(ValueError, operation & ": proof too large")

proc checkProofInput(proof: openArray[byte]; operation: string) =
  checkProofInput(proof, Plonky3AppMaxProofLen, operation)

proc checkPublicInput(
    expectedValues: openArray[byte];
    maxEnvelopeLen: int;
    operation: string;
  ) =
  if expectedValues.len == 0:
    raise newException(ValueError, operation & ": empty expected values")
  if expectedValues.len > maxEnvelopeLen:
    raise newException(ValueError, operation & ": expected values too large")

proc checkPublicInput(expectedValues: openArray[byte]; operation: string) =
  checkPublicInput(
    expectedValues, Plonky3AppMaxPublicEnvelopeLen, operation
  )

proc checkWitnessInput(witness: openArray[byte]; operation: string) =
  ## Generic witness bound only. The concrete AIR's exact witness schema is a
  ## consumer responsibility; `prove` additionally binds the public envelope to
  ## the requested AIR id/revision before calling the Rust registry.
  if witness.len == 0:
    raise newException(ValueError, operation & ": empty witness")
  if witness.len > Plonky3AppMaxWitnessLen:
    raise newException(
      ValueError,
      operation & ": witness exceeds " & $Plonky3AppMaxWitnessLen & " bytes",
    )

proc proof*(bytes: openArray[byte]): Plonky3Proof =
  ## Wraps a canonical `RCP3PRF2` proof envelope.
  ##
  ## Construction rejects empty, oversized and non-canonical envelopes. The
  ## AIR id/revision are not checked here; the linked registry decides whether
  ## the pair is registered. This is not proof verification; call `verify` for
  ## the cryptographic check.
  checkProofInput(bytes, "Plonky3Proof")
  checkCanonicalEnvelope(bytes, Plonky3AppProofMagic, "Plonky3Proof")
  Plonky3Proof(@bytes)

proc publicInputs*(bytes: openArray[byte]): Plonky3PublicInputs =
  ## Wraps a canonical `RCP3PUB2` public-value envelope.
  ##
  ## Construction rejects empty, oversized and non-canonical envelopes. The
  ## AIR id/revision are not checked here; the linked registry decides whether
  ## the pair is registered. The caller must still construct the expected
  ## values independently of the witness and proof.
  checkPublicInput(bytes, "Plonky3PublicInputs")
  checkCanonicalEnvelope(bytes, Plonky3AppPublicMagic, "Plonky3PublicInputs")
  Plonky3PublicInputs(@bytes)

proc digest*(bytes: openArray[byte]): Plonky3Digest =
  ## Wraps exactly 32 bytes as a canonical four-field Goldilocks digest.
  requireCanonicalDigest(bytes, "Plonky3Digest")
  var value: array[Plonky3AppDigestLen, byte]
  for index in 0 ..< Plonky3AppDigestLen:
    value[index] = bytes[index]
  Plonky3Digest(value)

proc asBytes*(value: Plonky3Proof): seq[byte] =
  ## Returns the canonical proof envelope bytes.
  seq[byte](value)

proc asBytes*(value: Plonky3PublicInputs): seq[byte] =
  ## Returns the canonical public-value envelope bytes.
  seq[byte](value)

proc asBytes*(value: Plonky3Digest): array[Plonky3AppDigestLen, byte] =
  ## Returns the canonical digest bytes.
  array[Plonky3AppDigestLen, byte](value)

proc checkPublicForAir(
    expectedValues: openArray[byte];
    airId, revision: uint32;
    operation: string;
  ) =
  checkPublicInput(expectedValues, operation)
  checkCanonicalEnvelope(expectedValues, Plonky3AppPublicMagic, operation)
  if readLeU32(expectedValues, 18) != airId or
      readLeU32(expectedValues, 22) != revision:
    raise newException(
      ValueError,
      operation & ": public envelope does not bind AIR " & $airId & "/" &
        $revision,
    )

proc publicHeaderLen*[P](T: type Plonky3Backend[P]): int =
  ## Length of the canonical `RCP3PUB2`/`RCP3PRF2` header.
  Plonky3AppHeaderLen

proc profileId*[P](T: type Plonky3Backend[P]): uint32 =
  ## Profile id reported by the linked consumer archive. Used to detect a
  ## stale Nim/provider ABI without trusting a duplicated constant.
  mixin providerProfileId
  providerProfileId(P)

proc profileRevision*[P](T: type Plonky3Backend[P]): uint32 =
  ## Profile revision reported by the linked consumer archive.
  mixin providerProfileRevision
  providerProfileRevision(P)

proc headerLen*[P](T: type Plonky3Backend[P]): int =
  ## Canonical envelope header length reported by the linked archive.
  ##
  ## The value is validated against the normative 62-byte header before it is
  ## converted from `csize_t`.
  providerInfo(P, "Plonky3Backend.headerLen").headerLen

proc digestLen*[P](T: type Plonky3Backend[P]): int =
  ## Goldilocks digest length in bytes reported by the linked archive.
  ##
  ## The value is validated against the normative 32-byte digest before it is
  ## converted from `csize_t`.
  providerInfo(P, "Plonky3Backend.digestLen").digestLen

proc maxPublicFields*[P](T: type Plonky3Backend[P]): int =
  ## Maximum descriptor public-field count reported by the linked archive.
  ##
  ## A consumer-specific public-field capability is not modeled in this
  ## version; the global 128-field contract must match exactly.
  providerInfo(P, "Plonky3Backend.maxPublicFields").maxPublicFields

proc maxProofLen*[P](T: type Plonky3Backend[P]): int =
  ## Maximum proof envelope length accepted by the linked provider.
  ##
  ## The value may be smaller than the 1 MiB global cap, but zero, a
  ## header-only value and a value above the global cap are rejected instead of
  ## being clamped.
  providerInfo(P, "Plonky3Backend.maxProofLen").maxProofLen

proc abiMatchesRust*[P](T: type Plonky3Backend[P]): bool =
  ## True when the Nim constants and the linked provider agree.
  ##
  ## This is a structural ABI/schema check, not proof verification. Invalid
  ## provider metadata is reported as `false` rather than propagated.
  try:
    discard providerInfo(P, "Plonky3Backend.abiMatchesRust")
    true
  except ValueError:
    false

proc verify*[P](
    T: type Plonky3Backend[P];
    airId, revision: uint32;
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Verifies a proof envelope against independently constructed expected
  ## public values through the consumer-owned provider ABI.
  ##
  ## `airId` and `revision` are the caller's trusted statement identity and
  ## are forwarded to the linked registry unchanged. Returns `false` only when
  ## Rust reports `RustCryptoErrVerificationFailed`. Unregistered AIR pairs,
  ## empty or oversized inputs, malformed envelopes and non-canonical public
  ## values surface as `ValueError`. Callers must treat an exception as a
  ## rejection.
  const operation = "Plonky3Backend.verify"
  let info = providerInfo(P, operation)
  checkProofInput(proof, info.maxProofLen, operation)
  checkPublicInput(
    expectedValues,
    info.headerLen + info.maxPublicFields * 8,
    operation,
  )
  mixin providerVerify
  let status = providerVerify(
    P,
    airId,
    revision,
    bytesPtr(proof),
    csize_t(proof.len),
    bytesPtr(expectedValues),
    csize_t(expectedValues.len),
  )
  case status
  of RustCryptoOk:
    result = true
  of RustCryptoErrVerificationFailed:
    result = false
  else:
    raiseRustCryptoStatus(status, operation)

proc verify*[P](
    T: type Plonky3Backend[P];
    airId, revision: uint32;
    proof: Plonky3Proof;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  ## Typed generic verification overload.
  ##
  ## Delegates to the byte-buffer entry point, which re-checks lengths and the
  ## cryptographic statement. The distinct types only make the caller's intent
  ## explicit: they are not verification and do not make either value trusted.
  Plonky3Backend[P].verify(
    airId, revision, proof.asBytes, expectedValues.asBytes
  )

proc supportsProve*[P](T: type Plonky3Backend[P]): bool =
  ## Compile-time capability check for the optional prover hook.
  when Plonky3AppProverEnabled:
    mixin providerHasProve
    when compiles(providerHasProve(P)):
      providerHasProve(P)
    else:
      false
  else:
    false

when Plonky3AppProverEnabled:
  proc prove*[P](
      T: type Plonky3Backend[P];
      airId, revision: uint32;
      witness, expectedValues: openArray[byte];
    ): Plonky3Proof =
    ## Proves a statement registered by the linked consumer registry.
    ##
    ## `witness` must be non-empty and within the generic 64 KiB hard cap. Its
    ## exact schema belongs to the consumer AIR; callers with typed schemas
    ## must validate limbs and lengths before calling. `expectedValues` must be
    ## a canonical `RCP3PUB2` envelope bound to the same AIR and revision. The
    ## prover never derives the expected values from the witness.
    ##
    ## The output buffer is caller-owned and allocated once at the validated
    ## provider proof cap (`<= 1 MiB`), so the provider is invoked exactly once
    ## and never retried on `OUTPUT_TOO_SHORT`. An `OK` status returns exactly
    ## the reported written bytes; every other status is raised with
    ## `raiseRustCryptoStatus` (or `ValueError` for an output that does not fit
    ## in the declared cap).
    const operation = "Plonky3Backend.prove"
    let info = providerInfo(P, operation)
    checkWitnessInput(witness, operation)
    checkPublicForAir(expectedValues, airId, revision, operation)
    mixin providerHasProve, providerProve
    when compiles(providerHasProve(P)):
      when providerHasProve(P):
        let capacity = info.maxProofLen
        var buffer = newSeq[byte](capacity)
        var written: csize_t
        let status = providerProve(
          P,
          airId,
          revision,
          bytesPtr(witness),
          csize_t(witness.len),
          bytesPtr(expectedValues),
          csize_t(expectedValues.len),
          cast[ptr uint8](addr buffer[0]),
          csize_t(capacity),
          addr written,
        )
        if status == RustCryptoOk:
          if written == 0 or written > csize_t(capacity):
            raise newException(
              ValueError, operation & ": invalid proof length"
            )
          buffer.setLen(int(written))
          return proof(buffer)
        if status == RustCryptoErrOutputTooShort:
          raise newException(
            ValueError,
            operation & ": proof does not fit in " & $capacity & " bytes",
          )
        raiseRustCryptoStatus(status, operation)
      else:
        {.error: "Plonky3Backend.prove: provider does not enable providerProve".}
    else:
      {.error: "Plonky3Backend.prove: provider does not define providerProve".}

proc validateProof*[P](
    T: type Plonky3Backend[P];
    airId, revision: uint32;
    proof: openArray[byte];
  ): bool =
  ## Structural proof-envelope validation delegated to the linked registry.
  ##
  ## This is not cryptographic verification and must never be treated as a
  ## successful proof. An unregistered AIR pair returns `false` because Rust
  ## rejects it; Nim does not pre-filter by a fixed AIR table.
  const operation = "Plonky3Backend.validateProof"
  let info = providerInfo(P, operation)
  if proof.len == 0 or proof.len > info.maxProofLen:
    return false
  mixin providerProofValidate
  providerProofValidate(
    P, airId, revision, bytesPtr(proof), csize_t(proof.len)
  ) == RustCryptoOk

proc validateProof*[P](
    T: type Plonky3Backend[P];
    airId, revision: uint32;
    proof: Plonky3Proof;
  ): bool =
  ## Typed structural proof validation. This is not verification.
  Plonky3Backend[P].validateProof(airId, revision, proof.asBytes)

proc validatePublicValues*[P](
    T: type Plonky3Backend[P];
    airId, revision: uint32;
    expectedValues: openArray[byte];
  ): bool =
  ## Structural public-value envelope validation delegated to the linked
  ## registry. This is not cryptographic verification. An unregistered AIR pair
  ## returns `false`; Nim does not pre-filter by a fixed AIR table.
  const operation = "Plonky3Backend.validatePublicValues"
  let info = providerInfo(P, operation)
  if expectedValues.len == 0 or
      expectedValues.len > info.headerLen + info.maxPublicFields * 8:
    return false
  mixin providerPublicValuesValidate
  providerPublicValuesValidate(
    P,
    airId,
    revision,
    bytesPtr(expectedValues),
    csize_t(expectedValues.len),
  ) == RustCryptoOk

proc validatePublicValues*[P](
    T: type Plonky3Backend[P];
    airId, revision: uint32;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  ## Typed structural public-value validation. This is not verification.
  Plonky3Backend[P].validatePublicValues(
    airId, revision, expectedValues.asBytes
  )

proc inspect*[P](
    T: type Plonky3Backend[P]; airId, revision: uint32
  ): seq[byte] =
  ## Returns the canonical descriptor manifest for an AIR registered by the
  ## linked consumer archive.
  ##
  ## The raw entry point reports `RustCryptoErrOutputTooShort` without a
  ## length query, so the buffer grows up to a bounded 64 KiB. Unregistered AIR
  ## pairs are rejected by Rust and surface as `ValueError`.
  const operation = "Plonky3Backend.inspect"
  discard providerInfo(P, operation)
  var capacity = 4096
  mixin providerInspect
  while capacity <= 65_536:
    var buffer = newSeq[byte](capacity)
    var written: csize_t
    let status = providerInspect(
      P,
      airId,
      revision,
      cast[ptr uint8](addr buffer[0]),
      csize_t(capacity),
      addr written,
    )
    if status == RustCryptoOk:
      if written == 0 or written > csize_t(capacity):
        raise newException(
          ValueError, operation & ": invalid descriptor length"
        )
      buffer.setLen(int(written))
      return buffer
    if status != RustCryptoErrOutputTooShort:
      raiseRustCryptoStatus(status, operation)
    capacity *= 2
  raise newException(
    ValueError, operation & ": descriptor manifest exceeds 64 KiB"
  )

proc encodePublicValues*[P](
    T: type Plonky3Backend[P];
    airId, revision: uint32;
    descriptorDigest: openArray[byte];
    fields: openArray[uint64];
  ): seq[byte] =
  ## Builds a canonical 62-byte `RCP3PUB2` application envelope.
  ##
  ## `descriptorDigest` must be exactly 32 bytes. `fields` must contain
  ## between 1 and 128 canonical Goldilocks elements. This generic entry point
  ## does not pin the AIR schema; consumers with typed schemas must validate
  ## their own limb layout and exact field count before calling. The caller
  ## must supply the digest of the trusted descriptor; this function does not
  ## authenticate it.
  if descriptorDigest.len != Plonky3AppDigestLen:
    raise newException(
      ValueError,
      "Plonky3Backend.encodePublicValues: descriptor digest must be " &
        $Plonky3AppDigestLen & " bytes, got " & $descriptorDigest.len,
    )
  if fields.len == 0 or fields.len > Plonky3AppMaxPublicFields:
    raise newException(
      ValueError,
      "Plonky3Backend.encodePublicValues: expected 1.." &
        $Plonky3AppMaxPublicFields & " fields, got " & $fields.len,
    )
  for field in fields:
    requireCanonicalField(
      field, "Plonky3Backend.encodePublicValues"
    )
  result = newSeqOfCap[byte](publicEnvelopeLen(fields.len))
  result.add Plonky3AppPublicMagic.toOpenArrayByte(0, 7)
  result.appendU16Le(2'u16)
  result.appendU32Le(Plonky3AppProfileId)
  result.appendU32Le(Plonky3AppProfileRevision)
  result.appendU32Le(airId)
  result.appendU32Le(revision)
  for value in descriptorDigest:
    result.add value
  result.appendU32Le(uint32(fields.len * 8))
  for field in fields:
    for index in 0 ..< 8:
      result.add byte((field shr (index * 8)) and 0xFF'u64)

proc supportsSponge*[P](T: type Plonky3Backend[P]): bool =
  ## Compile-time capability check for the optional sponge hook.
  mixin providerHasSponge
  when compiles(providerHasSponge(P)):
    providerHasSponge(P)
  else:
    false

proc sponge*[P](
    T: type Plonky3Backend[P];
    domain: uint32;
    message: openArray[byte];
  ): seq[byte] =
  ## Computes a 32-byte application sponge digest over canonical
  ## little-endian Goldilocks elements.
  ##
  ## `message` must be a whole number of 8-byte field elements and at most
  ## 64 KiB. Non-canonical elements raise `ValueError`. The provider must opt
  ## in by defining `providerSponge`.
  const operation = "Plonky3Backend.sponge"
  discard providerInfo(P, operation)
  if message.len mod 8 != 0:
    raise newException(
      ValueError, operation & ": message length must be a multiple of 8"
    )
  if message.len > Plonky3AppSpongeMaxMessageLen:
    raise newException(
      ValueError,
      operation & ": message exceeds " &
        $Plonky3AppSpongeMaxMessageLen & " bytes",
    )
  var offset = 0
  while offset < message.len:
    requireCanonicalField(readLeU64(message, offset), operation)
    offset += 8
  mixin providerHasSponge, providerSponge
  when compiles(providerHasSponge(P)):
    when providerHasSponge(P):
      result = newSeq[byte](Plonky3AppSpongeDigestLen)
      var written: csize_t
      let status = providerSponge(
        P,
        domain,
        bytesPtr(message),
        csize_t(message.len),
        cast[ptr uint8](addr result[0]),
        csize_t(result.len),
        addr written,
      )
      if status != RustCryptoOk:
        raiseRustCryptoStatus(status, operation)
      if written != csize_t(Plonky3AppSpongeDigestLen):
        raise newException(ValueError, operation & ": invalid digest length")
    else:
      {.error: "Plonky3Backend.sponge: provider does not enable providerSponge".}
  else:
    {.error: "Plonky3Backend.sponge: provider does not define providerSponge".}

proc supportsMerkle*[P](T: type Plonky3Backend[P]): bool =
  ## Compile-time capability check for the optional Merkle hook.
  mixin providerHasMerkle
  when compiles(providerHasMerkle(P)):
    providerHasMerkle(P)
  else:
    false

proc merkle*[P](
    T: type Plonky3Backend[P];
    left, right: openArray[byte];
  ): seq[byte] =
  ## Ordered binary Merkle compression over two 32-byte canonical digests.
  ##
  ## Both inputs must be exactly 32 bytes and every limb must be a canonical
  ## Goldilocks element. The provider must opt in by defining
  ## `providerMerkle`.
  const operation = "Plonky3Backend.merkle"
  discard providerInfo(P, operation)
  requireCanonicalDigest(left, operation & ": left digest")
  requireCanonicalDigest(right, operation & ": right digest")
  mixin providerHasMerkle, providerMerkle
  when compiles(providerHasMerkle(P)):
    when providerHasMerkle(P):
      result = newSeq[byte](Plonky3AppMerkleDigestLen)
      var written: csize_t
      let status = providerMerkle(
        P,
        bytesPtr(left),
        csize_t(left.len),
        bytesPtr(right),
        csize_t(right.len),
        cast[ptr uint8](addr result[0]),
        csize_t(result.len),
        addr written,
      )
      if status != RustCryptoOk:
        raiseRustCryptoStatus(status, operation)
      if written != csize_t(Plonky3AppMerkleDigestLen):
        raise newException(ValueError, operation & ": invalid digest length")
    else:
      {.error: "Plonky3Backend.merkle: provider does not enable providerMerkle".}
  else:
    {.error: "Plonky3Backend.merkle: provider does not define providerMerkle".}
