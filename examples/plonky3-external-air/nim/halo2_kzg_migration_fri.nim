## Consumer-owned typed API for the Plonky3 FRI migration AIR `(10, 2)`.
##
## This module lives in the example package, not in the library. It defines the
## fixed FRI migration marker and all consumer-specific pin, schema and limit
## checks while reusing the generic `Plonky3Backend[Provider]` provider ABI and
## manifest-aware archive resolution. No manual `--passL` or aggregate archive
## fallback is used: importing the example provider selects
## `linkRustCryptoArchive("plonky3_app")`.
##
## The expected descriptor digest is the reviewed build-time pin below (or a
## caller-supplied pin for `verifyPinned`). Every verification first inspects
## the linked archive descriptor, hashes its canonical bytes, and validates the
## profile id/revision, AIR id/revision `(10, 2)`, public/witness schema names
## and order, and descriptor limits. Proof or public envelopes are never used
## as the approval root for the descriptor.
##
## The public schema is the four flattened fields
## `[instance0_value0, instance0_value1, instance1_value0, instance1_value1]`
## (fixture values `[1, 2, 2, 4]`). The witness is exactly 16 bytes: two
## canonical little-endian Goldilocks fields `advice0_start=s` and the
## redundant `advice1_start=b_start=2s` with `s in 0..=65280`.
##
## This profile is experimental and has not been independently audited.

import rustcrypto/algorithm/common
import rustcrypto/algorithm/ffi/sha256 as ffiSha256
import rustcrypto/algorithm/ffi/types
import rustcrypto/algorithm/plonky3_app
import ./plonky3_app_example_provider
import ./halo2_kzg_migration_fri_pin

export plonky3_app_example_provider
export halo2_kzg_migration_fri_pin

const
  GoldilocksModulus = 0xFFFF_FFFF_0000_0001'u64

  DescriptorMagic = "RCP3AIR2"
  PublicMagic = "RCP3PUB2"
  ProofMagic = "RCP3PRF2"
  ValueEncodingField = 1'u8

  OffsetProfileId = 8
  OffsetProfileRevision = 12
  OffsetAirId = 16
  OffsetAirRevision = 20
  OffsetDigests = 24
  OffsetTraceRows = 152
  OffsetCommittedDegreeBits = 156
  OffsetTraceWidth = 160
  OffsetPublicCount = 164
  OffsetMaxConstraintDegree = 168
  OffsetConstraintCountBound = 172
  OffsetQuotientChunks = 176
  OffsetPreprocessingColumns = 180
  OffsetPeriodicColumns = 184
  OffsetNextRowCount = 188
  OffsetNextRowColumns = 192
  OffsetWitnessBytes = 204
  OffsetPublicBytes = 208
  OffsetMaxProofBytes = 212
  OffsetMaxDecodeAllocBytes = 216
  OffsetSchemas = 224
  HeaderProfileOffset = 10
  HeaderAirIdOffset = 18
  HeaderAirRevisionOffset = 22
  HeaderDigestOffset = 26
  HeaderBodyLenOffset = 58

type
  ## Consumer-owned marker/namespace for the FRI migration AIR `(10, 2)`.
  Halo2KzgMigrationFri* = object

proc readU16Le(data: openArray[byte]; offset: int): uint16 =
  uint16(data[offset]) or (uint16(data[offset + 1]) shl 8)

proc readU32Le(data: openArray[byte]; offset: int): uint32 =
  uint32(data[offset]) or
    (uint32(data[offset + 1]) shl 8) or
    (uint32(data[offset + 2]) shl 16) or
    (uint32(data[offset + 3]) shl 24)

proc readU64Le(data: openArray[byte]; offset: int): uint64 =
  for index in 0 ..< 8:
    result = result or (uint64(data[offset + index]) shl (8 * index))

proc sha256Bytes(data: openArray[byte]): array[32, byte] =
  let status = ffiSha256.sha256Raw(
    bytesPtr(data),
    csize_t(data.len),
    cast[ptr uint8](addr result[0]),
    csize_t(result.len),
  )
  if status != RustCryptoOk:
    raise newException(ValueError, "sha256 failed with status " & $status)

proc matchesAscii(data: openArray[byte]; offset: int; expected: string): bool =
  if offset < 0 or offset + expected.len > data.len:
    return false
  for index in 0 ..< expected.len:
    if data[offset + index] != byte(ord(expected[index])):
      return false
  true

proc parseSchema(
    manifest: openArray[byte];
    position: var int;
    expectedNames: openArray[string];
  ): bool =
  if position + 4 > manifest.len:
    return false
  let count = readU32Le(manifest, position)
  position += 4
  if count != uint32(expectedNames.len):
    return false
  for expected in expectedNames:
    if position + 2 > manifest.len:
      return false
    let encoding = manifest[position]
    let nameLen = int(manifest[position + 1])
    position += 2
    if encoding != ValueEncodingField or nameLen != expected.len or
        position + nameLen > manifest.len:
      return false
    for index in 0 ..< nameLen:
      if manifest[position + index] != byte(ord(expected[index])):
        return false
    position += nameLen
  true

proc validateDescriptorManifest*(
    manifest: openArray[byte];
    expectedDigest: openArray[byte];
  ): bool =
  ## Purely validates a canonical `RCP3AIR2` descriptor manifest against an
  ## independently supplied 32-byte SHA-256 pin and the fixed FRI migration
  ## profile/AIR/schema/limit contract. Returns `false` for any mismatch.
  if manifest.len != Halo2KzgMigrationFriDescriptorBytes or
      expectedDigest.len != 32:
    return false
  if not matchesAscii(manifest, 0, DescriptorMagic):
    return false
  if readU32Le(manifest, OffsetProfileId) != Plonky3AppProfileId or
      readU32Le(manifest, OffsetProfileRevision) != Plonky3AppProfileRevision:
    return false
  if readU32Le(manifest, OffsetAirId) != Halo2KzgMigrationFriAirId or
      readU32Le(manifest, OffsetAirRevision) !=
        Halo2KzgMigrationFriAirRevision:
    return false
  # Four non-zero 32-byte digests (source/layout/dependency/context).
  var offset = OffsetDigests
  while offset < OffsetTraceRows:
    var nonZero = false
    for index in 0 ..< 32:
      if manifest[offset + index] != 0'u8:
        nonZero = true
        break
    if not nonZero:
      return false
    offset += 32
  # Descriptor shape and limits.
  if readU32Le(manifest, OffsetTraceRows) != 256'u32 or
      readU32Le(manifest, OffsetCommittedDegreeBits) != 9'u32 or
      readU32Le(manifest, OffsetTraceWidth) != 21'u32 or
      readU32Le(manifest, OffsetPublicCount) !=
        uint32(Halo2KzgMigrationFriPublicFieldCount) or
      readU32Le(manifest, OffsetMaxConstraintDegree) != 2'u32 or
      readU32Le(manifest, OffsetConstraintCountBound) != 64'u32 or
      readU32Le(manifest, OffsetQuotientChunks) != 4'u32 or
      readU32Le(manifest, OffsetPreprocessingColumns) != 0'u32 or
      readU32Le(manifest, OffsetPeriodicColumns) != 0'u32:
    return false
  if readU32Le(manifest, OffsetNextRowCount) != 3'u32:
    return false
  if readU32Le(manifest, OffsetNextRowColumns) != 0'u32 or
      readU32Le(manifest, OffsetNextRowColumns + 4) != 3'u32 or
      readU32Le(manifest, OffsetNextRowColumns + 8) != 4'u32:
    return false
  if readU32Le(manifest, OffsetWitnessBytes) !=
        uint32(Halo2KzgMigrationFriWitnessLen) or
      readU32Le(manifest, OffsetPublicBytes) !=
        uint32(Halo2KzgMigrationFriPublicBytes) or
      readU32Le(manifest, OffsetMaxProofBytes) !=
        uint32(Halo2KzgMigrationFriMaxProofBytes) or
      readU64Le(manifest, OffsetMaxDecodeAllocBytes) != 2_097_152'u64:
    return false
  # Canonical public and witness schemas (encoding tag, name, order).
  var position = OffsetSchemas
  if not parseSchema(
      manifest, position, Halo2KzgMigrationFriPublicSchema
    ):
    return false
  if not parseSchema(
      manifest, position, Halo2KzgMigrationFriWitnessSchema
    ):
    return false
  if position != manifest.len:
    return false
  # Independent descriptor pin check (canonical bytes, not a proof field).
  let actualDigest = sha256Bytes(manifest)
  for index in 0 ..< 32:
    if actualDigest[index] != expectedDigest[index]:
      return false
  true

proc validateDescriptorManifest*(manifest: openArray[byte]): bool =
  ## Validates the canonical descriptor manifest against the reviewed
  ## build-time descriptor digest pin.
  validateDescriptorManifest(manifest, Halo2KzgMigrationFriDescriptorDigest)

proc validateDescriptorManifest*(
    _: typedesc[Halo2KzgMigrationFri];
    manifest: openArray[byte];
  ): bool =
  validateDescriptorManifest(manifest)

proc validateDescriptorManifest*(
    _: typedesc[Halo2KzgMigrationFri];
    manifest: openArray[byte];
    expectedDigest: openArray[byte];
  ): bool =
  validateDescriptorManifest(manifest, expectedDigest)

proc expectedPublicValues*(
    _: typedesc[Halo2KzgMigrationFri];
    digest: openArray[byte];
    fields: openArray[uint64];
  ): seq[byte] =
  ## Independently encodes a canonical four-field `RCP3PUB2` public envelope
  ## for `(10, 2)` using the caller-supplied 32-byte descriptor pin.
  ##
  ## This entry point enforces the exact field count and canonical Goldilocks
  ## values. The caller must still derive the four field values independently
  ## of the witness and proof.
  const operation = "Halo2KzgMigrationFri.expectedPublicValues"
  if digest.len != 32:
    raise newException(
      ValueError, operation & ": descriptor digest must be 32 bytes"
    )
  if fields.len != Halo2KzgMigrationFriPublicFieldCount:
    raise newException(
      ValueError, operation & ": expected 4 public fields, got " & $fields.len
    )
  for field in fields:
    if field >= GoldilocksModulus:
      raise newException(
        ValueError, operation & ": non-canonical Goldilocks public field"
      )
  result = Plonky3ExampleBackend.encodePublicValues(
    Halo2KzgMigrationFriAirId,
    Halo2KzgMigrationFriAirRevision,
    digest,
    fields,
  )

proc expectedPublicValues*(
    _: typedesc[Halo2KzgMigrationFri];
    fields: openArray[uint64];
  ): seq[byte] =
  ## Independently encodes the canonical fixture public values using the
  ## reviewed build-time descriptor pin.
  expectedPublicValues(
    Halo2KzgMigrationFri, Halo2KzgMigrationFriDescriptorDigest, fields
  )

proc validateExpectedPublicValues(
    expectedValues: openArray[byte];
    expectedDigest: openArray[byte];
  ): bool =
  ## Checks the exact consumer public contract: canonical `RCP3PUB2` header,
  ## profile id/revision, AIR `(10, 2)`, pinned descriptor digest, body length
  ## for four fields, and canonical little-endian Goldilocks values.
  if expectedDigest.len != 32 or
      expectedValues.len != Halo2KzgMigrationFriPublicBytes:
    return false
  if not matchesAscii(expectedValues, 0, PublicMagic):
    return false
  if readU16Le(expectedValues, 8) != 2'u16:
    return false
  if readU32Le(expectedValues, HeaderProfileOffset) != Plonky3AppProfileId or
      readU32Le(expectedValues, HeaderProfileOffset + 4) !=
        Plonky3AppProfileRevision:
    return false
  if readU32Le(expectedValues, HeaderAirIdOffset) !=
        Halo2KzgMigrationFriAirId or
      readU32Le(expectedValues, HeaderAirRevisionOffset) !=
        Halo2KzgMigrationFriAirRevision:
    return false
  for index in 0 ..< 32:
    if expectedValues[HeaderDigestOffset + index] != expectedDigest[index]:
      return false
  if readU32Le(expectedValues, HeaderBodyLenOffset) !=
      uint32(Halo2KzgMigrationFriPublicFieldCount * 8):
    return false
  var offset = Plonky3AppHeaderLen
  while offset < expectedValues.len:
    if readU64Le(expectedValues, offset) >= GoldilocksModulus:
      return false
    offset += 8
  true

proc readLinkedDescriptor(operation: string): seq[byte] =
  var info: Plonky3ProviderInfo
  try:
    info = providerInfo(Plonky3ExampleProvider, operation)
  except ValueError as error:
    raise newException(ValueError, operation & ": " & error.msg)
  if info.profileId != Plonky3AppProfileId or
      info.profileRevision != Plonky3AppProfileRevision:
    raise newException(
      ValueError, operation & ": linked provider profile identity mismatch"
    )
  Plonky3ExampleBackend.inspect(
    Halo2KzgMigrationFriAirId, Halo2KzgMigrationFriAirRevision
  )

proc requireDescriptorPin(
    expectedDigest: openArray[byte]; operation: string
  ): seq[byte] =
  if expectedDigest.len != 32:
    raise newException(
      ValueError, operation & ": expected descriptor digest must be 32 bytes"
    )
  result = readLinkedDescriptor(operation)
  if not validateDescriptorManifest(result, expectedDigest):
    raise newException(
      ValueError,
      operation &
        ": linked descriptor manifest failed pin/schema/limit validation",
    )

proc requireDescriptorPin(operation: string): seq[byte] =
  requireDescriptorPin(Halo2KzgMigrationFriDescriptorDigest, operation)

proc inspect*(_: typedesc[Halo2KzgMigrationFri]): seq[byte] =
  ## Returns the linked archive's canonical descriptor manifest after checking
  ## its SHA-256 against the reviewed build-time pin and validating the profile,
  ## AIR identity, schema and limits.
  requireDescriptorPin("Halo2KzgMigrationFri.inspect")

proc validatePublicValues*(
    _: typedesc[Halo2KzgMigrationFri];
    expectedValues: openArray[byte];
  ): bool =
  ## Structural FRI migration public-envelope validation. Not verification.
  ## Checks the exact four-field schema and pinned descriptor digest.
  if not validateExpectedPublicValues(
      expectedValues, Halo2KzgMigrationFriDescriptorDigest
    ):
    return false
  Plonky3ExampleBackend.validatePublicValues(
    Halo2KzgMigrationFriAirId,
    Halo2KzgMigrationFriAirRevision,
    expectedValues,
  )

proc validatePublicValues*(
    _: typedesc[Halo2KzgMigrationFri];
    expectedValues: Plonky3PublicInputs;
  ): bool =
  validatePublicValues(Halo2KzgMigrationFri, expectedValues.asBytes)

proc validateProof*(
    _: typedesc[Halo2KzgMigrationFri];
    proof: openArray[byte];
  ): bool =
  ## Structural FRI migration proof-envelope validation. Not verification.
  if proof.len == 0 or proof.len > Halo2KzgMigrationFriMaxProofBytes:
    return false
  Plonky3ExampleBackend.validateProof(
    Halo2KzgMigrationFriAirId,
    Halo2KzgMigrationFriAirRevision,
    proof,
  )

proc validateProof*(
    _: typedesc[Halo2KzgMigrationFri];
    proof: Plonky3Proof;
  ): bool =
  validateProof(Halo2KzgMigrationFri, proof.asBytes)

proc verifyPinned*(
    _: typedesc[Halo2KzgMigrationFri];
    proof, expectedValues: openArray[byte];
    expectedDescriptorDigest: openArray[byte];
  ): bool =
  ## Verifies a proof against independently constructed expected public values
  ## and an explicit caller descriptor-digest pin.
  ##
  ## Before the verifier runs, the linked descriptor manifest is hashed and
  ## checked against the caller pin, profile identity, AIR `(10, 2)`, schema and
  ## limits; the expected public envelope is re-checked against the same pin.
  ## Returns `false` only for cryptographic verification failure; malformed or
  ## unapproved envelopes raise `ValueError`.
  const operation = "Halo2KzgMigrationFri.verifyPinned"
  discard requireDescriptorPin(expectedDescriptorDigest, operation)
  if not validateExpectedPublicValues(expectedValues, expectedDescriptorDigest):
    raise newException(
      ValueError, operation & ": malformed or unbound expected public values"
    )
  if proof.len == 0:
    raise newException(ValueError, operation & ": empty proof")
  if proof.len > Halo2KzgMigrationFriMaxProofBytes:
    raise newException(ValueError, operation & ": proof too large")
  Plonky3ExampleBackend.verify(
    Halo2KzgMigrationFriAirId,
    Halo2KzgMigrationFriAirRevision,
    proof,
    expectedValues,
  )

proc verifyPinned*(
    _: typedesc[Halo2KzgMigrationFri];
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Convenience overload using the reviewed build-time descriptor pin.
  verifyPinned(
    Halo2KzgMigrationFri,
    proof,
    expectedValues,
    Halo2KzgMigrationFriDescriptorDigest,
  )

proc verify*(
    _: typedesc[Halo2KzgMigrationFri];
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Verifies a FRI migration proof against independently constructed expected
  ## public values using the reviewed build-time descriptor pin.
  verifyPinned(Halo2KzgMigrationFri, proof, expectedValues)

proc verify*(
    _: typedesc[Halo2KzgMigrationFri];
    proof: Plonky3Proof;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  verify(
    Halo2KzgMigrationFri,
    proof.asBytes,
    expectedValues.asBytes,
  )

when Plonky3AppProverEnabled:
  proc prove*(
      _: typedesc[Halo2KzgMigrationFri];
      witness, expectedValues: openArray[byte];
    ): Plonky3Proof =
    ## Proves the FRI migration AIR `(10, 2)` using OS entropy.
    ##
    ## The witness must be exactly 16 bytes (two canonical little-endian
    ## Goldilocks fields). The redundant `advice1_start` must equal
    ## `2 * advice0_start` and `advice0_start` must be at most 65280; those
    ## semantic checks are enforced by the linked Rust AIR prover and surface
    ## as `ValueError`. The expected public envelope must be canonical and bound
    ## to the reviewed descriptor pin.
    const operation = "Halo2KzgMigrationFri.prove"
    discard requireDescriptorPin(operation)
    if not validateExpectedPublicValues(
        expectedValues, Halo2KzgMigrationFriDescriptorDigest
      ):
      raise newException(
        ValueError,
        operation & ": malformed or unbound expected public values",
      )
    if witness.len != Halo2KzgMigrationFriWitnessLen:
      raise newException(
        ValueError,
        operation & ": expected 16 witness bytes, got " & $witness.len,
      )
    Plonky3ExampleBackend.prove(
      Halo2KzgMigrationFriAirId,
      Halo2KzgMigrationFriAirRevision,
      witness,
      expectedValues,
    )
