## Consumer-owned typed API for the legacy PLONK/BN254 -> Plonky3 FRI
## migration AIRs `(11, 1)` addition, `(12, 1)` multiplication/addition and
## `(13, 1)` u128 2-in/2-out value conservation.
##
## This module lives in the example package, not in the library. It defines
## fixed consumer marker namespaces and all consumer-specific pin, schema and
## limit checks while reusing the generic `Plonky3Backend[Provider]` provider
## ABI and manifest-aware archive resolution. No manual `--passL` or aggregate
## archive fallback is used.
##
## The expected descriptor digests are the reviewed build-time pins in
## `plonk_bn254_migration_fri_pin` (or a caller-supplied pin for
## `verifyPinned`). Every verification first inspects the linked archive
## descriptor, hashes its canonical bytes, and validates the profile
## id/revision, AIR id/revision, public/witness schema names/order/encodings and
## descriptor limits. Proof or public envelopes are never used as the approval
## root for the descriptor. The caller supplies the independently constructed
## expected public envelope.
##
## This profile is experimental and has not been independently audited.

import rustcrypto/algorithm/common
import rustcrypto/algorithm/ffi/sha256 as ffiSha256
import rustcrypto/algorithm/ffi/types
import rustcrypto/algorithm/plonky3_app
import ./plonky3_app_example
import ./plonky3_app_example_provider
import ./plonk_bn254_migration_fri_pin

export plonky3_app_example
export plonky3_app_example_provider
export plonk_bn254_migration_fri_pin

const
  GoldilocksModulus = 0xFFFF_FFFF_0000_0001'u64
  DescriptorMagic = "RCP3AIR2"
  PublicMagic = "RCP3PUB2"
  ProofMagic = "RCP3PRF2"
  OffsetProfileId = 8
  OffsetProfileRevision = 12
  OffsetAirId = 16
  OffsetAirRevision = 20
  OffsetDigests = 24
  OffsetShape = 152
  OffsetNextRowCount = 188
  OffsetNextRowColumns = 192
  HeaderProfileOffset = 10
  HeaderAirIdOffset = 18
  HeaderAirRevisionOffset = 22
  HeaderDigestOffset = 26
  HeaderBodyLenOffset = 58

type
  ## Consumer-owned namespace marker for AIR `(11, 1)` addition.
  PlonkBn254AddFri* = object
  ## Consumer-owned namespace marker for AIR `(12, 1)` multiplication/add.
  PlonkBn254MulAddFri* = object
  ## Consumer-owned namespace marker for AIR `(13, 1)` u128 conservation.
  PlonkBn254U128Fri* = object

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
    expectedEncodings: openArray[uint8];
  ): bool =
  if expectedNames.len != expectedEncodings.len:
    return false
  if position + 4 > manifest.len:
    return false
  let count = readU32Le(manifest, position)
  position += 4
  if count != uint32(expectedNames.len):
    return false
  for index in 0 ..< expectedNames.len:
    let expected = expectedNames[index]
    if position + 2 > manifest.len:
      return false
    let encoding = manifest[position]
    let nameLen = int(manifest[position + 1])
    position += 2
    if encoding != expectedEncodings[index] or nameLen != expected.len or
        position + nameLen > manifest.len:
      return false
    for nameIndex in 0 ..< nameLen:
      if manifest[position + nameIndex] != byte(ord(expected[nameIndex])):
        return false
    position += nameLen
  true

proc reviewedDigest(airId, revision: uint32): array[32, byte] =
  if revision != PlonkBn254MigrationAirRevision:
    raise newException(
      ValueError, "unsupported PLONK/BN254 migration AIR revision " & $revision
    )
  case airId
  of PlonkBn254AddAirId:
    PlonkBn254AddDescriptorDigest
  of PlonkBn254MulAddAirId:
    PlonkBn254MulAddDescriptorDigest
  of PlonkBn254U128AirId:
    PlonkBn254U128DescriptorDigest
  else:
    raise newException(
      ValueError, "unknown PLONK/BN254 migration AIR id " & $airId
    )

proc requireKnownAir(airId, revision: uint32; operation: string) =
  if revision != PlonkBn254MigrationAirRevision:
    raise newException(
      ValueError, operation & ": unsupported AIR revision " & $revision
    )
  case airId
  of PlonkBn254AddAirId, PlonkBn254MulAddAirId, PlonkBn254U128AirId:
    discard
  else:
    raise newException(
      ValueError, operation & ": unknown AIR id " & $airId
    )

proc validateDescriptorCore(
    airId, revision: uint32;
    manifest: openArray[byte];
    expectedDigest: openArray[byte];
  ): bool =
  if expectedDigest.len != 32:
    return false
  if revision != PlonkBn254MigrationAirRevision:
    return false
  var expectedBytes: int
  var traceRows, committedBits, traceWidth, publicCount: uint32
  var maxConstraintDegree, constraintBound, quotientChunks: uint32
  var witnessBytes, publicBytes, maxProofBytes: uint32
  var maxDecodeAllocBytes: uint64
  case airId
  of PlonkBn254AddAirId:
    expectedBytes = PlonkBn254AddDescriptorBytes
    traceRows = 128
    committedBits = 8
    traceWidth = 8
    publicCount = 1
    maxConstraintDegree = 2
    constraintBound = 128
    quotientChunks = 4
    witnessBytes = 16
    publicBytes = PlonkBn254AddPublicBytes
    maxProofBytes = PlonkBn254AddMaxProofBytes
    maxDecodeAllocBytes = 1 shl 20
  of PlonkBn254MulAddAirId:
    expectedBytes = PlonkBn254MulAddDescriptorBytes
    traceRows = 128
    committedBits = 8
    traceWidth = 7
    publicCount = 1
    maxConstraintDegree = 3
    constraintBound = 128
    quotientChunks = 8
    witnessBytes = 16
    publicBytes = PlonkBn254MulAddPublicBytes
    maxProofBytes = PlonkBn254MulAddMaxProofBytes
    maxDecodeAllocBytes = 1 shl 20
  of PlonkBn254U128AirId:
    expectedBytes = PlonkBn254U128DescriptorBytes
    traceRows = 128
    committedBits = 8
    traceWidth = 209
    publicCount = 16
    maxConstraintDegree = 2
    constraintBound = 1024
    quotientChunks = 4
    witnessBytes = 64
    publicBytes = PlonkBn254U128PublicBytes
    maxProofBytes = PlonkBn254U128MaxProofBytes
    maxDecodeAllocBytes = 2 shl 20
  else:
    return false

  if manifest.len != expectedBytes or manifest.len < OffsetNextRowColumns:
    return false
  if not matchesAscii(manifest, 0, DescriptorMagic):
    return false
  if readU32Le(manifest, OffsetProfileId) != Plonky3AppProfileId or
      readU32Le(manifest, OffsetProfileRevision) != Plonky3AppProfileRevision:
    return false
  if readU32Le(manifest, OffsetAirId) != airId or
      readU32Le(manifest, OffsetAirRevision) != revision:
    return false

  # Four non-zero 32-byte digests (source/layout/dependency/context).
  var digestOffset = OffsetDigests
  while digestOffset < OffsetShape:
    var nonZero = false
    for index in 0 ..< 32:
      if manifest[digestOffset + index] != 0'u8:
        nonZero = true
        break
    if not nonZero:
      return false
    digestOffset += 32

  # Descriptor shape. next_row_columns must enumerate 0..trace_width-1.
  if readU32Le(manifest, OffsetShape) != traceRows or
      readU32Le(manifest, OffsetShape + 4) != committedBits or
      readU32Le(manifest, OffsetShape + 8) != traceWidth or
      readU32Le(manifest, OffsetShape + 12) != publicCount or
      readU32Le(manifest, OffsetShape + 16) != maxConstraintDegree or
      readU32Le(manifest, OffsetShape + 20) != constraintBound or
      readU32Le(manifest, OffsetShape + 24) != quotientChunks or
      readU32Le(manifest, OffsetShape + 28) != 0'u32 or
      readU32Le(manifest, OffsetShape + 32) != 0'u32:
    return false
  if readU32Le(manifest, OffsetNextRowCount) != traceWidth:
    return false
  let nextRowCount = int(traceWidth)
  let limitsStart = OffsetNextRowColumns + nextRowCount * 4
  if limitsStart + 20 > manifest.len:
    return false
  for index in 0 ..< nextRowCount:
    if readU32Le(manifest, OffsetNextRowColumns + index * 4) != uint32(index):
      return false
  if readU32Le(manifest, limitsStart) != witnessBytes or
      readU32Le(manifest, limitsStart + 4) != publicBytes or
      readU32Le(manifest, limitsStart + 8) != maxProofBytes or
      readU64Le(manifest, limitsStart + 12) != maxDecodeAllocBytes:
    return false

  # Canonical public and witness schemas (encoding tag, name, order).
  var position = limitsStart + 20
  case airId
  of PlonkBn254AddAirId:
    if not parseSchema(
        manifest, position, PlonkBn254AddPublicSchema,
        PlonkBn254AddPublicEncodings
      ):
      return false
    if not parseSchema(
        manifest, position, PlonkBn254AddWitnessSchema,
        PlonkBn254AddWitnessEncodings
      ):
      return false
  of PlonkBn254MulAddAirId:
    if not parseSchema(
        manifest, position, PlonkBn254MulAddPublicSchema,
        PlonkBn254MulAddPublicEncodings
      ):
      return false
    if not parseSchema(
        manifest, position, PlonkBn254MulAddWitnessSchema,
        PlonkBn254MulAddWitnessEncodings
      ):
      return false
  of PlonkBn254U128AirId:
    if not parseSchema(
        manifest, position, PlonkBn254U128PublicSchema,
        PlonkBn254U128PublicEncodings
      ):
      return false
    if not parseSchema(
        manifest, position, PlonkBn254U128WitnessSchema,
        PlonkBn254U128WitnessEncodings
      ):
      return false
  else:
    return false
  if position != manifest.len:
    return false

  # Independent descriptor pin check (canonical bytes, not a proof field).
  let actualDigest = sha256Bytes(manifest)
  for index in 0 ..< 32:
    if actualDigest[index] != expectedDigest[index]:
      return false
  true

proc validateDescriptorManifest*(
    airId: uint32;
    manifest: openArray[byte];
    expectedDigest: openArray[byte];
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): bool =
  ## Purely validates a canonical `RCP3AIR2` descriptor manifest for one AIR
  ## against an independently supplied 32-byte SHA-256 pin and the reviewed
  ## profile/AIR/schema/shape/limit contract.
  validateDescriptorCore(airId, revision, manifest, expectedDigest)

proc validateDescriptorManifest*(
    manifest: openArray[byte];
    expectedDigest: openArray[byte];
  ): bool =
  ## Infers the migrated AIR identity from a canonical manifest header and
  ## validates it against the supplied pin. Unknown identities fail closed.
  if manifest.len < OffsetAirRevision + 4:
    return false
  validateDescriptorCore(
    readU32Le(manifest, OffsetAirId),
    readU32Le(manifest, OffsetAirRevision),
    manifest,
    expectedDigest,
  )

proc validateDescriptorManifest*(manifest: openArray[byte]): bool =
  ## Validates an inferred migrated AIR manifest against the reviewed pin for
  ## that AIR.
  if manifest.len < OffsetAirRevision + 4:
    return false
  let airId = readU32Le(manifest, OffsetAirId)
  let revision = readU32Le(manifest, OffsetAirRevision)
  var digest: array[32, byte]
  try:
    digest = reviewedDigest(airId, revision)
  except ValueError:
    return false
  validateDescriptorCore(airId, revision, manifest, digest)

proc validateDescriptorManifest*(
    _: typedesc[PlonkBn254AddFri];
    manifest: openArray[byte];
    expectedDigest: openArray[byte];
  ): bool =
  validateDescriptorCore(
    PlonkBn254AddAirId, PlonkBn254AddAirRevision, manifest, expectedDigest
  )

proc validateDescriptorManifest*(
    _: typedesc[PlonkBn254AddFri]; manifest: openArray[byte]
  ): bool =
  validateDescriptorCore(
    PlonkBn254AddAirId, PlonkBn254AddAirRevision, manifest,
    PlonkBn254AddDescriptorDigest
  )

proc validateDescriptorManifest*(
    _: typedesc[PlonkBn254MulAddFri];
    manifest: openArray[byte];
    expectedDigest: openArray[byte];
  ): bool =
  validateDescriptorCore(
    PlonkBn254MulAddAirId, PlonkBn254MulAddAirRevision, manifest,
    expectedDigest
  )

proc validateDescriptorManifest*(
    _: typedesc[PlonkBn254MulAddFri]; manifest: openArray[byte]
  ): bool =
  validateDescriptorCore(
    PlonkBn254MulAddAirId, PlonkBn254MulAddAirRevision, manifest,
    PlonkBn254MulAddDescriptorDigest
  )

proc validateDescriptorManifest*(
    _: typedesc[PlonkBn254U128Fri];
    manifest: openArray[byte];
    expectedDigest: openArray[byte];
  ): bool =
  validateDescriptorCore(
    PlonkBn254U128AirId, PlonkBn254U128AirRevision, manifest, expectedDigest
  )

proc validateDescriptorManifest*(
    _: typedesc[PlonkBn254U128Fri]; manifest: openArray[byte]
  ): bool =
  validateDescriptorCore(
    PlonkBn254U128AirId, PlonkBn254U128AirRevision, manifest,
    PlonkBn254U128DescriptorDigest
  )

proc expectedPublicValues*(
    airId: uint32;
    descriptorDigest: openArray[byte];
    fields: openArray[uint64];
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): seq[byte] =
  ## Independently encodes a canonical `RCP3PUB2` envelope for the caller's
  ## expected public values. Enforces exact field count, canonical Goldilocks
  ## fields and (for AIR 13) 16-bit limb bounds. The caller must derive the
  ## field values independently of the witness and proof.
  const operation = "PlonkBn254MigrationFri.expectedPublicValues"
  requireKnownAir(airId, revision, operation)
  if descriptorDigest.len != 32:
    raise newException(
      ValueError, operation & ": descriptor digest must be 32 bytes"
    )
  case airId
  of PlonkBn254AddAirId, PlonkBn254MulAddAirId:
    if fields.len != 1:
      raise newException(
        ValueError,
        operation & ": expected exactly 1 public field for AIR " & $airId,
      )
  of PlonkBn254U128AirId:
    if fields.len != PlonkBn254U128PublicFieldCount:
      raise newException(
        ValueError, operation & ": expected exactly 16 public limbs for AIR 13"
      )
  else:
    raise newException(ValueError, operation & ": unknown AIR id " & $airId)
  for field in fields:
    if field >= GoldilocksModulus:
      raise newException(
        ValueError, operation & ": non-canonical Goldilocks public field"
      )
    if airId == PlonkBn254U128AirId and field > 0xFFFF'u64:
      raise newException(
        ValueError, operation & ": public u128 limb exceeds 16 bits"
      )
  Plonky3ExampleBackend.encodePublicValues(
    airId, revision, descriptorDigest, fields
  )

proc expectedPublicValues*(
    airId: uint32;
    fields: openArray[uint64];
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): seq[byte] =
  ## Convenience overload using the reviewed build-time descriptor pin.
  expectedPublicValues(
    airId, reviewedDigest(airId, revision), fields, revision
  )

proc expectedPublicValues*(
    _: typedesc[PlonkBn254AddFri];
    digest: openArray[byte];
    fields: openArray[uint64];
  ): seq[byte] =
  expectedPublicValues(
    PlonkBn254AddAirId, digest, fields, PlonkBn254AddAirRevision
  )

proc expectedPublicValues*(
    _: typedesc[PlonkBn254AddFri]; fields: openArray[uint64]
  ): seq[byte] =
  expectedPublicValues(
    PlonkBn254AddAirId, PlonkBn254AddDescriptorDigest, fields,
    PlonkBn254AddAirRevision
  )

proc expectedPublicValues*(
    _: typedesc[PlonkBn254MulAddFri];
    digest: openArray[byte];
    fields: openArray[uint64];
  ): seq[byte] =
  expectedPublicValues(
    PlonkBn254MulAddAirId, digest, fields, PlonkBn254MulAddAirRevision
  )

proc expectedPublicValues*(
    _: typedesc[PlonkBn254MulAddFri]; fields: openArray[uint64]
  ): seq[byte] =
  expectedPublicValues(
    PlonkBn254MulAddAirId, PlonkBn254MulAddDescriptorDigest, fields,
    PlonkBn254MulAddAirRevision
  )

proc expectedPublicValues*(
    _: typedesc[PlonkBn254U128Fri];
    digest: openArray[byte];
    fields: openArray[uint64];
  ): seq[byte] =
  expectedPublicValues(
    PlonkBn254U128AirId, digest, fields, PlonkBn254U128AirRevision
  )

proc expectedPublicValues*(
    _: typedesc[PlonkBn254U128Fri]; fields: openArray[uint64]
  ): seq[byte] =
  expectedPublicValues(
    PlonkBn254U128AirId, PlonkBn254U128DescriptorDigest, fields,
    PlonkBn254U128AirRevision
  )

proc validateExpectedPublicValues(
    airId, revision: uint32;
    expectedValues: openArray[byte];
    expectedDigest: openArray[byte];
  ): bool =
  ## Checks exact consumer public contract: canonical `RCP3PUB2` header,
  ## profile id/revision, AIR id/revision, pinned descriptor digest, exact body
  ## length, canonical little-endian Goldilocks values and AIR 13 16-bit limbs.
  if revision != PlonkBn254MigrationAirRevision or expectedDigest.len != 32:
    return false
  var expectedLen, fieldCount: int
  case airId
  of PlonkBn254AddAirId:
    expectedLen = PlonkBn254AddPublicBytes
    fieldCount = PlonkBn254AddPublicFieldCount
  of PlonkBn254MulAddAirId:
    expectedLen = PlonkBn254MulAddPublicBytes
    fieldCount = PlonkBn254MulAddPublicFieldCount
  of PlonkBn254U128AirId:
    expectedLen = PlonkBn254U128PublicBytes
    fieldCount = PlonkBn254U128PublicFieldCount
  else:
    return false
  if expectedValues.len != expectedLen:
    return false
  if not matchesAscii(expectedValues, 0, PublicMagic):
    return false
  if expectedValues.len < Plonky3AppHeaderLen:
    return false
  if readU16Le(expectedValues, 8) != 2'u16:
    return false
  if readU32Le(expectedValues, HeaderProfileOffset) != Plonky3AppProfileId or
      readU32Le(expectedValues, HeaderProfileOffset + 4) !=
        Plonky3AppProfileRevision:
    return false
  if readU32Le(expectedValues, HeaderAirIdOffset) != airId or
      readU32Le(expectedValues, HeaderAirRevisionOffset) != revision:
    return false
  for index in 0 ..< 32:
    if expectedValues[HeaderDigestOffset + index] != expectedDigest[index]:
      return false
  if readU32Le(expectedValues, HeaderBodyLenOffset) != uint32(fieldCount * 8):
    return false
  var offset = Plonky3AppHeaderLen
  while offset < expectedValues.len:
    let value = readU64Le(expectedValues, offset)
    if value >= GoldilocksModulus:
      return false
    if airId == PlonkBn254U128AirId and value > 0xFFFF'u64:
      return false
    offset += 8
  true

proc validateExpectedPublicValues*(airId: uint32;
    expectedValues, expectedDigest: openArray[byte];
    revision: uint32 = PlonkBn254MigrationAirRevision): bool =
  ## Exported structural check helper with explicit descriptor digest pin.
  validateExpectedPublicValues(airId, revision, expectedValues, expectedDigest)

proc validateExpectedPublicValues*(airId: uint32;
    expectedValues: openArray[byte];
    revision: uint32 = PlonkBn254MigrationAirRevision): bool =
  ## Structural check helper using the reviewed build-time descriptor pin.
  var digest: array[32, byte]
  try:
    digest = reviewedDigest(airId, revision)
  except ValueError:
    return false
  validateExpectedPublicValues(airId, revision, expectedValues, digest)

proc readLinkedDescriptor(
    airId, revision: uint32; operation: string
  ): seq[byte] =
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
  Plonky3ExampleBackend.inspect(airId, revision)

proc requireDescriptorPin(
    airId, revision: uint32;
    expectedDigest: openArray[byte];
    operation: string;
  ): seq[byte] =
  requireKnownAir(airId, revision, operation)
  if expectedDigest.len != 32:
    raise newException(
      ValueError, operation & ": expected descriptor digest must be 32 bytes"
    )
  result = readLinkedDescriptor(airId, revision, operation)
  if not validateDescriptorCore(airId, revision, result, expectedDigest):
    raise newException(
      ValueError,
      operation &
        ": linked descriptor manifest failed pin/schema/limit validation",
    )

proc requireDescriptorPin(
    airId, revision: uint32; operation: string
  ): seq[byte] =
  requireDescriptorPin(
    airId, revision, reviewedDigest(airId, revision), operation
  )

proc inspect*(
    airId: uint32;
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): seq[byte] =
  ## Returns the linked archive's canonical descriptor manifest only after
  ## checking its SHA-256 against the reviewed build-time pin and validating
  ## profile, AIR identity, schema and limits.
  requireDescriptorPin(airId, revision, "PlonkBn254MigrationFri.inspect")

proc inspect*(_: typedesc[PlonkBn254AddFri]): seq[byte] =
  requireDescriptorPin(
    PlonkBn254AddAirId, PlonkBn254AddAirRevision, "PlonkBn254AddFri.inspect"
  )

proc inspect*(_: typedesc[PlonkBn254MulAddFri]): seq[byte] =
  requireDescriptorPin(
    PlonkBn254MulAddAirId, PlonkBn254MulAddAirRevision,
    "PlonkBn254MulAddFri.inspect"
  )

proc inspect*(_: typedesc[PlonkBn254U128Fri]): seq[byte] =
  requireDescriptorPin(
    PlonkBn254U128AirId, PlonkBn254U128AirRevision, "PlonkBn254U128Fri.inspect"
  )

proc descriptorManifest*(
    airId: uint32;
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): seq[byte] =
  ## Compatibility helper: pin-validated canonical descriptor manifest.
  inspect(airId, revision)

proc descriptorDigest*(
    airId: uint32;
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): array[32, byte] =
  ## Compatibility helper: SHA-256 of the pin-validated canonical manifest.
  sha256Bytes(descriptorManifest(airId, revision))

proc validatePublicValues(
    airId, revision: uint32;
    expectedValues: openArray[byte];
  ): bool =
  var digest: array[32, byte]
  try:
    digest = reviewedDigest(airId, revision)
  except ValueError:
    return false
  if not validateExpectedPublicValues(airId, revision, expectedValues, digest):
    return false
  Plonky3ExampleBackend.validatePublicValues(airId, revision, expectedValues)

proc validatePublicValues*(
    airId: uint32;
    expectedValues: openArray[byte];
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): bool =
  validatePublicValues(airId, revision, expectedValues)

proc validatePublicValues*(
    _: typedesc[PlonkBn254AddFri]; expectedValues: openArray[byte]
  ): bool =
  validatePublicValues(
    PlonkBn254AddAirId, PlonkBn254AddAirRevision, expectedValues
  )

proc validatePublicValues*(
    _: typedesc[PlonkBn254AddFri]; expectedValues: Plonky3PublicInputs
  ): bool =
  validatePublicValues(PlonkBn254AddFri, expectedValues.asBytes)

proc validatePublicValues*(
    _: typedesc[PlonkBn254MulAddFri]; expectedValues: openArray[byte]
  ): bool =
  validatePublicValues(
    PlonkBn254MulAddAirId, PlonkBn254MulAddAirRevision, expectedValues
  )

proc validatePublicValues*(
    _: typedesc[PlonkBn254MulAddFri]; expectedValues: Plonky3PublicInputs
  ): bool =
  validatePublicValues(PlonkBn254MulAddFri, expectedValues.asBytes)

proc validatePublicValues*(
    _: typedesc[PlonkBn254U128Fri]; expectedValues: openArray[byte]
  ): bool =
  validatePublicValues(
    PlonkBn254U128AirId, PlonkBn254U128AirRevision, expectedValues
  )

proc validatePublicValues*(
    _: typedesc[PlonkBn254U128Fri]; expectedValues: Plonky3PublicInputs
  ): bool =
  validatePublicValues(PlonkBn254U128Fri, expectedValues.asBytes)

proc validateProof(
    airId, revision: uint32; proof: openArray[byte]
  ): bool =
  if proof.len == 0:
    return false
  var maxProofBytes: int
  case airId
  of PlonkBn254AddAirId:
    maxProofBytes = PlonkBn254AddMaxProofBytes
  of PlonkBn254MulAddAirId:
    maxProofBytes = PlonkBn254MulAddMaxProofBytes
  of PlonkBn254U128AirId:
    maxProofBytes = PlonkBn254U128MaxProofBytes
  else:
    return false
  if proof.len > maxProofBytes:
    return false
  discard requireDescriptorPin(
    airId, revision, "PlonkBn254MigrationFri.validateProof"
  )
  Plonky3ExampleBackend.validateProof(airId, revision, proof)

proc validateProof*(
    airId: uint32;
    proof: openArray[byte];
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): bool =
  validateProof(airId, revision, proof)

proc validateProof*(
    _: typedesc[PlonkBn254AddFri]; proof: openArray[byte]
  ): bool =
  validateProof(PlonkBn254AddAirId, PlonkBn254AddAirRevision, proof)

proc validateProof*(
    _: typedesc[PlonkBn254AddFri]; proof: Plonky3Proof
  ): bool =
  validateProof(PlonkBn254AddFri, proof.asBytes)

proc validateProof*(
    _: typedesc[PlonkBn254MulAddFri]; proof: openArray[byte]
  ): bool =
  validateProof(
    PlonkBn254MulAddAirId, PlonkBn254MulAddAirRevision, proof
  )

proc validateProof*(
    _: typedesc[PlonkBn254MulAddFri]; proof: Plonky3Proof
  ): bool =
  validateProof(PlonkBn254MulAddFri, proof.asBytes)

proc validateProof*(
    _: typedesc[PlonkBn254U128Fri]; proof: openArray[byte]
  ): bool =
  validateProof(
    PlonkBn254U128AirId, PlonkBn254U128AirRevision, proof
  )

proc validateProof*(
    _: typedesc[PlonkBn254U128Fri]; proof: Plonky3Proof
  ): bool =
  validateProof(PlonkBn254U128Fri, proof.asBytes)

proc verifyPinned(
    airId, revision: uint32;
    proof, expectedValues: openArray[byte];
    expectedDescriptorDigest: openArray[byte];
    operation: string;
  ): bool =
  discard requireDescriptorPin(
    airId, revision, expectedDescriptorDigest, operation
  )
  if not validateExpectedPublicValues(
      airId, revision, expectedValues, expectedDescriptorDigest
    ):
    raise newException(
      ValueError, operation & ": malformed or unbound expected public values"
    )
  if proof.len == 0:
    raise newException(ValueError, operation & ": empty proof")
  var maxProofBytes: int
  case airId
  of PlonkBn254AddAirId:
    maxProofBytes = PlonkBn254AddMaxProofBytes
  of PlonkBn254MulAddAirId:
    maxProofBytes = PlonkBn254MulAddMaxProofBytes
  of PlonkBn254U128AirId:
    maxProofBytes = PlonkBn254U128MaxProofBytes
  else:
    raise newException(ValueError, operation & ": unknown AIR id " & $airId)
  if proof.len > maxProofBytes:
    raise newException(ValueError, operation & ": proof too large")
  Plonky3ExampleBackend.verify(
    airId, revision, proof, expectedValues
  )

proc verifyPinned*(
    airId: uint32;
    proof, expectedValues: openArray[byte];
    expectedDescriptorDigest: openArray[byte];
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): bool =
  ## Verifies a proof against independently constructed expected public values
  ## and an explicit caller descriptor-digest pin. The linked descriptor is
  ## pin-validated before any cryptographic verification. Returns `false` only
  ## for cryptographic verification failure; malformed/unapproved envelopes
  ## raise `ValueError`.
  verifyPinned(
    airId, revision, proof, expectedValues, expectedDescriptorDigest,
    "PlonkBn254MigrationFri.verifyPinned",
  )

proc verifyPinned*(
    airId: uint32;
    proof, expectedValues: openArray[byte];
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): bool =
  ## Convenience overload using the reviewed build-time descriptor pin.
  var digest: array[32, byte]
  digest = reviewedDigest(airId, revision)
  verifyPinned(
    airId, revision, proof, expectedValues, digest,
    "PlonkBn254MigrationFri.verifyPinned",
  )

proc verify*(
    airId: uint32;
    proof, expectedValues: openArray[byte];
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): bool =
  ## Verifies with the reviewed build-time descriptor pin.
  var digest: array[32, byte]
  digest = reviewedDigest(airId, revision)
  verifyPinned(
    airId, revision, proof, expectedValues, digest,
    "PlonkBn254MigrationFri.verify",
  )

proc verifyPinned*(
    _: typedesc[PlonkBn254AddFri];
    proof, expectedValues: openArray[byte];
    expectedDescriptorDigest: openArray[byte];
  ): bool =
  verifyPinned(
    PlonkBn254AddAirId, PlonkBn254AddAirRevision, proof, expectedValues,
    expectedDescriptorDigest, "PlonkBn254AddFri.verifyPinned",
  )

proc verifyPinned*(
    _: typedesc[PlonkBn254AddFri];
    proof, expectedValues: openArray[byte];
  ): bool =
  verifyPinned(
    PlonkBn254AddAirId, PlonkBn254AddAirRevision, proof, expectedValues,
    PlonkBn254AddDescriptorDigest, "PlonkBn254AddFri.verifyPinned",
  )

proc verify*(
    _: typedesc[PlonkBn254AddFri];
    proof, expectedValues: openArray[byte];
  ): bool =
  verifyPinned(PlonkBn254AddFri, proof, expectedValues)

proc verify*(
    _: typedesc[PlonkBn254AddFri];
    proof: Plonky3Proof;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  verify(PlonkBn254AddFri, proof.asBytes, expectedValues.asBytes)

proc verifyPinned*(
    _: typedesc[PlonkBn254MulAddFri];
    proof, expectedValues: openArray[byte];
    expectedDescriptorDigest: openArray[byte];
  ): bool =
  verifyPinned(
    PlonkBn254MulAddAirId, PlonkBn254MulAddAirRevision, proof,
    expectedValues, expectedDescriptorDigest,
    "PlonkBn254MulAddFri.verifyPinned",
  )

proc verifyPinned*(
    _: typedesc[PlonkBn254MulAddFri];
    proof, expectedValues: openArray[byte];
  ): bool =
  verifyPinned(
    PlonkBn254MulAddAirId, PlonkBn254MulAddAirRevision, proof,
    expectedValues, PlonkBn254MulAddDescriptorDigest,
    "PlonkBn254MulAddFri.verifyPinned",
  )

proc verify*(
    _: typedesc[PlonkBn254MulAddFri];
    proof, expectedValues: openArray[byte];
  ): bool =
  verifyPinned(PlonkBn254MulAddFri, proof, expectedValues)

proc verify*(
    _: typedesc[PlonkBn254MulAddFri];
    proof: Plonky3Proof;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  verify(PlonkBn254MulAddFri, proof.asBytes, expectedValues.asBytes)

proc verifyPinned*(
    _: typedesc[PlonkBn254U128Fri];
    proof, expectedValues: openArray[byte];
    expectedDescriptorDigest: openArray[byte];
  ): bool =
  verifyPinned(
    PlonkBn254U128AirId, PlonkBn254U128AirRevision, proof, expectedValues,
    expectedDescriptorDigest, "PlonkBn254U128Fri.verifyPinned",
  )

proc verifyPinned*(
    _: typedesc[PlonkBn254U128Fri];
    proof, expectedValues: openArray[byte];
  ): bool =
  verifyPinned(
    PlonkBn254U128AirId, PlonkBn254U128AirRevision, proof, expectedValues,
    PlonkBn254U128DescriptorDigest, "PlonkBn254U128Fri.verifyPinned",
  )

proc verify*(
    _: typedesc[PlonkBn254U128Fri];
    proof, expectedValues: openArray[byte];
  ): bool =
  verifyPinned(PlonkBn254U128Fri, proof, expectedValues)

proc verify*(
    _: typedesc[PlonkBn254U128Fri];
    proof: Plonky3Proof;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  verify(PlonkBn254U128Fri, proof.asBytes, expectedValues.asBytes)

when Plonky3AppProverEnabled:
  proc proveInternal(
      airId, revision: uint32;
      witness, expectedValues: openArray[byte];
      operation: string;
    ): Plonky3Proof =
    discard requireDescriptorPin(airId, revision, operation)
    var digest: array[32, byte]
    digest = reviewedDigest(airId, revision)
    if not validateExpectedPublicValues(
        airId, revision, expectedValues, digest
      ):
      raise newException(
        ValueError,
        operation & ": malformed or unbound expected public values",
      )
    var expectedWitnessBytes: int
    case airId
    of PlonkBn254AddAirId:
      expectedWitnessBytes = PlonkBn254AddWitnessBytes
    of PlonkBn254MulAddAirId:
      expectedWitnessBytes = PlonkBn254MulAddWitnessBytes
    of PlonkBn254U128AirId:
      expectedWitnessBytes = PlonkBn254U128WitnessBytes
    else:
      raise newException(ValueError, operation & ": unknown AIR id " & $airId)
    if witness.len != expectedWitnessBytes:
      raise newException(
        ValueError,
        operation & ": expected " & $expectedWitnessBytes &
          " witness bytes, got " & $witness.len,
      )
    Plonky3ExampleBackend.prove(
      airId, revision, witness, expectedValues
    )

  proc prove*(
      airId: uint32;
      witness, expectedValues: openArray[byte];
      revision: uint32 = PlonkBn254MigrationAirRevision;
    ): Plonky3Proof =
    ## Compatibility proving entry point; only declared in prover builds.
    proveInternal(
      airId, revision, witness, expectedValues,
      "PlonkBn254MigrationFri.prove",
    )

  proc prove*(
      _: typedesc[PlonkBn254AddFri];
      witness, expectedValues: openArray[byte];
    ): Plonky3Proof =
    proveInternal(
      PlonkBn254AddAirId, PlonkBn254AddAirRevision, witness, expectedValues,
      "PlonkBn254AddFri.prove",
    )

  proc prove*(
      _: typedesc[PlonkBn254MulAddFri];
      witness, expectedValues: openArray[byte];
    ): Plonky3Proof =
    proveInternal(
      PlonkBn254MulAddAirId, PlonkBn254MulAddAirRevision, witness,
      expectedValues, "PlonkBn254MulAddFri.prove",
    )

  proc prove*(
      _: typedesc[PlonkBn254U128Fri];
      witness, expectedValues: openArray[byte];
    ): Plonky3Proof =
    proveInternal(
      PlonkBn254U128AirId, PlonkBn254U128AirRevision, witness, expectedValues,
      "PlonkBn254U128Fri.prove",
    )
