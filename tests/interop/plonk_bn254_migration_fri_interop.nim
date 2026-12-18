## Native <-> WASI fresh Plonky3 FRI migration `(11, 1)` add, `(12, 1)`
## mul-add and `(13, 1)` u128 proof exchange.
##
## The producer target generates fresh CSPRNG proofs from fixed synthetic
## witnesses constructed in memory, writes only public proof/public/metadata
## artifacts to the exchange directory, and verifies its own fresh proofs plus
## the checked-in public fixtures. The verifier target reads the other target's
## artifacts, validates the public metadata (origin, profile/codec, AIR ids and
## revisions, descriptor pins, hashes, byte counts, case count), compares the
## exchanged public envelopes against independently encoded pinned expected
## values and the checked-in public fixtures, and verifies the fresh proofs
## with the reviewed descriptor pins. Witnesses are never written to the
## exchange directory or logs.
##
## Both modes emit the same nine structured cases so Native and WASI share one
## inventory and one entrypoint.

import std/[os, strutils, tables, unittest]
import ../wasi/summary_formatter
import ../algorithm/utils
import "../../examples/plonky3-external-air/nim/plonk_bn254_migration_fri"
import "../../examples/plonky3-external-air/nim/plonk_bn254_migration_fri_fixture"
import rustcrypto/algorithm/ffi/types
import rustcrypto/algorithm/plonky3_app
import rustcrypto/algorithm/sha256

const
  MetadataName = "metadata.txt"
  InteropCaseCount = 9
  TargetLabel = when defined(wasm32): "wasi" else: "native"
  OtherTargetLabel = when defined(wasm32): "native" else: "wasi"
  InteropProducer = defined(rustcryptoInteropProducer)
  ProfileLabel = "plonky3-app"
  CodecLabel = "RCP3PRF2/RCP3PUB2/profile-0x50330003-rev1/air11-12-13"
  AirNames = ["add", "mul_add", "u128"]
  GoldilocksModulus = 0xFFFF_FFFF_0000_0001'u64
  # Inert legacy-shaped negative vectors. The retired BN254 fixture file is
  # intentionally removed from tests/fixtures; the RCPLK1 envelope shape is
  # reconstructed in memory only for rejection checks.
  LegacyProofHex =
    "5243504c4b31" &
    "0000000000000000000000000000000000000000000000000000000000000000"
  LegacyVkHex =
    "5243504c4b31" &
    "0000000000000000000000000000000000000000000000000000000000000000"
  LegacyInputsHex =
    "0000000000000000000000000000000000000000000000000000000000000000"
  IpaLegacyProof = staticRead(
    "../fixtures/plonk_bn254_migration/add_v1.proof"
  )
  IpaLegacyInstances = staticRead(
    "../fixtures/plonk_bn254_migration/add_v1.instances"
  )

when InteropProducer and not Plonky3AppProverEnabled:
  {.error: "PlonkBn254MigrationFri interop producer requires a prover profile".}

type
  AirKind = enum
    akAdd
    akMulAdd
    akU128

proc fail(message: string) {.noreturn.} =
  stderr.writeLine("plonk-bn254-migration-fri-interop: FAIL " & message)
  quit(1)

proc asString(bytes: openArray[byte]): string =
  plonkBn254MigrationFriText(bytes)

proc textBytes(text: string): seq[byte] =
  plonkBn254MigrationFriBytes(text)

proc fixtureBytes(relative: string): seq[byte] =
  plonkBn254MigrationFriFixtureBytes(relative)

proc readBytes(path, label: string): seq[byte] =
  if not fileExists(path):
    fail(label & ": missing exchange artifact: " & path)
  let encoded = readFile(path)
  if encoded.len == 0:
    fail(label & ": empty exchange artifact: " & path)
  result = textBytes(encoded)

proc writeBytes(path: string; bytes: openArray[byte]) =
  writeFile(path, asString(bytes))

proc setU32Le(data: var seq[byte]; offset: int; value: uint32) =
  for index in 0 ..< 4:
    data[offset + index] = byte((value shr (8 * index)) and 0xFF'u32)

proc setU64Le(data: var seq[byte]; offset: int; value: uint64) =
  for index in 0 ..< 8:
    data[offset + index] = byte((value shr (8 * index)) and 0xFF'u64)

proc flipped(data: openArray[byte]; index: int): seq[byte] =
  result = @data
  result[index] = result[index] xor 1'u8

proc startsWithMagic(data: openArray[byte]; magic: string): bool =
  if data.len < magic.len:
    return false
  for index in 0 ..< magic.len:
    if data[index] != byte(ord(magic[index])):
      return false
  true

proc airName(kind: AirKind): string =
  AirNames[ord(kind)]

proc airId(kind: AirKind): uint32 =
  case kind
  of akAdd: PlonkBn254AddAirId
  of akMulAdd: PlonkBn254MulAddAirId
  of akU128: PlonkBn254U128AirId

proc airRevision(kind: AirKind): uint32 =
  case kind
  of akAdd: PlonkBn254AddAirRevision
  of akMulAdd: PlonkBn254MulAddAirRevision
  of akU128: PlonkBn254U128AirRevision

proc pinHex(kind: AirKind): string =
  case kind
  of akAdd: PlonkBn254AddDescriptorDigestHex
  of akMulAdd: PlonkBn254MulAddDescriptorDigestHex
  of akU128: PlonkBn254U128DescriptorDigestHex

proc pinDigest(kind: AirKind): seq[byte] =
  bytesFromHex(pinHex(kind))

proc maxProofBytes(kind: AirKind): int =
  case kind
  of akAdd: PlonkBn254AddMaxProofBytes
  of akMulAdd: PlonkBn254MulAddMaxProofBytes
  of akU128: PlonkBn254U128MaxProofBytes

proc publicBytes(kind: AirKind): int =
  case kind
  of akAdd: PlonkBn254AddPublicBytes
  of akMulAdd: PlonkBn254MulAddPublicBytes
  of akU128: PlonkBn254U128PublicBytes

proc u128Fields(totalIn, totalOut: uint64): seq[uint64] =
  result = newSeq[uint64](16)
  for limb in 0 ..< 8:
    if limb < 4:
      result[limb] = (totalIn shr (16 * limb)) and 0xFFFF'u64
      result[8 + limb] = (totalOut shr (16 * limb)) and 0xFFFF'u64

proc fieldsOf(kind: AirKind): seq[uint64] =
  case kind
  of akAdd: @[8'u64]
  of akMulAdd: @[18'u64]
  of akU128: u128Fields(18, 18)

proc wrongFieldsOf(kind: AirKind): seq[uint64] =
  case kind
  of akAdd: @[9'u64]
  of akMulAdd: @[19'u64]
  of akU128: u128Fields(18, 19)

proc expectedPublic(kind: AirKind; fields: openArray[uint64]): seq[byte] =
  case kind
  of akAdd: PlonkBn254AddFri.expectedPublicValues(fields)
  of akMulAdd: PlonkBn254MulAddFri.expectedPublicValues(fields)
  of akU128: PlonkBn254U128Fri.expectedPublicValues(fields)

proc expectedPublic(kind: AirKind): seq[byte] =
  expectedPublic(kind, fieldsOf(kind))

proc wrongExpectedPublic(kind: AirKind): seq[byte] =
  expectedPublic(kind, wrongFieldsOf(kind))

proc validateDescriptor(kind: AirKind; manifest: openArray[byte]): bool =
  case kind
  of akAdd: PlonkBn254AddFri.validateDescriptorManifest(manifest)
  of akMulAdd: PlonkBn254MulAddFri.validateDescriptorManifest(manifest)
  of akU128: PlonkBn254U128Fri.validateDescriptorManifest(manifest)

proc inspectAir(kind: AirKind): seq[byte] =
  case kind
  of akAdd: PlonkBn254AddFri.inspect()
  of akMulAdd: PlonkBn254MulAddFri.inspect()
  of akU128: PlonkBn254U128Fri.inspect()

proc validateProof(kind: AirKind; proof: openArray[byte]): bool =
  case kind
  of akAdd: PlonkBn254AddFri.validateProof(proof)
  of akMulAdd: PlonkBn254MulAddFri.validateProof(proof)
  of akU128: PlonkBn254U128Fri.validateProof(proof)

proc validatePublic(kind: AirKind; public: openArray[byte]): bool =
  case kind
  of akAdd: PlonkBn254AddFri.validatePublicValues(public)
  of akMulAdd: PlonkBn254MulAddFri.validatePublicValues(public)
  of akU128: PlonkBn254U128Fri.validatePublicValues(public)

proc verify(kind: AirKind; proof, public: openArray[byte]): bool =
  case kind
  of akAdd: PlonkBn254AddFri.verify(proof, public)
  of akMulAdd: PlonkBn254MulAddFri.verify(proof, public)
  of akU128: PlonkBn254U128Fri.verify(proof, public)

proc verifyPinned(
    kind: AirKind; proof, public, digest: openArray[byte]
  ): bool =
  case kind
  of akAdd: PlonkBn254AddFri.verifyPinned(proof, public, digest)
  of akMulAdd: PlonkBn254MulAddFri.verifyPinned(proof, public, digest)
  of akU128: PlonkBn254U128Fri.verifyPinned(proof, public, digest)

proc witnessFor(kind: AirKind): seq[byte] =
  ## Fixed synthetic witness constructed in memory only. Never written out.
  case kind
  of akAdd, akMulAdd:
    result = newSeqOfCap[byte](16)
    for value in [3'u64, 5'u64]:
      for index in 0 ..< 8:
        result.add byte((value shr (8 * index)) and 0xFF'u64)
  of akU128:
    result = newSeqOfCap[byte](64)
    for value in [7'u64, 11'u64, 5'u64, 13'u64]:
      for index in 0 ..< 16:
        if index < 8:
          result.add byte((value shr (8 * index)) and 0xFF'u64)
        else:
          result.add 0'u8

when InteropProducer:
  proc proveFresh(
      kind: AirKind; witness, public: openArray[byte]
    ): seq[byte] =
    case kind
    of akAdd: PlonkBn254AddFri.prove(witness, public).asBytes
    of akMulAdd: PlonkBn254MulAddFri.prove(witness, public).asBytes
    of akU128: PlonkBn254U128Fri.prove(witness, public).asBytes

template rejected(call: untyped): bool =
  block:
    var wasRejected = false
    try:
      wasRejected = not call
    except ValueError:
      wasRejected = true
    wasRejected

template raisesValueError(call: untyped): bool =
  block:
    var raised = false
    try:
      discard call
    except ValueError:
      raised = true
    raised

proc parseMetadata(text, label: string): Table[string, string] =
  result = initTable[string, string]()
  for rawLine in text.splitLines():
    let line = rawLine.strip
    if line.len == 0:
      continue
    let separator = line.find('=')
    if separator <= 0:
      fail(label & ": malformed metadata line")
    let key = line[0 ..< separator]
    let value = line[separator + 1 .. ^1]
    if key.len == 0 or result.hasKey(key):
      fail(label & ": duplicate/empty metadata key: " & key)
    result[key] = value

proc metadataValue(meta: Table[string, string]; key, label: string): string =
  if not meta.hasKey(key):
    fail(label & ": missing metadata key: " & key)
  meta[key]

proc requireMetadata(
    meta: Table[string, string];
    key, expected, label: string;
  ) =
  let actual = metadataValue(meta, key, label)
  if actual != expected:
    fail(
      label & ": metadata " & key & " mismatch: expected " & expected &
        ", got " & actual
    )

proc metadataKeys(): seq[string] =
  result = @[
    "schema_version", "origin", "profile", "codec"
  ]
  for name in AirNames:
    for suffix in [
        "air_id", "air_revision", "descriptor_digest", "proof_bytes",
        "proof_sha256", "public_bytes", "public_sha256",
      ]:
      result.add name & "_" & suffix
  result.add "case_count"
  result.add "exit_status"

proc validateMetadata(
    meta: Table[string, string];
    expectedOrigin: string;
    proofs, publics: array[3, seq[byte]];
    label: string;
  ) =
  let expectedKeys = metadataKeys()
  if meta.len != expectedKeys.len:
    fail(
      label & ": metadata key count mismatch: got " & $meta.len &
        " expected " & $expectedKeys.len
    )
  for key in expectedKeys:
    if not meta.hasKey(key):
      fail(label & ": missing metadata key: " & key)
  requireMetadata(meta, "schema_version", "1", label)
  requireMetadata(meta, "origin", expectedOrigin, label)
  requireMetadata(meta, "profile", ProfileLabel, label)
  requireMetadata(meta, "codec", CodecLabel, label)
  requireMetadata(meta, "case_count", $InteropCaseCount, label)
  requireMetadata(meta, "exit_status", "0", label)
  for index, kind in [akAdd, akMulAdd, akU128]:
    let name = airName(kind)
    requireMetadata(meta, name & "_air_id", $airId(kind), label)
    requireMetadata(
      meta, name & "_air_revision", $airRevision(kind), label
    )
    requireMetadata(
      meta, name & "_descriptor_digest", pinHex(kind), label
    )
    requireMetadata(
      meta, name & "_proof_bytes", $proofs[index].len, label
    )
    requireMetadata(
      meta, name & "_proof_sha256",
      sha256Hex(asString(proofs[index])), label
    )
    requireMetadata(
      meta, name & "_public_bytes", $publics[index].len, label
    )
    requireMetadata(
      meta, name & "_public_sha256",
      sha256Hex(asString(publics[index])), label
    )

disableParamFiltering()
doAssert EventTarget.len > 0
if paramCount() != 1:
  fail("expected exactly one exchange directory argument")
let exchangeDir = paramStr(1)
if not dirExists(exchangeDir):
  fail("exchange directory does not exist: " & exchangeDir)

when InteropProducer:
  for name in AirNames:
    for suffix in [".proof", ".public"]:
      let path = exchangeDir / (name & suffix)
      if fileExists(path):
        removeFile(path)
  let metaPath = exchangeDir / MetadataName
  if fileExists(metaPath):
    removeFile(metaPath)

var freshProofs: array[3, seq[byte]]
var freshPublics: array[3, seq[byte]]

proc runFixtureCase(kind: AirKind) =
  let name = airName(kind)
  let proof = fixtureBytes(name & ".proof")
  let public = fixtureBytes(name & ".public")
  let expected = expectedPublic(kind)
  check inspectAir(kind) == fixtureBytes(name & ".descriptor")
  check validateDescriptor(kind, inspectAir(kind))
  check public == expected
  check validatePublic(kind, public)
  check validateProof(kind, proof)
  check verify(kind, proof, public)
  check verifyPinned(kind, proof, public, pinDigest(kind))
  check rejected(verify(kind, proof, wrongExpectedPublic(kind)))
  check rejected(verify(kind, flipped(proof, proof.len div 2), public))
  check rejected(verify(kind, flipped(proof, proof.len - 1), public))

proc runFreshCase(
    index: int; kind: AirKind
  ) =
  let name = airName(kind)
  let expected = expectedPublic(kind)
  when InteropProducer:
    let witness = witnessFor(kind)
    let producedProof = proveFresh(kind, witness, expected)
    freshProofs[index] = producedProof
    freshPublics[index] = expected
    check producedProof.len > Plonky3AppHeaderLen
    check producedProof.len <= maxProofBytes(kind)
    check freshPublics[index] == fixtureBytes(name & ".public")
    check validatePublic(kind, freshPublics[index])
    check validateProof(kind, freshProofs[index])
    writeBytes(exchangeDir / (name & ".proof"), freshProofs[index])
    writeBytes(exchangeDir / (name & ".public"), freshPublics[index])
  else:
    let exchangedProof = readBytes(
      exchangeDir / (name & ".proof"), TargetLabel
    )
    let exchangedPublic = readBytes(
      exchangeDir / (name & ".public"), TargetLabel
    )
    freshProofs[index] = exchangedProof
    freshPublics[index] = exchangedPublic
    check exchangedProof.len > Plonky3AppHeaderLen
    check exchangedProof.len <= maxProofBytes(kind)
    check exchangedPublic.len == publicBytes(kind)
    # Independent pinned expected public values, not producer self-report.
    check exchangedPublic == expected
    check exchangedPublic == fixtureBytes(name & ".public")
    check validatePublic(kind, exchangedPublic)
    check validateProof(kind, exchangedProof)

  let proof = freshProofs[index]
  let public = freshPublics[index]
  check verify(kind, proof, public)
  check verifyPinned(kind, proof, public, pinDigest(kind))
  check rejected(verify(kind, proof, wrongExpectedPublic(kind)))
  check rejected(verify(kind, flipped(proof, proof.len div 2), public))
  check rejected(verify(kind, flipped(proof, proof.len - 1), public))
  check rejected(verify(kind, proof[0 ..< proof.len - 1], public))
  check rejected(verify(kind, proof & @[0'u8], public))
  var wrongRevisionProof = @proof
  setU32Le(wrongRevisionProof, 22, airRevision(kind) + 1'u32)
  check rejected(verify(kind, wrongRevisionProof, public))
  var wrongAirProof = @proof
  setU32Le(wrongAirProof, 18, airId(AirKind((ord(kind) + 1) mod 3)))
  check rejected(verify(kind, wrongAirProof, public))
  check rejected(verify(kind, flipped(proof, 26), public))
  var wrongProfileProof = @proof
  setU32Le(wrongProfileProof, 10, Plonky3AppProfileId xor 1'u32)
  check rejected(verify(kind, wrongProfileProof, public))
  check rejected(verifyPinned(kind, proof, public,
    flipped(pinDigest(kind), 0)))

suite "PlonkBn254MigrationFri proof exchange":
  test "fixture add proof verifies with pinned descriptor":
    runFixtureCase(akAdd)

  test "fixture mul_add proof verifies with pinned descriptor":
    runFixtureCase(akMulAdd)

  test "fixture u128 proof verifies with pinned descriptor":
    runFixtureCase(akU128)

  test "fresh add proof exchange verifies and rejects mutations":
    runFreshCase(0, akAdd)

  test "fresh mul_add proof exchange verifies and rejects mutations":
    runFreshCase(1, akMulAdd)

  test "fresh u128 proof exchange verifies and rejects mutations":
    runFreshCase(2, akU128)

  test "rejects header, public, pin and malformed proof mutations":
    for index, kind in [akAdd, akMulAdd, akU128]:
      let proof = freshProofs[index]
      let public = freshPublics[index]
      check proof.len > 0 and public.len == publicBytes(kind)
      # Proof header/codec mutations and truncation/trailing/oversize.
      for malformedProof in [
          @(proof[0 ..< proof.len - 1]),
          @proof & @[0'u8],
          newSeq[byte](0),
          newSeq[byte](maxProofBytes(kind) + 1),
          flipped(proof, 0),
          flipped(proof, 10),
          flipped(proof, 14),
          flipped(proof, 26),
        ]:
        check rejected(verify(kind, malformedProof, public))
      var wrongRevisionProof = @proof
      setU32Le(wrongRevisionProof, 22, airRevision(kind) + 1'u32)
      check not validateProof(kind, wrongRevisionProof)
      check rejected(verify(kind, wrongRevisionProof, public))
      var wrongAirProof = @proof
      setU32Le(wrongAirProof, 18, airId(AirKind((ord(kind) + 1) mod 3)))
      check not validateProof(kind, wrongAirProof)
      check rejected(verify(kind, wrongAirProof, public))
      # Wrong expected public (valid envelope -> false) and malformed public.
      check validatePublic(kind, wrongExpectedPublic(kind))
      check not verify(kind, proof, wrongExpectedPublic(kind))
      for malformedPublic in [
          @(public[0 ..< public.len - 1]),
          @public & @[0'u8],
          flipped(public, 0),
          flipped(public, 26),
        ]:
        check rejected(verify(kind, proof, malformedPublic))
      check raisesValueError(
        verify(kind, proof, public[0 ..< public.len - 1])
      )
      var wrongRevisionPublic = @public
      setU32Le(wrongRevisionPublic, 22, airRevision(kind) + 1'u32)
      check rejected(verify(kind, proof, wrongRevisionPublic))
      var wrongAirPublic = @public
      setU32Le(wrongAirPublic, 18, airId(AirKind((ord(kind) + 1) mod 3)))
      check rejected(verify(kind, proof, wrongAirPublic))
      var wrongProfilePublic = @public
      setU32Le(wrongProfilePublic, 10, Plonky3AppProfileId xor 1'u32)
      check rejected(verify(kind, proof, wrongProfilePublic))
      var noncanonicalPublic = @public
      setU64Le(noncanonicalPublic, Plonky3AppHeaderLen, GoldilocksModulus)
      check not validatePublic(kind, noncanonicalPublic)
      check raisesValueError(verify(kind, proof, noncanonicalPublic))
      if kind == akU128:
        var limbTooLarge = @public
        setU64Le(limbTooLarge, Plonky3AppHeaderLen, 65_536'u64)
        check not validatePublic(kind, limbTooLarge)
        check raisesValueError(verify(kind, proof, limbTooLarge))
      # Wrong descriptor pin must fail before cryptographic verification.
      check raisesValueError(
        verifyPinned(kind, proof, public, flipped(pinDigest(kind), 0))
      )

  test "rejects cross-AIR, legacy RCPLK1 and IPA artifacts":
    let legacyProof = bytesFromHex(LegacyProofHex)
    let legacyVk = bytesFromHex(LegacyVkHex)
    let legacyInputs = bytesFromHex(LegacyInputsHex)
    check startsWithMagic(legacyVk, "RCPLK1")
    check legacyInputs.len == 32
    let ipaProof = textBytes(IpaLegacyProof)
    let ipaInstances = textBytes(IpaLegacyInstances)
    check ipaProof.len > 0 and ipaInstances.len > 0
    for index, kind in [akAdd, akMulAdd, akU128]:
      let proof = freshProofs[index]
      let public = freshPublics[index]
      let expected = expectedPublic(kind)
      # Cross-AIR proof/public mixing in every direction.
      for otherIndex, otherKind in [akAdd, akMulAdd, akU128]:
        if otherIndex == index:
          continue
        let otherProof = freshProofs[otherIndex]
        let otherPublic = freshPublics[otherIndex]
        check not validateProof(kind, otherProof)
        check rejected(verify(kind, otherProof, expected))
        check rejected(verify(otherKind, proof, otherPublic))
      # Old legacy RCPLK1 proof/VK/inputs are never accepted as proof/public.
      for legacyBytes in [legacyProof, legacyVk, legacyInputs]:
        check not validateProof(kind, legacyBytes)
        check not validatePublic(kind, legacyBytes)
        check rejected(verify(kind, legacyBytes, expected))
        check rejected(verify(kind, legacyBytes, legacyInputs))
      check rejected(verify(kind, proof, legacyInputs))
      check rejected(verify(kind, proof, legacyVk))
      check rejected(verify(kind, proof, legacyProof))
      # Legacy Pasta/IPA wire format is distinct and rejected.
      check not validateProof(kind, ipaProof)
      check not validatePublic(kind, ipaInstances)
      check rejected(verify(kind, ipaProof, expected))
      check rejected(verify(kind, ipaProof, ipaInstances))
      check rejected(verify(kind, proof, ipaInstances))

  test "exchange metadata is public-only and pinned":
    let proofSha = block:
      var hashes: array[3, string]
      for index in 0 ..< 3:
        if freshProofs[index].len == 0 or freshPublics[index].len == 0:
          fail("metadata requires fresh proof/public artifacts")
        hashes[index] = sha256Hex(asString(freshProofs[index]))
      hashes
    when InteropProducer:
      var lines = @[
        "schema_version=1",
        "origin=" & TargetLabel,
        "profile=" & ProfileLabel,
        "codec=" & CodecLabel,
      ]
      for index, kind in [akAdd, akMulAdd, akU128]:
        let name = airName(kind)
        lines.add name & "_air_id=" & $airId(kind)
        lines.add name & "_air_revision=" & $airRevision(kind)
        lines.add name & "_descriptor_digest=" & pinHex(kind)
        lines.add name & "_proof_bytes=" & $freshProofs[index].len
        lines.add name & "_proof_sha256=" & proofSha[index]
        lines.add name & "_public_bytes=" & $freshPublics[index].len
        lines.add name & "_public_sha256=" &
          sha256Hex(asString(freshPublics[index]))
      lines.add "case_count=" & $InteropCaseCount
      lines.add "exit_status=0"
      let metadata = lines.join("\n") & "\n"
      writeFile(exchangeDir / MetadataName, metadata)
      let parsed = parseMetadata(metadata, TargetLabel)
      validateMetadata(parsed, TargetLabel, freshProofs, freshPublics, TargetLabel)
    else:
      let metadataPath = exchangeDir / MetadataName
      if not fileExists(metadataPath):
        fail("verifier: missing exchange metadata: " & metadataPath)
      let metadataText = readFile(metadataPath)
      if metadataText.len == 0:
        fail("verifier: empty exchange metadata")
      if "witness" in metadataText.toLowerAscii() or
          "secret" in metadataText.toLowerAscii() or
          "proving" in metadataText.toLowerAscii():
        fail("verifier: metadata unexpectedly mentions private material")
      let parsed = parseMetadata(metadataText, TargetLabel)
      validateMetadata(
        parsed, OtherTargetLabel, freshProofs, freshPublics, TargetLabel
      )
      for index, kind in [akAdd, akMulAdd, akU128]:
        let name = airName(kind)
        let actualProof = readBytes(
          exchangeDir / (name & ".proof"), TargetLabel
        )
        let actualPublic = readBytes(
          exchangeDir / (name & ".public"), TargetLabel
        )
        check actualProof == freshProofs[index]
        check actualPublic == freshPublics[index]
        check actualPublic == expectedPublic(kind)
        check sha256Hex(asString(actualProof)) == proofSha[index]
