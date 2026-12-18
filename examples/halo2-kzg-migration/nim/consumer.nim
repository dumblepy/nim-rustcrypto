## Shared Native/WASI Nim consumer for the consumer-owned Pasta/IPA migration
## circuits:
##   * `0x2_1001` version 1 single (k=8..=10, witness 32 B canonical BE Fp, [1] public)
##   * `0x2_1002` version 2 multi common statement (k=10..=12, witness 32 B
##     canonical BE Fp, [2,2] public, 256 rows b=2a, progression rows 0..254,
##     16-bit range on a; historical v1 artifacts are rejected)
##
## The same source, embedded public fixtures/manifest and assertions run on
## Native Linux x86_64 and wasm32-wasip1/Wasmer.  Public fixtures and the
## manifest are embedded with `staticRead`; no filesystem preopen is needed
## for the normal run.  The deterministic synthetic witnesses (`x=42`,
## `s=1`) are constructed in memory only and are never written or logged.
##
## Optional arguments (used by the standalone gate for Native<->WASI proof
## exchange):
##   --emit DIR         write generated public proof files to DIR (no witness)
##   --verify-dir DIR   verify proof files produced by the other target
##
## Emitted proof filenames are `single-<target>.proof` and
## `multi-<target>.proof` where `<target>` is `native` or `wasi`.

import std/[json, os, strutils]

import ./halo2_kzg_migration_link
import ./halo2_kzg_single
import ./halo2_kzg_multi

const
  FixtureDir = currentSourcePath.parentDir / "../../../tests/fixtures/halo2_kzg_migration"
  ManifestJson = staticRead(FixtureDir / "manifest.json")
  SingleProofText = staticRead(FixtureDir / "single_v1.proof")
  SingleInstancesText = staticRead(FixtureDir / "single_v1.instances")
  SingleVkText = staticRead(FixtureDir / "single_v1.vk_digest")
  SingleParamsText = staticRead(FixtureDir / "single_v1.params_digest")
  MultiProofText = staticRead(FixtureDir / "multi_v2.proof")
  MultiInstancesText = staticRead(FixtureDir / "multi_v2.instances")
  MultiVkText = staticRead(FixtureDir / "multi_v2.vk_digest")
  MultiParamsText = staticRead(FixtureDir / "multi_v2.params_digest")
  HistoryMultiV1ProofText = staticRead(FixtureDir / "history/multi_v1.proof")
  HistoryMultiV1InstancesText = staticRead(FixtureDir / "history/multi_v1.instances")
  # Inert negative vectors: example-owned copies of the retired BN254 fixture
  # bytes, used only to assert rejection by the new Pasta/IPA profiles.
  LegacySingleHex = staticRead(
    currentSourcePath.parentDir / "../tests/inert_negative/halo2_kzg_bn254_v1.hex")
  LegacyMultiHex = staticRead(
    currentSourcePath.parentDir / "../tests/inert_negative/halo2_kzg_bn254_multi_v1.hex")

  FieldLen = 32
  CodecVersionOffset = 8
  ProfileOffset = 12
  CircuitIdOffset = 16
  CircuitVersionOffset = 20
  KOffset = 24
  ColumnCountOffset = 28
  Col0CountOffset = 32
  ProofLenOffset = 28

  VerifyOnlyProfile = defined(halo2KzgMigrationVerifyOnly)

type
  Fixture = object
    proof: seq[byte]
    instances: seq[byte]
    vkDigest: seq[byte]
    paramsDigest: seq[byte]
    valuesBytes: seq[byte]

  LegacyFixture = object
    params: seq[byte]
    vk: seq[byte]
    proof: seq[byte]
    instances: seq[byte]

  ExpectedCircuit = object
    key: string
    fileStem: string
    name: string
    circuitId: uint32
    circuitVersion: uint32
    minK: uint32
    maxK: uint32
    fixtureK: uint32
    witnessLen: int
    publicValues: int
    columns: seq[int]
    digestHex: string
    proofBytes: int
    instancesBytes: int
    vkHex: string
    paramsHex: string
    publicColumnValues: seq[seq[uint64]]

var
  executed = 0
  failed = 0

proc failCheck(label: string, detail: string = "") {.noreturn.} =
  inc failed
  var line = "HALO2_KZG_MIGRATION_CHECK_FAIL " & label
  if detail.len > 0:
    line.add(" " & detail)
  echo line
  quit(1)

proc check(condition: bool, label: string) =
  inc executed
  if not condition:
    failCheck(label)

proc statusAllowed(status: cint, allowed: openArray[cint]): bool =
  for value in allowed:
    if value == status:
      return true
  false

proc embeddedBytes(data: string): seq[byte] =
  result = newSeq[byte](data.len)
  if data.len > 0:
    copyMem(addr result[0], unsafeAddr data[0], data.len)

proc binaryString(bytes: seq[byte]): string =
  result = newString(bytes.len)
  if bytes.len > 0:
    copyMem(addr result[0], unsafeAddr bytes[0], bytes.len)

proc hexNibble(c: char): int =
  if c >= '0' and c <= '9':
    ord(c) - ord('0')
  elif c >= 'a' and c <= 'f':
    ord(c) - ord('a') + 10
  elif c >= 'A' and c <= 'F':
    ord(c) - ord('A') + 10
  else:
    raise newException(ValueError, "invalid hex character")

proc decodeHex(text: string): seq[byte] =
  let trimmed = text.strip()
  if trimmed.len mod 2 != 0:
    raise newException(ValueError, "hex length must be even")
  result = newSeq[byte](trimmed.len div 2)
  for index in 0 ..< result.len:
    let high = hexNibble(trimmed[2 * index])
    let low = hexNibble(trimmed[2 * index + 1])
    result[index] = byte((high shl 4) or low)

proc isLowerHex64(text: string): bool =
  if text.len != 64:
    return false
  for c in text:
    if not ((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f')):
      return false
  true

proc startsWithMagic(bytes: seq[byte], magic: string): bool =
  if bytes.len < magic.len:
    return false
  for index in 0 ..< magic.len:
    if bytes[index] != byte(ord(magic[index])):
      return false
  true

proc u32At(bytes: seq[byte], offset: int): uint32 =
  (uint32(bytes[offset]) shl 24) or
    (uint32(bytes[offset + 1]) shl 16) or
    (uint32(bytes[offset + 2]) shl 8) or
    uint32(bytes[offset + 3])

proc appendU32BE(dst: var seq[byte], value: uint32) =
  dst.add(byte((value shr 24) and 0xff'u32))
  dst.add(byte((value shr 16) and 0xff'u32))
  dst.add(byte((value shr 8) and 0xff'u32))
  dst.add(byte(value and 0xff'u32))

proc appendAscii(dst: var seq[byte], text: string) =
  for c in text:
    dst.add(byte(ord(c)))

proc withU32BE(bytes: seq[byte], offset: int, value: uint32): seq[byte] =
  result = bytes
  result[offset] = byte((value shr 24) and 0xff'u32)
  result[offset + 1] = byte((value shr 16) and 0xff'u32)
  result[offset + 2] = byte((value shr 8) and 0xff'u32)
  result[offset + 3] = byte(value and 0xff'u32)

proc fieldBe(value: uint64): seq[byte] =
  result = newSeq[byte](FieldLen)
  for index in 0 ..< 8:
    result[FieldLen - 1 - index] = byte((value shr (8 * index)) and 0xff'u64)

proc flipped(bytes: seq[byte], index: int): seq[byte] =
  result = bytes
  result[index] = result[index] xor 1'u8

proc buildInstancesEnvelope(
  circuitId: uint32,
  circuitVersion: uint32,
  k: uint32,
  columns: seq[seq[seq[byte]]],
): seq[byte] =
  appendAscii(result, "RCZKURIN")
  appendU32BE(result, 1'u32) # codec version
  appendU32BE(result, 1'u32) # profile: PROFILE_VESTA_IPA
  appendU32BE(result, circuitId)
  appendU32BE(result, circuitVersion)
  appendU32BE(result, k)
  appendU32BE(result, uint32(columns.len))
  for column in columns:
    appendU32BE(result, uint32(column.len))
    for value in column:
      result.add(value)

proc jsonField(entry: JsonNode, key, label: string): JsonNode =
  if not entry.hasKey(key):
    check(false, label & " manifest field missing: " & key)
    return newJNull()
  entry[key]

proc intField(entry: JsonNode, key, label: string): int64 =
  let node = jsonField(entry, key, label)
  check(node.kind == JInt, label & " manifest field numeric: " & key)
  if node.kind == JInt:
    result = node.getInt()

proc strField(entry: JsonNode, key, label: string): string =
  let node = jsonField(entry, key, label)
  check(node.kind == JString, label & " manifest field string: " & key)
  if node.kind == JString:
    result = node.getStr()

proc parseDigestText(text, label: string): tuple[hex: string, bytes: seq[byte]] =
  check(text.len == 65 and text.endsWith("\n"),
    label & " digest fixture is 64 lowercase hex + newline")
  if text.len != 65 or not text.endsWith("\n"):
    return ("", @[])
  let hex = text[0 ..< 64]
  check(isLowerHex64(hex), label & " digest fixture lowercase hex")
  if not isLowerHex64(hex):
    return ("", @[])
  (hex, decodeHex(hex))

proc validateFileMeta(
  entry: JsonNode,
  key: string,
  expectedFile: string,
  expectedBytes: int,
  label: string,
): JsonNode =
  let meta = jsonField(entry, key, label)
  check(meta.kind == JObject, label & " manifest meta object: " & key)
  if meta.kind != JObject:
    return meta
  check(strField(meta, "file", label & " " & key) == expectedFile,
    label & " " & key & " file name")
  check(intField(meta, "bytes", label & " " & key) == int64(expectedBytes),
    label & " " & key & " byte length")
  let sha = strField(meta, "sha256", label & " " & key)
  check(isLowerHex64(sha), label & " " & key & " sha256 lowercase hex schema")
  meta

proc loadFixture(
  manifest: JsonNode,
  spec: ExpectedCircuit,
  proofText, instancesText, vkText, paramsText: string,
): Fixture =
  let circuits = jsonField(manifest, "circuits", "manifest")
  check(circuits.kind == JObject, "manifest circuits object")
  if circuits.kind != JObject or not circuits.hasKey(spec.key):
    check(false, spec.key & " manifest circuit present")
    return
  let entry = circuits[spec.key]
  check(entry.kind == JObject, spec.key & " manifest entry object")
  check(strField(entry, "description", spec.key).len > 0,
    spec.key & " manifest description present")
  check(strField(entry, "name", spec.key) == spec.name,
    spec.key & " manifest name")
  check(intField(entry, "circuit_id", spec.key) == int64(spec.circuitId),
    spec.key & " manifest circuit_id")
  check(intField(entry, "circuit_version", spec.key) == int64(spec.circuitVersion),
    spec.key & " manifest circuit_version")
  check(intField(entry, "fixture_k", spec.key) == int64(spec.fixtureK),
    spec.key & " manifest fixture_k")
  check(intField(entry, "k_min", spec.key) == int64(spec.minK),
    spec.key & " manifest k_min")
  check(intField(entry, "k_max", spec.key) == int64(spec.maxK),
    spec.key & " manifest k_max")
  check(intField(entry, "witness_len", spec.key) == int64(spec.witnessLen),
    spec.key & " manifest witness_len")
  check(intField(entry, "public_values", spec.key) == int64(spec.publicValues),
    spec.key & " manifest public_values")
  check(strField(entry, "circuit_digest", spec.key) == spec.digestHex,
    spec.key & " manifest circuit_digest pin")

  let colsNode = jsonField(entry, "instance_columns", spec.key)
  check(colsNode.kind == JArray and colsNode.len == spec.columns.len,
    spec.key & " manifest instance_columns length")
  if colsNode.kind == JArray and colsNode.len == spec.columns.len:
    for index in 0 ..< spec.columns.len:
      check(colsNode[index].kind == JInt and
        colsNode[index].getInt() == int64(spec.columns[index]),
        spec.key & " manifest instance_columns entry " & $index)

  let pvNode = jsonField(entry, "public_value_columns_be_hex", spec.key)
  check(pvNode.kind == JArray and pvNode.len == spec.publicColumnValues.len,
    spec.key & " manifest public_value_columns_be_hex columns")
  var valuesBytes = newSeq[byte]()
  if pvNode.kind == JArray and pvNode.len == spec.publicColumnValues.len:
    for colIndex in 0 ..< spec.publicColumnValues.len:
      let col = pvNode[colIndex]
      check(col.kind == JArray and
        col.len == spec.publicColumnValues[colIndex].len,
        spec.key & " manifest public value column " & $colIndex & " length")
      if col.kind == JArray and col.len == spec.publicColumnValues[colIndex].len:
        for valueIndex in 0 ..< col.len:
          let node = col[valueIndex]
          check(node.kind == JString,
            spec.key & " manifest public value is hex string")
          let hex = if node.kind == JString: node.getStr() else: ""
          check(hex.len == 64 and isLowerHex64(hex),
            spec.key & " manifest public value 32-byte lowercase hex")
          if hex.len == 64 and isLowerHex64(hex):
            let decoded = decodeHex(hex)
            check(decoded == fieldBe(spec.publicColumnValues[colIndex][valueIndex]),
              spec.key & " manifest public value matches pinned statement")
            valuesBytes.add(decoded)
  check(valuesBytes.len == spec.publicValues * FieldLen,
    spec.key & " manifest public values byte count")

  let proofMeta = validateFileMeta(entry, "proof", spec.fileStem & ".proof",
    spec.proofBytes, spec.key)
  discard proofMeta
  let instancesMeta = validateFileMeta(entry, "instances", spec.fileStem & ".instances",
    spec.instancesBytes, spec.key)
  discard instancesMeta
  let vkMeta = validateFileMeta(entry, "vk_digest", spec.fileStem & ".vk_digest",
    65, spec.key)
  let paramsMeta = validateFileMeta(entry, "params_digest",
    spec.fileStem & ".params_digest", 65, spec.key)

  let proof = embeddedBytes(proofText)
  let instances = embeddedBytes(instancesText)
  check(proof.len == spec.proofBytes, spec.key & " proof fixture length")
  check(instances.len == spec.instancesBytes,
    spec.key & " instances fixture length")
  check(startsWithMagic(proof, "RCZKURPF"), spec.key & " proof RCZKURPF magic")
  check(startsWithMagic(instances, "RCZKURIN"),
    spec.key & " instances RCZKURIN magic")

  let vkParsed = parseDigestText(vkText, spec.key & " vk")
  let paramsParsed = parseDigestText(paramsText, spec.key & " params")
  check(strField(vkMeta, "hex", spec.key & " vk_digest") == vkParsed.hex,
    spec.key & " vk digest meta hex")
  check(strField(paramsMeta, "hex", spec.key & " params_digest") == paramsParsed.hex,
    spec.key & " params digest meta hex")
  check(vkParsed.hex == spec.vkHex, spec.key & " vk digest pinned hex")
  check(paramsParsed.hex == spec.paramsHex,
    spec.key & " params digest pinned hex")

  let columnsCount = spec.columns.len
  check(instances.len == 32 + 4 * columnsCount +
    spec.publicValues * FieldLen,
    spec.key & " instances canonical length")
  check(u32At(instances, CodecVersionOffset) == 1'u32,
    spec.key & " instances codec version")
  check(u32At(instances, ProfileOffset) == 1'u32,
    spec.key & " instances profile")
  check(u32At(instances, CircuitIdOffset) == spec.circuitId,
    spec.key & " instances circuit id")
  check(u32At(instances, CircuitVersionOffset) == spec.circuitVersion,
    spec.key & " instances circuit version")
  check(u32At(instances, KOffset) == spec.fixtureK,
    spec.key & " instances fixture k")
  check(u32At(instances, ColumnCountOffset) == uint32(columnsCount),
    spec.key & " instances column count")
  var offset = 32
  var decodedValues = newSeq[byte]()
  for index in 0 ..< columnsCount:
    let count = spec.columns[index]
    check(u32At(instances, offset) == uint32(count),
      spec.key & " instances column " & $index & " value count")
    offset += 4
    for _ in 0 ..< count:
      decodedValues.add(instances[offset ..< offset + FieldLen])
      offset += FieldLen
  check(offset == instances.len and decodedValues == valuesBytes,
    spec.key & " instances values equal manifest public values")

  Fixture(
    proof: proof,
    instances: instances,
    vkDigest: vkParsed.bytes,
    paramsDigest: paramsParsed.bytes,
    valuesBytes: valuesBytes,
  )

proc parseLegacyFixture(text, label: string): LegacyFixture =
  var foundParams = false
  var foundVk = false
  var foundProof = false
  var foundInstances = false
  for rawLine in text.splitLines():
    let line = rawLine.strip()
    if line.len == 0:
      continue
    let equals = line.find('=')
    if equals <= 0:
      continue
    let key = line[0 ..< equals]
    let value = line[equals + 1 .. ^1]
    case key
    of "PARAMS":
      result.params = decodeHex(value)
      foundParams = true
    of "VK":
      result.vk = decodeHex(value)
      foundVk = true
    of "PROOF":
      result.proof = decodeHex(value)
      foundProof = true
    of "INSTANCES":
      result.instances = decodeHex(value)
      foundInstances = true
    else:
      discard
  if not (foundParams and foundVk and foundProof and foundInstances):
    raise newException(ValueError, "legacy fixture incomplete: " & label)

proc singleSpec(): ExpectedCircuit =
  ExpectedCircuit(
    key: "single",
    fileStem: "single_v1",
    name: "halo2-kzg-single-ipa-migration",
    circuitId: Halo2KzgSingleCircuitId,
    circuitVersion: Halo2KzgSingleCircuitVersion,
    minK: Halo2KzgSingleKMin,
    maxK: Halo2KzgSingleKMax,
    fixtureK: Halo2KzgSingleK,
    witnessLen: Halo2KzgSingleWitnessLen,
    publicValues: Halo2KzgSinglePublicValues,
    columns: @[1],
    digestHex: "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
    proofBytes: 1280,
    instancesBytes: 68,
    vkHex: "aed476d7fd21ed9053d6851f55f1e37d26bfe190fae29b29c624ea1c2b1bdf7d",
    paramsHex: "d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64",
    publicColumnValues: @[@[42'u64]],
  )

proc multiSpec(): ExpectedCircuit =
  ExpectedCircuit(
    key: "multi",
    fileStem: "multi_v2",
    name: "halo2-kzg-multi-ipa-migration-v2",
    circuitId: Halo2KzgMultiCircuitId,
    circuitVersion: Halo2KzgMultiCircuitVersion,
    minK: Halo2KzgMultiKMin,
    maxK: Halo2KzgMultiKMax,
    fixtureK: Halo2KzgMultiK,
    witnessLen: Halo2KzgMultiWitnessLen,
    publicValues: Halo2KzgMultiPublicValues,
    columns: @[2, 2],
    digestHex: "9972b56b2a9939f1b8847483a682450a03b50badd63c8d4f10fe2b01dbca8eb2",
    proofBytes: 3008,
    instancesBytes: 168,
    vkHex: "1f55b797f9fcfcd7ec07c28aae18f1c3801f896ed9f3e7bd3f16171e85c9f3d7",
    paramsHex: "a7615f171200a78c26b00f33b7a0a1e44ae9261d83dcaeb50c7d24749daaf64d",
    publicColumnValues: @[@[1'u64, 2'u64], @[2'u64, 4'u64]],
  )

proc expectRaisesStatus(label: string, allowed: openArray[cint], action: proc()) =
  inc executed
  var raised = false
  try:
    action()
  except Halo2KzgMigrationError as error:
    raised = true
    if not statusAllowed(error.status, allowed):
      failCheck(label, "status=" & $error.status & " " & error.msg)
  if not raised:
    failCheck(label, "no exception")

proc expectNotAccepted(
  label: string,
  allowed: openArray[cint],
  action: proc(): bool,
) =
  inc executed
  try:
    let accepted = action()
    if accepted:
      failCheck(label, "mutated input accepted")
  except Halo2KzgMigrationError as error:
    if not statusAllowed(error.status, allowed):
      failCheck(label, "unexpected status=" & $error.status & " " & error.msg)

proc loadExternalProof(verifyDir, filename, label: string): seq[byte] =
  let path = verifyDir / filename
  try:
    result = embeddedBytes(readFile(path))
  except CatchableError:
    check(false, label & " cross-target proof file readable")
    result = @[]

proc writeProofFile(emitDir, filename: string, proof: seq[byte], label: string) =
  if emitDir.len == 0:
    return
  try:
    writeFile(emitDir / filename, binaryString(proof))
  except CatchableError:
    check(false, label & " emitted proof file written")

proc syntheticWitness(value: byte): seq[byte] =
  ## Deterministic test-only synthetic witness: canonical 32-byte big-endian
  ## Fp with `value` in the last byte and zeros elsewhere.  Never written or
  ## logged.
  result = newSeq[byte](FieldLen)
  result[FieldLen - 1] = value

proc newSeqWithBytes(length: int, value: byte): seq[byte] =
  result = newSeq[byte](length)
  for index in 0 ..< length:
    result[index] = value

proc rawBytesPtr(bytes: seq[byte]): ptr uint8 =
  if bytes.len == 0: nil else: unsafeAddr bytes[0]

proc rustcryptoZakuraParamsArtifactRaw(
  k: uint32, outBytes: ptr uint8, outCap: csize_t, outLen: ptr csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_params_artifact".}

proc rustcryptoZakuraParamsArtifactLoadRaw(
  input: ptr uint8, inputLen: csize_t,
  expected: ptr uint8, expectedLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_zakura_params_artifact_load".}

proc checkParamsPin(label: string, k: uint32, expectedDigest: seq[byte]) =
  check(expectedDigest.len == FieldLen, label & " params pin length")
  var length: csize_t
  let sized = rustcryptoZakuraParamsArtifactRaw(k, nil, 0, addr length)
  check(sized == 1.cint and length > 0,
    label & " params artifact sizing status")
  var artifact = newSeq[byte](int(length))
  let built = rustcryptoZakuraParamsArtifactRaw(
    k, rawBytesPtr(artifact), csize_t(artifact.len), addr length)
  check(built == 0.cint and int(length) == artifact.len,
    label & " params artifact generated")
  artifact.setLen(int(length))
  check(rustcryptoZakuraParamsArtifactLoadRaw(
      rawBytesPtr(artifact), csize_t(artifact.len),
      rawBytesPtr(expectedDigest), csize_t(expectedDigest.len)) == 0.cint,
    label & " params artifact loads with pinned digest")
  let wrongPin = flipped(expectedDigest, 0)
  check(rustcryptoZakuraParamsArtifactLoadRaw(
      rawBytesPtr(artifact), csize_t(artifact.len),
      rawBytesPtr(wrongPin), csize_t(wrongPin.len)) == 15.cint,
    label & " wrong params pin status 15")

proc checkSingleProveStub(prepared: Halo2KzgSinglePrepared, fixture: Fixture) =
  var output: array[64, byte]
  for index in 0 ..< output.len:
    output[index] = 0xA5'u8
  let witness = syntheticWitness(42'u8)
  var length: csize_t = 0x5A5A
  let status = zakuraHalo2KzgSingleProveRaw(
    prepared.handle, rawBytesPtr(witness), csize_t(witness.len),
    rawBytesPtr(fixture.instances), csize_t(fixture.instances.len),
    addr output[0], csize_t(output.len), addr length)
  check(status == 27.cint, "single raw prove stub status 27")
  check(length == csize_t(0x5A5A),
    "single raw prove stub leaves output length untouched")
  var untouched = true
  for value in output:
    if value != 0xA5'u8:
      untouched = false
  check(untouched, "single raw prove stub leaves output buffer untouched")

  var nullLen: csize_t = 0xBEEF
  let nullStatus = zakuraHalo2KzgSingleProveRaw(
    prepared.handle, rawBytesPtr(witness), csize_t(witness.len),
    rawBytesPtr(fixture.instances), csize_t(fixture.instances.len),
    nil, 0, addr nullLen)
  check(nullStatus == 27.cint and nullLen == csize_t(0xBEEF),
    "single raw prove stub null-output path returns 27 without sizing write")

  let malformed = newSeqWithBytes(FieldLen, 0xff'u8)
  var malformedOutput: array[64, byte]
  for index in 0 ..< malformedOutput.len:
    malformedOutput[index] = 0xA5'u8
  var malformedLen: csize_t = 0x1234
  let malformedStatus = zakuraHalo2KzgSingleProveRaw(
    prepared.handle, rawBytesPtr(malformed), csize_t(malformed.len),
    nil, 0, addr malformedOutput[0], csize_t(malformedOutput.len),
    addr malformedLen)
  check(malformedStatus == 27.cint and malformedLen == csize_t(0x1234),
    "single raw prove stub malformed witness/instances returns 27")
  var malformedUntouched = true
  for value in malformedOutput:
    if value != 0xA5'u8:
      malformedUntouched = false
  check(malformedUntouched,
    "single raw prove stub malformed witness leaves output untouched")

proc checkMultiProveStub(prepared: Halo2KzgMultiPrepared, fixture: Fixture) =
  var output: array[64, byte]
  for index in 0 ..< output.len:
    output[index] = 0xA5'u8
  let witness = syntheticWitness(1'u8)
  var length: csize_t = 0x5A5A
  let status = zakuraHalo2KzgMultiProveRaw(
    prepared.handle, rawBytesPtr(witness), csize_t(witness.len),
    rawBytesPtr(fixture.instances), csize_t(fixture.instances.len),
    addr output[0], csize_t(output.len), addr length)
  check(status == 27.cint, "multi raw prove stub status 27")
  check(length == csize_t(0x5A5A),
    "multi raw prove stub leaves output length untouched")
  var untouched = true
  for value in output:
    if value != 0xA5'u8:
      untouched = false
  check(untouched, "multi raw prove stub leaves output buffer untouched")

  var nullLen: csize_t = 0xBEEF
  let nullStatus = zakuraHalo2KzgMultiProveRaw(
    prepared.handle, rawBytesPtr(witness), csize_t(witness.len),
    rawBytesPtr(fixture.instances), csize_t(fixture.instances.len),
    nil, 0, addr nullLen)
  check(nullStatus == 27.cint and nullLen == csize_t(0xBEEF),
    "multi raw prove stub null-output path returns 27 without sizing write")

  let malformed = newSeqWithBytes(FieldLen, 0xff'u8)
  var malformedOutput: array[64, byte]
  for index in 0 ..< malformedOutput.len:
    malformedOutput[index] = 0xA5'u8
  var malformedLen: csize_t = 0x1234
  let malformedStatus = zakuraHalo2KzgMultiProveRaw(
    prepared.handle, rawBytesPtr(malformed), csize_t(malformed.len),
    nil, 0, addr malformedOutput[0], csize_t(malformedOutput.len),
    addr malformedLen)
  check(malformedStatus == 27.cint and malformedLen == csize_t(0x1234),
    "multi raw prove stub malformed witness/instances returns 27")
  var malformedUntouched = true
  for value in malformedOutput:
    if value != 0xA5'u8:
      malformedUntouched = false
  check(malformedUntouched,
    "multi raw prove stub malformed witness leaves output untouched")

proc checkLegacyRejects(
  label: string,
  legacy: LegacyFixture,
  prepared: Halo2KzgSinglePrepared,
  fixture: Fixture,
) =
  check(startsWithMagic(legacy.params, "RCH2P1"), label & " PARAMS RCH2P1 magic")
  check(startsWithMagic(legacy.vk, "RCH2V1"), label & " VK RCH2V1 magic")
  check(startsWithMagic(legacy.instances, "RCH2I1"),
    label & " INSTANCES RCH2I1 magic")
  check(not startsWithMagic(legacy.proof, "RCZKURPF"),
    label & " raw proof is not RCZKURPF")
  check(not startsWithMagic(legacy.instances, "RCZKURIN"),
    label & " instances is not RCZKURIN")

  expectNotAccepted(label & " legacy proof rejected as new proof", [22.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, legacy.proof, fixture.instances))
  expectNotAccepted(label & " legacy instances rejected as new instances",
    [24.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, legacy.instances))
  expectNotAccepted(label & " legacy proof+instances rejected", [22.cint, 24.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, legacy.proof, legacy.instances))
  expectNotAccepted(label & " legacy params rejected as new proof", [22.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, legacy.params, fixture.instances))
  expectNotAccepted(label & " legacy params rejected as new instances", [24.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, legacy.params))
  expectNotAccepted(label & " legacy vk rejected as new proof", [22.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, legacy.vk, fixture.instances))
  expectNotAccepted(label & " legacy vk rejected as new instances", [24.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, legacy.vk))
  expectRaisesStatus(label & " legacy vk not accepted as pinned digest",
    [9.cint, 23.cint],
    proc() =
      discard Halo2KzgSingle.verifyPinned(prepared, legacy.vk,
        fixture.proof, fixture.instances))

proc runSingle(
  manifest: JsonNode,
  verifyDir, emitDir: string,
  doProve: bool,
) =
  let spec = singleSpec()
  let fixture = loadFixture(manifest, spec, SingleProofText,
    SingleInstancesText, SingleVkText, SingleParamsText)
  check(fixture.proof.len == Halo2KzgSingleProofLen,
    "single fixture proof length 1280")
  check(fixture.instances.len == Halo2KzgSingleInstancesLen,
    "single fixture instances length 68")
  check(fixture.vkDigest.len == 32 and fixture.paramsDigest.len == 32,
    "single fixture digest lengths")
  check(Halo2KzgSingleCircuitId == 0x2_1001'u32 and
    Halo2KzgSingleCircuitVersion == 1'u32 and
    Halo2KzgSingleK == 8'u32 and
    Halo2KzgSingleWitnessLen == 32 and
    Halo2KzgSinglePublicValues == 1 and
    Halo2KzgSingleFieldLen == 32,
    "single profile constants")

  var prepared = Halo2KzgSingle.prepare()
  check(prepared.vkDigest() == fixture.vkDigest, "single vk digest matches manifest")
  check(prepared.paramsDigest() == fixture.paramsDigest,
    "single params digest matches manifest")
  check(prepared.paramsDigest() != flipped(fixture.paramsDigest, 0),
    "single wrong params pin rejected")
  checkParamsPin("single", Halo2KzgSingleK, fixture.paramsDigest)

  let derivedInstances = Halo2KzgSingle.encodeInstances(fixture.valuesBytes)
  check(derivedInstances == fixture.instances,
    "single encodeInstances matches fixture from manifest values")
  check(Halo2KzgSingle.encodeInstances(fixture.valuesBytes, 9'u32).len == 68,
    "single encodeInstances accepts in-range k=9")

  check(Halo2KzgSingle.verify(prepared, fixture.proof, derivedInstances),
    "single fixture verify")
  check(Halo2KzgSingle.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, derivedInstances),
    "single fixture verifyPinned")
  check(Halo2KzgSingle.verifyPinned(prepared, prepared.vkDigest(),
      fixture.proof, derivedInstances),
    "single fixture verifyPinned with handle vk digest")

  # Wrong public value / tampered proof / envelope mutations.
  let wrongPublic = flipped(fixture.instances, fixture.instances.len - 1)
  check(not Halo2KzgSingle.verify(prepared, fixture.proof, wrongPublic),
    "single wrong public rejected")
  check(not Halo2KzgSingle.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, wrongPublic),
    "single pinned wrong public rejected")

  let tamperedProof = flipped(fixture.proof, fixture.proof.len div 2)
  expectNotAccepted("single tampered proof rejected", [8.cint, 9.cint, 22.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, tamperedProof, fixture.instances))
  expectNotAccepted("single truncated proof rejected", [8.cint, 9.cint, 22.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof[0 ..< fixture.proof.len - 1],
        fixture.instances))
  expectNotAccepted("single trailing proof byte rejected", [22.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared,
        fixture.proof & @[0'u8], fixture.instances))
  let oversizedLenProof = withU32BE(fixture.proof, ProofLenOffset,
    Halo2KzgSingleMaxProofLen + 1)
  expectNotAccepted("single oversized proof length rejected", [28.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, oversizedLenProof, fixture.instances))
  let proofWrongCircuit = withU32BE(fixture.proof, CircuitIdOffset,
    Halo2KzgMultiCircuitId)
  expectNotAccepted("single proof wrong circuit rejected", [32.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, proofWrongCircuit, fixture.instances))
  let proofWrongProfile = withU32BE(fixture.proof, ProfileOffset, 2'u32)
  expectNotAccepted("single proof wrong profile rejected", [27.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, proofWrongProfile, fixture.instances))
  let proofWrongVersion = withU32BE(fixture.proof, CodecVersionOffset, 2'u32)
  expectNotAccepted("single proof wrong codec version rejected", [32.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, proofWrongVersion, fixture.instances))
  let proofWrongK = withU32BE(fixture.proof, KOffset, 9'u32)
  expectNotAccepted("single proof wrong k rejected", [32.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, proofWrongK, fixture.instances))

  # Wrong pin digest / pin length / wrong k / profile isolation.
  let wrongDigest = flipped(fixture.vkDigest, 0)
  expectRaisesStatus("single wrong pin digest status 23", [23.cint],
    proc() =
      discard Halo2KzgSingle.verifyPinned(prepared, wrongDigest,
        fixture.proof, fixture.instances))
  expectRaisesStatus("single wrong pin length rejected", [9.cint],
    proc() =
      discard Halo2KzgSingle.verifyPinned(prepared,
        fixture.vkDigest[0 ..< 31], fixture.proof, fixture.instances))

  expectRaisesStatus("single wrong k prepare low rejected", [15.cint, 27.cint],
    proc() =
      discard Halo2KzgSingle.prepare(7'u32))
  expectRaisesStatus("single wrong k prepare high rejected", [15.cint, 27.cint],
    proc() =
      discard Halo2KzgSingle.prepare(11'u32))
  expectRaisesStatus("single wrong k encodeInstances low rejected",
    [15.cint, 27.cint],
    proc() =
      discard Halo2KzgSingle.encodeInstances(fixture.valuesBytes, 7'u32))
  expectRaisesStatus("single wrong k encodeInstances high rejected",
    [15.cint, 27.cint],
    proc() =
      discard Halo2KzgSingle.encodeInstances(fixture.valuesBytes, 11'u32))
  expectRaisesStatus("single encodeInstances wrong values length rejected",
    [9.cint],
    proc() =
      discard Halo2KzgSingle.encodeInstances(fixture.valuesBytes[0 ..< 31]))
  let noncanonicalValues = newSeqWithBytes(FieldLen, 0xff'u8)
  expectRaisesStatus("single encodeInstances noncanonical scalar rejected",
    [20.cint],
    proc() =
      discard Halo2KzgSingle.encodeInstances(noncanonicalValues))
  let instancesWrongK = withU32BE(fixture.instances, KOffset, 9'u32)
  expectNotAccepted("single instances wrong k rejected", [32.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, instancesWrongK))

  # Instance shape/malformed mutations.
  let instancesWrongProfile = withU32BE(fixture.instances, ProfileOffset, 2'u32)
  expectNotAccepted("single instances wrong profile rejected", [27.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, instancesWrongProfile))
  let instancesWrongVersion = withU32BE(fixture.instances, CodecVersionOffset, 2'u32)
  expectNotAccepted("single instances wrong codec version rejected", [32.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, instancesWrongVersion))
  let instancesWrongCircuit = withU32BE(fixture.instances, CircuitIdOffset,
    Halo2KzgMultiCircuitId)
  expectNotAccepted("single instances wrong circuit rejected", [32.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, instancesWrongCircuit))
  let instancesWrongCircuitVersion = withU32BE(fixture.instances,
    CircuitVersionOffset, 2'u32)
  expectNotAccepted("single instances wrong circuit version rejected", [32.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, instancesWrongCircuitVersion))
  let instancesColumnCountZero = withU32BE(fixture.instances, ColumnCountOffset, 0'u32)
  expectNotAccepted("single instances column count zero rejected",
    [9.cint, 24.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, instancesColumnCountZero))
  let instancesColumnCountTwo = withU32BE(fixture.instances, ColumnCountOffset, 2'u32)
  expectNotAccepted("single instances column count two rejected",
    [9.cint, 24.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, instancesColumnCountTwo))
  let instancesValueCountZero = withU32BE(fixture.instances, Col0CountOffset, 0'u32)
  expectNotAccepted("single instances per-column count zero rejected",
    [9.cint, 24.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, instancesValueCountZero))
  let instancesValueCountTwo = withU32BE(fixture.instances, Col0CountOffset, 2'u32)
  expectNotAccepted("single instances per-column count two rejected",
    [9.cint, 24.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, instancesValueCountTwo))
  expectNotAccepted("single truncated instances rejected", [9.cint, 24.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof,
        fixture.instances[0 ..< fixture.instances.len - 1]))
  expectNotAccepted("single trailing instances byte rejected", [24.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof,
        fixture.instances & @[0'u8]))
  var noncanonicalInstances = fixture.instances
  let lastScalarStart = noncanonicalInstances.len - FieldLen
  for index in lastScalarStart ..< noncanonicalInstances.len:
    noncanonicalInstances[index] = 0xff'u8
  expectNotAccepted("single noncanonical scalar rejected", [20.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, noncanonicalInstances))

  let singleManual = buildInstancesEnvelope(Halo2KzgSingleCircuitId,
    Halo2KzgSingleCircuitVersion, Halo2KzgSingleK, @[@[fieldBe(42'u64)]])
  check(singleManual == fixture.instances, "single manual envelope equals fixture")
  check(Halo2KzgSingle.verify(prepared, fixture.proof, singleManual),
    "single manual envelope verifies")
  let singleTwoColumns = buildInstancesEnvelope(Halo2KzgSingleCircuitId,
    Halo2KzgSingleCircuitVersion, Halo2KzgSingleK,
    @[@[fieldBe(42'u64)], @[fieldBe(1'u64)]])
  expectNotAccepted("single wrong column shape rejected", [24.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, singleTwoColumns))
  let singleZeroColumns = buildInstancesEnvelope(Halo2KzgSingleCircuitId,
    Halo2KzgSingleCircuitVersion, Halo2KzgSingleK, newSeq[seq[seq[byte]]]())
  expectNotAccepted("single zero-column envelope rejected", [24.cint],
    proc(): bool =
      Halo2KzgSingle.verify(prepared, fixture.proof, singleZeroColumns))

  # Witness validation negatives (prover) or prove-stub contract (verify-only).
  when VerifyOnlyProfile:
    checkSingleProveStub(prepared, fixture)
    expectRaisesStatus("single verify-only prove API valid witness unsupported",
      [27.cint],
      proc() =
        discard Halo2KzgSingle.prove(prepared, syntheticWitness(42'u8),
          fixture.instances))
    expectRaisesStatus(
      "single verify-only prove API malformed witness unsupported",
      [27.cint],
      proc() =
        discard Halo2KzgSingle.prove(prepared,
          newSeqWithBytes(FieldLen, 0xff'u8), fixture.instances))
  else:
    let validWitness = syntheticWitness(42'u8)
    expectRaisesStatus("single wrong witness length rejected", [9.cint],
      proc() =
        discard Halo2KzgSingle.prove(prepared, validWitness[0 ..< 31],
          fixture.instances))
    let noncanonicalWitness = newSeqWithBytes(FieldLen, 0xff'u8)
    expectRaisesStatus("single noncanonical witness rejected", [20.cint],
      proc() =
        discard Halo2KzgSingle.prove(prepared, noncanonicalWitness,
          fixture.instances))

  # Inert legacy KZG/BN254 negative vectors are never converted or reinterpreted.
  let legacySingle = parseLegacyFixture(LegacySingleHex, "legacy-single")
  let legacyMulti = parseLegacyFixture(LegacyMultiHex, "legacy-multi")
  checkLegacyRejects("single consumer legacy-single", legacySingle, prepared, fixture)
  checkLegacyRejects("single consumer legacy-multi", legacyMulti, prepared, fixture)

  # Cross-target verification (fresh prover proofs, re-derived instances).
  # Verify-only profiles verify both Native- and WASI-emitted fresh proofs;
  # prover profiles keep the existing opposite-target exchange.
  if verifyDir.len > 0:
    when VerifyOnlyProfile:
      for peer in ["native", "wasi"]:
        let externalProof = loadExternalProof(verifyDir,
          "single-" & peer & ".proof",
          "single fresh prover proof " & peer)
        check(externalProof.len > 0,
          "single fresh prover proof " & peer & " non-empty")
        check(Halo2KzgSingle.verifyPinned(prepared, fixture.vkDigest,
            externalProof, derivedInstances),
          "single fresh prover proof " & peer & " verify-only verifyPinned")
        check(Halo2KzgSingle.verify(prepared, externalProof, derivedInstances),
          "single fresh prover proof " & peer & " verify-only verify")
    else:
      let externalProof = loadExternalProof(verifyDir,
        "single-" & halo2KzgMigrationOtherTargetLabel & ".proof",
        "single cross-target")
      check(externalProof.len > 0, "single cross-target proof non-empty")
      check(Halo2KzgSingle.verifyPinned(prepared, fixture.vkDigest,
          externalProof, derivedInstances),
        "single cross-target verifyPinned")
      check(Halo2KzgSingle.verify(prepared, externalProof, derivedInstances),
        "single cross-target verify")
    echo("HALO2_KZG_MIGRATION_CROSS 0x21001 verify=pass")

  # Fresh deterministic proof on this target.
  if doProve:
    var witness = syntheticWitness(42'u8)
    let proof = Halo2KzgSingle.prove(prepared, witness, derivedInstances)
    for index in 0 ..< witness.len:
      witness[index] = 0'u8
    check(proof.len == Halo2KzgSingleProofLen, "single fresh proof length 1280")
    check(startsWithMagic(proof, "RCZKURPF"), "single fresh proof RCZKURPF magic")
    check(Halo2KzgSingle.verify(prepared, proof, derivedInstances),
      "single fresh proof verify")
    check(Halo2KzgSingle.verifyPinned(prepared, fixture.vkDigest,
        proof, derivedInstances),
      "single fresh proof verifyPinned")
    writeProofFile(emitDir,
      "single-" & halo2KzgMigrationTargetLabel & ".proof",
      proof, "single")

  # Profile isolation: a multi handle is rejected by single roots (status 32).
  expectRaisesStatus("single rejects multi profile handle", [32.cint],
    proc() =
      var multiPrepared = Halo2KzgMulti.prepare()
      try:
        discard Halo2KzgSingle.verify(
          Halo2KzgSinglePrepared(handle: multiPrepared.handle),
          fixture.proof, fixture.instances)
      finally:
        Halo2KzgMulti.release(multiPrepared))

  # Release / stale handle / double release.
  let staleHandle = prepared.handle
  Halo2KzgSingle.release(prepared)
  check(prepared.handle == 0, "single release clears handle")
  expectRaisesStatus("single stale verify rejected", [15.cint],
    proc() =
      discard Halo2KzgSingle.verify(
        Halo2KzgSinglePrepared(handle: staleHandle),
        fixture.proof, fixture.instances))
  expectRaisesStatus("single stale verifyPinned rejected", [15.cint],
    proc() =
      discard Halo2KzgSingle.verifyPinned(
        Halo2KzgSinglePrepared(handle: staleHandle),
        fixture.vkDigest, fixture.proof, fixture.instances))
  when VerifyOnlyProfile:
    expectRaisesStatus("single stale prove stub rejected", [27.cint],
      proc() =
        discard Halo2KzgSingle.prove(
          Halo2KzgSinglePrepared(handle: staleHandle),
          syntheticWitness(42'u8), fixture.instances))
  else:
    expectRaisesStatus("single stale prove rejected", [15.cint],
      proc() =
        discard Halo2KzgSingle.prove(
          Halo2KzgSinglePrepared(handle: staleHandle),
          syntheticWitness(42'u8), fixture.instances))
  expectRaisesStatus("single double release rejected", [15.cint],
    proc() =
      Halo2KzgSingle.release(prepared))
  check(Halo2KzgSingle.releaseStatus(staleHandle) != 0,
    "single stale release status nonzero")
  check(Halo2KzgSingle.releaseStatus(0'u64) != 0,
    "single zero-handle release status nonzero")

  let singleProveState =
    when VerifyOnlyProfile: "stub27"
    else:
      if doProve: "pass" else: "skipped"
  echo("HALO2_KZG_MIGRATION_PROFILE 0x21001 fixture=pass prove=" &
    singleProveState)

proc runMulti(
  manifest: JsonNode,
  verifyDir, emitDir: string,
  doProve: bool,
) =
  let spec = multiSpec()
  let fixture = loadFixture(manifest, spec, MultiProofText,
    MultiInstancesText, MultiVkText, MultiParamsText)
  check(fixture.proof.len == Halo2KzgMultiProofLen,
    "multi fixture proof length 3008")
  check(fixture.instances.len == Halo2KzgMultiInstancesLen,
    "multi fixture instances length 168")
  check(fixture.vkDigest.len == 32 and fixture.paramsDigest.len == 32,
    "multi fixture digest lengths")
  check(Halo2KzgMultiCircuitId == 0x2_1002'u32 and
    Halo2KzgMultiCircuitVersion == 2'u32 and
    Halo2KzgMultiK == 10'u32 and
    Halo2KzgMultiWitnessLen == 32 and
    Halo2KzgMultiPublicValues == 4 and
    Halo2KzgMultiFieldLen == 32,
    "multi profile constants")

  var prepared = Halo2KzgMulti.prepare()
  check(prepared.vkDigest() == fixture.vkDigest, "multi vk digest matches manifest")
  check(prepared.paramsDigest() == fixture.paramsDigest,
    "multi params digest matches manifest")
  check(prepared.paramsDigest() != flipped(fixture.paramsDigest, 0),
    "multi wrong params pin rejected")
  checkParamsPin("multi", Halo2KzgMultiK, fixture.paramsDigest)

  let derivedInstances = Halo2KzgMulti.encodeInstances(fixture.valuesBytes)
  check(derivedInstances == fixture.instances,
    "multi encodeInstances matches fixture from manifest values")
  check(Halo2KzgMulti.encodeInstances(fixture.valuesBytes, 11'u32).len == 168,
    "multi encodeInstances accepts in-range k=11")

  check(Halo2KzgMulti.verify(prepared, fixture.proof, derivedInstances),
    "multi fixture verify")
  check(Halo2KzgMulti.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, derivedInstances),
    "multi fixture verifyPinned")
  check(Halo2KzgMulti.verifyPinned(prepared, prepared.vkDigest(),
      fixture.proof, derivedInstances),
    "multi fixture verifyPinned with handle vk digest")

  let wrongPublic = flipped(fixture.instances, fixture.instances.len - 1)
  check(not Halo2KzgMulti.verify(prepared, fixture.proof, wrongPublic),
    "multi wrong public rejected")
  check(not Halo2KzgMulti.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, wrongPublic),
    "multi pinned wrong public rejected")

  let tamperedProof = flipped(fixture.proof, fixture.proof.len div 2)
  expectNotAccepted("multi tampered proof rejected", [8.cint, 9.cint, 22.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, tamperedProof, fixture.instances))
  expectNotAccepted("multi truncated proof rejected", [8.cint, 9.cint, 22.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared,
        fixture.proof[0 ..< fixture.proof.len - 1], fixture.instances))
  expectNotAccepted("multi trailing proof byte rejected", [22.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared,
        fixture.proof & @[0'u8], fixture.instances))
  let oversizedLenProof = withU32BE(fixture.proof, ProofLenOffset,
    Halo2KzgMultiMaxProofLen + 1)
  expectNotAccepted("multi oversized proof length rejected", [28.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, oversizedLenProof, fixture.instances))
  let proofWrongCircuit = withU32BE(fixture.proof, CircuitIdOffset,
    Halo2KzgSingleCircuitId)
  expectNotAccepted("multi proof wrong circuit rejected", [32.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, proofWrongCircuit, fixture.instances))
  let proofWrongProfile = withU32BE(fixture.proof, ProfileOffset, 2'u32)
  expectNotAccepted("multi proof wrong profile rejected", [27.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, proofWrongProfile, fixture.instances))
  let proofWrongK = withU32BE(fixture.proof, KOffset, 11'u32)
  expectNotAccepted("multi proof wrong k rejected", [32.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, proofWrongK, fixture.instances))
  let multiProofWrongVersion = withU32BE(fixture.proof,
    CircuitVersionOffset, 1'u32)
  expectNotAccepted("multi proof wrong circuit version rejected", [32.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, multiProofWrongVersion, fixture.instances))

  let wrongDigest = flipped(fixture.vkDigest, 0)
  expectRaisesStatus("multi wrong pin digest status 23", [23.cint],
    proc() =
      discard Halo2KzgMulti.verifyPinned(prepared, wrongDigest,
        fixture.proof, fixture.instances))
  expectRaisesStatus("multi wrong pin length rejected", [9.cint],
    proc() =
      discard Halo2KzgMulti.verifyPinned(prepared,
        fixture.vkDigest[0 ..< 31], fixture.proof, fixture.instances))

  expectRaisesStatus("multi wrong k prepare low rejected", [15.cint, 27.cint],
    proc() =
      discard Halo2KzgMulti.prepare(9'u32))
  expectRaisesStatus("multi wrong k prepare high rejected", [15.cint, 27.cint],
    proc() =
      discard Halo2KzgMulti.prepare(13'u32))
  expectRaisesStatus("multi wrong k encodeInstances low rejected",
    [15.cint, 27.cint],
    proc() =
      discard Halo2KzgMulti.encodeInstances(fixture.valuesBytes, 9'u32))
  expectRaisesStatus("multi wrong k encodeInstances high rejected",
    [15.cint, 27.cint],
    proc() =
      discard Halo2KzgMulti.encodeInstances(fixture.valuesBytes, 13'u32))
  expectRaisesStatus("multi encodeInstances wrong values length rejected",
    [9.cint],
    proc() =
      discard Halo2KzgMulti.encodeInstances(
        fixture.valuesBytes[0 ..< fixture.valuesBytes.len - 1]))
  let noncanonicalValues = newSeqWithBytes(
    Halo2KzgMultiPublicValues * FieldLen, 0xff'u8)
  expectRaisesStatus("multi encodeInstances noncanonical scalar rejected",
    [20.cint],
    proc() =
      discard Halo2KzgMulti.encodeInstances(noncanonicalValues))
  let instancesWrongK = withU32BE(fixture.instances, KOffset, 11'u32)
  expectNotAccepted("multi instances wrong k rejected", [32.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, instancesWrongK))

  # Instance header/shape/count mutations.
  let instancesWrongProfile = withU32BE(fixture.instances, ProfileOffset, 2'u32)
  expectNotAccepted("multi instances wrong profile rejected", [27.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, instancesWrongProfile))
  let instancesWrongVersion = withU32BE(fixture.instances, CodecVersionOffset, 2'u32)
  expectNotAccepted("multi instances wrong codec version rejected", [32.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, instancesWrongVersion))
  let instancesWrongCircuit = withU32BE(fixture.instances, CircuitIdOffset,
    Halo2KzgSingleCircuitId)
  expectNotAccepted("multi instances wrong circuit rejected", [32.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, instancesWrongCircuit))
  let instancesWrongCircuitVersion = withU32BE(fixture.instances,
    CircuitVersionOffset, 1'u32)
  expectNotAccepted("multi instances wrong circuit version rejected", [32.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, instancesWrongCircuitVersion))
  let instancesColumnCountOne = withU32BE(fixture.instances, ColumnCountOffset, 1'u32)
  expectNotAccepted("multi instances column count one rejected",
    [9.cint, 20.cint, 24.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, instancesColumnCountOne))
  let instancesColumnCountThree = withU32BE(fixture.instances, ColumnCountOffset, 3'u32)
  expectNotAccepted("multi instances column count three rejected",
    [9.cint, 20.cint, 24.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, instancesColumnCountThree))
  let instancesCol0CountOne = withU32BE(fixture.instances, Col0CountOffset, 1'u32)
  expectNotAccepted("multi instances column value count one rejected",
    [9.cint, 20.cint, 24.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, instancesCol0CountOne))
  let instancesCol0CountThree = withU32BE(fixture.instances, Col0CountOffset, 3'u32)
  expectNotAccepted("multi instances column value count three rejected",
    [9.cint, 20.cint, 24.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, instancesCol0CountThree))
  expectNotAccepted("multi truncated instances rejected", [9.cint, 24.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof,
        fixture.instances[0 ..< fixture.instances.len - 1]))
  expectNotAccepted("multi trailing instances byte rejected", [24.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof,
        fixture.instances & @[0'u8]))
  var noncanonicalInstances = fixture.instances
  let lastScalarStart = noncanonicalInstances.len - FieldLen
  for index in lastScalarStart ..< noncanonicalInstances.len:
    noncanonicalInstances[index] = 0xff'u8
  expectNotAccepted("multi noncanonical scalar rejected", [20.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, noncanonicalInstances))

  # Column swap / order mutation through canonical manual envelopes.
  let multiManual = buildInstancesEnvelope(Halo2KzgMultiCircuitId,
    Halo2KzgMultiCircuitVersion, Halo2KzgMultiK, @[
      @[fieldBe(1'u64), fieldBe(2'u64)],
      @[fieldBe(2'u64), fieldBe(4'u64)],
    ])
  check(multiManual == fixture.instances, "multi manual envelope equals fixture")
  check(Halo2KzgMulti.verify(prepared, fixture.proof, multiManual),
    "multi manual envelope verifies")
  let multiSwapped = buildInstancesEnvelope(Halo2KzgMultiCircuitId,
    Halo2KzgMultiCircuitVersion, Halo2KzgMultiK, @[
      @[fieldBe(2'u64), fieldBe(4'u64)],
      @[fieldBe(1'u64), fieldBe(2'u64)],
    ])
  expectNotAccepted("multi column swap rejected", [8.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, multiSwapped))
  let multiReordered = buildInstancesEnvelope(Halo2KzgMultiCircuitId,
    Halo2KzgMultiCircuitVersion, Halo2KzgMultiK, @[
      @[fieldBe(2'u64), fieldBe(1'u64)],
      @[fieldBe(2'u64), fieldBe(4'u64)],
    ])
  expectNotAccepted("multi within-column order mutation rejected", [8.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, multiReordered))
  let multiWrongShape = buildInstancesEnvelope(Halo2KzgMultiCircuitId,
    Halo2KzgMultiCircuitVersion, Halo2KzgMultiK, @[
      @[fieldBe(1'u64), fieldBe(2'u64)],
      @[fieldBe(2'u64), fieldBe(4'u64), fieldBe(6'u64)],
    ])
  expectNotAccepted("multi wrong per-column length envelope rejected", [24.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, multiWrongShape))
  let multiWrongOneCol = buildInstancesEnvelope(Halo2KzgMultiCircuitId,
    Halo2KzgMultiCircuitVersion, Halo2KzgMultiK,
    @[@[fieldBe(1'u64), fieldBe(2'u64)]])
  expectNotAccepted("multi one-column envelope rejected", [24.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, multiWrongOneCol))
  let multiWrongPublicEnvelope = buildInstancesEnvelope(Halo2KzgMultiCircuitId,
    Halo2KzgMultiCircuitVersion, Halo2KzgMultiK, @[
      @[fieldBe(1'u64), fieldBe(2'u64)],
      @[fieldBe(2'u64), fieldBe(5'u64)],
    ])
  expectNotAccepted("multi canonical wrong public rejected", [8.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, multiWrongPublicEnvelope))

  # Byte-level column swap and per-column scalar swap (same shape).
  # Layout: magic/header(28) | col_count(4) | col0_count(4) | col0 values(64)
  #         | col1_count(4) | col1 values(64).
  var swappedBytes = fixture.instances
  let col0ValuesStart = 36
  let columnBytes = 2 * FieldLen
  let col1ValuesStart = col0ValuesStart + columnBytes + 4
  for index in 0 ..< columnBytes:
    let tmp = swappedBytes[col0ValuesStart + index]
    swappedBytes[col0ValuesStart + index] =
      swappedBytes[col1ValuesStart + index]
    swappedBytes[col1ValuesStart + index] = tmp
  expectNotAccepted("multi byte-level column swap rejected", [8.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, swappedBytes))
  var reorderedBytes = fixture.instances
  for index in 0 ..< FieldLen:
    let tmp = reorderedBytes[col0ValuesStart + index]
    reorderedBytes[col0ValuesStart + index] =
      reorderedBytes[col0ValuesStart + FieldLen + index]
    reorderedBytes[col0ValuesStart + FieldLen + index] = tmp
  expectNotAccepted("multi byte-level order swap rejected", [8.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, reorderedBytes))

  # Historical multi v1 fixtures (version 1) are never accepted by the v2
  # handle; rejection occurs on the version header, not due to malformed magic.
  let historyV1Proof = embeddedBytes(HistoryMultiV1ProofText)
  let historyV1Instances = embeddedBytes(HistoryMultiV1InstancesText)
  check(historyV1Proof.len == 1920 and historyV1Instances.len == 168,
    "history multi v1 fixture lengths")
  check(startsWithMagic(historyV1Proof, "RCZKURPF") and
    startsWithMagic(historyV1Instances, "RCZKURIN"),
    "history multi v1 fixture magics")
  check(u32At(historyV1Proof, CircuitIdOffset) == Halo2KzgMultiCircuitId and
    u32At(historyV1Proof, CircuitVersionOffset) == 1'u32 and
    u32At(historyV1Instances, CircuitIdOffset) == Halo2KzgMultiCircuitId and
    u32At(historyV1Instances, CircuitVersionOffset) == 1'u32,
    "history multi v1 headers identify version 1")
  expectNotAccepted("multi history v1 proof rejected by v2 handle", [32.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, historyV1Proof, fixture.instances))
  expectNotAccepted("multi history v1 instances rejected by v2 handle", [32.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, fixture.proof, historyV1Instances))
  expectNotAccepted("multi history v1 proof+instances rejected by v2 handle",
    [32.cint],
    proc(): bool =
      Halo2KzgMulti.verify(prepared, historyV1Proof, historyV1Instances))

  when VerifyOnlyProfile:
    checkMultiProveStub(prepared, fixture)
    expectRaisesStatus("multi verify-only prove API valid witness unsupported",
      [27.cint],
      proc() =
        discard Halo2KzgMulti.prove(prepared, syntheticWitness(1'u8),
          fixture.instances))
    expectRaisesStatus(
      "multi verify-only prove API malformed witness unsupported",
      [27.cint],
      proc() =
        discard Halo2KzgMulti.prove(prepared,
          newSeqWithBytes(FieldLen, 0xff'u8), fixture.instances))
  else:
    let validWitness = syntheticWitness(1'u8)
    expectRaisesStatus("multi wrong witness length rejected", [9.cint],
      proc() =
        discard Halo2KzgMulti.prove(prepared, validWitness[0 ..< 31],
          fixture.instances))
    let noncanonicalWitness = newSeqWithBytes(FieldLen, 0xff'u8)
    expectRaisesStatus("multi noncanonical witness rejected", [20.cint],
      proc() =
        discard Halo2KzgMulti.prove(prepared, noncanonicalWitness,
          fixture.instances))

  if verifyDir.len > 0:
    when VerifyOnlyProfile:
      for peer in ["native", "wasi"]:
        let externalProof = loadExternalProof(verifyDir,
          "multi-" & peer & ".proof",
          "multi fresh prover proof " & peer)
        check(externalProof.len > 0,
          "multi fresh prover proof " & peer & " non-empty")
        check(Halo2KzgMulti.verifyPinned(prepared, fixture.vkDigest,
            externalProof, derivedInstances),
          "multi fresh prover proof " & peer & " verify-only verifyPinned")
        check(Halo2KzgMulti.verify(prepared, externalProof, derivedInstances),
          "multi fresh prover proof " & peer & " verify-only verify")
    else:
      let externalProof = loadExternalProof(verifyDir,
        "multi-" & halo2KzgMigrationOtherTargetLabel & ".proof",
        "multi cross-target")
      check(externalProof.len > 0, "multi cross-target proof non-empty")
      check(Halo2KzgMulti.verifyPinned(prepared, fixture.vkDigest,
          externalProof, derivedInstances),
        "multi cross-target verifyPinned")
      check(Halo2KzgMulti.verify(prepared, externalProof, derivedInstances),
        "multi cross-target verify")
    echo("HALO2_KZG_MIGRATION_CROSS 0x21002 verify=pass")

  if doProve:
    var witness = syntheticWitness(1'u8)
    let proof = Halo2KzgMulti.prove(prepared, witness, derivedInstances)
    for index in 0 ..< witness.len:
      witness[index] = 0'u8
    check(proof.len == Halo2KzgMultiProofLen, "multi fresh proof length 3008")
    check(startsWithMagic(proof, "RCZKURPF"), "multi fresh proof RCZKURPF magic")
    check(Halo2KzgMulti.verify(prepared, proof, derivedInstances),
      "multi fresh proof verify")
    check(Halo2KzgMulti.verifyPinned(prepared, fixture.vkDigest,
        proof, derivedInstances),
      "multi fresh proof verifyPinned")
    writeProofFile(emitDir,
      "multi-" & halo2KzgMigrationTargetLabel & ".proof",
      proof, "multi")

  expectRaisesStatus("multi rejects single profile handle", [32.cint],
    proc() =
      var singlePrepared = Halo2KzgSingle.prepare()
      try:
        discard Halo2KzgMulti.verify(
          Halo2KzgMultiPrepared(handle: singlePrepared.handle),
          fixture.proof, fixture.instances)
      finally:
        Halo2KzgSingle.release(singlePrepared))

  let staleHandle = prepared.handle
  Halo2KzgMulti.release(prepared)
  check(prepared.handle == 0, "multi release clears handle")
  expectRaisesStatus("multi stale verify rejected", [15.cint],
    proc() =
      discard Halo2KzgMulti.verify(
        Halo2KzgMultiPrepared(handle: staleHandle),
        fixture.proof, fixture.instances))
  expectRaisesStatus("multi stale verifyPinned rejected", [15.cint],
    proc() =
      discard Halo2KzgMulti.verifyPinned(
        Halo2KzgMultiPrepared(handle: staleHandle),
        fixture.vkDigest, fixture.proof, fixture.instances))
  when VerifyOnlyProfile:
    expectRaisesStatus("multi stale prove stub rejected", [27.cint],
      proc() =
        discard Halo2KzgMulti.prove(
          Halo2KzgMultiPrepared(handle: staleHandle),
          syntheticWitness(1'u8), fixture.instances))
  else:
    expectRaisesStatus("multi stale prove rejected", [15.cint],
      proc() =
        discard Halo2KzgMulti.prove(
          Halo2KzgMultiPrepared(handle: staleHandle),
          syntheticWitness(1'u8), fixture.instances))
  expectRaisesStatus("multi double release rejected", [15.cint],
    proc() =
      Halo2KzgMulti.release(prepared))
  check(Halo2KzgMulti.releaseStatus(staleHandle) != 0,
    "multi stale release status nonzero")
  check(Halo2KzgMulti.releaseStatus(0'u64) != 0,
    "multi zero-handle release status nonzero")

  let multiProveState =
    when VerifyOnlyProfile: "stub27"
    else:
      if doProve: "pass" else: "skipped"
  echo("HALO2_KZG_MIGRATION_PROFILE 0x21002 fixture=pass prove=" &
    multiProveState)

proc main() =
  var emitDir = ""
  var verifyDir = ""
  var index = 0
  let args = commandLineParams()
  while index < args.len:
    case args[index]
    of "--emit":
      if index + 1 >= args.len:
        quit("--emit requires a directory", 2)
      if emitDir.len > 0:
        quit("--emit specified more than once", 2)
      emitDir = args[index + 1]
      index += 2
    of "--verify-dir":
      if index + 1 >= args.len:
        quit("--verify-dir requires a directory", 2)
      if verifyDir.len > 0:
        quit("--verify-dir specified more than once", 2)
      verifyDir = args[index + 1]
      index += 2
    else:
      quit("unknown argument: " & args[index], 2)

  let manifest = parseJson(ManifestJson)
  check(manifest.kind == JObject, "manifest JSON object")
  check(intField(manifest, "schemaVersion", "manifest") == 1,
    "manifest schemaVersion 1")
  check(strField(manifest, "revision", "manifest") ==
    "halo2-kzg-migration-pasta-ipa-fixtures-v2",
    "manifest revision pin")
  check(strField(manifest, "description", "manifest").toLowerAscii().contains("no witness"),
    "manifest description no-witness statement")
  check(strField(manifest, "witness_policy", "manifest").toLowerAscii().contains("witness"),
    "manifest witness_policy present")
  check(not ManifestJson.contains("RCH2"),
    "manifest contains no legacy RCH2 magic")
  let statementDescriptions = jsonField(manifest, "statement_descriptions", "manifest")
  check(statementDescriptions.kind == JObject and
    statementDescriptions.hasKey("single") and
    statementDescriptions.hasKey("multi"),
    "manifest statement descriptions for single and multi")
  let history = jsonField(manifest, "history", "manifest")
  check(history.kind == JObject and history.hasKey("multi_v1"),
    "manifest has historical multi_v1 entry")
  if history.kind == JObject and history.hasKey("multi_v1"):
    let historical = history["multi_v1"]
    check(historical.kind == JObject and
      intField(historical, "circuit_version", "history.multi_v1") == 1 and
      strField(historical, "status", "history.multi_v1").contains("historical"),
      "history multi_v1 is marked historical version 1")

  var doProve = false
  when VerifyOnlyProfile:
    if emitDir.len > 0:
      quit("--emit is not supported in verify-only profile", 2)
  else:
    doProve = verifyDir.len == 0 or emitDir.len > 0
  echo("HALO2_KZG_MIGRATION_MODE profile=" & halo2KzgMigrationProfileLabel &
    " target=" & halo2KzgMigrationTargetLabel)
  runSingle(manifest, verifyDir, emitDir, doProve)
  runMulti(manifest, verifyDir, emitDir, doProve)

  echo("HALO2_KZG_MIGRATION_TESTS_EXECUTED " & $executed)
  echo("HALO2_KZG_MIGRATION_TESTS_FAILED " & $failed)
  if failed != 0:
    quit(1)
  echo("NIM_HALO2_KZG_MIGRATION=PASS")

main()
