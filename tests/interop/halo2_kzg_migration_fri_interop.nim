## Native <-> WASI fresh Plonky3 FRI migration `(10, 2)` proof exchange.
##
## The producer target generates a fresh proof from an in-memory synthetic
## witness (`s=1`), writes only public proof/public/metadata artifacts to the
## exchange directory, and verifies the fixture and its own proof. The verifier
## target reads the other target's artifacts, validates the public metadata
## (origin, revision, hashes, byte counts, case count), and verifies the fresh
## proof with the same independent descriptor pin and caller-encoded expected
## public values. Witnesses are never written to the exchange directory or logs.
##
## Both modes emit the same three structured cases so Native and WASI share one
## inventory and one entrypoint. Both also verify the checked-in v2 fixture
## proof and reject wrong public values, tampered proofs and wrong revisions.

import std/[os, strutils, tables, unittest]
import ../wasi/summary_formatter
import ../algorithm/utils
import "../../examples/plonky3-external-air/nim/halo2_kzg_migration_fri"
import "../../examples/plonky3-external-air/nim/halo2_kzg_migration_fri_fixture"
import rustcrypto/algorithm/plonky3_app
import rustcrypto/algorithm/sha256

const
  ExchangeProofName = "fri_v2.proof"
  ExchangePublicName = "fri_v2.public"
  ExchangeMetadataName = "fri_v2.metadata"
  InteropCaseCount = 3
  TargetLabel = when defined(wasm32): "wasi" else: "native"
  OtherTargetLabel = when defined(wasm32): "native" else: "wasi"
  InteropProducer = defined(rustcryptoInteropProducer)

when defined(rustcryptoInteropProducer) and not Plonky3AppProverEnabled:
  {.error: "Halo2KzgMigrationFri interop producer requires a prover profile".}

proc fail(message: string) {.noreturn.} =
  stderr.writeLine("halo2-kzg-migration-fri-interop: FAIL " & message)
  quit(1)

proc asString(bytes: openArray[byte]): string =
  result = newString(bytes.len)
  if bytes.len > 0:
    copyMem(addr result[0], unsafeAddr bytes[0], bytes.len)

proc textBytes(text: string): seq[byte] =
  result = newSeq[byte](text.len)
  if text.len > 0:
    copyMem(addr result[0], unsafeAddr text[0], text.len)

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

proc flipped(data: openArray[byte]; index: int): seq[byte] =
  result = @data
  result[index] = result[index] xor 1'u8

proc witnessBytes(startValue: uint64): seq[byte] =
  result = newSeqOfCap[byte](Halo2KzgMigrationFriWitnessLen)
  for value in [startValue, 2 * startValue]:
    for index in 0 ..< 8:
      result.add byte((value shr (8 * index)) and 0xFF'u64)

proc verifyRejected(proof, expectedValues: openArray[byte]): bool =
  try:
    result = not Halo2KzgMigrationFri.verify(proof, expectedValues)
  except ValueError:
    result = true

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

disableParamFiltering()
doAssert EventTarget.len > 0
if paramCount() != 1:
  fail("expected exactly one exchange directory argument")
let exchangeDir = paramStr(1)
if not dirExists(exchangeDir):
  fail("exchange directory does not exist: " & exchangeDir)

let fixtureProof = textBytes(Halo2KzgMigrationFriV2ProofText)
let fixturePublic = textBytes(Halo2KzgMigrationFriV2PublicText)
let expectedPublicValues = Halo2KzgMigrationFri.expectedPublicValues(
  @[1'u64, 2'u64, 2'u64, 4'u64]
)
let wrongPublicValues = Halo2KzgMigrationFri.expectedPublicValues(
  @[1'u64, 2'u64, 2'u64, 5'u64]
)

var freshProof = newSeq[byte](0)
var freshPublic = newSeq[byte](0)

when InteropProducer:
  # Initialize the three public artifact files fresh on every producer run.
  for name in [ExchangeProofName, ExchangePublicName, ExchangeMetadataName]:
    let path = exchangeDir / name
    if fileExists(path):
      removeFile(path)

suite "Halo2KzgMigrationFri proof exchange":
  test "fixture v2 proof verifies with pinned descriptor":
    discard Halo2KzgMigrationFri.inspect()
    check fixturePublic == expectedPublicValues
    check Halo2KzgMigrationFri.validatePublicValues(fixturePublic)
    check Halo2KzgMigrationFri.validateProof(fixtureProof)
    check Halo2KzgMigrationFri.verify(fixtureProof, fixturePublic)
    check Halo2KzgMigrationFri.verifyPinned(fixtureProof, fixturePublic)
    check Halo2KzgMigrationFri.verifyPinned(
      fixtureProof,
      fixturePublic,
      Halo2KzgMigrationFriDescriptorDigest,
    )
    # Wrong public, tampered proof, wrong revision rejections on the fixture.
    check not Halo2KzgMigrationFri.verify(fixtureProof, wrongPublicValues)
    check verifyRejected(flipped(fixtureProof, fixtureProof.len div 2),
      fixturePublic)
    check verifyRejected(flipped(fixtureProof, fixtureProof.len - 1),
      fixturePublic)
    var wrongRevisionProof = @fixtureProof
    setU32Le(wrongRevisionProof, 22, 1'u32)
    check verifyRejected(wrongRevisionProof, fixturePublic)
    var wrongRevisionPublic = @fixturePublic
    setU32Le(wrongRevisionPublic, 22, 1'u32)
    check verifyRejected(fixtureProof, wrongRevisionPublic)

  test "fresh proof exchange verifies and rejects mutations":
    when InteropProducer:
      when not Plonky3AppProverEnabled:
        {.error: "FRI interop producer requires prover support".}
      let witness = witnessBytes(1'u64)
      let proofObject = Halo2KzgMigrationFri.prove(
        witness, expectedPublicValues
      )
      freshProof = proofObject.asBytes
      freshPublic = expectedPublicValues
      check freshProof.len > Plonky3AppHeaderLen
      check freshProof.len <= Halo2KzgMigrationFriMaxProofBytes
      check Halo2KzgMigrationFri.validateProof(freshProof)
      check Halo2KzgMigrationFri.verify(freshProof, freshPublic)
      writeBytes(exchangeDir / ExchangeProofName, freshProof)
      writeBytes(exchangeDir / ExchangePublicName, freshPublic)
    else:
      freshProof = readBytes(exchangeDir / ExchangeProofName, TargetLabel)
      freshPublic = readBytes(exchangeDir / ExchangePublicName, TargetLabel)
      check freshProof.len > Plonky3AppHeaderLen
      check freshProof.len <= Halo2KzgMigrationFriMaxProofBytes
      check freshPublic == expectedPublicValues
      check Halo2KzgMigrationFri.validatePublicValues(freshPublic)
      check Halo2KzgMigrationFri.validateProof(freshProof)

    # Verify the fresh proof (own on producer, other target's on verifier)
    # with the independent pin and caller-expected public values.
    check Halo2KzgMigrationFri.verify(freshProof, expectedPublicValues)
    check Halo2KzgMigrationFri.verifyPinned(
      freshProof, expectedPublicValues
    )
    check Halo2KzgMigrationFri.verifyPinned(
      freshProof,
      expectedPublicValues,
      Halo2KzgMigrationFriDescriptorDigest,
    )
    # Wrong public, tampered proof, wrong revision in both directions.
    check not Halo2KzgMigrationFri.verify(freshProof, wrongPublicValues)
    check verifyRejected(flipped(freshProof, freshProof.len div 2),
      expectedPublicValues)
    check verifyRejected(flipped(freshProof, freshProof.len - 1),
      expectedPublicValues)
    var wrongRevisionProof = @freshProof
    setU32Le(wrongRevisionProof, 22, 1'u32)
    check verifyRejected(wrongRevisionProof, expectedPublicValues)
    var wrongRevisionPublic = @expectedPublicValues
    setU32Le(wrongRevisionPublic, 22, 1'u32)
    check verifyRejected(freshProof, wrongRevisionPublic)
    var wrongPublicHeader = @expectedPublicValues
    wrongPublicHeader[26] = wrongPublicHeader[26] xor 1'u8
    check verifyRejected(freshProof, wrongPublicHeader)

  test "artifact metadata is public-only and pinned":
    let pinHex = Halo2KzgMigrationFriDescriptorDigestHex
    when InteropProducer:
      if freshProof.len == 0 or freshPublic.len == 0:
        fail("producer metadata requires fresh proof/public artifacts")
      let proofSha = sha256Hex(asString(freshProof))
      let publicSha = sha256Hex(asString(freshPublic))
      let metadata =
        "schema_version=1\n" &
        "origin=" & TargetLabel & "\n" &
        "profile=plonky3-app\n" &
        "air_id=" & $Halo2KzgMigrationFriAirId & "\n" &
        "air_revision=" & $Halo2KzgMigrationFriAirRevision & "\n" &
        "descriptor_digest=" & pinHex & "\n" &
        "proof_bytes=" & $freshProof.len & "\n" &
        "proof_sha256=" & proofSha & "\n" &
        "public_bytes=" & $freshPublic.len & "\n" &
        "public_sha256=" & publicSha & "\n" &
        "case_count=" & $InteropCaseCount & "\n" &
        "exit_status=0\n"
      writeFile(exchangeDir / ExchangeMetadataName, metadata)
      let parsed = parseMetadata(metadata, TargetLabel)
      requireMetadata(parsed, "origin", TargetLabel, TargetLabel)
      requireMetadata(parsed, "proof_sha256", proofSha, TargetLabel)
    else:
      let metadataPath = exchangeDir / ExchangeMetadataName
      if not fileExists(metadataPath):
        fail("verifier: missing exchange metadata: " & metadataPath)
      let metadataText = readFile(metadataPath)
      if metadataText.len == 0:
        fail("verifier: empty exchange metadata")
      let parsed = parseMetadata(metadataText, TargetLabel)
      let actualProof = readBytes(exchangeDir / ExchangeProofName, TargetLabel)
      let actualPublic = readBytes(exchangeDir / ExchangePublicName, TargetLabel)
      requireMetadata(parsed, "schema_version", "1", TargetLabel)
      requireMetadata(parsed, "origin", OtherTargetLabel, TargetLabel)
      requireMetadata(parsed, "profile", "plonky3-app", TargetLabel)
      requireMetadata(parsed, "air_id", $Halo2KzgMigrationFriAirId, TargetLabel)
      requireMetadata(
        parsed, "air_revision", $Halo2KzgMigrationFriAirRevision, TargetLabel
      )
      requireMetadata(parsed, "descriptor_digest", pinHex, TargetLabel)
      requireMetadata(
        parsed, "proof_bytes", $actualProof.len, TargetLabel
      )
      requireMetadata(
        parsed, "proof_sha256", sha256Hex(asString(actualProof)), TargetLabel
      )
      requireMetadata(
        parsed, "public_bytes", $actualPublic.len, TargetLabel
      )
      requireMetadata(
        parsed, "public_sha256", sha256Hex(asString(actualPublic)), TargetLabel
      )
      requireMetadata(parsed, "case_count", $InteropCaseCount, TargetLabel)
      requireMetadata(parsed, "exit_status", "0", TargetLabel)
      check actualProof == freshProof
      check actualPublic == freshPublic
