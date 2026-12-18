## Shared Native/WASI Nim consumer for the three consumer-owned Pasta/IPA
## migration circuits:
##   * `0x2_2001` version 1 add (k=8..=10)
##   * `0x2_2002` version 1 mul-add (k=8..=10)
##   * `0x2_2003` version 1 u128 2-in/2-out conservation (k=9..=11)
##
## Same source/embedded public fixtures run on Native Linux x86_64 and
## wasm32-wasip1/Wasmer.  Optional `--emit DIR` / `--verify-dir DIR` implement
## fresh Native<->WASI proof exchange without writing witnesses.

import std/[os, strutils]

import ./plonk_bn254_migration_link
import ./plonk_bn254_migration

const
  FixtureDir = currentSourcePath.parentDir / "../../../tests/fixtures/plonk_bn254_migration"
  AddProofText = staticRead(FixtureDir / "add_v1.proof")
  AddInstancesText = staticRead(FixtureDir / "add_v1.instances")
  AddVkText = staticRead(FixtureDir / "add_v1.vk_digest")
  MulAddProofText = staticRead(FixtureDir / "mul_add_v1.proof")
  MulAddInstancesText = staticRead(FixtureDir / "mul_add_v1.instances")
  MulAddVkText = staticRead(FixtureDir / "mul_add_v1.vk_digest")
  U128ProofText = staticRead(FixtureDir / "u128_conservation_v1.proof")
  U128InstancesText = staticRead(FixtureDir / "u128_conservation_v1.instances")
  U128VkText = staticRead(FixtureDir / "u128_conservation_v1.vk_digest")
  AllParamsText = staticRead(FixtureDir / "u128_conservation_v1.params_digest")
  # Inert negative vector: example-owned copy of the retired BN254 fixture
  # bytes, used only to assert rejection by the new Pasta/IPA profiles.
  LegacyText = staticRead(
    currentSourcePath.parentDir / "../tests/inert_negative/plonk_bn254_v1.hex")

  FieldLen = 32
  VerifyOnlyProfile = defined(plonkBn254MigrationVerifyOnly)

var
  checks = 0
  failed = 0

proc failCheck(label: string) {.noreturn.} =
  inc failed
  echo "PLONK_BN254_MIGRATION_CHECK_FAIL ", label
  quit(1)

proc require(condition: bool, label: string) =
  inc checks
  if not condition:
    failCheck(label)

proc embeddedBytes(data: string): seq[byte] =
  result = newSeq[byte](data.len)
  if data.len > 0:
    copyMem(addr result[0], unsafeAddr data[0], data.len)

proc binaryString(bytes: openArray[byte]): string =
  result = newString(bytes.len)
  if bytes.len > 0:
    copyMem(addr result[0], unsafeAddr bytes[0], bytes.len)

proc writeProof(path: string, bytes: seq[byte]) =
  writeFile(path, binaryString(bytes))

proc readProof(path, label: string): seq[byte] =
  if not fileExists(path):
    failCheck(label & ": missing proof file " & path)
  let text = readFile(path)
  result = newSeq[byte](text.len)
  if text.len > 0:
    copyMem(addr result[0], unsafeAddr text[0], text.len)

proc hexNibble(c: char): int =
  if c >= '0' and c <= '9': ord(c) - ord('0')
  elif c >= 'a' and c <= 'f': ord(c) - ord('a') + 10
  elif c >= 'A' and c <= 'F': ord(c) - ord('A') + 10
  else: -1

proc decodeHex(text: string): seq[byte] =
  let trimmed = text.strip()
  if trimmed.len mod 2 != 0:
    raise newException(ValueError, "odd hex length")
  result = newSeq[byte](trimmed.len div 2)
  for index in 0 ..< result.len:
    let high = hexNibble(trimmed[2 * index])
    let low = hexNibble(trimmed[2 * index + 1])
    if high < 0 or low < 0:
      raise newException(ValueError, "invalid hex")
    result[index] = byte((high shl 4) or low)

proc digestFromText(text, label: string): seq[byte] =
  require(text.len == 65 and text.endsWith("\n"), label & " digest length")
  let hex = text[0 ..< 64]
  for c in hex:
    require((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'),
      label & " digest lowercase hex")
  decodeHex(hex)

proc fieldBe(value: uint64): seq[byte] =
  result = newSeq[byte](FieldLen)
  for index in 0 ..< 8:
    result[FieldLen - 1 - index] = byte((value shr (8 * index)) and 0xff'u64)

proc fieldPairBe(a, b: uint64): seq[byte] =
  result = fieldBe(a)
  result.add fieldBe(b)

proc u128LeBytes(values: openArray[uint64]): seq[byte] =
  for value in values:
    for index in 0 ..< 16:
      if index < 8:
        result.add byte((value shr (8 * index)) and 0xff'u64)
      else:
        result.add 0'u8

proc tailValues(instances: seq[byte], headerLen: int): seq[byte] =
  if instances.len <= headerLen: @[]
  else: instances[headerLen ..< instances.len]

proc rejected(action: proc()) =
  ## Runs an operation that must reject: exception or false; never silently
  ## succeed.  The caller checks the specific status where needed.
  var raised = false
  try:
    action()
  except CatchableError:
    raised = true
  require(raised, "operation unexpectedly succeeded")

proc isRejectedVerify(kind: PlonkBn254CircuitKind,
                      prepared: PlonkBn254MigrationPrepared,
                      proof, instances: seq[byte]): bool =
  try:
    not verify(prepared, proof, instances)
  except CatchableError:
    true

proc parseLegacy(text: string): tuple[vk, proof, inputs: seq[byte]] =
  var foundVk = false
  var foundProof = false
  var foundInputs = false
  for line in text.splitLines:
    let eq = line.find('=')
    if eq <= 0: continue
    let key = line[0 ..< eq]
    let value = line[eq + 1 .. ^1]
    case key
    of "VK":
      result.vk = decodeHex(value); foundVk = true
    of "PROOF":
      result.proof = decodeHex(value); foundProof = true
    of "INPUTS":
      result.inputs = decodeHex(value); foundInputs = true
    else: discard
  require(foundVk and foundProof and foundInputs, "legacy fixture fields present")

proc rawName(kind: PlonkBn254CircuitKind): string =
  case kind
  of pbkAdd: "add"
  of pbkMulAdd: "mul_add"
  of pbkU128: "u128"

proc runKind[T](kind: PlonkBn254CircuitKind,
                _: typedesc[T],
             fixtureProof, fixtureInstances: seq[byte], fixtureVk: string,
             paramsText: string,
             witness, expectedValues: seq[byte],
             targetLabel, emitDir, verifyDir: string,
             doProve: bool) =
  let k =
    case kind
    of pbkAdd: PlonkBn254AddK
    of pbkMulAdd: PlonkBn254MulAddK
    of pbkU128: PlonkBn254U128K
  var prepared = T.prepare(k)
  let vk = digestFromText(fixtureVk, "vk")
  require(vk.len == 32, "vk digest length")
  require(paramsText.len == 65, "params digest text length")
  require(expectedValues.len ==
    (if kind == pbkU128: 2 * FieldLen else: FieldLen),
    "expected public values length")

  require(verify(prepared, fixtureProof, fixtureInstances),
    "fixture verify")
  require(verifyPinned(prepared, vk, fixtureProof, fixtureInstances),
    "fixture verifyPinned")
  let derivedInstances = T.encodeInstances(expectedValues, k)
  require(derivedInstances == fixtureInstances,
    "derived instances equal fixture envelope")
  require(verify(prepared, fixtureProof, derivedInstances),
    "fixture verify with derived instances")

  # Wrong public value rejected.
  var wrongValues = expectedValues
  wrongValues[^1] = wrongValues[^1] xor 1'u8
  let wrongInstances = T.encodeInstances(wrongValues, k)
  require(isRejectedVerify(kind, prepared, fixtureProof, wrongInstances),
    "wrong public value rejected")

  # Wrong pin digest rejected.
  var wrongVk = vk
  wrongVk[0] = wrongVk[0] xor 0x01'u8
  rejected(proc() =
    discard verifyPinned(prepared, wrongVk, fixtureProof, fixtureInstances))

  # Tampered proof rejected.
  var tampered = fixtureProof
  tampered[^1] = tampered[^1] xor 1'u8
  require(isRejectedVerify(kind, prepared, tampered, fixtureInstances),
    "tampered proof rejected")

  # Legacy RCPLK1 bytes are never reinterpreted as a witness/proof/instances.
  let legacy = parseLegacy(LegacyText)
  require(legacy.vk.len == 1148 and legacy.proof.len == 1220 and
    legacy.inputs.len == 32, "legacy fixture lengths")
  require(isRejectedVerify(kind, prepared, legacy.proof, fixtureInstances),
    "legacy proof rejected by verify")
  require(isRejectedVerify(kind, prepared, fixtureProof, legacy.proof),
    "legacy proof rejected as instances")
  require(isRejectedVerify(kind, prepared, legacy.proof, legacy.proof),
    "legacy proof pair rejected")
  rejected(proc() =
    discard T.encodeInstances(legacy.vk))
  rejected(proc() =
    discard T.prove(prepared, legacy.vk, fixtureInstances))

  let profileState =
    when VerifyOnlyProfile: "stub27"
    else:
      if doProve: "pass" else: "fixture"
  if VerifyOnlyProfile:
    rejected(proc() =
      discard T.prove(prepared, witness, fixtureInstances))
  else:
    if doProve:
      var mutableWitness = witness
      let fresh = T.prove(prepared, mutableWitness, derivedInstances)
      for index in 0 ..< mutableWitness.len:
        mutableWitness[index] = 0'u8
      require(fresh.len > 0 and fresh[0 ..< 8] == "RCZKURPF".toOpenArrayByte(0, 7),
        "fresh proof magic")
      require(verify(prepared, fresh, derivedInstances),
        "fresh proof verify")
      require(verifyPinned(prepared, vk, fresh, derivedInstances),
        "fresh proof verifyPinned")
      if emitDir.len > 0:
        writeProof(emitDir / (kind.rawName() & "-" & targetLabel & ".proof"), fresh)

  if verifyDir.len > 0:
    let peer = if targetLabel == "native": "wasi" else: "native"
    let external = readProof(verifyDir / (kind.rawName() & "-" & peer & ".proof"),
      kind.rawName() & " cross-target proof")
    require(external.len > 0, "cross-target proof non-empty")
    require(verify(prepared, external, derivedInstances),
      "cross-target verify")
    require(verifyPinned(prepared, vk, external, derivedInstances),
      "cross-target verifyPinned")

  let handle = prepared.handle
  T.release(prepared)
  require(prepared.handle == 0, "release clears handle")
  rejected(proc() =
    discard verify(PlonkBn254MigrationPrepared(kind: kind, handle: handle),
      fixtureProof, fixtureInstances))
  require(releaseStatus(handle) != 0, "stale release status nonzero")
  echo "PLONK_BN254_MIGRATION_PROFILE ", kind.rawName(),
    " fixture=pass prove=", profileState,
    " target=", targetLabel

proc main() =
  var emitDir = ""
  var verifyDir = ""
  var index = 1
  while index <= paramCount():
    case paramStr(index)
    of "--emit":
      inc index
      if index > paramCount(): failCheck("--emit requires a directory")
      emitDir = paramStr(index)
    of "--verify-dir":
      inc index
      if index > paramCount(): failCheck("--verify-dir requires a directory")
      verifyDir = paramStr(index)
    else:
      failCheck("unknown argument: " & paramStr(index))
    inc index
  if emitDir.len > 0:
    require(dirExists(emitDir), "--emit directory exists")
  if verifyDir.len > 0:
    require(dirExists(verifyDir), "--verify-dir directory exists")
  let doProve = (not VerifyOnlyProfile) and emitDir.len > 0

  let allParams = AllParamsText
  runKind(pbkAdd, PlonkBn254AddIpa,
    embeddedBytes(AddProofText), embeddedBytes(AddInstancesText),
    AddVkText, allParams,
    fieldPairBe(3, 5), fieldBe(8), plonkBn254MigrationTargetLabel,
    emitDir, verifyDir, doProve)
  runKind(pbkMulAdd, PlonkBn254MulAddIpa,
    embeddedBytes(MulAddProofText), embeddedBytes(MulAddInstancesText),
    MulAddVkText, allParams,
    fieldPairBe(3, 5), fieldBe(18), plonkBn254MigrationTargetLabel,
    emitDir, verifyDir, doProve)
  runKind(pbkU128, PlonkBn254U128ConservationIpa,
    embeddedBytes(U128ProofText), embeddedBytes(U128InstancesText),
    U128VkText, allParams,
    u128LeBytes([7'u64, 11'u64, 5'u64, 13'u64]),
    fieldBe(18) & fieldBe(18), plonkBn254MigrationTargetLabel,
    emitDir, verifyDir, doProve)

  echo "PLONK_BN254_MIGRATION_PASS checks=", checks, " failed=", failed,
    " target=", plonkBn254MigrationTargetLabel,
    " profile=", plonkBn254MigrationProfileLabel
  if failed != 0:
    quit(1)

main()
