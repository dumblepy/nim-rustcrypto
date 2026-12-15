## Shared structured unittest formatter for Native and WASI.
##
## The formatter is registered when this module is imported. It keeps the
## normal human-readable `std/unittest` console output and additionally emits
## one strict JSON Lines event per `testEnded` call:
##
##   RUSTCRYPTO_TEST_EVENT {"schema_version":1,...}
##
## Stable `suite_id`/`case_id` values come from the checked-in
## `tests/inventory/*.json` files embedded at compile time via `staticRead`.
## The formatter never regenerates expectations from execution logs.
##
## The legacy `WASI_TESTS_EXECUTED` / `WASI_TESTS_FAILED` summary lines are
## emitted on process exit. `WASI_TESTS_EXECUTED` counts every testEnded event;
## `WASI_TESTS_FAILED` counts FAILED/unknown/unregistered events (not PASS or
## SKIP). SKIP still sets a non-zero process result and is rejected by the
## strict result validator.

import std/[exitprocs, json, tables, unittest]

const
  EventPrefix* = "RUSTCRYPTO_TEST_EVENT "
  EventSchemaVersion* = 1
  EventTarget* = when defined(wasm32): "wasi" else: "native"

  TestProfile {.strdefine: "rustcryptoTestProfile".} = "release"
  TestEntrypoint {.strdefine: "rustcryptoTestEntrypoint".} = "default"

  InventoryAlgorithmA = staticRead("../inventory/algorithm-a.json")
  InventoryAlgorithmB = staticRead("../inventory/algorithm-b.json")
  InventoryBn254 = staticRead("../inventory/bn254.json")
  InventoryOptinRoots = staticRead("../inventory/optin-roots.json")

type
  CaseMapping = object
    suiteId: string
    caseId: string
    suite: string
    test: string
    required: bool

  RecordingFormatter = ref object of OutputFormatter

var
  mapping {.threadvar.}: Table[string, CaseMapping]
  mappingReady {.threadvar.}: bool
  registered {.threadvar.}: bool
  seenCaseIds {.threadvar.}: Table[string, string]
  executedCount {.threadvar.}: int
  failedCount {.threadvar.}: int
  skippedCount {.threadvar.}: int
  recordingFormatter {.threadvar.}: RecordingFormatter
  formatterError {.threadvar.}: bool

proc failClosed(message: string) {.gcsafe.} =
  formatterError = true
  stderr.writeLine("RUSTCRYPTO_TEST_FORMATTER_ERROR " & message)
  setProgramResult(1)

proc caseKey(suite, test: string): string =
  suite & "\x1f" & test

proc loadInventory() =
  if mappingReady:
    return
  mapping = initTable[string, CaseMapping]()
  seenCaseIds = initTable[string, string]()
  var seenCaseIdsLoad = initTable[string, bool]()
  var seenSuiteIds = initTable[string, bool]()
  var seenKeys = initTable[string, bool]()

  for (sourceName, payload) in [
      ("algorithm-a.json", InventoryAlgorithmA),
      ("algorithm-b.json", InventoryAlgorithmB),
      ("bn254.json", InventoryBn254),
      ("optin-roots.json", InventoryOptinRoots),
  ]:
    let root = parseJson(payload)
    if root.kind != JObject or root.getOrDefault("schema_version").getInt() != 1:
      raise newException(ValueError, "invalid inventory schema: " & sourceName)
    let modules = root["modules"]
    if modules.kind != JArray or modules.len == 0:
      raise newException(ValueError, "empty inventory modules: " & sourceName)
    for module in modules:
      let suiteId = module["suite_id"].getStr()
      let source = module["source"].getStr()
      let group = module["group"].getStr()
      let targets = module["targets"]
      let profiles = module["profiles"]
      if suiteId.len == 0 or source.len == 0 or group.len == 0 or
          targets.kind != JArray or targets.len == 0 or
          profiles.kind != JArray or profiles.len == 0:
        raise newException(ValueError, "incomplete module entry in " & sourceName)
      if seenSuiteIds.hasKey(suiteId):
        raise newException(ValueError, "duplicate suite_id: " & suiteId)
      seenSuiteIds[suiteId] = true
      let cases = module["cases"]
      if cases.kind != JArray or cases.len == 0:
        raise newException(ValueError, "missing cases: " & suiteId)
      for caseNode in cases:
        let caseId = caseNode["case_id"].getStr()
        let suite = caseNode["suite"].getStr()
        let test = caseNode["test"].getStr()
        let required = caseNode["required"].getBool()
        if caseId.len == 0 or suite.len == 0 or test.len == 0 or not required:
          raise newException(ValueError, "invalid case entry in " & suiteId)
        if seenCaseIdsLoad.hasKey(caseId):
          raise newException(ValueError, "duplicate case_id: " & caseId)
        seenCaseIdsLoad[caseId] = true
        let key = caseKey(suite, test)
        if seenKeys.hasKey(key):
          raise newException(ValueError, "duplicate suite/test mapping: " & key)
        seenKeys[key] = true
        mapping[key] = CaseMapping(
          suiteId: suiteId,
          caseId: caseId,
          suite: suite,
          test: test,
          required: required,
        )
  if mapping.len == 0:
    raise newException(ValueError, "empty checked-in case inventory")
  mappingReady = true

proc statusName(status: TestStatus): string =
  case status
  of TestStatus.OK: "PASS"
  of TestStatus.FAILED: "FAIL"
  of TestStatus.SKIPPED: "SKIP"

proc emitJsonEvent(suiteId, caseId, suite, test, status: string) {.gcsafe.} =
  let event = %* {
    "schema_version": EventSchemaVersion,
    "suite_id": suiteId,
    "case_id": caseId,
    "suite": suite,
    "test": test,
    "status": status,
    "target": EventTarget,
    "profile": TestProfile,
    "entrypoint": TestEntrypoint,
  }
  echo EventPrefix, $event

proc recordEvent(suite, test, status: string) {.gcsafe.} =
  ## Common path for unittest testEnded and the exported non-unittest helper.
  inc executedCount
  var countsAsFailed = status != "PASS" and status != "SKIP"
  if status == "SKIP":
    inc skippedCount
    failClosed("required case skipped: " & suite & " / " & test)

  let key = caseKey(suite, test)
  if not mapping.hasKey(key):
    countsAsFailed = true
    failClosed("unregistered unittest display name: " & suite & " / " & test)
    if countsAsFailed:
      inc failedCount
    emitJsonEvent("", "", suite, test, status)
    return

  let entry = mapping[key]
  if seenCaseIds.hasKey(entry.caseId):
    countsAsFailed = true
    failClosed("duplicate case execution: " & entry.caseId & " (" &
      suite & " / " & test & ")")
  else:
    seenCaseIds[entry.caseId] = status

  if not entry.required:
    countsAsFailed = true
    failClosed("inventory case is not required: " & entry.caseId)

  if countsAsFailed:
    inc failedCount
    setProgramResult(1)
  emitJsonEvent(entry.suiteId, entry.caseId, entry.suite, entry.test, status)

method testEnded(formatter: RecordingFormatter, testResult: TestResult) {.gcsafe.} =
  recordEvent(testResult.suiteName, testResult.testName,
    statusName(testResult.status))

proc emitSummary() =
  echo "WASI_TESTS_EXECUTED ", executedCount
  echo "WASI_TESTS_FAILED ", failedCount

proc ensureFormatterRegistered() =
  ## Idempotent registration: keep human-readable console output first, then
  ## the structured event formatter.
  if registered:
    return
  registered = true
  addOutputFormatter(defaultConsoleFormatter())
  addOutputFormatter(recordingFormatter)

proc emitStructuredCase*(suite, test: string; status: string) =
  ## Emit a structured event for non-unittest entrypoints using the same
  ## checked-in inventory mapping and summary counters. `status` must be
  ## PASS, FAIL or SKIP.
  if status notin ["PASS", "FAIL", "SKIP"]:
    failClosed("invalid manual event status for " & suite & " / " & test &
      ": " & status)
    recordEvent(suite, test, "FAIL")
    return
  recordEvent(suite, test, status)

proc emitStructuredCaseById*(caseId: string; status: string) =
  ## Emit a structured event by stable case_id. Useful for simple non-unittest
  ## programs that report their cases explicitly instead of using `suite`/`test`.
  var found = false
  for entry in mapping.values:
    if entry.caseId == caseId:
      found = true
      emitStructuredCase(entry.suite, entry.test, status)
      break
  if not found:
    inc executedCount
    inc failedCount
    failClosed("unregistered case_id: " & caseId)
    emitJsonEvent("", caseId, "", "", status)

block:
  recordingFormatter = RecordingFormatter()
  try:
    loadInventory()
  except CatchableError as error:
    stderr.writeLine("RUSTCRYPTO_TEST_FORMATTER_ERROR inventory: " &
      error.msg)
    quit(1)
  ensureFormatterRegistered()
  addExitProc(emitSummary)
