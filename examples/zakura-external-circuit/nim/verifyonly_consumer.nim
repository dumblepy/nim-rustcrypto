## Shared Native/WASI verify-only consumer for the consumer-owned external
## circuits `0x2_0002`, `0x2_0003` and `0x2_0004`.
##
## Compile with `-d:zakuraExternalVerifyOnly` so the example-local manifest
## resolver selects the verify-only staticlib built with `--features
## verify-only`.  This consumer never runs the prover: it verifies the
## checked-in synthetic public fixtures, rejects negative mutations, checks
## stale-handle/double-release lifecycle, and records that the retained C ABI
## prove roots are unsupported stubs (status 27) rather than prover code.

import std/[os, strutils]

import ./zakura_external_prf_link
import ./zakura_external_two_path_u128 as u128mod
import ./zakura_external_prf as compmod
import ./zakura_external_prf_unit as unitmod

const
  FixtureDir = currentSourcePath.parentDir / "../../../tests/fixtures/zakura/external"
  TwoPathProof = staticRead(FixtureDir / "two-path-u128.proof")
  TwoPathInstances = staticRead(FixtureDir / "two-path-u128.instances")
  TwoPathVkDigest = staticRead(FixtureDir / "two-path-u128.vk_digest")
  TwoPathParamsDigest = staticRead(FixtureDir / "two-path-u128.params_digest")
  CompositeProof = staticRead(FixtureDir / "two-path-u128-prf.proof")
  CompositeInstances = staticRead(FixtureDir / "two-path-u128-prf.instances")
  CompositeVkDigest = staticRead(FixtureDir / "two-path-u128-prf.vk_digest")
  CompositeParamsDigest = staticRead(FixtureDir / "two-path-u128-prf.params_digest")
  UnitProof = staticRead(FixtureDir / "prf.proof")
  UnitInstances = staticRead(FixtureDir / "prf.instances")
  UnitVkDigest = staticRead(FixtureDir / "prf.vk_digest")
  UnitParamsDigest = staticRead(FixtureDir / "prf.params_digest")

type
  Fixture = object
    proof: seq[byte]
    instances: seq[byte]
    vkDigest: seq[byte]
    paramsDigest: seq[byte]

var
  executed = 0
  failed = 0

proc check(condition: bool, label: string) =
  inc executed
  if not condition:
    inc failed
    echo "EXTERNAL_VERIFYONLY_FAIL ", label
    quit(1)

proc embeddedBytes(data: string): seq[byte] =
  result = newSeq[byte](data.len)
  if data.len > 0:
    copyMem(addr result[0], unsafeAddr data[0], data.len)

proc parseHexDigest(text: string): seq[byte] =
  let trimmed = text.strip()
  if trimmed.len != 64:
    raise newException(ValueError, "fixture digest must be 64 hex chars")
  result = newSeq[byte](32)
  for index in 0 ..< 32:
    result[index] = byte(parseHexInt(trimmed[2 * index .. 2 * index + 1]))

proc loadFixture(proof, instances, vkDigest, paramsDigest: string): Fixture =
  Fixture(
    proof: embeddedBytes(proof),
    instances: embeddedBytes(instances),
    vkDigest: parseHexDigest(vkDigest),
    paramsDigest: parseHexDigest(paramsDigest),
  )

proc flipped(bytes: seq[byte], index: int): seq[byte] =
  result = bytes
  result[index] = result[index] xor 1'u8

proc expectRaisesStatus(label: string, allowed: openArray[cint],
                        action: proc()) =
  var raised = false
  try:
    action()
  except ZakuraExternalConsumerError as error:
    raised = allowed.contains(error.status)
    if not raised:
      echo "EXTERNAL_VERIFYONLY_FAIL ", label, " status=", error.status,
        " ", error.msg
      inc failed
      quit(1)
  inc executed
  if not raised:
    echo "EXTERNAL_VERIFYONLY_FAIL ", label, " (no exception)"
    inc failed
    quit(1)

# Raw prove roots for the existing ABI contract. In a verify-only build these
# are unsupported stubs: a non-null output buffer call returns status 27
# without invoking keygen/prover code and without modifying the buffer.
proc twoPathProveRaw(
  handle: uint64, witness: ptr uint8, witnessLen: csize_t,
  instances: ptr uint8, instancesLen: csize_t,
  proofOut: ptr uint8, proofCap: csize_t, proofLen: ptr csize_t,
): cint {.cdecl, importc: "zakura_external_two_path_u128_prove".}

proc compositeProveRaw(
  handle: uint64, witness: ptr uint8, witnessLen: csize_t,
  instances: ptr uint8, instancesLen: csize_t,
  proofOut: ptr uint8, proofCap: csize_t, proofLen: ptr csize_t,
): cint {.cdecl, importc: "zakura_external_prf_prove".}

proc unitProveRaw(
  handle: uint64, witness: ptr uint8, witnessLen: csize_t,
  instances: ptr uint8, instancesLen: csize_t,
  proofOut: ptr uint8, proofCap: csize_t, proofLen: ptr csize_t,
): cint {.cdecl, importc: "zakura_external_prf_unit_prove".}

proc checkProveStub(
  label: string,
  prove: proc(
    handle: uint64, witness: ptr uint8, witnessLen: csize_t,
    instances: ptr uint8, instancesLen: csize_t,
    proofOut: ptr uint8, proofCap: csize_t, proofLen: ptr csize_t,
  ): cint {.cdecl.},
  handle: uint64,
) =
  var proofBuffer: array[8, byte]
  for index in 0 ..< proofBuffer.len:
    proofBuffer[index] = 0xA5'u8
  var proofLen: csize_t = 0x5A5A'u16
  let status = prove(handle, nil, 0, nil, 0, addr proofBuffer[0],
    csize_t(proofBuffer.len), addr proofLen)
  check(status == 27.cint, label & " prove stub status 27")
  var untouched = true
  for value in proofBuffer:
    if value != 0xA5'u8:
      untouched = false
  check(untouched, label & " prove stub leaves output untouched")
  check(proofLen == csize_t(0x5A5A'u16),
    label & " prove stub leaves output length untouched")

proc runTwoPath() =
  let fixture = loadFixture(TwoPathProof, TwoPathInstances,
    TwoPathVkDigest, TwoPathParamsDigest)
  check(fixture.proof.len > 0 and fixture.instances.len == 164 and
    fixture.vkDigest.len == 32 and fixture.paramsDigest.len == 32,
    "two-path fixture shape")
  check(u128mod.ZakuraExternalTwoPathU128CircuitId == 0x2_0002'u32 and
    u128mod.ZakuraExternalTwoPathU128WitnessLen == 2256 and
    u128mod.ZakuraExternalTwoPathU128PublicValues == 4,
    "two-path profile constants")

  var prepared = u128mod.ZakuraExternalTwoPathU128.prepare()
  check(prepared.vkDigest() == fixture.vkDigest, "two-path vk digest pin")
  check(prepared.paramsDigest() == fixture.paramsDigest,
    "two-path params digest pin")
  check(u128mod.ZakuraExternalTwoPathU128.encodeInstances(
      fixture.instances[36 .. ^1]) == fixture.instances,
    "two-path instances encoding")
  check(u128mod.verify(prepared, fixture.proof, fixture.instances),
    "two-path fixture verify")
  check(u128mod.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, fixture.instances),
    "two-path fixture verifyPinned")

  let wrongPublic = flipped(fixture.instances, fixture.instances.len - 1)
  check(not u128mod.verify(prepared, fixture.proof, wrongPublic),
    "two-path wrong public rejected")
  check(not u128mod.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, wrongPublic),
    "two-path pinned wrong public rejected")

  let tamperedProof = flipped(fixture.proof, fixture.proof.len div 2)
  var tamperRejected = false
  try:
    tamperRejected = not u128mod.verify(prepared, tamperedProof,
      fixture.instances)
  except u128mod.ZakuraExternalTwoPathU128Error as error:
    tamperRejected = error.status in [8.cint, 9.cint, 22.cint]
  check(tamperRejected, "two-path tampered proof rejected")

  expectRaisesStatus("two-path truncated instances rejected",
    [8.cint, 9.cint, 22.cint, 24.cint],
    proc() =
      discard u128mod.verify(prepared, fixture.proof,
        fixture.instances[0 ..< fixture.instances.len - 1]))

  let wrongDigest = flipped(fixture.vkDigest, 0)
  expectRaisesStatus("two-path wrong pinned digest rejected", [23.cint],
    proc() =
      discard u128mod.verifyPinned(prepared, wrongDigest,
        fixture.proof, fixture.instances))
  expectRaisesStatus("two-path wrong pin length rejected", [9.cint],
    proc() =
      discard u128mod.verifyPinned(prepared, fixture.vkDigest[0 ..< 31],
        fixture.proof, fixture.instances))

  expectRaisesStatus("two-path wrong k rejected", [15.cint, 27.cint],
    proc() =
      discard u128mod.ZakuraExternalTwoPathU128.prepare(13'u32))

  expectRaisesStatus("two-path rejects other profile handle", [32.cint],
    proc() =
      var unitPrepared = unitmod.ZakuraExternalPrfUnit.prepare()
      try:
        discard u128mod.ZakuraExternalTwoPathU128.verify(
          u128mod.ZakuraExternalTwoPathU128Prepared(
            handle: unitPrepared.handle),
          fixture.proof, fixture.instances)
      finally:
        unitPrepared.release())

  checkProveStub("two-path", twoPathProveRaw, prepared.handle)

  let handle = prepared.handle
  prepared.release()
  expectRaisesStatus("two-path stale verify rejected", [15.cint],
    proc() =
      discard u128mod.verify(
        u128mod.ZakuraExternalTwoPathU128Prepared(handle: handle),
        fixture.proof, fixture.instances))
  expectRaisesStatus("two-path stale verifyPinned rejected", [15.cint],
    proc() =
      discard u128mod.verifyPinned(
        u128mod.ZakuraExternalTwoPathU128Prepared(handle: handle),
        fixture.vkDigest, fixture.proof, fixture.instances))
  check(u128mod.releaseStatus(handle) != 0, "two-path double release rejected")
  echo "EXTERNAL_VERIFYONLY_PROFILE 0x20002 fixture=pass prove=stub27"

proc runComposite() =
  let fixture = loadFixture(CompositeProof, CompositeInstances,
    CompositeVkDigest, CompositeParamsDigest)
  check(fixture.proof.len > 0 and fixture.instances.len == 228 and
    fixture.vkDigest.len == 32 and fixture.paramsDigest.len == 32,
    "composite fixture shape")
  check(compmod.ZakuraExternalCircuitId == 0x2_0003'u32 and
    compmod.ZakuraExternalWitnessLen == 2320 and
    compmod.ZakuraExternalPublicValues == 6,
    "composite profile constants")

  var prepared = compmod.ZakuraExternalPrf.prepare()
  check(prepared.vkDigest() == fixture.vkDigest,
    "composite vk digest pin")
  check(prepared.paramsDigest() == fixture.paramsDigest,
    "composite params digest pin")
  check(compmod.ZakuraExternalPrf.encodeInstances(
      fixture.instances[36 .. ^1]) == fixture.instances,
    "composite instances encoding")
  check(compmod.verify(prepared, fixture.proof, fixture.instances),
    "composite fixture verify")
  check(compmod.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, fixture.instances),
    "composite fixture verifyPinned")

  let wrongPublic = flipped(fixture.instances, fixture.instances.len - 1)
  check(not compmod.verify(prepared, fixture.proof, wrongPublic),
    "composite wrong public rejected")
  check(not compmod.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, wrongPublic),
    "composite pinned wrong public rejected")

  let tamperedProof = flipped(fixture.proof, fixture.proof.len div 2)
  var tamperRejected = false
  try:
    tamperRejected = not compmod.verify(prepared, tamperedProof,
      fixture.instances)
  except compmod.ZakuraExternalError as error:
    tamperRejected = error.status in [8.cint, 9.cint, 22.cint]
  check(tamperRejected, "composite tampered proof rejected")

  expectRaisesStatus("composite truncated instances rejected",
    [8.cint, 9.cint, 22.cint, 24.cint],
    proc() =
      discard compmod.verify(prepared, fixture.proof,
        fixture.instances[0 ..< fixture.instances.len - 1]))

  let wrongDigest = flipped(fixture.vkDigest, 0)
  expectRaisesStatus("composite wrong pinned digest rejected", [23.cint],
    proc() =
      discard compmod.verifyPinned(prepared, wrongDigest,
        fixture.proof, fixture.instances))
  expectRaisesStatus("composite wrong pin length rejected", [9.cint],
    proc() =
      discard compmod.verifyPinned(prepared, fixture.vkDigest[0 ..< 31],
        fixture.proof, fixture.instances))

  expectRaisesStatus("composite wrong k rejected", [15.cint, 27.cint],
    proc() =
      discard compmod.ZakuraExternalPrf.prepare(13'u32))

  expectRaisesStatus("composite rejects unit profile handle", [32.cint],
    proc() =
      var unitPrepared = unitmod.ZakuraExternalPrfUnit.prepare()
      try:
        discard compmod.ZakuraExternalPrf.verify(
          compmod.ZakuraExternalPrepared(handle: unitPrepared.handle),
          fixture.proof, fixture.instances)
      finally:
        unitPrepared.release())

  checkProveStub("composite", compositeProveRaw, prepared.handle)

  let handle = prepared.handle
  prepared.release()
  expectRaisesStatus("composite stale verify rejected", [15.cint],
    proc() =
      discard compmod.verify(
        compmod.ZakuraExternalPrepared(handle: handle),
        fixture.proof, fixture.instances))
  expectRaisesStatus("composite stale verifyPinned rejected", [15.cint],
    proc() =
      discard compmod.verifyPinned(
        compmod.ZakuraExternalPrepared(handle: handle),
        fixture.vkDigest, fixture.proof, fixture.instances))
  check(compmod.releaseStatus(handle) != 0, "composite double release rejected")
  echo "EXTERNAL_VERIFYONLY_PROFILE 0x20003 fixture=pass prove=stub27"

proc runUnit() =
  let fixture = loadFixture(UnitProof, UnitInstances,
    UnitVkDigest, UnitParamsDigest)
  check(fixture.proof.len > 0 and fixture.instances.len == 68 and
    fixture.vkDigest.len == 32 and fixture.paramsDigest.len == 32,
    "unit fixture shape")
  check(unitmod.ZakuraPrfUnitCircuitId == 0x2_0004'u32 and
    unitmod.ZakuraPrfUnitWitnessLen == 96 and
    unitmod.ZakuraPrfUnitPublicValues == 1,
    "unit profile constants")

  var prepared = unitmod.ZakuraExternalPrfUnit.prepare()
  check(prepared.vkDigest() == fixture.vkDigest, "unit vk digest pin")
  check(prepared.paramsDigest() == fixture.paramsDigest,
    "unit params digest pin")
  check(unitmod.ZakuraExternalPrfUnit.encodeInstances(
      fixture.instances[36 .. ^1]) == fixture.instances,
    "unit instances encoding")
  check(unitmod.verify(prepared, fixture.proof, fixture.instances),
    "unit fixture verify")
  check(unitmod.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, fixture.instances),
    "unit fixture verifyPinned")

  let wrongPublic = flipped(fixture.instances, fixture.instances.len - 1)
  check(not unitmod.verify(prepared, fixture.proof, wrongPublic),
    "unit wrong public rejected")
  check(not unitmod.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, wrongPublic),
    "unit pinned wrong public rejected")

  let tamperedProof = flipped(fixture.proof, fixture.proof.len div 2)
  var tamperRejected = false
  try:
    tamperRejected = not unitmod.verify(prepared, tamperedProof,
      fixture.instances)
  except unitmod.ZakuraPrfUnitError as error:
    tamperRejected = error.status in [8.cint, 9.cint, 22.cint]
  check(tamperRejected, "unit tampered proof rejected")

  expectRaisesStatus("unit truncated instances rejected",
    [8.cint, 9.cint, 22.cint, 24.cint],
    proc() =
      discard unitmod.verify(prepared, fixture.proof,
        fixture.instances[0 ..< fixture.instances.len - 1]))

  let wrongDigest = flipped(fixture.vkDigest, 0)
  expectRaisesStatus("unit wrong pinned digest rejected", [23.cint],
    proc() =
      discard unitmod.verifyPinned(prepared, wrongDigest,
        fixture.proof, fixture.instances))
  expectRaisesStatus("unit wrong pin length rejected", [9.cint],
    proc() =
      discard unitmod.verifyPinned(prepared, fixture.vkDigest[0 ..< 31],
        fixture.proof, fixture.instances))

  expectRaisesStatus("unit wrong k rejected", [15.cint, 27.cint],
    proc() =
      discard unitmod.ZakuraExternalPrfUnit.prepare(14'u32))

  checkProveStub("unit", unitProveRaw, prepared.handle)

  let handle = prepared.handle
  prepared.release()
  expectRaisesStatus("unit stale verify rejected", [15.cint],
    proc() =
      discard unitmod.verify(
        unitmod.ZakuraPrfUnitPrepared(handle: handle),
        fixture.proof, fixture.instances))
  expectRaisesStatus("unit stale verifyPinned rejected", [15.cint],
    proc() =
      discard unitmod.verifyPinned(
        unitmod.ZakuraPrfUnitPrepared(handle: handle),
        fixture.vkDigest, fixture.proof, fixture.instances))
  check(unitmod.releaseStatus(handle) != 0, "unit double release rejected")
  echo "EXTERNAL_VERIFYONLY_PROFILE 0x20004 fixture=pass prove=stub27"

proc main() =
  check(paramCount() == 0, "no arguments expected")
  runTwoPath()
  runComposite()
  runUnit()
  echo "EXTERNAL_VERIFYONLY_TESTS_EXECUTED ", executed
  echo "EXTERNAL_VERIFYONLY_TESTS_FAILED ", failed
  if failed != 0:
    quit(1)
  echo "NIM_EXTERNAL_VERIFYONLY=PASS"

main()
