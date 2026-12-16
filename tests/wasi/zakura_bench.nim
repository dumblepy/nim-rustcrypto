## Shared Native/WASI benchmark witness for the opt-in Zakura/Pasta profile.
##
## This is a measurement witness, not an acceptance gate.  The exact same
## source, fixtures, statements, and security target are compiled for Native
## and wasm32-wasip1; only the JSON `target` tag differs by compile-time
## target.  Output is stdout-only so WASI needs no filesystem preopen.
##
## T08/T09 expanded scope:
##   * all 12 reviewed built-in circuits (ids 1..12), using the minimum
##     reviewed k for each circuit;
##   * per circuit: fresh-handle deterministic prepare (scope labelled as
##     process-cold/params-miss, in-process params-miss, or params-hit keygen),
##     warmup >= 2, measured prove/verify/verifyPinned runs >= 20, tampered
##     proof rejection, nearest-rank p50/p95, proof/public/params sizes and
##     params/VK/PK digests;
##   * optional lifecycle probe (`ZAKURA_BENCH_LIFECYCLE=1`) after the main
##     circuits: four live handles at k=8/9, release, and cache-eviction
##     exercise at k=8/9/10/11/12;
##   * on wasm32 the benchmark-only hook `__builtin_wasm_memory_size(0)` samples
##     the guest linear-memory page count (capacity = pages * 65536; sampled
##     capacity, not allocator usage).  On Native it reads /proc/self/status
##     VmRSS/VmHWM at lifecycle points.  Neither hook is part of the product
##     ABI.
##
## Compile-time defines:
##   -d:rustcryptoZakura
##   -d:zakuraBenchRuns=20     (default 20; must be >= 20)
##   -d:zakuraBenchWarmup=2    (default 2; must be >= 2)
## Runtime environment overrides `ZAKURA_BENCH_RUNS`,
## `ZAKURA_BENCH_WARMUP`, and `ZAKURA_BENCH_LIFECYCLE=1` are accepted (used by
## the WASI script because ci/test_wasi.sh --nim-define currently accepts
## define names without values).  Effective runs/warmup are still required to
## be >= 20 and >= 2.
##
## Percentiles use the nearest-rank method over sorted samples:
##   rank = ceil(pct * n / 100), index = max(0, min(n - 1, rank - 1)).
## Times are milliseconds from CLOCK_MONOTONIC.  Proofs are verified on every
## measured sample (verify and verifyPinned).  The tampered-proof rejection
## cost flips the final byte of the last valid proof and requires `verify` to
## return false without raising.  Witness contents and private inputs are never
## logged or written to disk.

import std/[algorithm, monotimes, os, strutils]
import rustcrypto/algorithm/sha256
import rustcrypto/algorithm/zakura

const
  ZakuraBenchRuns {.intdefine.} = 20
  ZakuraBenchWarmup {.intdefine.} = 2
  BenchSchema = "zakura-bench-122-v2"
  BenchTarget =
    when defined(rustcryptoWasi) or defined(wasi):
      "wasi"
    else:
      "native"
  SecurityModel = "classical-128-bit target; transparent Pasta IPA; not post-quantum; experimental"
  Scheme = "zakura-vesta-ipa"
  CurveField = "vesta-fp/pasta-fp"
  ParamsCacheBasis =
    "first/repeated use of k in this single benchmark process; counted keys <=3 " &
    "before lifecycle, documented cache cap is 4 entries / 16 MiB serialized bytes; " &
    "prepare still performs deterministic keygen for each fresh handle"
  CircuitMetadataNote =
    "constraints and used_rows are not exposed by the public Nim API; domain_rows=2^k " &
    "and Rust FFI probe records CircuitGates constraint metadata separately"
  LinearMemoryScope =
    "sampled after prepare/warmup/prove/verify/invalid-verify via " &
    "__builtin_wasm_memory_size(0) in the benchmark source; capacity=pages*65536; " &
    "sampled capacity, not allocator usage, growth is grow-only"

proc fail(message: string) {.noreturn.} =
  echo "ZAKURA_BENCH_ERROR ", message
  quit(1)

proc nowNs(): int64 {.inline.} =
  getMonoTime().ticks

proc elapsedMs(startNs: int64): float64 {.inline.} =
  float64(nowNs() - startNs) / 1_000_000.0

proc percentile(samples: openArray[float64], pct: int): float64 =
  ## Nearest-rank percentile over sorted samples (see module comment).
  doAssert samples.len > 0
  doAssert pct >= 1 and pct <= 100
  var sorted = @samples
  sorted.sort()
  var rank = (pct * sorted.len + 99) div 100
  if rank < 1:
    rank = 1
  var index = rank - 1
  if index >= sorted.len:
    index = sorted.len - 1
  sorted[index]

proc minOf(samples: openArray[float64]): float64 =
  doAssert samples.len > 0
  result = samples[0]
  for value in samples:
    if value < result:
      result = value

proc maxOf(samples: openArray[float64]): float64 =
  doAssert samples.len > 0
  result = samples[0]
  for value in samples:
    if value > result:
      result = value

proc ms3(value: float64): string =
  formatFloat(value, ffDecimal, 3)

proc boolStr(value: bool): string =
  if value: "true" else: "false"

proc jsonOptInt(value: int, valid: bool): string =
  if valid: $value else: "null"

proc jsonOptMs(value: float64): string =
  if value < 0.0: "null" else: ms3(value)

proc wasmMemoryPages(): uint32 {.inline.} =
  when defined(wasm32):
    var pages: uint32
    {.emit: [pages, " = (unsigned int)__builtin_wasm_memory_size(0);"].}
    pages
  else:
    0'u32

proc sampleLinearMemory(maxPages: var uint32) {.inline.} =
  when defined(wasm32):
    let pages = wasmMemoryPages()
    if pages > maxPages:
      maxPages = pages

proc linearPagesJson(pages: uint32, sampled: bool): string =
  when defined(wasm32):
    if sampled: $pages else: "null"
  else:
    discard pages
    discard sampled
    "null"

proc linearBytesJson(pages: uint32, sampled: bool): string =
  when defined(wasm32):
    if sampled: $(uint64(pages) * 65536'u64) else: "null"
  else:
    discard pages
    discard sampled
    "null"

proc linearScope(): string =
  when defined(wasm32):
    LinearMemoryScope
  else:
    "not-applicable: Native host process has no Wasm linear memory; see Native VmRSS/VmHWM"

type
  Measurement = object
    circuit: string
    circuitId: uint32
    circuitVersion: uint32
    k: uint32
    statement: string
    witnessBytes: int
    instanceColumns: uint32
    instanceValues: uint32
    prepareMs: float64
    prepareScope: string
    prepareParamsCacheState: string
    prepareProcessCold: bool
    proveP50Ms: float64
    proveP95Ms: float64
    proveMinMs: float64
    proveMaxMs: float64
    verifyP50Ms: float64
    verifyP95Ms: float64
    verifyMinMs: float64
    verifyMaxMs: float64
    verifyPinnedP50Ms: float64
    verifyPinnedP95Ms: float64
    invalidVerifyP50Ms: float64
    invalidVerifyP95Ms: float64
    proofBytes: int
    publicInstancesBytes: int
    paramsArtifactBytes: int
    paramsDigest: ZakuraDigest
    vkDigest: ZakuraDigest
    pkDigest: ZakuraDigest
    linearMemorySampled: bool
    maxLinearPages: uint32

  PrepareTracker = object
    firstPrepareDone: bool
    seenK: seq[uint32]

var prepareTracker: PrepareTracker

proc classifyPrepare(k: uint32): tuple[
    scope, cacheState: string, processCold: bool] =
  let firstPrepare = not prepareTracker.firstPrepareDone
  var seen = false
  for value in prepareTracker.seenK:
    if value == k:
      seen = true
      break
  prepareTracker.firstPrepareDone = true
  if not seen:
    prepareTracker.seenK.add k
  if firstPrepare:
    result = ("process_cold_params_miss_keygen", "miss", true)
  elif not seen:
    result = ("params_miss_in_process_keygen", "miss", false)
  else:
    result = ("params_hit_keygen", "hit", false)

proc effectiveCount(name: string, compiled: int): int =
  let raw = getEnv(name)
  if raw.len == 0:
    return compiled
  try:
    result = parseInt(raw)
  except ValueError:
    fail(name & " must be an integer (got '" & raw & "')")

proc measure(
    circuit: string,
    circuitId: ZakuraCircuit,
    k: uint32,
    statement: string,
    witness: openArray[byte],
    instances: ZakuraInstances,
    runs: int,
    warmup: int,
): Measurement =
  let info = Zakura.circuitInfo(circuitId)
  let prepareClass = classifyPrepare(k)
  var maxLinearPages: uint32 = 0

  # Fresh-handle deterministic prepare.  The first prepare in this process is
  # process-cold; later first uses of a k are in-process params misses; repeated
  # uses of a k are params hits (deterministic keygen still runs per handle).
  let prepareStart = nowNs()
  let keys = Zakura.prepare(circuitId, k)
  let prepareMs = elapsedMs(prepareStart)
  sampleLinearMemory(maxLinearPages)

  try:
    if keys.paramsDigest() != Zakura.paramsDigest(k):
      fail(circuit & ": params digest differs between handle and k APIs")
    let paramsDigest = keys.paramsDigest()
    let vkDigest = keys.vkDigest()
    let pkDigest = keys.pkDigest()
    let paramsArtifactBytes = Zakura.paramsArtifact(k).len
    sampleLinearMemory(maxLinearPages)
    if ($paramsDigest).len != 64 or ($vkDigest).len != 64 or ($pkDigest).len != 64:
      fail(circuit & ": unexpected digest length")

    # Warmup proofs/verifiers before sampling.
    var lastProof = ZakuraProof(bytes: newSeq[byte](0))
    for _ in 0 ..< warmup:
      let proof = Zakura.prove(keys, witness, instances)
      sampleLinearMemory(maxLinearPages)
      if proof.bytes.len == 0:
        fail(circuit & ": empty warmup proof")
      if not Zakura.verify(keys, proof, instances):
        fail(circuit & ": warmup verify returned false")
      sampleLinearMemory(maxLinearPages)
      if not Zakura.verifyPinned(keys, vkDigest, proof, instances):
        fail(circuit & ": warmup verifyPinned returned false")
      sampleLinearMemory(maxLinearPages)
      lastProof = proof

    var proveTimes = newSeq[float64](runs)
    var verifyTimes = newSeq[float64](runs)
    var verifyPinnedTimes = newSeq[float64](runs)
    var proofBytes = 0
    for index in 0 ..< runs:
      let proveStart = nowNs()
      let proof = Zakura.prove(keys, witness, instances)
      proveTimes[index] = elapsedMs(proveStart)
      sampleLinearMemory(maxLinearPages)
      if proof.bytes.len == 0:
        fail(circuit & ": empty proof")
      proofBytes = proof.bytes.len
      lastProof = proof

      let verifyStart = nowNs()
      let ok = Zakura.verify(keys, proof, instances)
      verifyTimes[index] = elapsedMs(verifyStart)
      sampleLinearMemory(maxLinearPages)
      if not ok:
        fail(circuit & ": verify returned false for valid proof")

      let pinnedStart = nowNs()
      let pinnedOk = Zakura.verifyPinned(keys, vkDigest, proof, instances)
      verifyPinnedTimes[index] = elapsedMs(pinnedStart)
      sampleLinearMemory(maxLinearPages)
      if not pinnedOk:
        fail(circuit & ": verifyPinned returned false for valid proof")

    # Tampered proof rejection cost.  Require verify to return false (not
    # raise and not accept).
    if lastProof.bytes.len == 0:
      fail(circuit & ": no proof available for tamper check")
    var tamperedBytes = lastProof.bytes
    tamperedBytes[^1] = tamperedBytes[^1] xor 1'u8
    let tampered = ZakuraProof(bytes: tamperedBytes)
    var invalidTimes = newSeq[float64](runs)
    for index in 0 ..< runs:
      let invalidStart = nowNs()
      var rejected = false
      try:
        rejected = not Zakura.verify(keys, tampered, instances)
      except ZakuraError as error:
        fail(circuit & ": tampered verify raised instead of returning false: " & error.msg)
      invalidTimes[index] = elapsedMs(invalidStart)
      sampleLinearMemory(maxLinearPages)
      if not rejected:
        fail(circuit & ": tampered proof verified as valid")

    # Confirm the final valid proof also passes verifyPinned after sampling.
    if not Zakura.verifyPinned(keys, vkDigest, lastProof, instances):
      fail(circuit & ": final verifyPinned returned false")
    sampleLinearMemory(maxLinearPages)

    result = Measurement(
      circuit: circuit,
      circuitId: uint32(ord(circuitId)),
      circuitVersion: info.circuitVersion,
      k: k,
      statement: statement,
      witnessBytes: witness.len,
      instanceColumns: info.instanceColumns,
      instanceValues: info.instanceValues,
      prepareMs: prepareMs,
      prepareScope: prepareClass.scope,
      prepareParamsCacheState: prepareClass.cacheState,
      prepareProcessCold: prepareClass.processCold,
      proveP50Ms: percentile(proveTimes, 50),
      proveP95Ms: percentile(proveTimes, 95),
      proveMinMs: minOf(proveTimes),
      proveMaxMs: maxOf(proveTimes),
      verifyP50Ms: percentile(verifyTimes, 50),
      verifyP95Ms: percentile(verifyTimes, 95),
      verifyMinMs: minOf(verifyTimes),
      verifyMaxMs: maxOf(verifyTimes),
      verifyPinnedP50Ms: percentile(verifyPinnedTimes, 50),
      verifyPinnedP95Ms: percentile(verifyPinnedTimes, 95),
      invalidVerifyP50Ms: percentile(invalidTimes, 50),
      invalidVerifyP95Ms: percentile(invalidTimes, 95),
      proofBytes: proofBytes,
      publicInstancesBytes: instances.bytes.len,
      paramsArtifactBytes: paramsArtifactBytes,
      paramsDigest: paramsDigest,
      vkDigest: vkDigest,
      pkDigest: pkDigest,
      linearMemorySampled: defined(wasm32),
      maxLinearPages: maxLinearPages,
    )
  finally:
    keys.release()

proc toJsonLine(m: Measurement, runs, warmup: int): string =
  ## One JSON object per circuit.  `params_artifact_bytes` is the strict
  ## wrapper RCZKURPS artifact size for the same k; params are also identified
  ## by params_digest.  `schema` is bumped to v2 for the expanded T08 record;
  ## all v1 circuit fields remain present with the same names.
  let linearPages = linearPagesJson(m.maxLinearPages, m.linearMemorySampled)
  let linearBytes = linearBytesJson(m.maxLinearPages, m.linearMemorySampled)
  let linearScopeText =
    when defined(wasm32):
      LinearMemoryScope
    else:
      linearScope()
  "{\"schema\":\"" & BenchSchema & "\"" &
    ",\"record\":\"circuit\"" &
    ",\"target\":\"" & BenchTarget & "\"" &
    ",\"scheme\":\"" & Scheme & "\"" &
    ",\"curve_field\":\"" & CurveField & "\"" &
    ",\"profile_id\":1" &
    ",\"security_target_bits\":128" &
    ",\"security_model\":\"" & SecurityModel & "\"" &
    ",\"full_zk\":true" &
    ",\"circuit\":\"" & m.circuit & "\"" &
    ",\"circuit_id\":" & $m.circuitId &
    ",\"circuit_version\":" & $m.circuitVersion &
    ",\"k\":" & $m.k &
    ",\"domain_rows\":" & $(1 shl int(m.k)) &
    ",\"statement\":\"" & m.statement & "\"" &
    ",\"witness_bytes\":" & $m.witnessBytes &
    ",\"instance_columns\":" & $m.instanceColumns &
    ",\"instance_values\":" & $m.instanceValues &
    ",\"warmup\":" & $warmup &
    ",\"runs\":" & $runs &
    ",\"prepare_ms\":" & ms3(m.prepareMs) &
    ",\"prepare_scope\":\"" & m.prepareScope & "\"" &
    ",\"prepare_params_cache_state\":\"" & m.prepareParamsCacheState & "\"" &
    ",\"prepare_process_cold\":" & boolStr(m.prepareProcessCold) &
    ",\"prepare_params_cache_basis\":\"" & ParamsCacheBasis & "\"" &
    ",\"prove_p50_ms\":" & ms3(m.proveP50Ms) &
    ",\"prove_p95_ms\":" & ms3(m.proveP95Ms) &
    ",\"prove_min_ms\":" & ms3(m.proveMinMs) &
    ",\"prove_max_ms\":" & ms3(m.proveMaxMs) &
    ",\"verify_p50_ms\":" & ms3(m.verifyP50Ms) &
    ",\"verify_p95_ms\":" & ms3(m.verifyP95Ms) &
    ",\"verify_min_ms\":" & ms3(m.verifyMinMs) &
    ",\"verify_max_ms\":" & ms3(m.verifyMaxMs) &
    ",\"verify_pinned_p50_ms\":" & ms3(m.verifyPinnedP50Ms) &
    ",\"verify_pinned_p95_ms\":" & ms3(m.verifyPinnedP95Ms) &
    ",\"verify_pinned_valid\":true" &
    ",\"invalid_proof_runs\":" & $runs &
    ",\"invalid_proof_verify_p50_ms\":" & ms3(m.invalidVerifyP50Ms) &
    ",\"invalid_proof_verify_p95_ms\":" & ms3(m.invalidVerifyP95Ms) &
    ",\"invalid_proof_rejected\":true" &
    ",\"proof_bytes\":" & $m.proofBytes &
    ",\"public_instances_bytes\":" & $m.publicInstancesBytes &
    ",\"params_artifact_bytes\":" & $m.paramsArtifactBytes &
    ",\"params_digest\":\"" & $m.paramsDigest & "\"" &
    ",\"vk_digest\":\"" & $m.vkDigest & "\"" &
    ",\"pk_digest\":\"" & $m.pkDigest & "\"" &
    ",\"vk_artifact_bytes\":null" &
    ",\"pk_artifact_bytes\":null" &
    ",\"key_artifact_note\":\"upstream zakura-halo2-proofs 4.0.0 exposes no canonical VK/PK wire format\"" &
    ",\"constraints\":null" &
    ",\"used_rows\":null" &
    ",\"constraint_count\":null" &
    ",\"gate_count\":null" &
    ",\"circuit_metadata_note\":\"" & CircuitMetadataNote & "\"" &
    ",\"linear_memory_pages_max_sampled\":" & linearPages &
    ",\"linear_memory_bytes_capacity_max_sampled\":" & linearBytes &
    ",\"linear_memory_page_size_bytes\":65536" &
    ",\"linear_memory_sampling_scope\":\"" & linearScopeText & "\"}"

# ---------------------------------------------------------------------------
# T09c lifecycle / memory probe
# ---------------------------------------------------------------------------

type
  NativeRss = object
    ok: bool
    rssKib: int
    hwmKib: int

proc readNativeRss(): NativeRss =
  when defined(wasm32):
    result = NativeRss(ok: false, rssKib: 0, hwmKib: 0)
  else:
    try:
      let status = readFile("/proc/self/status")
      var rss = 0
      var hwm = 0
      var seenRss = false
      var seenHwm = false
      for line in status.splitLines():
        if line.startsWith("VmRSS:"):
          let parts = line.splitWhitespace()
          if parts.len >= 2:
            rss = parseInt(parts[1])
            seenRss = true
        elif line.startsWith("VmHWM:"):
          let parts = line.splitWhitespace()
          if parts.len >= 2:
            hwm = parseInt(parts[1])
            seenHwm = true
      result = NativeRss(ok: seenRss and seenHwm, rssKib: rss, hwmKib: hwm)
    except CatchableError:
      result = NativeRss(ok: false, rssKib: 0, hwmKib: 0)

const
  LifecycleCacheNote =
    "params cache is bounded by count 4 and 16 MiB serialized body bytes; " &
    "this is not an RSS/PK/VK/Arc heap limit; internal cache stats are not " &
    "exposed through the public Nim API, so eviction is exercised and labeled " &
    "from the documented LRU policy, not introspected"
  AllocatorNote =
    "host RSS, guest linear-memory capacity, and allocator usage are distinct; " &
    "Wasm linear memory is grow-only and release need not reduce it; Native " &
    "allocator reserve need not reduce VmRSS immediately"

proc lifecycleStepJson(
    step, operation, circuit: string,
    circuitId: uint32,
    k: uint32,
    slot: int,
    slotValid: bool,
    liveHandles: int,
    paramsArtifactBytes: int,
    paramsArtifactValid: bool,
    prepareMs: float64,
    proveMs: float64,
    verifyMs: float64,
    verifyOk: bool,
    verifyOkValid: bool,
    cacheStateNote: string,
    maxLinearPages: uint32,
    linearSampled: bool,
): string =
  let rss = readNativeRss()
  let rssJson = jsonOptInt(rss.rssKib, rss.ok)
  let hwmJson = jsonOptInt(rss.hwmKib, rss.ok)
  let rssSource =
    when defined(wasm32):
      "not-applicable: WASI guest has no /proc/self/status; host Wasmer peak RSS is measured externally by wait4(2) for the whole process"
    else:
      "/proc/self/status VmRSS and VmHWM sampled inside the Native benchmark process (Linux KiB)"
  let slotJson = if slotValid: $slot else: "null"
  let verifyOkJson = if verifyOkValid: boolStr(verifyOk) else: "null"
  let cacheNote =
    when defined(wasm32):
      cacheStateNote
    else:
      cacheStateNote
  "{\"schema\":\"" & BenchSchema & "\"" &
    ",\"record\":\"lifecycle\"" &
    ",\"target\":\"" & BenchTarget & "\"" &
    ",\"step\":\"" & step & "\"" &
    ",\"operation\":\"" & operation & "\"" &
    ",\"circuit\":\"" & circuit & "\"" &
    ",\"circuit_id\":" & $circuitId &
    ",\"k\":" & $k &
    ",\"handle_slot\":" & slotJson &
    ",\"live_handles\":" & $liveHandles &
    ",\"configured_max_handles\":64" &
    ",\"params_artifact_bytes\":" & jsonOptInt(paramsArtifactBytes, paramsArtifactValid) &
    ",\"prepare_ms\":" & jsonOptMs(prepareMs) &
    ",\"prove_ms\":" & jsonOptMs(proveMs) &
    ",\"verify_ms\":" & jsonOptMs(verifyMs) &
    ",\"verify_ok\":" & verifyOkJson &
    ",\"params_cache_configured_max_entries\":4" &
    ",\"params_cache_configured_max_bytes\":16777216" &
    ",\"params_cache_note\":\"" & LifecycleCacheNote & "\"" &
    ",\"cache_state_note\":\"" & cacheNote & "\"" &
    ",\"native_vm_rss_kib\":" & rssJson &
    ",\"native_vm_hwm_kib\":" & hwmJson &
    ",\"native_rss_source\":\"" & rssSource & "\"" &
    ",\"linear_memory_pages_sampled\":" & linearPagesJson(maxLinearPages, linearSampled) &
    ",\"linear_memory_bytes_capacity_sampled\":" & linearBytesJson(maxLinearPages, linearSampled) &
    ",\"linear_memory_page_size_bytes\":65536" &
    ",\"linear_memory_sampling_scope\":\"" & linearScope() & "\"" &
    ",\"allocator_note\":\"" & AllocatorNote & "\"" &
    ",\"scope_note\":\"lifecycle probe runs after the main 12-circuit benchmark in the same process\"}"

proc emitLifecycle(
    step, operation, circuit: string,
    circuitId: uint32,
    k: uint32,
    slot: int = 0,
    slotValid: bool = false,
    liveHandles: int = 0,
    paramsArtifactBytes: int = 0,
    paramsArtifactValid: bool = false,
    prepareMs: float64 = -1.0,
    proveMs: float64 = -1.0,
    verifyMs: float64 = -1.0,
    verifyOk: bool = false,
    verifyOkValid: bool = false,
    cacheStateNote: string = "not-applicable",
    maxLinearPages: var uint32,
) =
  sampleLinearMemory(maxLinearPages)
  echo "ZAKURA_BENCH_JSON ", lifecycleStepJson(
    step, operation, circuit, circuitId, k, slot, slotValid, liveHandles,
    paramsArtifactBytes, paramsArtifactValid, prepareMs, proveMs, verifyMs,
    verifyOk, verifyOkValid, cacheStateNote, maxLinearPages, defined(wasm32)
  )

proc runLifecycle() =
  var maxLinearPages: uint32 = 0

  # Deterministic synthetic witnesses, in memory only and never logged.
  let cubicX = Zakura.u64ToField(3'u64)
  let cubicInstances = Zakura.encodeInstances(zcCubic, 8, [Zakura.cubicOutput(cubicX)])
  let cubicWitness = Zakura.fieldWitness(cubicX)

  let amount = 1_234_567_890'u64
  let rangeInstances = Zakura.encodeInstances(zcRangeU64, 8, [Zakura.u64ToField(amount)])
  let rangeWitness = Zakura.u64Witness(amount)

  var valueWitness = newSeq[byte](32)
  var offset = 0
  for value in [10'u64, 20'u64, 5'u64, 25'u64]:
    let encoded = Zakura.u64Witness(value)
    for index in 0 ..< encoded.len:
      valueWitness[offset + index] = encoded[index]
    offset += encoded.len
  let valueInstances = Zakura.encodeInstances(
    zcValueConservation, 9,
    [Zakura.u64ToField(30'u64), Zakura.u64ToField(0x5a4b3c2d'u64)]
  )

  emitLifecycle("initial_snapshot", "snapshot", "none", 0'u32, 0'u32,
    liveHandles = 0, cacheStateNote = "after main benchmark; k=8,9,11 used",
    maxLinearPages = maxLinearPages)

  var handles: array[4, ZakuraPreparedKeys]
  var handleInfo: array[4, tuple[circuit: string, id: ZakuraCircuit, k: uint32,
    witness: seq[byte], instances: ZakuraInstances]]
  handleInfo[0] = ("cubic", zcCubic, 8'u32, @cubicWitness, cubicInstances)
  handleInfo[1] = ("cubic", zcCubic, 8'u32, @cubicWitness, cubicInstances)
  handleInfo[2] = ("range-u64", zcRangeU64, 8'u32, @rangeWitness, rangeInstances)
  handleInfo[3] = ("value-conservation", zcValueConservation, 9'u32,
    valueWitness, valueInstances)

  var live = 0
  for index in 0 ..< 4:
    let info = handleInfo[index]
    let prepStart = nowNs()
    handles[index] = Zakura.prepare(info.id, info.k)
    let prepMs = elapsedMs(prepStart)
    inc live
    let paramsArtifactBytes = Zakura.paramsArtifact(info.k).len
    emitLifecycle(
      "open_handle_" & $(index + 1), "prepare", info.circuit,
      uint32(ord(info.id)), info.k, slot = index + 1, slotValid = true,
      liveHandles = live, paramsArtifactBytes = paramsArtifactBytes,
      paramsArtifactValid = true, prepareMs = prepMs,
      cacheStateNote = "expected hit based on main-benchmark k use (params cache not introspected)",
      maxLinearPages = maxLinearPages)
    let proveStart = nowNs()
    let proof = Zakura.prove(handles[index], info.witness, info.instances)
    let proveMs = elapsedMs(proveStart)
    sampleLinearMemory(maxLinearPages)
    if proof.bytes.len == 0:
      fail("lifecycle: empty proof")
    let verifyStart = nowNs()
    let ok = Zakura.verify(handles[index], proof, info.instances)
    let verifyMs = elapsedMs(verifyStart)
    sampleLinearMemory(maxLinearPages)
    if not ok:
      fail("lifecycle: verify failed")
    emitLifecycle(
      "prove_verify_handle_" & $(index + 1), "prove_verify", info.circuit,
      uint32(ord(info.id)), info.k, slot = index + 1, slotValid = true,
      liveHandles = live, paramsArtifactBytes = paramsArtifactBytes,
      paramsArtifactValid = true, proveMs = proveMs, verifyMs = verifyMs,
      verifyOk = true, verifyOkValid = true,
      cacheStateNote = "same prepared handle as open_handle step",
      maxLinearPages = maxLinearPages)

  for index in countdown(3, 0):
    let info = handleInfo[index]
    handles[index].release()
    dec live
    emitLifecycle(
      "release_handle_" & $(index + 1), "release", info.circuit,
      uint32(ord(info.id)), info.k, slot = index + 1, slotValid = true,
      liveHandles = live,
      cacheStateNote = "handle released; params cache entry remains per documented cache policy",
      maxLinearPages = maxLinearPages)

  emitLifecycle("after_release_snapshot", "snapshot", "none", 0'u32, 0'u32,
    liveHandles = 0,
    cacheStateNote = "all 4 handles released; cache entries are not observable via Nim API",
    maxLinearPages = maxLinearPages)

  # Cache eviction exercise: prepare k=8,9,10,11,12 with fresh cubic handles
  # and release each immediately.  Distinct k entries exercise the cache cap of
  # 4; the sequence ends with a revisit of k=8 and k=9.
  for kValue in [8'u32, 9'u32, 10'u32, 11'u32, 12'u32]:
    let prepStart = nowNs()
    let keys = Zakura.prepare(zcCubic, kValue)
    let prepMs = elapsedMs(prepStart)
    let paramsArtifactBytes = Zakura.paramsArtifact(kValue).len
    let kInstances = Zakura.encodeInstances(
      zcCubic, kValue, [Zakura.cubicOutput(cubicX)])
    let proof = Zakura.prove(keys, cubicWitness, kInstances)
    if proof.bytes.len == 0 or not Zakura.verify(keys, proof, kInstances):
      fail("lifecycle: cache exercise prove/verify failed at k=" & $kValue)
    sampleLinearMemory(maxLinearPages)
    keys.release()
    emitLifecycle(
      "cache_prepare_k" & $kValue, "cache_prepare", "cubic", 1'u32, kValue,
      liveHandles = 0, paramsArtifactBytes = paramsArtifactBytes,
      paramsArtifactValid = true, prepareMs = prepMs,
      cacheStateNote = "prepare+prove+verify in cache-eviction sequence k=8,9,10,11,12; " &
        "hit/miss/eviction inferred from documented LRU cap 4, not introspected",
      maxLinearPages = maxLinearPages)

  for kValue in [8'u32, 9'u32]:
    let prepStart = nowNs()
    let keys = Zakura.prepare(zcCubic, kValue)
    let prepMs = elapsedMs(prepStart)
    let paramsArtifactBytes = Zakura.paramsArtifact(kValue).len
    let kInstances = Zakura.encodeInstances(
      zcCubic, kValue, [Zakura.cubicOutput(cubicX)])
    let proof = Zakura.prove(keys, cubicWitness, kInstances)
    if proof.bytes.len == 0 or not Zakura.verify(keys, proof, kInstances):
      fail("lifecycle: cache revisit prove/verify failed at k=" & $kValue)
    sampleLinearMemory(maxLinearPages)
    keys.release()
    emitLifecycle(
      "cache_revisit_k" & $kValue, "cache_revisit", "cubic", 1'u32, kValue,
      liveHandles = 0, paramsArtifactBytes = paramsArtifactBytes,
      paramsArtifactValid = true, prepareMs = prepMs,
      cacheStateNote = "revisit after k=8..12 sequence; cache state inferred from documented LRU cap 4, not introspected",
      maxLinearPages = maxLinearPages)

  emitLifecycle("final_snapshot", "snapshot", "none", 0'u32, 0'u32,
    liveHandles = 0,
    cacheStateNote = "lifecycle probe complete; params cache not cleared by API",
    maxLinearPages = maxLinearPages)

proc main() =
  let runs = effectiveCount("ZAKURA_BENCH_RUNS", ZakuraBenchRuns)
  let warmup = effectiveCount("ZAKURA_BENCH_WARMUP", ZakuraBenchWarmup)
  if runs < 20:
    fail("zakuraBenchRuns must be >= 20 for evidence (got " & $runs & ")")
  if warmup < 2:
    fail("zakuraBenchWarmup must be >= 2 for evidence (got " & $warmup & ")")

  # Keep the shared sha256 FFI root linked and verified in both targets.
  if sha256Hex("abc") !=
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad":
    fail("sha256 KAT mismatch")

  var results: seq[Measurement] = @[]

  # 1) cubic k=8 (full ZK representative statement; first prepare in process)
  let cubicX = Zakura.u64ToField(3'u64)
  let cubicOutput = Zakura.cubicOutput(cubicX)
  let cubicInstances = Zakura.encodeInstances(zcCubic, 8, [cubicOutput])
  let cubicWitness = Zakura.fieldWitness(cubicX)
  results.add measure(
    "cubic",
    zcCubic,
    8'u32,
    "private cubic input x satisfies public y = x^3 + x + 5 over Pasta Fp",
    cubicWitness,
    cubicInstances,
    runs,
    warmup,
  )

  # 2) poseidon-preimage k=8
  let preimageFirst = Zakura.u64ToField(7'u64)
  let preimageSecond = Zakura.u64ToField(11'u64)
  let preimageDigest =
    Zakura.poseidonPreimageDigest([preimageFirst, preimageSecond])
  let preimageInstances =
    Zakura.encodeInstances(zcPoseidonPreimage, 8, [preimageDigest])
  let preimageWitness =
    Zakura.preimageWitness(preimageFirst, preimageSecond)
  results.add measure(
    "poseidon-preimage",
    zcPoseidonPreimage,
    8'u32,
    "private two-field Poseidon preimage matches public Pasta Fp digest",
    preimageWitness,
    preimageInstances,
    runs,
    warmup,
  )

  # 3) range-u64 k=8
  let amount = 1_234_567_890'u64
  let rangeField = Zakura.u64ToField(amount)
  let rangeInstances = Zakura.encodeInstances(zcRangeU64, 8, [rangeField])
  let rangeWitness = Zakura.u64Witness(amount)
  results.add measure(
    "range-u64",
    zcRangeU64,
    8'u32,
    "private u64 amount is range-constrained and matches public Fp value",
    rangeWitness,
    rangeInstances,
    runs,
    warmup,
  )

  # 4) value-conservation k=9 (2-in/2-out, 10 + 20 = 5 + 25)
  var valueWitness = newSeq[byte](32)
  var offset = 0
  for value in [10'u64, 20'u64, 5'u64, 25'u64]:
    let encoded = Zakura.u64Witness(value)
    for index in 0 ..< encoded.len:
      valueWitness[offset + index] = encoded[index]
    offset += encoded.len
  let valueInstances = Zakura.encodeInstances(
    zcValueConservation,
    9,
    [Zakura.u64ToField(30'u64), Zakura.u64ToField(0x5a4b3c2d'u64)],
  )
  results.add measure(
    "value-conservation",
    zcValueConservation,
    9'u32,
    "private 2-in/2-out u64 values satisfy conservation and public sum",
    valueWitness,
    valueInstances,
    runs,
    warmup,
  )

  # 5) merkle-membership-32 k=11
  let merkleLeaf = Zakura.u64ToField(0x1234'u64)
  var merkleSiblings: array[32, array[32, byte]]
  var merkleDirections: array[32, byte]
  for index in 0 ..< 32:
    merkleSiblings[index] = Zakura.u64ToField(uint64(index + 7))
    merkleDirections[index] = (if index mod 2 == 0: 1'u8 else: 0'u8)
  let merkleRoot = Zakura.merkleRoot(merkleLeaf, merkleSiblings, merkleDirections)
  let merkleWitness =
    Zakura.merkleWitness(merkleLeaf, merkleSiblings, merkleDirections)
  let merkleInstances = Zakura.encodeInstances(zcMerkleMembership, 11, [merkleRoot])
  results.add measure(
    "merkle-membership-32",
    zcMerkleMembership,
    11'u32,
    "private depth-32 Poseidon Merkle path matches public root",
    merkleWitness,
    merkleInstances,
    runs,
    warmup,
  )

  # 6) range-u128 k=9
  let rangeU128Low = 0x12345678'u64
  let rangeU128High = 1'u64 shl 36
  let rangeU128Field = Zakura.u128ToField(rangeU128Low, rangeU128High)
  let rangeU128Witness = Zakura.u128Witness(rangeU128Low, rangeU128High)
  let rangeU128Instances =
    Zakura.encodeInstances(zcRangeU128, 9, [rangeU128Field])
  results.add measure(
    "range-u128",
    zcRangeU128,
    9'u32,
    "private u128 amount is range-constrained and matches public Fp value",
    rangeU128Witness,
    rangeU128Instances,
    runs,
    warmup,
  )

  # 7) conditional-select k=8
  let condA = Zakura.u64ToField(3'u64)
  let condB = Zakura.u64ToField(7'u64)
  let condWitness = Zakura.conditionalSelectWitness(condA, condB, 1'u8)
  let condInstances = Zakura.encodeInstances(zcConditionalSelect, 8, [condB])
  results.add measure(
    "conditional-select",
    zcConditionalSelect,
    8'u32,
    "private a,b,bit=1 select public out=b over Pasta Fp",
    condWitness,
    condInstances,
    runs,
    warmup,
  )

  # 8) equality-nonzero k=8
  let eqValue = Zakura.u64ToField(1'u64)
  let eqWitness = Zakura.equalityNonzeroWitness(eqValue, eqValue, eqValue)
  let eqInstances = Zakura.encodeInstances(
    zcEqualityNonzero, 8, [Zakura.u64ToField(1'u64), Zakura.u64ToField(1'u64)]
  )
  results.add measure(
    "equality-nonzero",
    zcEqualityNonzero,
    8'u32,
    "private a=b=1 with inverse 1 proves public equal=1 and nonzero=1 flags",
    eqWitness,
    eqInstances,
    runs,
    warmup,
  )

  # 9) note-commitment k=8
  let noteDomain = Zakura.u64ToField(0x5a4b'u64)
  let noteOwner = Zakura.u64ToField(0x1234_5678'u64)
  let noteRandomness = Zakura.u64ToField(0x99'u64)
  let noteAmount = 42'u64
  let noteCommitment =
    Zakura.noteCommitment(noteDomain, noteAmount, noteOwner, noteRandomness)
  let noteWitness =
    Zakura.noteCommitmentWitness(noteAmount, noteOwner, noteRandomness)
  let noteInstances = Zakura.encodeInstances(
    zcNoteCommitment, 8, [noteOwner, noteDomain, noteCommitment]
  )
  results.add measure(
    "note-commitment",
    zcNoteCommitment,
    8'u32,
    "private note opening matches public owner, domain and Poseidon commitment",
    noteWitness,
    noteInstances,
    runs,
    warmup,
  )

  # 10) nullifier k=8
  let ownerSecret = Zakura.u64ToField(0xabcd'u64)
  let nullifierValue = Zakura.nullifier(noteDomain, noteCommitment, ownerSecret)
  let nullifierWitness = Zakura.nullifierWitness(noteCommitment, ownerSecret)
  let nullifierInstances =
    Zakura.encodeInstances(zcNullifier, 8, [noteDomain, nullifierValue])
  results.add measure(
    "nullifier",
    zcNullifier,
    8'u32,
    "private commitment and owner secret match public domain and Poseidon nullifier",
    nullifierWitness,
    nullifierInstances,
    runs,
    warmup,
  )

  # 11) arbitrary-depth-merkle k=11
  let arbDepth = 3'u8
  let arbLeaf = Zakura.u64ToField(0x77'u64)
  var arbSiblings: array[32, array[32, byte]]
  var arbDirections: array[32, byte]
  for index in 0 ..< 32:
    arbSiblings[index] = Zakura.u64ToField(uint64(index + 11))
    arbDirections[index] = 0'u8
  arbSiblings[0] = Zakura.u64ToField(11'u64)
  arbSiblings[1] = Zakura.u64ToField(12'u64)
  arbSiblings[2] = Zakura.u64ToField(13'u64)
  arbDirections[0] = 1'u8
  arbDirections[2] = 1'u8
  let arbRoot =
    Zakura.arbitraryMerkleRoot(arbLeaf, arbSiblings, arbDirections, uint32(arbDepth))
  let arbWitness =
    Zakura.arbitraryMerkleWitness(arbDepth, arbLeaf, arbSiblings, arbDirections)
  let arbInstances = Zakura.encodeInstances(
    zcArbitraryDepthMerkle, 11,
    [arbRoot, Zakura.u64ToField(uint64(arbDepth))]
  )
  results.add measure(
    "arbitrary-depth-merkle",
    zcArbitraryDepthMerkle,
    11'u32,
    "private depth-3 padded Merkle path matches public root and depth",
    arbWitness,
    arbInstances,
    runs,
    warmup,
  )

  # 12) u128-conservation k=11 (ID12; 7 + 11 = 5 + 13 with domain commitment)
  let u128K = 11'u32
  let u128Domain = Zakura.u64ToField(0x5a4b3c2d'u64)
  let u128TotalIn = Zakura.u128ToField(18'u64, 0'u64)
  let u128TotalOut = Zakura.u128ToField(18'u64, 0'u64)
  let u128Commitment = Zakura.u128ConservationCommitment(
    u128Domain,
    7'u64, 0'u64, 11'u64, 0'u64, 5'u64, 0'u64, 13'u64, 0'u64,
  )
  let u128Witness = Zakura.u128ConservationWitness(
    u128Domain,
    7'u64, 0'u64, 11'u64, 0'u64, 5'u64, 0'u64, 13'u64, 0'u64,
  )
  let u128Instances = Zakura.encodeInstances(
    zcU128Conservation, u128K,
    [u128TotalIn, u128TotalOut, u128Domain, u128Commitment]
  )
  results.add measure(
    "u128-conservation",
    zcU128Conservation,
    u128K,
    "private 2-in/2-out u128 values satisfy conservation and domain-bound statement commitment",
    u128Witness,
    u128Instances,
    runs,
    warmup,
  )

  if results.len != 12:
    fail("expected 12 benchmark cases")

  echo "circuit\tk\tprepare_ms\tprove_p50_ms\tprove_p95_ms\tverify_p50_ms\tverify_p95_ms\tproof_bytes\tpublic_bytes\tinvalid_p50_ms"
  for item in results:
    echo item.circuit, "\t", $item.k, "\t", ms3(item.prepareMs), "\t",
      ms3(item.proveP50Ms), "\t", ms3(item.proveP95Ms), "\t",
      ms3(item.verifyP50Ms), "\t", ms3(item.verifyP95Ms), "\t",
      $item.proofBytes, "\t", $item.publicInstancesBytes, "\t",
      ms3(item.invalidVerifyP50Ms)
  for item in results:
    echo "ZAKURA_BENCH_JSON ", item.toJsonLine(runs, warmup)

  if getEnv("ZAKURA_BENCH_LIFECYCLE") == "1":
    runLifecycle()

  echo "WASI_TESTS_EXECUTED 1"
  echo "WASI_TESTS_FAILED 0"

main()
