## lean PQ micro-benchmarks (branch 106).
##
## Run after `ci/test_lean.sh` has produced the lean archive bundle:
##   nim c -r --path:src -d:rustcryptoLean -d:release ci/bench_lean.nim
##
## Counts can be overridden with `-d:AggregateCount=16` and
## `-d:XmssSignCount=8` (the constants use Nim's `intdefine` naming).
## Aggregation is expensive; the default keeps one proof.
import std/[algorithm, monotimes, os, sequtils, strutils, times]

import rustcrypto/algorithm/lean_sphincs
import rustcrypto/algorithm/lean_xmss
import rustcrypto/algorithm/lean_vm

const
  AggregateCount {.intdefine.} = 1
  XmssSignCount {.intdefine.} = 4

proc nowUs(): int64 =
  getMonoTime().ticks div 1_000

proc peakRssKiB(): int64 =
  ## Linux VmHWM. Other platforms report -1.
  if not fileExists("/proc/self/status"):
    return -1
  for line in lines("/proc/self/status"):
    if line.startsWith("VmHWM:"):
      for token in line.splitWhitespace:
        try:
          return int64(parseInt(token))
        except ValueError:
          discard
  -1

proc report(label: string; samples: seq[int64]; bytes = -1) =
  if samples.len == 0:
    return
  var sorted = samples
  sorted.sort()
  let mean = sorted.foldl(a + b, 0'i64) div int64(sorted.len)
  let p50 = sorted[sorted.len div 2]
  let p95 = sorted[min(sorted.len - 1, (sorted.len * 95) div 100)]
  var line = label & ": n=" & $samples.len & " mean=" & $mean & "us p50=" &
    $p50 & "us p95=" & $p95 & "us"
  if bytes >= 0:
    line.add " bytes=" & $bytes
  echo line

proc digest(seed: byte): LeanSphincsMessageDigest =
  var raw: array[32, byte]
  for i in 0 ..< raw.len:
    raw[i] = byte((int(seed) + i) and 0xff)
  LeanSphincsMessageDigest.fromBytes(raw)

proc main() =
  var keygen, sign, verify: seq[int64]
  var sigBytes = 0

  for i in 0 ..< 4:
    var seedRaw: array[32, byte]
    for j in 0 ..< seedRaw.len:
      seedRaw[j] = byte((i * 31 + j * 7) and 0xff)
    let seed = LeanSphincsSeed.fromBytes(seedRaw)
    let t0 = nowUs()
    let sk = LeanSphincs.privateKeyFromSeed(seed)
    let t1 = nowUs()
    let pk = LeanSphincs.publicKey(sk)
    let t2 = nowUs()
    let msg = digest(byte(i))
    let sig = LeanSphincs.sign(msg, sk)
    let t3 = nowUs()
    doAssert LeanSphincs.verify(msg, pk, sig)
    let t4 = nowUs()
    keygen.add(t1 - t0 + (t2 - t1))
    sign.add(t3 - t2)
    verify.add(t4 - t3)
    sigBytes = sig.toBytes().len

  report("leanSphincs keygen+pk", keygen)
  report("leanSphincs sign", sign)
  report("leanSphincs verify", verify, sigBytes)

  let storeRoot = getTempDir() / "rustcrypto-lean-bench-xmss"
  removeDir(storeRoot)
  let store = openStateStore(storeRoot)
  var xseedRaw: array[32, byte]
  for i in 0 ..< xseedRaw.len:
    xseedRaw[i] = byte(i * 3 + 1)
  var xsk = LeanXmss.privateKeyFromSeed(seedFromBytes(xseedRaw), store)
  let xpk = LeanXmss.publicKey(xsk)
  var xsign, xverify: seq[int64]
  var xSigBytes = 0
  for i in 0 ..< max(1, XmssSignCount):
    let xmsg = messageFromBytes(digest(byte(i)).toBytes())
    let t0 = nowUs()
    let xsig = LeanXmss.sign(xmsg, xsk)
    let t1 = nowUs()
    doAssert LeanXmss.verify(xmsg, xpk, xsig)
    let t2 = nowUs()
    xsign.add(t1 - t0)
    xverify.add(t2 - t1)
    xSigBytes = signatureBytes(xsig).len
  close(xsk)
  removeDir(storeRoot)
  report("leanXmss sign", xsign)
  report("leanXmss verify", xverify, xSigBytes)

  var benchSeed: array[32, byte]
  for i in 0 ..< benchSeed.len:
    benchSeed[i] = 7
  let sk = LeanSphincs.privateKeyFromSeed(LeanSphincsSeed.fromBytes(benchSeed))
  let pk = LeanSphincs.publicKey(sk)
  var signed: seq[LeanSphincsSignedMessage]
  for i in 0 ..< max(1, AggregateCount):
    var msgRaw: array[32, byte]
    for j in 0 ..< msgRaw.len:
      msgRaw[j] = byte((i * 13 + j) and 0xff)
    let msg = LeanSphincsMessageDigest.fromBytes(msgRaw)
    let sig = LeanSphincs.sign(msg, sk)
    signed.add(LeanSphincsSignedMessage(
      claim: LeanSphincsClaim(publicKey: pk, message: msg), signature: sig))

  LeanVM.setup(0)
  when defined(leanBenchLowMemory):
    LeanVM.setLowMemory(true)
  var claims: seq[LeanSphincsClaim]
  for item in signed:
    claims.add item.claim
  let t0 = nowUs()
  var proof = LeanVM.aggregate([], signed)
  let t1 = nowUs()
  doAssert LeanVM.verify(proof, [], claims)
  let t2 = nowUs()
  let proofBytes = proof.toBytes()
  echo "leanVM aggregate n=" & $signed.len & " prove=" & $(t1 - t0) &
    "us verify=" & $(t2 - t1) & "us proofBytes=" & $proofBytes.len &
    " peakRssKiB=" & $peakRssKiB()
  close(proof)

main()
