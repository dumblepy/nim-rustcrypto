## Native Nim-side benchmark for the canonical H3 keyed-sponge PRF circuit.
##
## This measures the canonical Groth16/BLS12-381 prover through the Nim wrapper:
## one `RCCIRB2` circuit with a single tag-9 PRF operation, one setup, then
## repeated prove/verify round trips. It is a regression/performance harness,
## not an independent KAT, audit, or production approval.
##
## Usage:
##   nim r --hints:off --warnings:off --path:src \
##     ci/groth16_bls12381_prf_bench.nim
##
## `RUNS` (default 20, minimum 1) and `WARMUP` (default 2, minimum 2) are read
## from the environment. The JSON result uses the same field names as the Rust
## benches where possible; p50/p95 are computed from the measured samples only.

import std/[algorithm, monotimes, os, strutils, times]

import ../src/rustcrypto/algorithm/[
    common, groth16_bls12381, groth16_bls12381_prover,
]

const
  ## H3 PRF KAT for key = 1, domain = 2, context = 3. The Rust vector is
  ## canonical little-endian; this is the same value as canonical 32-byte
  ## big-endian for `parseFrHex`.
  PrfKatHex =
    "5085d7ca2c1e620672c2da442fd6c6b2181d660231c7ac75eebac0dd305a9048"

proc fr(value: int): Groth16Bls12381Fr =
  Groth16Bls12381.parseFrHex("00".repeat(31) & toHex(value, 2))

proc percentile(sorted: seq[float]; p: float): float =
  if sorted.len == 0:
    return 0.0
  let index = int(p * float(sorted.len - 1) + 0.5)
  sorted[min(max(index, 0), sorted.high)]

proc envCount(name: string; default: int; minimum: int): int =
  let raw = getEnv(name)
  result = default
  if raw.len > 0:
    try:
      result = parseInt(raw)
    except ValueError:
      result = default
  result = max(result, minimum)

proc main() =
  let runs = envCount("RUNS", 20, 1)
  let warmup = envCount("WARMUP", 2, 2)

  var circuit = Groth16Bls12381Prover.circuit(1, 3)
  let domain = circuit.privateInput(0)
  let key = circuit.privateInput(1)
  let context = circuit.privateInput(2)
  let digest = circuit.prf(domain, key, context)
  circuit.enforceEqual(digest, circuit.publicInput(0))

  let started = getMonoTime()
  let keys = Groth16Bls12381Prover.setup(circuit)
  let setupMs = (getMonoTime() - started).inMicroseconds.float / 1000.0

  let inputs = [Groth16Bls12381.parseFrHex(PrfKatHex)]
  var witness = [fr(2), fr(1), fr(3)]

  var samples: seq[float] = @[]
  for iteration in 0 ..< (warmup + runs):
    let start = getMonoTime()
    let proof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, inputs, witness
    )
    let elapsed = (getMonoTime() - start).inMicroseconds.float / 1000.0
    doAssert Groth16Bls12381.verify(keys.verifyingKey, proof, inputs)
    if iteration >= warmup:
      samples.add(elapsed)

  Groth16Bls12381Prover.clearWitness(witness)
  samples.sort()

  echo "{\"kind\":\"result\",\"runtime\":\"nim\",\"air\":\"RCCIRB2/H3/prf\",",
    "\"runs\":", runs, ",\"warmup\":", warmup,
    ",\"setup_ms\":", setupMs,
    ",\"prove_ms_p50\":", percentile(samples, 0.5),
    ",\"prove_ms_p95\":", percentile(samples, 0.95),
    ",\"all_samples_verified\":true}"

main()
