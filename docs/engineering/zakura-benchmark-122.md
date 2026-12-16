# Zakura/Pasta Native and Wasmer/WASI benchmark evidence (#122 P2)

Status: **local container measurement evidence only** (2026-12-16). This is
not an acceptance gate, not a production SLO, not an external audit, and not a
cryptographic security proof. It does not claim Browser, browser Worker,
`wasm32-unknown-unknown` runtime, or ICP/canister performance. The profile
remains experimental and production-blocked until independent review.

## Scope and method

The same Nim source, `tests/wasi/zakura_bench.nim`, runs on Native
Linux x86_64 and on `wasm32-wasip1` under pinned Wasmer. It uses only the
public `rustcrypto/algorithm/zakura` Nim API and stdout. There are no
target-specific assertions or target-specific circuits; only the JSON
`target` tag is selected at compile time. Both targets use the same reviewed
built-in profile (`vesta-fp`/Pasta Fp, Vesta IPA, profile id 1, codec 1,
Blake2b transcript) and the same statements, witnesses, and security target
(the #122 classical-128-bit design target; transparent, not post-quantum).

Measured statements:

| circuit | id | k | statement/fixture (synthetic, no real assets) |
|---|---:|---:|---|
| `cubic` | 1 | 8 | private `x` satisfies public `y = x^3 + x + 5` over Pasta Fp (full-ZK representative) |
| `poseidon-preimage` | 2 | 8 | private two-field preimage matches the public Pasta Poseidon digest |
| `range-u64` | 3 | 8 | private u64 amount is range-constrained and matches the public Fp value |
| `value-conservation` | 4 | 9 | private 2-in/2-out u64 values satisfy conservation and public sum (`10 + 20 = 5 + 25`) |

Procedure per circuit:

1. Measure cold `prepare` (deterministic keygen) for a fresh handle. The first
   circuit (`cubic`) is also the first prepare in a fresh process. Subsequent
   k=8 circuits share the process-local deterministic params cache; k=9 first
   appears at `value-conservation`. `prepare_ms` is therefore a fresh-handle
   prepare time, true cold-process only for the first k use as noted.
2. Run `warmup = 2` prove/verify iterations and require `verify` and
   `verifyPinned` to return true.
3. Run `runs = 20` prove/verify iterations. Every measured proof is verified;
   any false verification fails the process.
4. Compute p50/p95 by nearest-rank over sorted samples:
   `rank = ceil(pct * n / 100)`, `index = max(0, min(n - 1, rank - 1))`.
   Raw JSONL also records min/max.
5. For invalid-proof rejection cost, flip the last byte of the last valid
   proof and run `runs = 20` `verify` calls. Every call must return `false`
   without raising; accepted or exception-throwing tampered proofs fail.
6. Record proof and canonical public-instances envelope byte lengths, params/
   VK/PK digests, and witness byte length only. Witness contents are never
   logged.

`params_artifact_bytes` is the strict wrapper public params artifact
(`RCZKURPS`) length for the same `k` (16,516 bytes for k=8, 32,900 bytes for
k=9). Upstream `zakura-halo2-proofs` 4.0.0 still exposes no canonical VK/PK
wire format, so VK/PK artifact sizes are unavailable; params remain identified
by `params_digest` as well. Proof and public instance envelope bytes are
measured directly. Native peak RSS is the process-wide peak for the single
Native benchmark process covering all four circuits (not per-circuit). WASI
linear memory was not separately measured because `ci/test_wasi.sh` does not
expose Wasmer process/linear-memory counters; the Wasm module size is recorded
instead.

No security constraints are weakened by this harness: it uses the built-in
reviewed circuits at their profile k values (`k=8`/`k=9`), never adds a test
or benchmark proving path, never lowers constraints, and writes no witness or
secret material.

## Environment and provenance

- Container: Ubuntu x86_64, kernel `7.0.0-42-generic`, 8 logical CPUs
  (AMD EPYC Processor with IBPB). Shared container without CPU pinning or
  resource isolation; timings are noisy.
- Base commit: `b794225b27cd704cedef6c08872eba473486ffbf`
- `rustcrypto-ffi/Cargo.lock` SHA-256:
  `ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672`
- Nim 2.2.12 (`Nim Compiler Version 2.2.12 [Linux: amd64]`)
- Rust/Cargo 1.99.1 (`rustc 1.99.1 (58cf8f9c3 2026-10-13)`,
  `cargo 1.99.1 (5f94df478 2026-08-27)`), host triple
  `x86_64-unknown-linux-gnu`
- Wasmer 7.6.0 (`wasmer 7.6.0`)
- WASI SDK 35 (`35.0+m`, LLVM/clang `23.1.6-wasi-sdk`)
- Features `full,zakura`, archive profile label `zakura`, policy `any`
- Python 3 used for WASI runner checks, JSONL validation, and Native RSS
  fallback (`/usr/bin/time` was not installed in this container).

## Reproduction

```sh
cd /application
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
bash ci/bench_zakura_native_wasi.sh
```

Default output:

- Raw JSONL: `docs/engineering/zakura-benchmark-122.jsonl` (Native and WASI
  records tagged, 8 records = 4 circuits x 2 targets)
- Script stdout: summary table and peak RSS/Wasm size lines.

Overrides (all still enforce `runs >= 20`, `warmup >= 2`):

- `ZAKURA_BENCH_122_OUT` — JSONL output path.
- `ZAKURA_BENCH_122_RUNS` — default 20.
- `ZAKURA_BENCH_122_WARMUP` — default 2.

The script validates pinned toolchains through `ci/lib/wasi_toolchain.sh`,
builds both `wasm32-wasip1/zakura` and `linux-x86_64/zakura` bundles via
`ci/build_test_archives.sh`, compiles/runs the Native Nim source with
`-d:release`, and runs the WASI source through `ci/test_wasi.sh --contract-only
--no-prepare-archives --timeout 300`. It fails closed on missing/mismatched
tools, failed build/run, missing or invalid output, zero cases, verification
failure, or Native/WASI statement/security/digest mismatch. There is no
Node/JS fallback and no skip switch.

Note on defines: `ci/test_wasi.sh --nim-define` currently accepts define names
without values, so the WASI build uses the suite's compile-time defaults
(`ZakuraBenchRuns = 20`, `ZakuraBenchWarmup = 2`) and receives the requested
counts via Wasmer environment (`--env ZAKURA_BENCH_RUNS=...`,
`ZAKURA_BENCH_WARMUP=...`). The Native build receives both `-d:` defines and
the same runtime environment. Both targets enforce runs >= 20 and warmup >= 2
and write `runs`/`warmup` into every record.

Rust FFI probe validation (separate Native-only probe, not the same-source
Native/WASI comparison):

```sh
cd /application
bash ci/bench_zakura.sh
```

This defaults to `ZAKURA_BENCH_RUNS=20`, `ZAKURA_BENCH_WARMUP=2`, prints the
human table, and writes strict JSONL (one object per circuit, no comment
lines) to `ZAKURA_BENCH_OUT` (default
`docs/engineering/zakura-benchmark-latest.jsonl`).

## Measured results — same-source Native vs Wasmer/WASI

Both targets exited 0. Valid proofs verified 20/20 per circuit per target
(plus 2 warmup prove/verify/pinned checks per circuit); tampered proofs were
rejected (`false`, no exception) 20/20 per circuit per target. Native and WASI
records matched exactly on statement, scheme/security fields, circuit id/k,
proof bytes, public bytes, witness bytes, and params/VK/PK digests.

### Warm prove/verify (ms, nearest-rank p50/p95)

| target | circuit | k | prepare_ms | prove p50 | prove p95 | verify p50 | verify p95 | proof_B | public_B | params_artifact_B |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| native | cubic | 8 | 31.627 | 21.267 | 28.270 | 1.795 | 2.690 | 1440 | 68 | 16516 |
| native | poseidon-preimage | 8 | 13.755 | 26.246 | 30.800 | 2.055 | 2.997 | 2240 | 68 | 16516 |
| native | range-u64 | 8 | 6.101 | 25.323 | 44.084 | 2.108 | 4.428 | 1664 | 68 | 16516 |
| native | value-conservation | 9 | 51.626 | 48.761 | 56.491 | 2.890 | 3.823 | 2880 | 100 | 32900 |
| wasi | cubic | 8 | 392.839 | 326.917 | 362.977 | 24.648 | 29.063 | 1440 | 68 | 16516 |
| wasi | poseidon-preimage | 8 | 250.198 | 458.155 | 531.048 | 27.674 | 35.405 | 2240 | 68 | 16516 |
| wasi | range-u64 | 8 | 68.370 | 298.779 | 325.683 | 24.848 | 28.239 | 1664 | 68 | 16516 |
| wasi | value-conservation | 9 | 1038.019 | 721.863 | 772.492 | 37.738 | 50.278 | 2880 | 100 | 32900 |

All WASI warm prove/verify p95 values are below the branch's 5 s design
reference value on this host (maximum observed 772.492 ms for
`value-conservation` prove p95), but this is a local container observation,
not a production guarantee.

### Invalid-proof rejection cost (ms)

Tampering flips the final proof byte; all 20 invalid verifies per circuit
returned `false` without raising.

| target | circuit | invalid p50 | invalid p95 |
|---|---|---:|---:|
| native | cubic | 1.766 | 2.337 |
| native | poseidon-preimage | 1.840 | 2.651 |
| native | range-u64 | 1.834 | 2.492 |
| native | value-conservation | 2.322 | 3.180 |
| wasi | cubic | 24.825 | 27.278 |
| wasi | poseidon-preimage | 26.050 | 29.887 |
| wasi | range-u64 | 25.201 | 28.977 |
| wasi | value-conservation | 39.760 | 46.620 |

### Sizes, memory, and digests

- Native peak RSS: `16284` KiB, measured with Python
  `resource.getrusage(RUSAGE_CHILDREN).ru_maxrss` (Linux KiB) for the single
  Native benchmark process covering all four circuits. Source recorded in
  `peak_rss_source`; `/usr/bin/time` was unavailable.
- WASI peak memory: not separately measured (`peak_rss_kib: null`, explicit
  `memory_scope`/`peak_rss_source` fields in JSONL). Wasm module bytes:
  `5,561,674`. Native benchmark binary bytes: `10,758,552`.
- Public params artifact size (`RCZKURPS`, wrapper): 16,516 bytes for k=8 and
  32,900 bytes for k=9, identical on both targets. Canonical VK/PK serialized
  artifact sizes remain unavailable in upstream 4.0.0; digests are recorded
  instead and are identical across Native/WASI:
  - k=8 `params_digest`:
    `d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64`
  - k=9 `params_digest`:
    `6bb978302285e92849d21d11a87fcad80ed54c70b7cfec5c071effd180aeebbf`
  - Each circuit's `vk_digest` and `pk_digest` are in the raw JSONL; they
    match between Native and WASI (`grep '"target":"native"'` vs wasi).
- Proof bytes include the canonical proof envelope; public instance bytes
  include the canonical `RCZKURIN` instances envelope.

## Raw JSONL schema

`docs/engineering/zakura-benchmark-122.jsonl` has one JSON object per line
with `schema = "zakura-bench-122-v1"`, `record = "circuit"`, `target` =
`native` or `wasi`, statement/fixture/security fields
(`scheme`, `curve_field`, `profile_id`, `security_target_bits`,
`security_model`, `full_zk`, `circuit`, `circuit_id`, `circuit_version`, `k`,
`domain_rows`, `statement`, witness/instance shape), `warmup`, `runs`,
`prepare_ms`, prove/verify p50/p95/min/max, invalid-proof p50/p95 and
`invalid_proof_rejected: true`, `proof_bytes`, `public_instances_bytes`,
`params_artifact_bytes`, params/VK/PK digests, provenance (`commit`,
`cargo_lock_sha256`, host/Nim/Rust/Cargo/Wasmer/WASI SDK), sizes
(`wasm_bytes`, `native_binary_bytes`), and peak-memory fields with explicit
source/scope.

## Rust FFI probe results (Native-only, separate probe)

`bash ci/bench_zakura.sh` validation run exited 0 with 11 JSONL records
(`runs=20`, `warmup=2`, strict JSONL validated before writing):

| circuit | k | prepare_ms | prove p50 | prove p95 | verify p50 | verify p95 | proof_B | public_B |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| cubic | 8 | 75.51 | 55.32 | 86.53 | 3.37 | 8.15 | 1440 | 68 |
| poseidon-preimage | 8 | 27.43 | 47.16 | 58.51 | 2.68 | 8.47 | 2240 | 68 |
| range-u64 | 8 | 7.69 | 36.54 | 69.74 | 2.83 | 5.42 | 1664 | 68 |
| range-u128 | 9 | 78.31 | 46.99 | 62.85 | 2.87 | 10.76 | 1728 | 68 |
| value-conservation | 9 | 16.27 | 88.20 | 114.80 | 4.59 | 10.03 | 2880 | 100 |
| merkle-membership-32 | 11 | 341.96 | 203.21 | 275.10 | 8.35 | 15.20 | 3072 | 68 |
| conditional-select | 8 | 8.69 | 34.01 | 46.02 | 2.54 | 10.30 | 1984 | 68 |
| equality-nonzero | 8 | 8.05 | 32.45 | 42.00 | 2.06 | 3.38 | 2432 | 100 |
| note-commitment | 8 | 24.32 | 44.69 | 54.12 | 2.81 | 3.49 | 2752 | 132 |
| nullifier | 8 | 28.78 | 49.17 | 69.26 | 3.03 | 6.02 | 2656 | 68 |
| arbitrary-depth-merkle | 11 | 208.10 | 253.84 | 319.00 | 9.24 | 20.43 | 3744 | 100 |

The Rust probe JSONL now includes `prove_p95_ms`/`verify_p95_ms`,
`public_instances_bytes`, `warmup`/`runs`, `params_artifact_bytes`, and
PK digests. It remains a separate Native-only Rust FFI measurement; the
Native/WASI same-Nim-source evidence above is the #122 cross-target evidence.

## Interpretation and limitations

- These are single-container, unisolated measurements taken during one run on
  2026-12-16; run-to-run noise and shared host load are expected. Do not treat
  individual numbers as stable SLAs.
- Cold prepare caveat: each circuit uses a fresh prepared-key handle, but only
  the first k use in the process is cold with respect to the process-local
  params cache. `cubic` is the fresh-process cold prepare; `value-conservation`
  is the first k=9 prepare in the same process.
- WASI is wasm32-wasip1 executed by pinned Wasmer 7.6.0 in the same container;
  this is not Browser, Node, Worker, `wasm32-unknown-unknown`, or ICP evidence.
  WASI linear memory and Wasmer process RSS were not measured separately.
- No multi-threaded/Native parallel, Udon, Bento, or orbits speedup claim is
  made; this is the single-thread baseline.
- This is local peer evidence, not an independent security audit or production
  approval. Experimental/production-blocked status is unchanged.
