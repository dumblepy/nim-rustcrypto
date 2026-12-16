# Zakura external circuit example (experimental)

A standalone Cargo crate that registers a small Pasta circuit with the
`rustcrypto-ffi` Zakura namespace at **compile time** through the common
external adapter. It does not modify any `rustcrypto-ffi` source file and does
not add a circuit to the library.

```sh
cd examples/zakura-external-circuit
cargo test --locked
```

## What it demonstrates

- `SquareCircuit` (`y = x^2` over `halo2_proofs::pasta::Fp`):
  - one private witness `x` encoded as a canonical 32-byte big-endian `Fp`,
  - one public instance `y`,
  - a selector gate `s * (x * x - y)`,
  - deterministic `without_witnesses()` layout and `Default`.
- `ApprovedCircuit` with an app-owned profile:
  - external circuit id `0x2_0001` (`>= EXTERNAL_CIRCUIT_ID_BASE`),
  - version `1`, `k` range 8..=10, one instance column with one value,
  - a non-zero app-owned `circuit_digest`.
- `from_witness` rejects wrong lengths and non-canonical field encodings before
  the prover runs.

The test uses only public APIs: `prepare_external`, `encode_external_instances`,
`prove_external`, `registry::verify`, `registry::release`. It covers the valid
roundtrip, a wrong public output, a wrong private witness, a non-canonical
witness, a tampered proof, and stale-handle rejection.

## Two-path Merkle32 / u128 circuit

`src/two_path_u128.rs` implements a second compile-time external circuit
(`circuit_id = 0x2_0002`, version `1`) that combines:

- two independent Merkle32 membership paths with one shared public root,
- private leaves, `2 x 32` siblings and `2 x 32` direction bits,
- four private u128 amounts `[in0, in1, out0, out1]`,
- 2-in/2-out value conservation including a public fee,
- in-circuit direction booleans, Poseidon `P128Pow5T3` hashing through the
  common `halo2_gadgets` chip, 16-bit limb range checks, checked additions and
  carry constraints.

Public instances (one column, four values): `[root, total_in, total_out, fee]`.
Witness (2256 bytes):
`path0 || path1 || in0 || in1 || out0 || out1 || sum_in_carries || sum_out_carries`,
where each path is `leaf[32] || sibling[32][32] || direction[32]`. Amounts are
little-endian `u128`; carries are eight bytes per addition.

```sh
cargo test --locked --test two_path_u128
cargo test --locked
```

The test covers the honest prepare/prove/verify roundtrip plus wrong root,
wrong total/fee, u128 overflow/underflow, non-boolean direction, tampered proof
and stale-handle rejection. The circuit needs `k = 14` because it runs 64
Poseidon permutations; the profile accepts `k = 14..=15`.

`0x2_0002` and `0x2_0003` are **heavy opt-in external profiles** (ADR-0129).
T08/T17/T18 Native/WASI measurements are recorded in the engineering docs;
Native default multicore formal candidate prove p50/p95 was 1.40/1.85 s and
1.56/1.78 s, while T08 single-worker baseline was 7.12/7.71 s and 7.77/8.47 s
and WASI serial was 38.0/41.1 s. The 5 s warm p95 reference is not an SLO and is
exceeded by single-worker/WASI paths. Circuit ID/version/digest/k/fixture pins
are unchanged. **No production SLO, audit, or production-security claim** is
made; this remains an experimental consumer example.

## Field-native PRF (experimental)

`src/prf.rs` implements the Pasta `Fp` **keyed sponge with secret capacity**
used by the H3 field-native workstream. It reuses the existing upstream
`P128Pow5T3` permutation (width 3, rate 2, capacity lane `state[2]`) and does
not add constants, a new permutation, or reduced rounds.

- initial state `[0, 0, key + CAPACITY_TAG]`,
- absorb `[domain, context]` into the two rate lanes,
- one permutation, output `state[0]`,
- `CAPACITY_TAG` is derived from the ASCII tag `"RCG-PASTA-PRF-CAP/v1"`,
- `validate_key` rejects `key = 0`, `key = -CAPACITY_TAG`, and the
  `ConstantLength<2>` Merkle-capacity collision.

`PrfCircuit` allocates `key`, `domain`, `context`, and `expected` as advice,
binds the capacity lane to the key in-circuit, and constrains the output to one
public instance value. Tests use `MockProver` for honest and invalid statements
and store self-generated native regression vectors (not third-party KATs).

```sh
cargo test --locked --test prf
```

See [docs/engineering/pasta-prf.md](../../docs/engineering/pasta-prf.md).
**Experimental, not audited, no production use.**

## Combined two-path / PRF×2 circuit (experimental)

`src/two_path_u128_prf.rs` adds a **new** circuit (`circuit_id = 0x2_0003`,
version `1`) that keeps the two-path Merkle32 / u128 / 2-in/2-out conservation
constraints and integrates two field-native keyed-sponge PRFs in the same
single proof. It does not change or reinterpret the existing `0x2_0002`
circuit.

- Public instances (one column, six values):
  `[root, total_in, total_out, fee, prf0, prf1]`.
- Witness (2320 bytes):
  the existing 2256-byte two-path witness followed by `key0 || key1`, where
  each key is a canonical **little-endian** `Fp`.
- `prf_i = PRF(key_i, PRF_DOMAIN, leaf_i)` with the same pinned
  `P128Pow5T3` keyed sponge and capacity tag as `src/prf.rs`. The context is
  the exact leaf cell that enters Merkle path `i`, so key/domain/context/output
  are all constrained in-circuit.
- `PRF_DOMAIN` is a fixed public constant derived from
  `"RCG-PASTA-T10-PRF-DOMAIN/v1"`; it is distinct from the capacity tag and
  the upstream Merkle domain.
- The circuit digest is `[0x9e; 32]`, a fresh setup pin for this circuit.

```sh
cargo test --locked --test two_path_u128_prf
```

The tests cover native `prf_native`/circuit agreement for both outputs,
honest `MockProver` and real prepare/prove/verify roundtrips, all six public
instance mutations, key/domain/context/sibling/direction/amount/carry
mutations, u128 overflow/underflow, non-canonical keys, wrong witness lengths
(including the old base length), tampered proofs and stale handles. Measured
`CircuitGates` metadata at `k = 14`: `custom_constraints=42`, `gates=17`.

A single `Fp` PRF output has a generic bound near `2^-127.5`; this is **not**
strict 128-bit security, and no multi-element digest is used by this P2
profile. See
[docs/engineering/pasta-prf-composite.md](../../docs/engineering/pasta-prf-composite.md).
**Experimental, not audited, no production use.**

## Why keys live in handles

Upstream `zakura-halo2-proofs` 4.0.0 exposes no public VK/PK serialization. The
adapter therefore keeps prepared keys in a bounded in-process handle table.
This example has **no** persistent key artifacts and cannot be used across
processes or cold starts. See `docs/zakura.md` and ADR-0105 for details.

## Scope and non-claims

- Experimental consumer example, **not audited**.
- No production use and no security, performance, or audit claim.
- The PRF in `src/prf.rs` is an experimental keyed-sponge construction with
  self-generated regression vectors only; there is no third-party KAT.
- No BN254/Zcash compatibility, no runtime circuit loading, and no built-in
  library registration of these external circuits. The Nim/C ABI wrappers stay
  example-local and link the consumer-owned staticlib through the example
  manifest; no JS/Worker/PocketIC runtime is part of the current test gate.
- The circuit id and digest are example values; a real application must pick a
  unique id/version and pin the digest out of band.

## Historical target suitability note (S03 2026-12-12, superseded)

The S03 table recorded the state before the consumer-owned adapters existed.
Its "no C ABI/Nim/WASI path" statements are **historical/superseded** by the
current gates below: the example now exposes 15 consumer-owned C ABI roots,
same-source Native/WASI Nim consumers for prover and verify-only paths, and
external Bare final-link validation (link-only, never executed). Node/Browser/
ICP runtime adapters are historical records under ADR-0126, not current test
entrypoints. Current library built-in coverage is 12 circuits; the external
example remains a separate consumer-owned 3-profile crate.

| target | historical S03 status | current status (2026-12-16) |
|---|---|---|
| native linux-x86_64 | PASS (Rust tests) | Rust tests + Native Nim consumer (`ci/test_zakura_external_nim.sh`) + verify-only consumer |
| wasm32-unknown-unknown | PASS (compile only) | verify-only/external Bare final link only (`ci/test_zakura_external_verifyonly.sh`); never executed |
| wasm32-wasip1 | PASS (compile only) | Wasmer 7.6.0 Native/WASI Nim prover and verify-only consumers (63 checks) |
| Nim / C ABI | NOT SUPPORTED at S03 | **SUPPORTED** via example-local Nim bindings and 15 C ABI roots; S03 "Nim not supported" is historical |
| Node WASM / Browser Worker | NOT SUPPORTED at S03 | historical adapters only; superseded by ADR-0126, not current gate |
| ICP verify-only | NOT SUPPORTED at S03 | existing canister examples link-only smoke; ICP/PocketIC runtime out of current gate |

`zakura-halo2-proofs` is now selected per target, mirroring `rustcrypto-ffi`:
native keeps `features = ["batch", "multicore"]`, wasm32 uses `["batch"]` only
(see `[target.'cfg(...)'.dependencies]` in `Cargo.toml`). The earlier
`maybe_rayon` / `current_num_threads` failure was a feature-selection issue, not
a constraint or witness defect, and no longer reproduces.

**Historical S03 note:** those wasm results were `cargo check`/`cargo build`
only at the time. The S05 runtime adapters and T06c Native/WASI Nim consumer
below supersede this for the local C ABI/Nim/WASI path; Browser/Node/ICP
adapters are not part of the current #128 local gate. See
[docs/engineering/pasta-wasm-target.md](../../docs/engineering/pasta-wasm-target.md).

The circuit is not linked into the core library or the `plonky3_app` bundle;
see `docs/engineering/p1-p2-prf-target-matrix.md` for the archive-isolation
checks and the full P1/P2 matrix.

## Runtime adapters (S05 2026-12-12, current status superseded by T16/T20)

The compile-time `ApprovedCircuit` registration is wrapped by minimal
consumer-side adapters; `rustcrypto-ffi` still owns no external-circuit root and
the core archive bundle is unchanged. The S05 table below includes historical
Node/Browser/Node-WASI/ICP records; under ADR-0126 those are **historical /
superseded**, not current test instructions or execution guarantees. Current
official gates are `ci/test_zakura_external_nim.sh` (Native↔WASI prover,
3 profiles / 15 roots, 9 parser-required external targets),
`ci/test_zakura_external_verifyonly.sh` (Native/WASI verify-only 63 checks each,
3 profiles, 15 ABI roots with prove stubs returning status 27, Bare link-only
with 12 non-prove roots GC'ing prove stubs; k=14 bounded timeout default 600 s),
`ci/validate_zakura_verifyonly_fixtures.py` (all-12 built-in fixture manifest),
and `ci/parse_zakura_external_log.py` (21 regression tests). External Bare is
link-only and is not an execution PASS.

| target | current status | entry point |
|---|---|---|
| native C ABI | **PASS** | `src/ffi.rs` → `zakura_external_{two_path_u128,prf,prf_unit}_{prepare,prove,verify,verify_pinned,instances}` in `target/release/libzakura_external_circuit.a` (15 roots) |
| Nim Native/WASI prover | **PASS** | example-local Nim wrappers + same-source Native and wasm32-wasip1 `nim/external_consumer.nim`; `ci/test_zakura_external_nim.sh` |
| Nim Native/WASI verify-only | **PASS (63 checks each)** | dedicated `nim/verifyonly_consumer.nim` with `-d:zakuraExternalVerifyOnly` + `nim/zakura_external_verifyonly_manifest.json`; `ci/test_zakura_external_verifyonly.sh` |
| Bare Wasm | **BUILD/LINK-ONLY** | verify-only staticlib + `bare/verifyonly_probe.rs` final link via rust-lld; 12 non-prove roots, prove stubs GC'd, not executed |
| Node WASM | **historical / superseded** | old `examples/zakura-external-circuit-wasm` + `web/zakura-external-circuit/smoke.mjs` records; not current gate |
| Browser Worker | **historical / superseded** | old `web/zakura-external-circuit/worker.mjs` Chromium records; not current gate |
| ICP verify-only | **historical / link-only** | existing canister examples build/link only; `canister_init` k=14 runtime blocker recorded in ADR-0125; ICP/PocketIC execution out of current gate |

```sh
cd /application
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/test_zakura_external_verifyonly.sh
```

The S05 single-thread Node/Worker timings (witness 2320 B, public 228 B,
proof 7744 B, prepare ≈68/75 s, prove ≈41/39 s, linear memory ≈555 MB) are
historical smoke timings, not current performance evidence. Current Native/WASI
measurements are in
[`zakura-benchmark-122-expanded.md`](../../docs/engineering/zakura-benchmark-122-expanded.md)
and [`zakura-profiling-optimization-122.md`](../../docs/engineering/zakura-profiling-optimization-122.md).

## Native/WASI Nim consumer gate (T06c, 2026-12-16)

The consumer-owned crate now exposes all three external profiles through
15 C ABI roots (five per profile) in the same `libzakura_external_circuit.a`:

- `0x2_0002` (`two-path-u128`, k=14, 4 public values):
  `zakura_external_two_path_u128_{prepare,prove,verify,verify_pinned,instances}`
- `0x2_0003` (`two-path-u128-prf`, k=14, 6 public values):
  `zakura_external_prf_{prepare,prove,verify,verify_pinned,instances}`
- `0x2_0004` (`prf`, k=8, 1 public value):
  `zakura_external_prf_unit_{prepare,prove,verify,verify_pinned,instances}`

These are consumer-owned example symbols, never built-in `rustcrypto_zakura_*`
external-circuit roots; the core archive bundle contains none of them. The core
`rustcrypto_zakura_release` / `rustcrypto_zakura_handle_digest` entry points come
from the normal manifest-linked core archive.

Nim bindings live under `nim/`: `zakura_external_two_path_u128.nim`,
`zakura_external_prf.nim`, `zakura_external_prf_unit.nim`, and the shared
type-first consumer `external_consumer.nim`. The same Nim source compiles and
runs on Native Linux x86_64 and wasm32-wasip1/Wasmer 7.6.0. It staticRead-embeds
the checked-in public fixtures under `tests/fixtures/zakura/external/` (with an
independent `manifest.json` pin), constructs deterministic synthetic witnesses
in memory (never written or logged), verifies fixtures and negatives, proves,
and exchanges fresh public proof files Native↔WASI in separate processes.

```sh
export WASI_SDK_PATH=${WASI_SDK_PATH:-/tmp/opencode/wasi-sdk}
export WASMER=${WASMER:-/tmp/opencode/wasmer-extract/bin/wasmer}
bash ci/test_zakura_external_nim.sh
```

The gate validates the fixture manifest and regenerates public fixtures via
`cargo run --example export_external_circuit_fixtures` to confirm pinned digests
and shapes, builds both target staticlibs, checks the exact 15-root symbol set,
checks core-archive isolation, then runs Native and WASI consumer processes and
the reverse proof-direction verification. `ci/test_zakura.sh` also runs all 9
required external Rust test targets through `ci/parse_zakura_external_log.py`
(including `descriptor_binding` for T01/T14 binding regressions); the parser
has 21 regression tests. It requires the pinned Rust/Nim/WASI toolchain and
fails closed on missing tools, fixtures, roots or proof checks.
`ci/test_wasi_profiles.sh` invokes the Native/WASI gates in the S2 environment
(where WASI SDK/Wasmer are configured), leaving Native-only
`ci/test_zakura.sh` independent of WASI environment variables.

T16 adds the dedicated **verify-only** consumer for these same 3 profiles:
`nim/verifyonly_consumer.nim` (same Nim source compiled for Native and
wasm32-wasip1) verifies public fixtures, pins, tamper/wrong-public/indices/
length/handle/profile negatives, prove-stub status 27 with unchanged output,
stale handle, and release. Native and WASI each pass 63 checks. The same
`ci/test_zakura_external_verifyonly.sh` run also checks the three target
verify-only archives expose the expected 15 ABI roots (prove stubs only), that
core archives contain no consumer-owned `zakura_external_*` roots and no
forbidden prover/secret-RNG symbols, and performs an external Bare
`wasm32-unknown-unknown` final link (12 non-prove roots retained, prove stubs
GC'd) without executing it. The library's built-in verify-only coverage is
separate: all 12 built-in circuits / 60 public fixture files + manifest, 9
Native/WASI Nim cases, and a 19-root / 1,819,567-byte Bare probe final link
(see [`zakura-verifyonly-coverage-122.md`](../../docs/engineering/zakura-verifyonly-coverage-122.md)).

Historical Node/Browser/ICP adapter sources and S05 Node/PocketIC measurements
are superseded by ADR-0126 and are not part of the current test gate. The
current scope is Native Rust/Nim, wasm32-wasip1/Wasmer execution, and Bare
link-only validation; experimental / not audited / not production-approved /
blocked for persistent VK/PK artifacts remains.
