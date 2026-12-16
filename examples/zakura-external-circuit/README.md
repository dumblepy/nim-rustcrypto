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

**NOT MEASURED.** No performance, audit, or production-security claim is made
for this circuit. It is an experimental consumer example.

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

## Target suitability (R08, updated by S03 2026-12-12)

This crate registers external circuits at compile time, so P2 has **no** C ABI,
Nim, JS, WASI or ICP registration path. The measured target behaviour is:

| target | status | evidence |
|---|---|---|
| native linux-x86_64 | PASS | `cargo check --locked --lib`; `cargo test --locked --test two_path_u128_prf` (14 passed, 90.37s), `--test two_path_u128` (10 passed), `--test prf` (8 passed / 1 ignored), `--test prf_independent_kat` (6 passed) |
| wasm32-unknown-unknown | PASS (compile only) | `cargo check --locked --target wasm32-unknown-unknown --lib` (13.55s) and `cargo build --locked --release --target wasm32-unknown-unknown --lib` (1m00s) |
| wasm32-wasip1 | PASS (compile only) | `cargo check --locked --target wasm32-wasip1 --lib` (15.43s) |
| Nim / C ABI | NOT SUPPORTED | external circuits are Rust compile-time only; no `rustcrypto_zakura_*` external-circuit root and no Nim binding |
| Node WASM / Browser Worker | NOT SUPPORTED | no external-circuit wasm-bindgen adapter; the built-in `zakura-web` adapter exposes only the library circuits |
| ICP verify-only | NOT SUPPORTED | no external-circuit canister entry point |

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

## Runtime adapters (S05, 2026-12-12) — supersedes the NOT SUPPORTED table above

The compile-time `ApprovedCircuit` registration is now wrapped by minimal
consumer-side adapters; `rustcrypto-ffi` still owns no external-circuit root and
the core archive bundle is unchanged.

| target | status | entry point |
|---|---|---|
| native C ABI | **PASS** | `src/ffi.rs` → `zakura_external_{two_path_u128,prf,prf_unit}_{prepare,prove,verify,verify_pinned,instances}` in `target/release/libzakura_external_circuit.a` |
| Nim Native/WASI | **PASS** | example-local Nim wrappers + same-source Native and wasm32-wasip1 `nim/external_consumer.nim`; see T06c section below |
| Node WASM | **PASS** | `examples/zakura-external-circuit-wasm` + `web/zakura-external-circuit/smoke.mjs` |
| Browser Worker | **PASS** | `web/zakura-external-circuit/worker.mjs`, real headless Chromium, no COOP/COEP |
| WASI verify-only | **PASS** | `examples/zakura-external-circuit-wasi`, Node WASI preview1 |
| ICP verify-only | **BUILD PASS / RUNTIME BLOCKED** | canister builds and exports only verify/init/release; `canister_init` k=14 keygen does not finish in the local PocketIC time budget |

```sh
bash ci/test_zakura_external_runtime.sh /tmp/zakura-external-artifacts
```

Measured on this host (single-thread wasm): witness 2320 B, public 228 B,
proof 7744 B, k=14; Node/Worker prepare ≈68 s / ≈75 s, prove ≈41 s / ≈39 s,
verify ≈0.6 s; linear memory ≈555 MB. These are smoke timings, not performance
evidence. See
[docs/engineering/pasta-prf-target-runtime.md](../../docs/engineering/pasta-prf-target-runtime.md)
for commands, raw results, negatives, archive ownership and the ICP blocker.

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
the reverse proof-direction verification. It requires the pinned Rust/Nim/WASI
toolchain and fails closed on missing tools, fixtures, roots or proof checks.
`ci/test_wasi_profiles.sh` invokes this gate in the S2 environment (where WASI
SDK/Wasmer are configured), leaving the Native-only `ci/test_zakura.sh` gate
independent of WASI environment variables. Historical Node/Browser/ICP adapter
sources are not part of the current test gate; experimental / not audited / no
production claim remains.
