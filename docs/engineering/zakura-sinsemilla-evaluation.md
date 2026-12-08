# Sinsemilla native evaluation (Zakura namespace)

Status: **native-cost evaluation only** (2026-12-08). No Sinsemilla circuit
profile or Merkle membership proof is adopted. This note does not claim
Sinsemilla is faster in-circuit, in WASM, in a browser, or on ICP.

## What was measured

- `examples/zakura_sinsemilla_poc.rs` (feature `zakura`).
- `halo2_gadgets::sinsemilla::primitives::HashDomain` (`zakura-halo2-gadgets`
  4.0.0 → `zakura-sinsemilla` 4.0.0), domain `zaku-sinsemilla-poc`.
- A deterministic 32-level zero-padded Merkle chain over `pasta::Fp`, hashing
  two 255-bit field encodings per level.
- The same 32-level zero-padded chain using the Poseidon path already used by
  the built-in Merkle circuits (`poseidon_preimage_digest`).
- Host: Linux x86_64 container, release profile, 7 runs after one warmup (latest measurement 2026-12-08).

## Observed (single run, 5 iterations)

| chain | min µs | median µs | output |
|---|---:|---:|---|
| Sinsemilla 32-level | 1869.21 | 1965.95 | `0x2b10fa3e…6768b` |
| Poseidon 32-level | 964.46 | 1082.01 | `0x2e525653…9f5cb` |

The roots differ, as expected for different hash functions. The Sinsemilla
path was slower on this host/run for the chosen encoding. These are microbench
numbers, not proof-system benchmarks, and are not statistically robust.

## Why no Sinsemilla circuit profile

- The upstream Sinsemilla *chip* is configured with Orchard-style fixed
  domains/tables and a `K`-dependent generator table. Adding a generic profile
  requires deciding domain separation, bit-length/table policy, message
  encoding, and circuit row/CPU cost.
- A Merkle membership Sinsemilla circuit must match the same logical statement
  as the Poseidon profile (leaf, 32 siblings, direction bits, root) but with a
  different PCS/circuit layout. This iteration did not implement or audit that
  chip composition.
- `zakura-sinsemilla` is compiled transitively via `zakura-halo2-gadgets`; no
  public `Sinsemilla` profile/circuit id was added.

## Reproduction

```bash
cd /application/rustcrypto-ffi
ZAKURA_SINSEMILLA_RUNS=5 cargo run --locked --release \
  --no-default-features --features zakura --example zakura_sinsemilla_poc
```

## Not proven

- No Sinsemilla proof or verification roundtrip.
- No circuit constraint count, prover time, proof size, PK/VK size, WASM, ICP,
  or browser measurement.
- No claim that Sinsemilla should replace Poseidon for the built-in Merkle
  profiles. Any such decision needs a same-statement circuit PoC, table/K
  design, negative tests, and an ADR.
