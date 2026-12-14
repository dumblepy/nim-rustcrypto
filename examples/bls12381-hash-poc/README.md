# bls12381-hash-poc (H0d isolated PoC)

Isolated proof-of-concept for the **Neptune / Filecoin Poseidon** hash profile over
the BLS12-381 scalar field (`blstrs::Scalar` / `ark_bls12_381::Fr`).

This crate exists only to produce engineering evidence for
[ADR-0115](../../docs/adr/ADR-0115-bls12381-hash-profile-review.md) (H0d). It is
**not** part of `rustcrypto-ffi`, has no product API, no archive/feature wiring,
and does not change HP-5 status (HP-5 remains `unsupported`).

## What this PoC checks

- Exact Filecoin/Neptune profile: arity 2, width 3, `R_F = 8`, `R_P = 55`,
  quintic S-box (`alpha = 5`), domain tag 3, `HashType::MerkleTree`.
- Native Neptune output for a fixed `[1, 2]` vector, recorded as a
  **self-generated / upstream-parameter** value (not an independent KAT).
- bellpepper R1CS synthesis (`poseidon_hash_allocated`, `poseidon_hash_num`)
  and native/circuit equality.
- A custom bellpepper `ConstraintSystem` that mirrors allocations and
  constraints live into an arkworks `ConstraintSystemRef<Fr>`.
- Wrong expected output rejection inside the arkworks R1CS.
- Canonical scalar boundaries: `0`, `1`, `p-1` accepted; `p`, `p+1` rejected
  (not silently reduced); scalar/Fr roundtrips.

## Layout

- `src/lib.rs` — field conversion helpers, native hash helper, `ArkBridge`.
- `tests/neptune_poc.rs` — the four evidence tests.
- `Cargo.lock` — committed exact dependency versions.

## Run

```sh
cd examples/bls12381-hash-poc
cargo test --locked
```

Expected: 4 integration tests pass (`src/lib.rs` has no unit tests, doc-tests 0).
See `docs/engineering/h0d-neptune-poc.md` for measured values and the full
scope/non-claims.

## Non-claims

This is PoC evidence only. It does not prove production readiness, audit
coverage, independent third-party KAT conformance, WASM/FFI compatibility,
performance limits, Merkle32/PRF support, or maintainer approval of any hash
profile. The pinned audit/independent-KAT work is tracked separately.
