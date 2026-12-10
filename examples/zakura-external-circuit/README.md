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

## Why keys live in handles

Upstream `zakura-halo2-proofs` 4.0.0 exposes no public VK/PK serialization. The
adapter therefore keeps prepared keys in a bounded in-process handle table.
This example has **no** persistent key artifacts and cannot be used across
processes or cold starts. See `docs/zakura.md` and ADR-0105 for details.

## Scope and non-claims

- Experimental consumer example, **not audited**.
- No production use and no security, performance, or audit claim.
- PRF is not part of this example; it is only a plain squaring relation.
- No BN254/Zcash compatibility, no runtime circuit loading, no Nim/JS external
  circuit registration.
- The circuit id and digest are example values; a real application must pick a
  unique id/version and pin the digest out of band.
