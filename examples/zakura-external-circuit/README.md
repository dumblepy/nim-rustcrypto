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
- No BN254/Zcash compatibility, no runtime circuit loading, no Nim/JS external
  circuit registration.
- The circuit id and digest are example values; a real application must pick a
  unique id/version and pin the digest out of band.
