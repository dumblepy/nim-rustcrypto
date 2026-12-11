# Groth16/BLS12-381 ICP + WASI verifier (experimental)

Minimal verify-only adapter for the experimental canonical Groth16/BLS12-381
profile (`RCCIRB2` circuit, `RCG16B2P` proof envelope, `RCG16B2V` verifying
key). It is modeled on `examples/groth16-ic-verifier`, but **does not replace or
modify the legacy Groth16/BN254 adapter**.

> Status: experimental. Not a production approval. There is no ceremony,
> audited setup, or key-provenance claim here. BLS12-381 is a conditional
> classical-cryptography candidate, not a post-quantum guarantee.

## Pinned verifying key

The complete `RCG16B2V` envelope is compiled in from the file path in
`GROTH16_BLS12381_APPROVED_VK`:

```sh
GROTH16_BLS12381_APPROVED_VK=/absolute/path/verifying-key.bin \
  cargo build --locked --release --target wasm32-unknown-unknown
```

The build fails closed when the variable is unset or the file is missing.
Pinning a file only selects *which* key this adapter trusts. It does **not**
prove that the key was produced by an approved ceremony. The deployer must get
the VK from an independently approved source and pin its digest out of band.
The proof embeds a `vk_digest` and `circuit_digest`, but those are consistency
bindings only; they cannot make an attacker-supplied key trustworthy.

Deleted revision-1 envelopes (`RCG16B1P`, `RCG16B1V`, `RCCIRB1`, codec version
1) are rejected fail-closed by the core verifier. There is no compatibility
fallback, version sniffing, or conversion path.

The repository fixture under `tests/fixtures/groth16_bls12381_v1.hex` is a
development fixed-seed fixture (v2 envelopes) and must never be used for real
assets.

## ICP request/reply

The only exported canister update method is `verify` (no prove, setup, keygen,
or secret-RNG root is linked):

```text
request  = 276-byte proof || ordered canonical 32-byte BE Fr public inputs
reply    = i32 status LE || u64 verifier instructions LE || u32 memory pages LE
```

Malformed lengths (short proof, non-multiple-of-32 input tail, more than 256
public inputs) are rejected before curve decoding or pairing. The core verifier
then checks the envelope magic/version/profile, circuit and VK digests,
canonical compressed points, canonical field elements, and finally the pairing
equation. The adapter cap is `MAX_ADAPTER_PUBLIC_INPUTS = 256`, so the T10/H3
PRF composite's 5 public inputs (2 roots, 2 PRF digests, 1 total) are handled
without any adapter change; the PRF web CI pins the matching T10 VK at build
time.

## WASI stdin verifier

The `groth16_bls12381_verify_stdin` bin uses the same pinned VK and the same
verification function. Build it for `wasm32-wasip1` and feed two hex lines:

```text
<proof hex>
<public inputs hex>
```

Exit 0 means the pinned key accepted the proof. It is useful for CI smoke tests
and has no prover interface.

## Build

```sh
cargo check --locked
cargo build --locked --release --target wasm32-unknown-unknown   # canister
cargo build --locked --release --target wasm32-wasip1 \
  --bin groth16_bls12381_verify_stdin                            # WASI verifier
```

Both builds need `GROTH16_BLS12381_APPROVED_VK` pointing at a complete
`RCG16B2V` envelope. The canister is only meaningful on
`wasm32-unknown-unknown`.
