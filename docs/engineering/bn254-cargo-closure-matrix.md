# BN254 Cargo closure matrix

`ci/test_migration_priority.sh` runs the following graph matrix with Cargo's
locked resolution. Each row is evaluated for the Rust host triple,
`wasm32-wasip1`, and `wasm32-unknown-unknown`, once with
`normal,build,features` and once with `normal,build,dev,features` edges.
A graph is a dependency boundary check, not a claim that a profile builds or
runs on every target.

| Cargo options | Purpose |
| --- | --- |
| default | Standard distribution |
| no-default: full | Explicit standard distribution |
| no-default: minimal | Minimal base |
| no-default: minimal,plonky3; minimal,zakura | Independent proof families |
| no-default: minimal,groth16-bls12381; minimal,groth16-bls12381-prover | BLS verifier and prover |
| no-default: full,plonky3; full,plonky3-verify-only | Plonky3 runtime profiles |
| no-default: full,zakura; full,zakura-verify-only | Zakura runtime profiles |
| no-default: full,groth16-bls12381; full,groth16-bls12381-prover | BLS runtime profiles |
| no-default: full,bulletproofs-r1cs-poc | Bulletproofs runtime profile |
| no-default: full,lean-vm; full,lean-vm-verify-only | Native Lean profiles; graph only on Wasm |
| no-default: minimal,bn254; full,bn254 | Standalone and coexistence |

The full feature includes the retained Plonky2 implementation. Lean runtime is
native-only (`ci/test_lean.sh`); graph inspection on Wasm does not extend that
support. Other target-specific runtime and final-link support is defined by the
S1/S2/S3 profile runners. The closure gate itself runs the 108-cell graph
matrix (18 profiles x 3 targets x 2 edge sets), inverse-graph checks, and the
native `minimal,bn254` `cargo check`; the remaining `cargo check` (three
targets x `minimal,bn254` / `full,bn254`) and native `full,bn254` `cargo test`
are separate commands, not implied by the gate exit code (see below). Inverse
dependency graphs must contain only `ark-bn254` and the root package; all
non-BN254 rows must exclude `ark-bn254`. Retired backend packages are forbidden
in every row. Shared arkworks dependencies remain allowed.

The closure gate itself runs as `bash ci/test_migration_priority.sh` (graph
logs are written under `build/ci-cargo-closure/`). The compile and
library-test checks are separate commands, run from
`/application/rustcrypto-ffi`:

```sh
host="$(rustc -vV | sed -n 's/^host: //p')"
for target in "$host" wasm32-wasip1 wasm32-unknown-unknown; do
  for features in minimal,bn254 full,bn254; do
    cargo check --locked --target "$target" --no-default-features --features "$features" --lib
done
done
cargo test --locked --target "$host" --no-default-features --features full,bn254 --lib
```
