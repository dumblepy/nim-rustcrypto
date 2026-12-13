# plonky3-external-air

External consumer AIRs for the experimental Plonky3 application profile. This
crate is example/consumer-owned: it is not part of the library registry.

## AIRs

| module | AIR id / revision | statement |
|---|---|---|
| `cubic` | example | cubic relation |
| `deposit`, `deposit_v2` | example | deposit fixtures |
| `merkle_pair` | example | ordered Merkle pairs |
| `spend`, `spend_v2` | example | spend fixtures |
| `spend_u128` | `6 / 1` | two depth-32 Merkle paths, shared root, u128 range, 2-in/2-out conservation |
| `spend_u128_prf` | `8 / 1` | `spend_u128` plus two Goldilocks full-digest multi-context PRFs in one AIR/proof |

`spend_u128_prf` composes the revision-3 multi-context PRF from
`application_prf` with the existing `spend_u128` relations. Its public values are
`context`, `root`, `total_input`, `total_output`, `fee`, `prf_0` and `prf_1`
(33 fields). The witness is the existing `spend_u128` witness followed by the
two 24-byte canonical PRF keys. Each lane's PRF context is the whole four-limb
leaf digest in canonical order (`leaf[0..4]`); no linear compression, truncation
or reordering is applied. The removed linear-compression composite `7 / 1` is
not registered and is rejected explicitly.

See `../../docs/engineering/goldilocks-spend-u128-prf.md` for the statement,
layouts, row schedule, measured proof/constraint figures and the experimental
security caveats.

## Tests

```sh
cd examples/plonky3-external-air
cargo test --locked --test spend_u128_prf
cargo test --locked --test spend_u128_prf_matrix
cargo test --locked --test spend_u128_prf_ffi
cargo test --locked --test spend_u128
cargo test --locked --test prf
cargo check --locked --lib
cargo check --locked --lib --features verify-only
cargo check --locked --target wasm32-unknown-unknown --lib
```

The crate is experimental, has not been independently audited and must not be
used for production asset custody.
