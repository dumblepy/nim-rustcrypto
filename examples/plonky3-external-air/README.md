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
| `halo2_kzg_migration` | `10 / 1` | K4 migration of the legacy Halo2 KZG/BN254 multi-instance fixture: flattened multi-public copy constraints, `advice1 = 2 * advice0` gate, explicit 16-bit range decomposition |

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

`halo2_kzg_migration` re-expresses the legacy Halo2 KZG/BN254 multi-instance
fixture (`tests/fixtures/halo2_kzg_bn254_multi_v1.hex`) as a HidingFRI external
AIR with its own pinned descriptor and descriptor digest. Its four public fields
are the two logical instance columns flattened in the fixed order
`[instance0_value0, instance0_value1, instance1_value0, instance1_value1]`, i.e.
the fixture values `[1, 2, 2, 4]`. The first two rows of `advice0`/`advice1`
are copy-constrained to those fields, a pinned current-row selector gate
enforces `advice1 = 2 * advice0` on every row, and an explicit in-AIR 16-bit
bit decomposition (equivalent to the legacy 16-bit range lookup table) bounds
`advice0` and the copied public values. The witness carries only the private
starting values `advice0_start` and `advice1_start`; `build_trace` derives all
128 rows. The old `RCH2P1`/`RCH2V1`/`RCH2I1` params, verifying key, proof and
instance bytes are rejected by the new `RCP3PRF2`/`RCP3PUB2` structural parser;
no legacy BN254 `Fr` artifact is reinterpreted.

## Tests

```sh
cd examples/plonky3-external-air
cargo test --locked --test spend_u128_prf
cargo test --locked --test spend_u128_prf_matrix
cargo test --locked --test spend_u128_prf_ffi
cargo test --locked --test spend_u128
cargo test --locked --test prf
cargo test --locked --release --test halo2_kzg_migration
cargo test --locked --release --features verify-only --test halo2_kzg_migration
cargo check --locked --lib
cargo check --locked --lib --features verify-only
cargo check --locked --target wasm32-unknown-unknown --lib
```

The crate is experimental, has not been independently audited and must not be
used for production asset custody.
