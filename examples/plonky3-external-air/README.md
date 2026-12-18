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
| `halo2_kzg_migration` | `10 / 2` | current common multi statement migration of the legacy Halo2 KZG/BN254 fixture: 256 rows, flattened multi-public copy constraints, `advice1 = 2 * advice0` gate, next-row progression, explicit 16-bit range decomposition (the `(10, 1)` 128-row source/fixture is historical and not registered) |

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
statement as a HidingFRI external AIR with its own pinned descriptor and
descriptor digest. Legacy fixture bytes are retained only as inert rejection
vectors under `tests/inert_negative/` (never linked or interpreted). The current revision
is `(10, 2)`: 256 logical rows with the two logical instance columns flattened
in the fixed order `[instance0_value0, instance0_value1, instance1_value0,
instance1_value1]`, i.e. the fixture values `[1, 2, 2, 4]`. The first two rows
of `advice0`/`advice1` are copy-constrained to those fields, a pinned
current-row selector gate enforces `advice1 = 2 * advice0` on every row, a
next-row transition enforces `advice0[r+1] = advice0[r] + 1` for rows
`0..=254`, and an explicit in-AIR 16-bit bit decomposition (equivalent to the
legacy 16-bit range lookup table) bounds `advice0` and the copied public
values. The witness carries only the private starting values `advice0_start`
and `advice1_start`; `build_trace` derives all 256 rows. The historical
128-row `(10, 1)` source and fixture are preserved but not registered or
dispatched. The old `RCH2P1`/`RCH2V1`/`RCH2I1` params, verifying key, proof and
instance bytes are rejected by the new `RCP3PRF2`/`RCP3PUB2` structural parser;
no legacy BN254 `Fr` artifact is reinterpreted.

## FRI migration Nim consumer API / fixture

`nim/halo2_kzg_migration_fri.nim` is the consumer-owned typed marker for AIR
`(10, 2)`. It reuses the example provider (`Plonky3Backend[Plonky3ExampleProvider]`,
`linkRustCryptoArchive("plonky3_app")`) and exposes `inspect`,
`validatePublicValues`, `validateProof`, prover-only `prove`, `verify`,
`verifyPinned` (caller descriptor-digest pin), and `expectedPublicValues`
(independent four-field `RCP3PUB2` encoding). Every verification independently
hashes the linked canonical descriptor manifest and checks the profile/AIR
identity, schema names/order and limits against the reviewed descriptor pin
`35ef189838515e8df3e99c7116bec10ebcd82ed6fe2cd579d1c6bb9c15ad003d` before
running the verifier; proof bytes or an untrusted inspect result are never used
as approval. The checked-in fixture lives in
`tests/fixtures/halo2_kzg_migration/fri/{v1,v2,manifest.json}` (public-only;
no witness, proving key or legacy BN254 bytes) and is embedded by
`nim/halo2_kzg_migration_fri_fixture.nim` for identical Native and WASI bytes.

The shared Native/WASI prover suite is
`tests/algorithm/test_halo2_kzg_migration_fri.nim` (WASI wrapper
`tests/wasi/halo2_kzg_migration_fri_suite.nim`). The same verification body is
shared with the official `plonky3-app-verify-only` suite
`tests/algorithm/test_halo2_kzg_migration_fri_verify_only.nim` (WASI wrapper
`tests/wasi/halo2_kzg_migration_fri_verify_only_suite.nim`; 9 checked-in cases
per target including the compile-time prove-absence and deterministic repeated
verification capability case). The fresh proof exchange is
`tests/interop/halo2_kzg_migration_fri_interop.nim`. The verify-only Bare Wasm
probe is `nim/halo2_kzg_migration_fri_bare_probe.nim` (link-only, never
executed); it links the example-local generated schemaVersion 2 manifest
(`nim/generate_halo2_kzg_migration_fri_manifest.py`,
`nim/resolve_halo2_kzg_migration_fri_manifest.py`) through the reusable
`ci/build_wasm.sh --local-manifest/--local-resolver` route. Run them with:

```sh
bash ci/test_halo2_kzg_migration_fri.sh
bash ci/test_proof_interop.sh --profile halo2-kzg-migration-fri
```

## Tests

```sh
cd examples/plonky3-external-air
cargo test --locked --test spend_u128_prf
cargo test --locked --test spend_u128_prf_matrix
cargo test --locked --test spend_u128_prf_ffi
cargo test --locked --test spend_u128
cargo test --locked --test prf
cargo test --locked --release --test halo2_kzg_migration
cargo test --locked --release --test halo2_kzg_migration_ffi
cargo test --locked --release --features verify-only --test halo2_kzg_migration
cargo test --locked --release --features verify-only --test halo2_kzg_migration_ffi
cargo check --locked --lib
cargo check --locked --lib --features verify-only
cargo check --locked --target wasm32-unknown-unknown --lib
```

The crate is experimental, has not been independently audited and must not be
used for production asset custody.
