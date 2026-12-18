# Inert negative vectors (Halo2 KZG migration)

These files are inert negative vectors copied from the retired Halo2 KZG/BN254
fixtures. They are **never linked, decoded, converted, reduced, or reinterpreted**
as Pasta/IPA artifacts. The Rust and Nim rejection tests only assert that the
new `RCZKUR*` profile rejects these `RCH2*` bytes (and raw legacy fields) as
proofs, instances, params, or witnesses.

They are deliberately isolated from `tests/fixtures/halo2_kzg_migration/`
(current v1/v2 migration fixtures) and from the deleted retired fixture set.
No retired Rust/Nim modules, Cargo features, defines, archives, or scripts are
required to read them.
