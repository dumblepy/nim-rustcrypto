# Inert negative vectors (Plonky3 migration tests)

These files are inert negative vectors copied from the retired Halo2 KZG/BN254
and PLONK/BN254 fixtures. They are **never linked, decoded, converted, reduced,
or reinterpreted** as Plonky3 application artifacts. The Rust rejection tests
only assert that the new `RCP3PRF2`/`RCP3PUB2` parser rejects these `RCH2*`,
`RCPLK1`, and raw legacy fields as proofs or public values.

They are deliberately isolated from the checked-in migration fixtures under
`tests/fixtures/{halo2_kzg_migration,plonk_bn254_migration}`. No retired
Rust/Nim modules, Cargo features, defines, archives, or scripts are required
to read them.
