# Inert negative vectors (PLONK migration)

This file is an inert negative vector copied from the retired PLONK/BN254
fixture (`RCPLK1` verifying key, genshi proof, BN254 `Fr` input). It is
**never linked, decoded, converted, reduced, or reinterpreted** as a
Pasta/Zakura IPA artifact. Rust and Nim rejection tests only assert that the
new `RCZKUR*` profiles reject these legacy bytes as proofs, instances, params,
or witnesses.

It is deliberately isolated from `tests/fixtures/plonk_bn254_migration/`
(current migration fixtures). No retired Rust/Nim modules, Cargo features,
defines, archives, or scripts are required to read it.
