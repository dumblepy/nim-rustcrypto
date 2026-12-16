## Shared delta suite entrypoint for the opt-in BN254 legacy profile.
##
## Compiled with `-d:rustcryptoBn254Legacy` on both Native and WASI. Rather
## than re-running the unchanged common `tests/test_algorithm.nim` modules,
## this entrypoint imports only the legacy profile shared test sources and
## the cross-profile contracts that every target/profile validates:
##   * field group: BN254 field, Poseidon, Poseidon2 and umbrella (22 cases)
##   * legacy group: BN254 curve, Groth16, PLONK, Halo2*, separation (70 cases)
##   * field profile codec contract (12 cases)
##   * shared test inventory contract (6 cases)
##   * Groth16 prover is Native-only (4 cases; excluded on wasm32)
## Total: Native 114 cases / WASI 110 cases.

import ./summary_formatter
import ../algorithm/test_bn254_field
import ../algorithm/test_poseidon
import ../algorithm/test_poseidon2
import ../algorithm/test_poseidon2_umbrella
import ../algorithm/test_bn254
import ../algorithm/test_groth16
import ../algorithm/test_plonk
import ../algorithm/test_halo2
import ../algorithm/test_halo2_multi
import ../algorithm/test_halo2_umbrella
import ../algorithm/test_halo2_ipa
import ../algorithm/test_halo2_ipa_umbrella
import ../algorithm/test_zkp_scheme_separation
import ../algorithm/test_field_profile
import ../wasi/test_inventory
when not defined(wasm32):
  import ../algorithm/test_groth16_prover
