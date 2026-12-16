## Shared delta suite entrypoint for the opt-in BN254 field-only profile.
##
## Compiled with `-d:rustcryptoBn254FieldOnly` on both Native and WASI. Rather
## than re-running the unchanged common `tests/test_algorithm.nim` modules,
## this entrypoint imports only the field-only shared test sources and the
## cross-profile contracts that every target/profile validates:
##   * field group: BN254 field, Poseidon, Poseidon2 and umbrella (22 cases)
##   * field profile codec contract (12 cases)
##   * shared test inventory contract (6 cases)
## Total: 40 cases on both Native and WASI.

import ./summary_formatter
import ../algorithm/test_bn254_field
import ../algorithm/test_poseidon
import ../algorithm/test_poseidon2
import ../algorithm/test_poseidon2_umbrella
import ../algorithm/test_field_profile
import ../wasi/test_inventory
