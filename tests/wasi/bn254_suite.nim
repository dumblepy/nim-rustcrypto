## Shared standalone delta suite entrypoint for the opt-in BN254 profile.
##
## Compiled with `-d:rustcryptoBn254` on both Native and WASI. Rather than
## re-running the unchanged common `tests/test_algorithm.nim` modules, this
## entrypoint imports only the standalone BN254 codec/curve test sources and
## the cross-profile contracts that every target/profile validates:
##   * standalone BN254 field codec (8 cases)
##   * standalone BN254 Fr + G1/G2 validation (9 cases)
##   * field profile codec contract (12 cases)
##   * shared test inventory contract (6 cases)
## Total: 35 cases on both Native and WASI.

import ./summary_formatter
import ../algorithm/test_bn254
import ../algorithm/test_bn254_field
import ../algorithm/test_field_profile
import ../wasi/test_inventory
