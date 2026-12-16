## Root Nim test modules shared by Native and WASI.
##
## `tests/test_algorithm.nim` is executed through `shared_suite.nim`. This
## entrypoint adds the remaining auto-discovered root modules that are not
## imported by `tests/test_algorithm.nim`.

import ./summary_formatter
import ../test_bitcoin
import ../test_ethereum
import ../test_jwt
import ../test_lightning
