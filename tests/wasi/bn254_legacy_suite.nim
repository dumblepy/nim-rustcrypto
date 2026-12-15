## WASI suite wrapper for the opt-in BN254 legacy profile.
##
## Compiled with `-d:rustcryptoBn254Legacy`; runs the same shared
## `tests/test_algorithm.nim` suites as Native legacy opt-in (prover-only
## wasm exclusions follow the existing capability table).

import ./summary_formatter
import ../test_algorithm
