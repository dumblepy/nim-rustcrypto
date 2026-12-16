## Canonical Nim test suite entrypoint for the WASI runner.
##
## Native runs the same modules through `tests/test_algorithm.nim` and the
## root test modules. This entrypoint only adds the summary formatter; all
## suites, fixtures, and assertions come from the shared Nim test tree.

import ./summary_formatter
import ../test_algorithm
