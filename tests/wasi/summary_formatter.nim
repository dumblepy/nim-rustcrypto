## Output formatter used by the shared WASI suite entrypoint.
##
## It does not replace the default console formatter; it counts executed tests
## and failures and emits the `WASI_TESTS_EXECUTED` / `WASI_TESTS_FAILED`
## summary lines consumed by ci/test_wasi.sh. It runs inside the same
## std/unittest execution model as Native, so assertions are not duplicated.

import std/[unittest, exitprocs]

type
  CountingFormatter = ref object of OutputFormatter
    executed: int
    failed: int

var counter = CountingFormatter(executed: 0, failed: 0)

method testEnded(formatter: CountingFormatter, testResult: TestResult) =
  if testResult.status == TestStatus.OK:
    inc formatter.executed
  else:
    # Required tests may not be skipped. Both SKIPPED and FAILED fail the gate.
    inc formatter.failed

proc emitWasiSummary() =
  echo "WASI_TESTS_EXECUTED ", counter.executed
  echo "WASI_TESTS_FAILED ", counter.failed

addOutputFormatter(counter)
addExitProc(emitWasiSummary)
