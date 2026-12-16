## WASI smoke suite for the Nim public SHA-256 API.
##
## The runner (ci/test_wasi.sh) requires the machine-readable summary lines
## `WASI_TESTS_EXECUTED <n>` (n > 0) and `WASI_TESTS_FAILED 0`, so an empty
## program or an early-exit fixture cannot be mistaken for a passing suite.
import std/strutils
import rustcrypto/algorithm/sha256

var executed = 0
var failed = 0

proc check(condition: bool; label: string) =
  inc executed
  if condition:
    echo "PASS ", label
  else:
    inc failed
    stderr.writeLine("FAIL " & label)

proc main() =
  check(
    sha256Hex("abc") ==
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "sha256_kat_abc",
  )
  check(
    sha256Hex("") ==
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "sha256_kat_empty",
  )
  check(
    sha256Hex(
      "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    ) ==
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    "sha256_kat_448bit",
  )
  echo "WASI_TESTS_EXECUTED ", executed
  echo "WASI_TESTS_FAILED ", failed
  if failed != 0 or executed == 0:
    quit(1)

when isMainModule:
  main()
