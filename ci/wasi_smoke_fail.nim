## Deliberate assertion failure fixture proving the WASI runner propagates
## Nim check/doAssert failures as a non-zero Wasmer process exit status.
import rustcrypto/algorithm/sha256

proc main() =
  echo "WASI_SMOKE_INTENTIONAL_FAILURE"
  # The SHA-256 KAT is valid, but this deliberate assertion must never pass.
  doAssert sha256Hex("abc") == "0000000000000000000000000000000000000000000000000000000000000000",
    "WASI_SMOKE_INTENTIONAL_FAILURE"

when isMainModule:
  main()
