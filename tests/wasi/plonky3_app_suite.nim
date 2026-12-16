## WASI suite wrapper for the Plonky3 external AIR application profile.
##
## Uses the same application tests and fixtures as Native. The fixture
## directory is supplied via PLONKY3_APP_FIXTURES and a Wasmer preopen.

import std/os
import ./summary_formatter
import ../algorithm/test_plonky3_app
import rustcrypto/algorithm/sha256

doAssert getEnv("PLONKY3_APP_FIXTURES").len > 0
doAssert sha256Hex("abc").len == 64
