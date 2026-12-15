## WASI suite wrapper for the typed Plonky3 application API.
import ./summary_formatter
import ../algorithm/test_plonky3_app_typed
import rustcrypto/algorithm/sha256
doAssert sha256Hex("abc").len == 64
