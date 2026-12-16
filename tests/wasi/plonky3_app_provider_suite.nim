## WASI suite wrapper for the Plonky3 application provider contract.
import ./summary_formatter
import ../algorithm/test_plonky3_app_provider
import rustcrypto/algorithm/sha256
doAssert sha256Hex("abc").len == 64
