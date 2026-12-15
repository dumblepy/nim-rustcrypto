## WASI suite wrapper for the Plonky3 application verify-only profile.
import ./summary_formatter
import ../algorithm/test_plonky3_app_verify_only
import rustcrypto/algorithm/sha256
doAssert sha256Hex("abc").len == 64
