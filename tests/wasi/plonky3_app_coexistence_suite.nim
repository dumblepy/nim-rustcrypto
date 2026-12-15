## WASI suite wrapper for the Plonky3 application import-coexistence regression.
import ./summary_formatter
import ../algorithm/test_plonky3_app_coexistence
import rustcrypto/algorithm/sha256
doAssert sha256Hex("abc").len == 64
