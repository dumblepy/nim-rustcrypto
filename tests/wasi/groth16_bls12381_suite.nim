## WASI suite wrapper for the opt-in Groth16/BLS12-381 verifier fixture.
##
## Uses the same canonical verifier tests as Native; only the summary formatter
## and the distinct profile archive differ.

import ./summary_formatter
import ../algorithm/test_groth16_bls12381
import rustcrypto/algorithm/sha256

# Keep the shared SHA-256 FFI archive linked in the verifier-only profile so
# the runner's symbol-closure check is meaningful; the verifier suites below
# still use the same fixtures and assertions as Native.
doAssert sha256Hex("abc").len == 64
