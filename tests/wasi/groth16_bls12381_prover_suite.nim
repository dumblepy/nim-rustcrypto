## WASI suite wrapper for the opt-in Groth16/BLS12-381 prover profile.
##
## Same canonical prover fixtures/assertions as Native. WASI builds use
## `__wasi_random_get` for the prover entropy callback.

import ./summary_formatter
import ../algorithm/test_groth16_bls12381_prover
import rustcrypto/algorithm/sha256

doAssert sha256Hex("abc").len == 64
