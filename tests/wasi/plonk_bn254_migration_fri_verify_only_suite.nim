## WASI suite wrapper for the PLONK/BN254 -> Plonky3 FRI migration verify-only
## profile.
##
## Imports the same shared verification suite and embedded public fixture as
## Native; no filesystem preopen is required.

import ./summary_formatter
import ../algorithm/test_plonk_bn254_migration_fri_verify_only
import rustcrypto/algorithm/sha256

doAssert sha256Hex("abc").len == 64
