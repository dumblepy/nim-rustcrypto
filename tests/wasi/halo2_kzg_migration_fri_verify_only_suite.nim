## WASI suite wrapper for the Plonky3 FRI migration verify-only profile.
##
## Imports the same shared verification body and embedded public fixture as
## Native; no filesystem preopen is required.

import ./summary_formatter
import ../algorithm/test_halo2_kzg_migration_fri_verify_only
import rustcrypto/algorithm/sha256

doAssert sha256Hex("abc").len == 64
