## WASI suite wrapper for the Plonky3 FRI migration AIR `(10, 2)`.
##
## Imports the same shared suite and embedded public fixture as Native; no
## filesystem preopen is required.

import ./summary_formatter
import ../algorithm/test_halo2_kzg_migration_fri
import rustcrypto/algorithm/sha256

doAssert sha256Hex("abc").len == 64
