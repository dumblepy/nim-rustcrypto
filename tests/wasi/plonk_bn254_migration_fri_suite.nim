## WASI suite wrapper for the PLONK/BN254 -> Plonky3 FRI migration AIRs.
##
## Uses the same shared Nim suite and assertions as Native; no filesystem
## preopen is required (the legacy fixture bytes are embedded at compile time).

import ./summary_formatter
import ../algorithm/test_plonk_bn254_migration_fri
import rustcrypto/algorithm/sha256

doAssert sha256Hex("abc").len == 64
