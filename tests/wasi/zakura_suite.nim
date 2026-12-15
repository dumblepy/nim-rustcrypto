## WASI suite wrapper for the opt-in Zakura/Pasta profile.
##
## Compiled with `-d:rustcryptoZakura`; uses the same high-level API tests as
## Native.

import ./summary_formatter
import ../algorithm/test_zakura
import rustcrypto/algorithm/sha256

doAssert sha256Hex("abc").len == 64
