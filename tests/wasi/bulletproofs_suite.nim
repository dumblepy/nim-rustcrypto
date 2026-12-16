## WASI suite wrapper for the opt-in Bulletproofs R1CS profile.
##
## Compiled with `-d:rustcryptoBulletproofsR1csPoc`. The test module reads its
## fixture directory from `paramStr(1)` and writes `nim.bin` there; the runner
## maps a writable preopen and passes the guest path as the application arg.

import ./summary_formatter
import ../optin/test_bulletproofs_r1cs
import rustcrypto/algorithm/sha256

doAssert sha256Hex("abc").len == 64
