## Umbrella import smoke test for the opt-in lean PQ surface.
##
## Run with `-d:rustcryptoLean` after the lean archives are in the bundle.
import std/os
import rustcrypto

let sk = LeanSphincs.generateSecretKey()
let pk = LeanSphincs.publicKey(sk)
var rawMessage: array[32, byte]
for i in 0 ..< rawMessage.len:
  rawMessage[i] = byte(i)
let message = LeanSphincsMessageDigest.fromBytes(rawMessage)
let sig = LeanSphincs.sign(message, sk)
doAssert LeanSphincs.verify(message, pk, sig)
doAssert LeanVM.protocolVersion() > 0
echo "lean umbrella smoke ok"
