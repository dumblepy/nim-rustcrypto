## Freestanding Bare Wasm consumer/link probe for the BN254 legacy profile.
## Build compatibility only; the module is never executed.

import rustcrypto/algorithm/bn254

proc nim_probe_bn254_legacy*(): cint {.exportc: "nim_probe_bn254_legacy", cdecl.} =
  var g1: Bn254G1
  let valid = Bn254.isValidG1(g1)
  result = cint(ord(valid))
