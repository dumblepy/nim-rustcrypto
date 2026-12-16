## Freestanding Bare Wasm consumer/link probe for the Bulletproofs R1CS profile.
## Build compatibility only; the module is never executed.

import rustcrypto/algorithm/bulletproofs_r1cs

proc nim_probe_bulletproofs*(): cint {.exportc: "nim_probe_bulletproofs", cdecl.} =
  let proofValid = BulletproofsR1cs.validateProof([])
  let inputsValid = BulletproofsR1cs.validatePublicInputs([])
  result = cint(ord(proofValid) + ord(inputsValid))
