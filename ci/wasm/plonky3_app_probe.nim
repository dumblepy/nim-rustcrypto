## Freestanding Bare Wasm consumer/link probe for the Plonky3 application profile.
## Build compatibility only; the module is never executed.

import rustcrypto/algorithm/plonky3_app
import "../../examples/plonky3-external-air/nim/plonky3_app_example_provider"

proc nim_probe_plonky3_app*(): cint {.exportc: "nim_probe_plonky3_app", cdecl.} =
  let profileId = Plonky3ExampleBackend.profileId()
  let profileRevision = Plonky3ExampleBackend.profileRevision()
  let headerLen = Plonky3ExampleBackend.headerLen()
  let digestLen = Plonky3ExampleBackend.digestLen()
  let maxProofLen = Plonky3ExampleBackend.maxProofLen()
  result = if profileId != 0'u32 and profileRevision != 0'u32 and
      headerLen > 0 and digestLen > 0 and maxProofLen > 0:
    cint(1)
  else:
    cint(0)
