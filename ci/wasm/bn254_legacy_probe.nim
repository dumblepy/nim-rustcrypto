## Freestanding Bare Wasm consumer/link probe for the BN254 legacy profile.
## Build compatibility only; the module is never executed.
##
## Requires `-d:rustcryptoBn254Legacy` (passed via `--nim-define`).
## References both the legacy Bn254 G1 validation root and all four public
## Halo2 KZG/BN254 roots through the high-level API so section GC keeps the
## `bn254`/`bn254_field` and `halo2_kzg` archives linked.

import rustcrypto/algorithm/bn254
import rustcrypto/algorithm/halo2

proc nim_probe_bn254_legacy*(): cint {.exportc: "nim_probe_bn254_legacy", cdecl.} =
  var g1: Bn254G1
  let validG1 = Bn254.isValidG1(g1)
  # Empty seq blobs are valid zero-length test buffers (never invalid pointers).
  # This module is build/link-only and is never executed.
  let blob = newSeq[byte](0)
  let verified = Halo2KzgBn254.verify(blob, blob, blob, blob)
  let paramsValid = Halo2KzgBn254.validateParams(blob)
  let vkValid = Halo2KzgBn254.validateVerifyingKey(blob)
  let instancesValid = Halo2KzgBn254.validatePublicInstances(blob)
  result = cint(ord(validG1)) + cint(ord(verified)) + cint(ord(paramsValid)) +
    cint(ord(vkValid)) + cint(ord(instancesValid))
