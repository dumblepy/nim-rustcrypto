## Freestanding Bare Wasm consumer/link probe for the BN254 field-only profile.
## Build compatibility only; the module is never executed.
##
## Requires `-d:rustcryptoBn254FieldOnly` (passed via `--nim-define`).
## Calls the public high-level BN254 field API so the manifest resolver links
## the `bn254_field` archive and the final Wasm reaches its representative C ABI
## roots (`rustcrypto_bn254_field_fr_validate`, `_profile_id`, `_codec_version`).

import rustcrypto/algorithm/bn254_field

proc nim_probe_bn254_field*(): cint {.exportc: "nim_probe_bn254_field", cdecl.} =
  var zero: Bn254Fr
  let canonical = Bn254Field.isCanonicalFr(zero)
  let profileId = fieldProfileId()
  let codecVersion = codecVersion()
  result = if canonical and profileId == 1'u32 and codecVersion == 1'u32:
    cint(1)
  else:
    cint(0)
