## Freestanding Bare Wasm consumer/link probe for the standalone BN254 profile.
## Build compatibility only; the module is never executed.
##
## Requires `-d:rustcryptoBn254` (passed via `--nim-define`).
## Calls the public high-level BN254/field/profile APIs plus the standalone
## BN254 Fr raw ABI root so the final link reaches both `bn254` and
## `bn254_field`/`field_profile` archives without any retired backend root.

import rustcrypto/algorithm/bn254
import rustcrypto/algorithm/bn254_field
import rustcrypto/algorithm/field_profile
import rustcrypto/algorithm/ffi/bn254 as bn254_ffi

proc nim_probe_bn254*(): cint {.exportc: "nim_probe_bn254", cdecl.} =
  var g1: Bn254G1
  var g2: Bn254G2
  var fr: Bn254Fr
  let g1Valid = Bn254.isValidG1(g1)
  let g2Valid = Bn254.isValidG2(g2)
  let frRawValid = bn254_ffi.bn254FrValidateRaw(
    cast[ptr uint8](addr fr[0]), csize_t(fr.len)
  ) == 0
  let frFieldValid = Bn254Field.isCanonicalFr(fr)
  let profileId = fieldProfileId()
  let codecVersion = codecVersion()
  let profileValid = FieldProfile.validate(fpBn254FrLegacy, fr)
  let canonicalLen = FieldProfile.canonicalLength(fpBn254FrLegacy)
  result = cint(
    ord(g1Valid) + ord(g2Valid) + ord(frRawValid) + ord(frFieldValid) +
      ord(profileId == 1'u32) + ord(codecVersion == 1'u32) +
      ord(profileValid) + ord(canonicalLen == 32)
  )
