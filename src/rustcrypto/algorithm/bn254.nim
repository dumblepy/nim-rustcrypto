when not defined(rustcryptoBn254Legacy):
  {.error: "BN254 legacy curve/proof API is opt-in and not part of the standard bundle; compile with -d:rustcryptoBn254Legacy and install the opt-in bundle via nimble fetchRustFfiBn254Legacy.".}

import ./ffi/types
import ./ffi/bn254
import ./bn254_field
import ./common

# Re-export the field-only canonical codec so `import algorithm/bn254` keeps
# providing `Bn254Fr`, `fromHexFr`, `frToHex` and `isCanonicalFr`.
export bn254_field

type
  Bn254* = Bn254Field
  Bn254G1* = array[Bn254G1Len, byte]
  Bn254G2* = array[Bn254G2Len, byte]

proc isValidG1*(T: type Bn254; point: Bn254G1): bool =
  ## Validates a canonical 64-byte G1 point (on-curve and subgroup checked).
  ## The all-zero encoding is accepted as the point at infinity.
  bn254G1ValidateRaw(
    cast[ptr uint8](unsafeAddr point[0]), csize_t(point.len)
  ) == RustCryptoOk

proc isValidG2*(T: type Bn254; point: Bn254G2): bool =
  ## Validates a canonical 128-byte G2 point (on-curve and subgroup checked).
  ## The all-zero encoding is accepted as the point at infinity.
  bn254G2ValidateRaw(
    cast[ptr uint8](unsafeAddr point[0]), csize_t(point.len)
  ) == RustCryptoOk

proc fromHexG1*(hex: string): Bn254G1 =
  fromHexDigest[Bn254G1](hex, Bn254G1Len)

proc fromHexG2*(hex: string): Bn254G2 =
  fromHexDigest[Bn254G2](hex, Bn254G2Len)

proc g1ToHex*(value: Bn254G1): string =
  bytesToHexString(value)

proc g2ToHex*(value: Bn254G2): string =
  bytesToHexString(value)
