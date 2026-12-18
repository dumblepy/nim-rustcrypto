when not defined(rustcryptoBn254):
  {.error: "BN254 field API is opt-in and not part of the standard bundle; compile with -d:rustcryptoBn254 and install the independent bn254 bundle via nimble fetchRustFfiBn254.".}

import ./ffi/types
import ./ffi/bn254_field
import ./common

type
  Bn254Field* = object
    ## Namespace for the BN254 `Fr` field-only canonical codec.
    ##
    ## This surface validates/encodes the 32-byte big-endian `Fr` encoding
    ## without linking the BN254 curve, G1/G2 or any proof backend.
  Bn254Fr* = array[Bn254FrLen, byte]

proc isCanonicalFr*(T: type Bn254Field; input: Bn254Fr): bool =
  ## Returns `true` only for canonical big-endian BN254 `Fr` encodings (< modulus).
  ## Non-canonical values are never reduced implicitly.
  bn254FieldFrValidateRaw(
    cast[ptr uint8](unsafeAddr input[0]), csize_t(input.len)
  ) == RustCryptoOk

proc fromHexFr*(hex: string): Bn254Fr =
  ## Parses exactly 32 bytes of hex into a `Bn254Fr`. Canonicality is not checked
  ## here; use `Bn254Field.isCanonicalFr` when the value comes from untrusted
  ## input.
  fromHexDigest[Bn254Fr](hex, Bn254FrLen)

proc frToHex*(value: Bn254Fr): string =
  ## Encodes a `Bn254Fr` as a lowercase 64-character hexadecimal string.
  bytesToHexString(value)

proc fieldProfileId*(): uint32 =
  ## Returns the legacy BN254 `Fr` field profile identifier (always `1`).
  bn254FieldProfileIdRaw()

proc codecVersion*(): uint32 =
  ## Returns the canonical codec version for this field profile (always `1`).
  bn254FieldCodecVersionRaw()
