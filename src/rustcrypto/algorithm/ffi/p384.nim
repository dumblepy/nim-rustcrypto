## Raw C ABI declarations for the `p384` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("p384")

proc p384PublicKeyFromSecretKeyRaw*(
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_p384_public_key_from_secret_key".}
proc p384EcdsaSignSha384Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p384_ecdsa_sign_sha384".}
proc p384EcdsaVerifySha384Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    publicKeyFormat: cint,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p384_ecdsa_verify_sha384".}
proc p384EcdsaSignPrehashRaw*(
    messageDigest: ptr uint8,
    messageDigestLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p384_ecdsa_sign_prehash".}
proc p384EcdsaVerifyPrehashRaw*(
    messageDigest: ptr uint8,
    messageDigestLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    publicKeyFormat: cint,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p384_ecdsa_verify_prehash".}
proc p384PrivateKeyToPkcs8DerRaw*(
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p384_private_key_to_pkcs8_der".}
proc p384PrivateKeyFromPkcs8DerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p384_private_key_from_pkcs8_der".}
proc p384PublicKeyToSpkiDerRaw*(
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    publicKeyFormat: cint,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p384_public_key_to_spki_der".}
proc p384PublicKeyFromSpkiDerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    outputFormat: cint,
  ): cint {.cdecl, importc: "rustcrypto_p384_public_key_from_spki_der".}
