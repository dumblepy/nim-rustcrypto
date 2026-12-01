## Raw C ABI declarations for the `ed25519` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("ed25519")

proc ed25519PrivateKeyToPkcs8DerRaw*(
    privateKey: ptr uint8,
    privateKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_private_key_to_pkcs8_der".}
proc ed25519PrivateKeyFromPkcs8DerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_private_key_from_pkcs8_der".}
proc ed25519PublicKeyToSpkiDerRaw*(
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_public_key_to_spki_der".}
proc ed25519PublicKeyFromSpkiDerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_public_key_from_spki_der".}
proc ed25519PublicKeyFromSecretKeyRaw*(
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_public_key_from_secret_key".}
proc ed25519SignRaw*(
    message: ptr uint8,
    messageLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_sign".}
proc ed25519VerifyRaw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_verify".}
proc ed25519PrivateKeyToPkcs8PemRaw*(
    privateKey: ptr uint8,
    privateKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_private_key_to_pkcs8_pem".}
proc ed25519PrivateKeyFromPkcs8PemRaw*(
    pem: ptr uint8,
    pemLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_private_key_from_pkcs8_pem".}
proc ed25519PublicKeyToSpkiPemRaw*(
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_public_key_to_spki_pem".}
proc ed25519PublicKeyFromSpkiPemRaw*(
    pem: ptr uint8,
    pemLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_public_key_from_spki_pem".}
