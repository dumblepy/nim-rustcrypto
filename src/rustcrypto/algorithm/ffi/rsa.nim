## Raw C ABI declarations for the `rsa` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("rsa")

proc rsaPrivateKeyToPkcs8DerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_private_key_to_pkcs8_der".}
proc rsaPrivateKeyFromPkcs8DerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_private_key_from_pkcs8_der".}
proc rsaPublicKeyToSpkiDerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_public_key_to_spki_der".}
proc rsaPublicKeyFromSpkiDerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_public_key_from_spki_der".}
proc rsaPssSignSha256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    privateKeyDer: ptr uint8,
    privateKeyDerLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_pss_sign_sha256".}
proc rsaPssVerifySha256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKeyDer: ptr uint8,
    publicKeyDerLen: csize_t,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_pss_verify_sha256".}
proc rsaPkcs1v15SignSha256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    privateKeyDer: ptr uint8,
    privateKeyDerLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_pkcs1v15_sign_sha256".}
proc rsaPkcs1v15VerifySha256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKeyDer: ptr uint8,
    publicKeyDerLen: csize_t,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_pkcs1v15_verify_sha256".}
proc rsaOaepSha256EncryptRaw*(
    plaintext: ptr uint8,
    plaintextLen: csize_t,
    publicKeyDer: ptr uint8,
    publicKeyDerLen: csize_t,
    label: ptr uint8,
    labelLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_oaep_sha256_encrypt".}
proc rsaOaepSha256DecryptRaw*(
    ciphertext: ptr uint8,
    ciphertextLen: csize_t,
    privateKeyDer: ptr uint8,
    privateKeyDerLen: csize_t,
    label: ptr uint8,
    labelLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_oaep_sha256_decrypt".}
proc rsaPkcs1v15EncryptRaw*(
    plaintext: ptr uint8,
    plaintextLen: csize_t,
    publicKeyDer: ptr uint8,
    publicKeyDerLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_pkcs1v15_encrypt".}
proc rsaPkcs1v15DecryptRaw*(
    ciphertext: ptr uint8,
    ciphertextLen: csize_t,
    privateKeyDer: ptr uint8,
    privateKeyDerLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_pkcs1v15_decrypt".}
