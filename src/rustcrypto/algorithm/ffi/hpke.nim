## Raw C ABI declarations for the `hpke` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("hpke")

proc hpkeGenerateSecretKeyRaw*(output: ptr uint8, outputLen: csize_t): cint
  {.importc: "rustcrypto_hpke_generate_secret_key", cdecl.}
proc hpkePublicKeyRaw*(key: ptr uint8, keyLen: csize_t,
    output: ptr uint8, outputLen: csize_t): cint
  {.importc: "rustcrypto_hpke_public_key", cdecl.}
proc hpkeSealRaw*(key: ptr uint8, keyLen: csize_t,
    info: ptr uint8, infoLen: csize_t, aad: ptr uint8, aadLen: csize_t,
    plaintext: ptr uint8, plaintextLen: csize_t,
    output: ptr uint8, outputLen: csize_t): cint
  {.importc: "rustcrypto_hpke_seal", cdecl.}
proc hpkeOpenRaw*(key: ptr uint8, keyLen: csize_t,
    info: ptr uint8, infoLen: csize_t, aad: ptr uint8, aadLen: csize_t,
    sealed: ptr uint8, sealedLen: csize_t,
    output: ptr uint8, outputLen: csize_t): cint
  {.importc: "rustcrypto_hpke_open", cdecl.}
proc hpkeClearSecretKeyRaw*(key: ptr uint8, keyLen: csize_t): cint
  {.importc: "rustcrypto_hpke_clear_secret_key", cdecl.}
