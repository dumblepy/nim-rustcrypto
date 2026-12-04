## Raw C ABI declarations for the `lean_sphincs` archive.
##
## The archive is resolved through the manifest-aware linker table; no manual
## `--passL` is required.  Sizes are fixed by the pinned upstream profile:
## seed 32, public key 32, message 32, signature 7740.

import ./link

# `nim check` does not execute `staticExec`, which the manifest resolver uses.
# Skip link registration while only checking semantics; `nim c`/`nim r` and
# release builds register the archive normally.
when not defined(nimcheck):
  linkRustCryptoArchive("lean_sphincs")

proc leanSphincsGenerateSecretKeyRaw*(
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_sphincs_generate_secret_key".}
proc leanSphincsSecretKeyFromSeedRaw*(
    seed: ptr uint8,
    seedLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_sphincs_secret_key_from_seed".}
proc leanSphincsPublicKeyRaw*(
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_sphincs_public_key".}
proc leanSphincsSignRaw*(
    message: ptr uint8,
    messageLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_sphincs_sign".}
proc leanSphincsVerifyRaw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_sphincs_verify".}
proc leanSphincsSeedLenRaw*(): csize_t {.
    cdecl, importc: "rustcrypto_lean_sphincs_seed_len".}
proc leanSphincsPublicKeyLenRaw*(): csize_t {.
    cdecl, importc: "rustcrypto_lean_sphincs_public_key_len".}
proc leanSphincsMessageLenRaw*(): csize_t {.
    cdecl, importc: "rustcrypto_lean_sphincs_message_len".}
proc leanSphincsSignatureLenRaw*(): csize_t {.
    cdecl, importc: "rustcrypto_lean_sphincs_signature_len".}
