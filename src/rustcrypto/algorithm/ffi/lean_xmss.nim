## Raw C ABI declarations for the `lean_xmss` archive.
##
## The Rust side keeps the expanded secret key behind an opaque handle. Nim
## never owns Rust memory: every value of `LeanXmssSecretKeyHandle` must be
## released with `leanXmssSecretKeyDestroyRaw` (the high-level wrapper does this
## from its destructor).
##
## Link registration comes from the manifest-aware resolver.

import ./link

# `nim check` does not execute `staticExec`, which the manifest resolver uses.
# Skip link registration while only checking semantics; `nim c`/`nim r` and
# release builds register the archive normally.
when not defined(nimcheck):
  linkRustCryptoArchive("lean_xmss")

type
  LeanXmssSecretKeyHandle* = distinct pointer

proc leanXmssGenerateSecretKeyRaw*(
    outHandle: ptr LeanXmssSecretKeyHandle,
  ): cint {.cdecl, importc: "rustcrypto_lean_xmss_generate_secret_key".}
proc leanXmssSecretKeyFromSeedRaw*(
    seed: ptr uint8,
    seedLen: csize_t,
    outHandle: ptr LeanXmssSecretKeyHandle,
  ): cint {.cdecl, importc: "rustcrypto_lean_xmss_secret_key_from_seed".}
proc leanXmssSecretKeyFromCacheRaw*(
    seed: ptr uint8,
    seedLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    cache: ptr uint8,
    cacheLen: csize_t,
    outHandle: ptr LeanXmssSecretKeyHandle,
  ): cint {.cdecl, importc: "rustcrypto_lean_xmss_secret_key_from_cache".}
proc leanXmssSecretKeyDestroyRaw*(
    handle: LeanXmssSecretKeyHandle,
  ) {.cdecl, importc: "rustcrypto_lean_xmss_secret_key_destroy".}
proc leanXmssSecretKeyToSeedRaw*(
    handle: LeanXmssSecretKeyHandle,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_xmss_secret_key_to_seed".}
proc leanXmssSecretKeyPublicKeyRaw*(
    handle: LeanXmssSecretKeyHandle,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_xmss_secret_key_public_key".}
proc leanXmssSecretKeyCacheSizeRaw*(
    handle: LeanXmssSecretKeyHandle,
    output: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_xmss_secret_key_cache_size".}
proc leanXmssSecretKeyCacheToBytesRaw*(
    handle: LeanXmssSecretKeyHandle,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_xmss_secret_key_cache_to_bytes".}
proc leanXmssSecretKeyPrepareRaw*(
    handle: LeanXmssSecretKeyHandle,
    leafIndex: uint32,
  ): cint {.cdecl, importc: "rustcrypto_lean_xmss_secret_key_prepare".}
proc leanXmssSecretKeySetBottomTreeCacheSizeRaw*(
    handle: LeanXmssSecretKeyHandle,
    size: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_xmss_secret_key_set_bottom_tree_cache_size".}
proc leanXmssSecretKeySignRaw*(
    handle: LeanXmssSecretKeyHandle,
    message: ptr uint8,
    messageLen: csize_t,
    leafIndex: uint32,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_xmss_secret_key_sign".}
proc leanXmssVerifyRaw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_lean_xmss_verify".}
proc leanXmssSignatureLeafIndexRaw*(
    signature: ptr uint8,
    signatureLen: csize_t,
    output: ptr uint32,
  ): cint {.cdecl, importc: "rustcrypto_lean_xmss_signature_leaf_index".}

proc leanXmssSeedLenRaw*(): csize_t {.cdecl, importc: "rustcrypto_lean_xmss_seed_len".}
proc leanXmssPublicKeyLenRaw*(): csize_t {.
    cdecl, importc: "rustcrypto_lean_xmss_public_key_len".}
proc leanXmssMessageLenRaw*(): csize_t {.
    cdecl, importc: "rustcrypto_lean_xmss_message_len".}
proc leanXmssSignatureLenRaw*(): csize_t {.
    cdecl, importc: "rustcrypto_lean_xmss_signature_len".}
proc leanXmssLogLifetimeRaw*(): csize_t {.
    cdecl, importc: "rustcrypto_lean_xmss_log_lifetime".}
