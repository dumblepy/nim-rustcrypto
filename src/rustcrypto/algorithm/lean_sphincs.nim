## leanSPHINCS: stateless hash-based signatures (leanEthereum/leanVM).
##
## The pinned upstream profile (leanVM rev `22bd46a`, tag `bindings-v0.20.0`)
## uses one 32-byte secret seed, a 32-byte public key, a 32-byte message and a
## 7740-byte signature.
##
## **Lifetime:** a key must not sign more than `2^30` messages
## (`LeanSphincsLogLifetime`) if the claimed security level is to be kept.
## Rotation is the caller's responsibility; this module cannot enforce it.
##
## **Messages are not hashed.** The upstream scheme (and this wrapper) signs
## exactly 32 bytes.  A signing root, transaction digest or any other value must
## be hashed and domain-separated by the caller before it reaches this API.
## There is deliberately no `string` convenience overload and no implicit
## SHA-256.
##
## **Secrets:** the secret key is a seed.  It has no `$` operator and is never
## logged.  Exporting the seed is an explicit call (`secretKeyToSeed` /
## `seedBytes`).

import ./ffi/types
import ./ffi/lean_sphincs
import ./common

type
  LeanSphincs* = object
  LeanSphincsSeed* = distinct array[LeanSphincsSeedLen, byte]
  LeanSphincsSecretKey* = object
    ## Opaque secret storage.  The seed is the whole key; there is no `$`.
    seed: array[LeanSphincsSeedLen, byte]
  LeanSphincsPublicKey* = distinct array[LeanSphincsPublicKeyLen, byte]
  LeanSphincsMessageDigest* = distinct array[LeanSphincsMessageDigestLen, byte]
  LeanSphincsSignature* = distinct array[LeanSphincsSignatureLen, byte]

proc `$`*(value: LeanSphincsPublicKey): string =
  ## Lowercase hex of the public key.  Public data only.
  bytesToHexString(array[LeanSphincsPublicKeyLen, byte](value))

proc `$`*(value: LeanSphincsSignature): string =
  ## Lowercase hex of the signature.  Public data only.
  bytesToHexString(array[LeanSphincsSignatureLen, byte](value))

proc `==`*(left, right: LeanSphincsSeed): bool =
  ## Value equality over the raw seed bytes.
  array[LeanSphincsSeedLen, byte](left) == array[LeanSphincsSeedLen, byte](right)

proc `==`*(left, right: LeanSphincsPublicKey): bool =
  ## Value equality over the raw public-key bytes.
  array[LeanSphincsPublicKeyLen, byte](left) ==
    array[LeanSphincsPublicKeyLen, byte](right)

proc `==`*(left, right: LeanSphincsMessageDigest): bool =
  ## Value equality over the raw message bytes.
  array[LeanSphincsMessageDigestLen, byte](left) ==
    array[LeanSphincsMessageDigestLen, byte](right)

proc `==`*(left, right: LeanSphincsSignature): bool =
  ## Value equality over the raw signature bytes.
  array[LeanSphincsSignatureLen, byte](left) ==
    array[LeanSphincsSignatureLen, byte](right)

proc toBytes*(value: LeanSphincsSeed): array[LeanSphincsSeedLen, byte] =
  ## Canonical seed bytes.  This is secret material; export explicitly.
  array[LeanSphincsSeedLen, byte](value)

proc toBytes*(value: LeanSphincsPublicKey): array[LeanSphincsPublicKeyLen, byte] =
  ## Canonical public-key bytes (`PK.seed || PK.root`).
  array[LeanSphincsPublicKeyLen, byte](value)

proc toBytes*(value: LeanSphincsMessageDigest): array[LeanSphincsMessageDigestLen, byte] =
  ## Canonical 32-byte message bytes.
  array[LeanSphincsMessageDigestLen, byte](value)

proc toBytes*(value: LeanSphincsSignature): array[LeanSphincsSignatureLen, byte] =
  ## Canonical signature bytes.
  array[LeanSphincsSignatureLen, byte](value)

proc fromBytes*(
    T: type LeanSphincsSeed,
    bytes: openArray[byte],
  ): LeanSphincsSeed =
  ## Strict 32-byte seed decode.  Raises `ValueError` on a wrong length.
  if bytes.len != LeanSphincsSeedLen:
    raise newException(
      ValueError,
      "LeanSphincsSeed requires exactly " & $LeanSphincsSeedLen & " bytes, got " & $bytes.len,
    )
  var output: array[LeanSphincsSeedLen, byte]
  for i in 0 ..< LeanSphincsSeedLen:
    output[i] = bytes[i]
  LeanSphincsSeed(output)

proc fromBytes*(
    T: type LeanSphincsPublicKey,
    bytes: openArray[byte],
  ): LeanSphincsPublicKey =
  ## Strict 32-byte public-key decode.  Raises `ValueError` on a wrong length.
  if bytes.len != LeanSphincsPublicKeyLen:
    raise newException(
      ValueError,
      "LeanSphincsPublicKey requires exactly " & $LeanSphincsPublicKeyLen &
        " bytes, got " & $bytes.len,
    )
  var output: array[LeanSphincsPublicKeyLen, byte]
  for i in 0 ..< LeanSphincsPublicKeyLen:
    output[i] = bytes[i]
  LeanSphincsPublicKey(output)

proc fromBytes*(
    T: type LeanSphincsMessageDigest,
    bytes: openArray[byte],
  ): LeanSphincsMessageDigest =
  ## Strict 32-byte message decode.  Raises `ValueError` on a wrong length.
  if bytes.len != LeanSphincsMessageDigestLen:
    raise newException(
      ValueError,
      "LeanSphincsMessageDigest requires exactly " & $LeanSphincsMessageDigestLen &
        " bytes, got " & $bytes.len,
    )
  var output: array[LeanSphincsMessageDigestLen, byte]
  for i in 0 ..< LeanSphincsMessageDigestLen:
    output[i] = bytes[i]
  LeanSphincsMessageDigest(output)

proc fromBytes*(
    T: type LeanSphincsSignature,
    bytes: openArray[byte],
  ): LeanSphincsSignature =
  ## Strict 7740-byte signature decode.  Raises `ValueError` on a wrong length.
  if bytes.len != LeanSphincsSignatureLen:
    raise newException(
      ValueError,
      "LeanSphincsSignature requires exactly " & $LeanSphincsSignatureLen &
        " bytes, got " & $bytes.len,
    )
  var output: array[LeanSphincsSignatureLen, byte]
  for i in 0 ..< LeanSphincsSignatureLen:
    output[i] = bytes[i]
  LeanSphincsSignature(output)

proc messageDigest*(bytes: openArray[byte]): LeanSphincsMessageDigest =
  ## Converts an already-hashed 32-byte signing root.  Does **not** hash.
  LeanSphincsMessageDigest.fromBytes(bytes)

proc fromHexSeed*(hex: string): LeanSphincsSeed =
  ## Strict 64-character hex seed decode.  Raises `ValueError` on bad input.
  if hex.len != LeanSphincsSeedLen * 2:
    raise newException(
      ValueError,
      "LeanSphincsSeed hex requires exactly " & $(LeanSphincsSeedLen * 2) &
        " characters, got " & $hex.len,
    )
  fromBytes(LeanSphincsSeed, fromHexDigest[array[LeanSphincsSeedLen, byte]](
    hex, LeanSphincsSeedLen))

proc fromHexPublicKey*(hex: string): LeanSphincsPublicKey =
  ## Strict 64-character hex public-key decode.  Raises `ValueError` on bad input.
  if hex.len != LeanSphincsPublicKeyLen * 2:
    raise newException(
      ValueError,
      "LeanSphincsPublicKey hex requires exactly " & $(LeanSphincsPublicKeyLen * 2) &
        " characters, got " & $hex.len,
    )
  fromBytes(LeanSphincsPublicKey,
    fromHexDigest[array[LeanSphincsPublicKeyLen, byte]](hex, LeanSphincsPublicKeyLen))

proc fromHexMessageDigest*(hex: string): LeanSphincsMessageDigest =
  ## Strict 64-character hex message decode.  Raises `ValueError` on bad input.
  if hex.len != LeanSphincsMessageDigestLen * 2:
    raise newException(
      ValueError,
      "LeanSphincsMessageDigest hex requires exactly " &
        $(LeanSphincsMessageDigestLen * 2) & " characters, got " & $hex.len,
    )
  fromBytes(
    LeanSphincsMessageDigest,
    fromHexDigest[array[LeanSphincsMessageDigestLen, byte]](
      hex, LeanSphincsMessageDigestLen),
  )

proc fromHexSignature*(hex: string): LeanSphincsSignature =
  ## Strict 15480-character hex signature decode.  Raises `ValueError` on bad input.
  if hex.len != LeanSphincsSignatureLen * 2:
    raise newException(
      ValueError,
      "LeanSphincsSignature hex requires exactly " & $(LeanSphincsSignatureLen * 2) &
        " characters, got " & $hex.len,
    )
  fromBytes(
    LeanSphincsSignature,
    fromHexDigest[array[LeanSphincsSignatureLen, byte]](hex, LeanSphincsSignatureLen),
  )

proc seedLen*(T: type LeanSphincs): int =
  int(leanSphincsSeedLenRaw())

proc publicKeyLen*(T: type LeanSphincs): int =
  int(leanSphincsPublicKeyLenRaw())

proc messageLen*(T: type LeanSphincs): int =
  int(leanSphincsMessageLenRaw())

proc signatureLen*(T: type LeanSphincs): int =
  int(leanSphincsSignatureLenRaw())

proc generateSecretKey*(T: type LeanSphincs): LeanSphincsSecretKey =
  ## Generates a key from operating-system randomness.
  ##
  ## A key may sign at most `2^30` messages; rotate before exhausting it.
  var seed: array[LeanSphincsSeedLen, byte]
  let status = leanSphincsGenerateSecretKeyRaw(
    cast[ptr uint8](addr seed[0]),
    csize_t(seed.len),
  )
  raiseRustCryptoStatus(status, "rustcrypto_lean_sphincs_generate_secret_key")
  result = LeanSphincsSecretKey(seed: seed)
  zeroMem(addr seed[0], seed.len)

proc generatePrivateKey*(T: type LeanSphincs): LeanSphincsSecretKey =
  ## Alias of `generateSecretKey` for API parity with `Bls`.
  LeanSphincs.generateSecretKey()

proc privateKeyFromSeed*(
    T: type LeanSphincs,
    seed: LeanSphincsSeed,
  ): LeanSphincsSecretKey =
  ## Deterministically derives a key from a 32-byte seed.
  let seedBytes = array[LeanSphincsSeedLen, byte](seed)
  var output: array[LeanSphincsSeedLen, byte]
  let status = leanSphincsSecretKeyFromSeedRaw(
    bytesPtr(seedBytes),
    csize_t(seedBytes.len),
    cast[ptr uint8](addr output[0]),
    csize_t(output.len),
  )
  raiseRustCryptoStatus(status, "rustcrypto_lean_sphincs_secret_key_from_seed")
  result = LeanSphincsSecretKey(seed: output)
  zeroMem(addr output[0], output.len)

proc secretKeyToSeed*(
    T: type LeanSphincs,
    secretKey: LeanSphincsSecretKey,
  ): LeanSphincsSeed =
  ## Explicitly exports the secret seed.  Never log the result.
  LeanSphincsSeed(secretKey.seed)

proc seedBytes*(
    secretKey: LeanSphincsSecretKey,
  ): array[LeanSphincsSeedLen, byte] =
  ## Explicitly exports the secret seed.  Prefer `secretKeyToSeed` when the
  ## distinct seed type is more convenient.
  secretKey.seed

proc publicKey*(
    T: type LeanSphincs,
    secretKey: LeanSphincsSecretKey,
  ): LeanSphincsPublicKey =
  ## Derives the 32-byte public key.  This rebuilds the top tree.
  var output: array[LeanSphincsPublicKeyLen, byte]
  let status = leanSphincsPublicKeyRaw(
    bytesPtr(secretKey.seed),
    csize_t(secretKey.seed.len),
    cast[ptr uint8](addr output[0]),
    csize_t(output.len),
  )
  raiseRustCryptoStatus(status, "rustcrypto_lean_sphincs_public_key")
  LeanSphincsPublicKey(output)

proc sign*(
    T: type LeanSphincs,
    message: LeanSphincsMessageDigest,
    secretKey: LeanSphincsSecretKey,
  ): LeanSphincsSignature =
  ## Signs exactly the given 32-byte message.  No hashing is performed.
  ##
  ## Signing is deterministic.  A key must not exceed `2^30` signatures.
  let messageBytes = array[LeanSphincsMessageDigestLen, byte](message)
  var output: array[LeanSphincsSignatureLen, byte]
  let status = leanSphincsSignRaw(
    bytesPtr(messageBytes),
    csize_t(messageBytes.len),
    bytesPtr(secretKey.seed),
    csize_t(secretKey.seed.len),
    cast[ptr uint8](addr output[0]),
    csize_t(output.len),
  )
  if status == RustCryptoErrInvalidMessageDigest:
    raiseRustCryptoStatus(status, "rustcrypto_lean_sphincs_sign (message must be 32 bytes)")
  raiseRustCryptoStatus(status, "rustcrypto_lean_sphincs_sign")
  LeanSphincsSignature(output)

proc sign*(
    T: type LeanSphincs,
    message: openArray[byte],
    secretKey: LeanSphincsSecretKey,
  ): LeanSphincsSignature =
  ## Strict-length overload: `message` must be exactly 32 bytes.
  if message.len != LeanSphincsMessageDigestLen:
    raise newException(
      ValueError,
      "leanSPHINCS message must be exactly " & $LeanSphincsMessageDigestLen &
        " bytes (no implicit hashing), got " & $message.len,
    )
  LeanSphincs.sign(LeanSphincsMessageDigest.fromBytes(message), secretKey)

proc verify*(
    T: type LeanSphincs,
    message: LeanSphincsMessageDigest,
    publicKey: LeanSphincsPublicKey,
    signature: LeanSphincsSignature,
  ): bool =
  ## Returns `true` for a valid signature and `false` for an invalid one.
  ##
  ## Malformed API input (wrong internal sizes, panic) raises `ValueError`;
  ## a merely invalid signature does not.
  let messageBytes = array[LeanSphincsMessageDigestLen, byte](message)
  let publicKeyBytes = array[LeanSphincsPublicKeyLen, byte](publicKey)
  let signatureBytes = array[LeanSphincsSignatureLen, byte](signature)
  let status = leanSphincsVerifyRaw(
    bytesPtr(messageBytes),
    csize_t(messageBytes.len),
    bytesPtr(publicKeyBytes),
    csize_t(publicKeyBytes.len),
    bytesPtr(signatureBytes),
    csize_t(signatureBytes.len),
  )
  case status
  of RustCryptoOk:
    return true
  of RustCryptoErrVerificationFailed:
    return false
  else:
    raiseRustCryptoStatus(status, "rustcrypto_lean_sphincs_verify")
    return false

proc verify*(
    T: type LeanSphincs,
    message: openArray[byte],
    publicKey: LeanSphincsPublicKey,
    signature: LeanSphincsSignature,
  ): bool =
  ## Strict-length overload: `message` must be exactly 32 bytes.
  if message.len != LeanSphincsMessageDigestLen:
    raise newException(
      ValueError,
      "leanSPHINCS message must be exactly " & $LeanSphincsMessageDigestLen &
        " bytes (no implicit hashing), got " & $message.len,
    )
  LeanSphincs.verify(LeanSphincsMessageDigest.fromBytes(message), publicKey, signature)
