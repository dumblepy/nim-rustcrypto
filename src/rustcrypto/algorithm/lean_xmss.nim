## leanXMSS: stateful many-time hash-based signatures.
##
## The Rust crate keeps the expanded key and bottom-tree cache; the durable
## leaf-index ledger lives here so a leaf is committed to disk *before* a
## signature is produced.
##
## State layout (per public key):
##
## ```
## <root>/<LeanXmssProfile>/<public-key-hex>/
##   meta                  "LXMS" | version | mode | public key
##   lock                  flock(LOCK_EX) target for state transactions
##   counter               uint64 little-endian high-water mark (auto mode)
##   used/<bucket>.bitmap  8192 bytes = 65536 bits (explicit mode)
## ```
##
## Modes are fixed by the first `sign` (auto, sequential) or `signAt` (explicit
## index). Mixing them for one key raises `ValueError`. A missing or malformed
## `meta` always fails closed: an existing key is never reinitialised.
##
## This is a local durable store. It detects state corruption and out-of-band
## counter values, but a general-purpose filesystem cannot detect an attacker
## restoring an older complete snapshot; key rotation is the defence there.

import std/[os, posix]

import ./common
import ./ffi/types
import ./ffi/lean_xmss

const
  ## Part of the key identity. Bump it together with the pinned upstream
  ## profile (`bindings-v0.20.0`, rev 22bd46a).
  LeanXmssProfile* = "leanxmss-22bd46a"
  ## Largest accepted imported tree cache (top tree + bottom trees).
  LeanXmssMaxCacheLen* = 16 * 1024 * 1024
  ## Leaves per explicit-mode bitmap bucket (65536 bits = 8192 bytes).
  LeanXmssBucketBits* = 65536
  LeanXmssBucketBytes* = LeanXmssBucketBits div 8

  LeanXmssMetaVersion = 1'u8
  LeanXmssMetaLen = 4 + 1 + 1 + LeanXmssPublicKeyLen
  LeanXmssModeUnset = 0'u8
  LeanXmssModeAuto = 1'u8
  LeanXmssModeExplicit = 2'u8
  LeanXmssExhausted = 1'u64 shl 32

  LOCK_EX = cint(2)

type
  LeanXmss* = object
  LeanXmssSeed* = distinct array[LeanXmssSeedLen, byte]
  LeanXmssPublicKey* = distinct array[LeanXmssPublicKeyLen, byte]
  LeanXmssMessageDigest* = distinct array[LeanXmssMessageDigestLen, byte]
  LeanXmssSignature* = distinct array[LeanXmssSignatureLen, byte]

  LeanXmssStateStore* = ref object
    ## Durable, filesystem-backed leaf reservation store. The same path may be
    ## opened by several processes; state transactions use `flock`.
    root: string

  LeanXmssSecretKey* = object
    ## Non-copyable: duplicating this object would duplicate the FFI handle and
    ## violate the one-signer-per-seed rule.
    handle: LeanXmssSecretKeyHandle
    store: LeanXmssStateStore
    publicKey: LeanXmssPublicKey

# `std/posix` exposes open/read/write/fsync but not these two.
proc cRename(oldPath, newPath: cstring): cint {.
    importc: "rename", header: "<stdio.h>".}
proc cFlock(fd, operation: cint): cint {.
    importc: "flock", header: "<sys/file.h>".}

proc `=copy`(dest: var LeanXmssSecretKey, source: LeanXmssSecretKey) {.error.}

proc destroyHandle(secretKey: var LeanXmssSecretKey) =
  if not cast[pointer](secretKey.handle).isNil:
    leanXmssSecretKeyDestroyRaw(secretKey.handle)
    secretKey.handle = LeanXmssSecretKeyHandle(nil)
  secretKey.store = nil

proc `=destroy`(secretKey: var LeanXmssSecretKey) =
  destroyHandle(secretKey)

proc close*(secretKey: var LeanXmssSecretKey) =
  ## Releases the native key. Safe to call more than once; after it, all
  ## signing operations on the value raise `ValueError`.
  destroyHandle(secretKey)

##############################################################
# Canonical conversions
##############################################################

proc publicKeyBytes*(key: LeanXmssPublicKey): array[LeanXmssPublicKeyLen, byte] =
  array[LeanXmssPublicKeyLen, byte](key)

proc seedBytes*(seed: LeanXmssSeed): array[LeanXmssSeedLen, byte] =
  array[LeanXmssSeedLen, byte](seed)

proc messageBytes*(
    message: LeanXmssMessageDigest,
): array[LeanXmssMessageDigestLen, byte] =
  array[LeanXmssMessageDigestLen, byte](message)

proc signatureBytes*(
    signature: LeanXmssSignature,
): array[LeanXmssSignatureLen, byte] =
  array[LeanXmssSignatureLen, byte](signature)

proc `==`*(left, right: LeanXmssSeed): bool =
  seedBytes(left) == seedBytes(right)

proc `==`*(left, right: LeanXmssPublicKey): bool =
  publicKeyBytes(left) == publicKeyBytes(right)

proc `==`*(left, right: LeanXmssMessageDigest): bool =
  messageBytes(left) == messageBytes(right)

proc `==`*(left, right: LeanXmssSignature): bool =
  signatureBytes(left) == signatureBytes(right)

proc publicKeyFromBytes*(bytes: openArray[byte]): LeanXmssPublicKey =
  if bytes.len != LeanXmssPublicKeyLen:
    raise newException(ValueError, "leanXMSS public key must be 32 bytes")
  var output: array[LeanXmssPublicKeyLen, byte]
  copyMem(addr output[0], unsafeAddr bytes[0], output.len)
  LeanXmssPublicKey(output)

proc seedFromBytes*(bytes: openArray[byte]): LeanXmssSeed =
  if bytes.len != LeanXmssSeedLen:
    raise newException(ValueError, "leanXMSS seed must be 32 bytes")
  var output: array[LeanXmssSeedLen, byte]
  copyMem(addr output[0], unsafeAddr bytes[0], output.len)
  LeanXmssSeed(output)

proc messageFromBytes*(bytes: openArray[byte]): LeanXmssMessageDigest =
  if bytes.len != LeanXmssMessageDigestLen:
    raise newException(ValueError, "leanXMSS message must be 32 bytes")
  var output: array[LeanXmssMessageDigestLen, byte]
  copyMem(addr output[0], unsafeAddr bytes[0], output.len)
  LeanXmssMessageDigest(output)

proc signatureFromBytes*(bytes: openArray[byte]): LeanXmssSignature =
  if bytes.len != LeanXmssSignatureLen:
    raise newException(ValueError, "leanXMSS signature must be 2404 bytes")
  var output: array[LeanXmssSignatureLen, byte]
  copyMem(addr output[0], unsafeAddr bytes[0], output.len)
  LeanXmssSignature(output)

func hexValue(ch: char): int =
  case ch
  of '0'..'9': ord(ch) - ord('0')
  of 'a'..'f': ord(ch) - ord('a') + 10
  of 'A'..'F': ord(ch) - ord('A') + 10
  else: -1

proc decodeHex(hex: string; expectedLen: int; kind: string): seq[byte] =
  if hex.len != expectedLen * 2:
    raise newException(
      ValueError,
      "leanXMSS " & kind & " hex must be " & $(expectedLen * 2) & " characters",
    )
  result = newSeq[byte](expectedLen)
  for index in 0 ..< expectedLen:
    let hi = hexValue(hex[2 * index])
    let lo = hexValue(hex[2 * index + 1])
    if hi < 0 or lo < 0:
      raise newException(ValueError, "invalid hex digit in leanXMSS " & kind)
    result[index] = byte((hi shl 4) or lo)

proc publicKeyFromHex*(hex: string): LeanXmssPublicKey =
  publicKeyFromBytes(decodeHex(hex, LeanXmssPublicKeyLen, "public key"))

proc signatureFromHex*(hex: string): LeanXmssSignature =
  signatureFromBytes(decodeHex(hex, LeanXmssSignatureLen, "signature"))

proc `$`*(key: LeanXmssPublicKey): string =
  bytesToHexString(publicKeyBytes(key))

proc `$`*(signature: LeanXmssSignature): string =
  bytesToHexString(signatureBytes(signature))

##############################################################
# Durable state store
##############################################################

proc stateIoError(what: string): ref ValueError =
  newException(ValueError, "leanXMSS state store: " & what & ": " & $strerror(errno))

proc writeAll(fd: cint; data: openArray[byte]; what: string) =
  var offset = 0
  while offset < data.len:
    let written = posix.write(fd, unsafeAddr data[offset], data.len - offset)
    if written < 0:
      if errno == EINTR:
        continue
      raise stateIoError(what)
    if written == 0:
      raise newException(ValueError, "leanXMSS state store: " & what & ": short write")
    offset += written

proc readExact(fd: cint; data: var openArray[byte]; what: string) =
  var offset = 0
  while offset < data.len:
    let got = posix.read(fd, addr data[offset], data.len - offset)
    if got < 0:
      if errno == EINTR:
        continue
      raise stateIoError(what)
    if got == 0:
      raise newException(
        ValueError, "leanXMSS state store: " & what & ": unexpected end of file",
      )
    offset += got

proc syncDirectory(path: string; what: string) =
  let fd = posix.open(path.cstring, O_RDONLY)
  if fd < 0:
    raise stateIoError(what)
  defer:
    discard posix.close(fd)
  if fsync(fd) != 0:
    raise stateIoError(what)

proc readExactFile(path: string; expectedLen: int; what: string): seq[byte] =
  let fd = posix.open(path.cstring, O_RDONLY)
  if fd < 0:
    raise stateIoError(what)
  defer:
    discard posix.close(fd)
  var info: Stat
  if fstat(fd, info) != 0:
    raise stateIoError(what)
  if int(info.st_size) != expectedLen:
    raise newException(
      ValueError,
      "leanXMSS state store: " & what & " has unexpected length " &
        $int(info.st_size) & " (expected " & $expectedLen & ")",
    )
  result = newSeq[byte](expectedLen)
  if expectedLen > 0:
    readExact(fd, result, what)

proc writeFileAtomic(path: string; data: openArray[byte]; what: string) =
  ## Writes `path`.tmp, fsyncs it, renames it over `path`, then fsyncs the
  ## directory. Callers hold `lock` so the fixed temporary name is safe.
  let temporary = path & ".tmp"
  let fd = posix.open(
    temporary.cstring,
    O_WRONLY or O_CREAT or O_TRUNC,
    S_IRUSR or S_IWUSR,
  )
  if fd < 0:
    raise stateIoError(what)
  try:
    if data.len > 0:
      writeAll(fd, data, what)
    if fsync(fd) != 0:
      raise stateIoError(what)
  finally:
    discard posix.close(fd)
  if cRename(temporary.cstring, path.cstring) != 0:
    raise stateIoError(what)
  syncDirectory(parentDir(path), what)

proc keyDirectory(store: LeanXmssStateStore; publicKey: LeanXmssPublicKey): string =
  store.root / LeanXmssProfile / bytesToHexString(publicKeyBytes(publicKey))

proc writeMeta(dir: string; mode: byte; publicKey: LeanXmssPublicKey) =
  var meta = newSeq[byte](LeanXmssMetaLen)
  meta[0] = byte('L')
  meta[1] = byte('X')
  meta[2] = byte('M')
  meta[3] = byte('S')
  meta[4] = LeanXmssMetaVersion
  meta[5] = mode
  let keyBytes = publicKeyBytes(publicKey)
  copyMem(addr meta[6], unsafeAddr keyBytes[0], keyBytes.len)
  writeFileAtomic(dir / "meta", meta, "writing meta")

proc readMeta(
    dir: string,
): tuple[mode: byte, publicKey: array[LeanXmssPublicKeyLen, byte]] =
  let meta = readExactFile(dir / "meta", LeanXmssMetaLen, "reading meta")
  if meta[0] != byte('L') or meta[1] != byte('X') or meta[2] != byte('M') or
      meta[3] != byte('S'):
    raise newException(ValueError, "leanXMSS state store: malformed meta magic")
  if meta[4] != LeanXmssMetaVersion:
    raise newException(
      ValueError,
      "leanXMSS state store: unsupported meta version " & $int(meta[4]),
    )
  if meta[5] notin {LeanXmssModeUnset, LeanXmssModeAuto, LeanXmssModeExplicit}:
    raise newException(ValueError, "leanXMSS state store: malformed meta mode")
  var publicKey: array[LeanXmssPublicKeyLen, byte]
  copyMem(addr publicKey[0], unsafeAddr meta[6], publicKey.len)
  (mode: meta[5], publicKey: publicKey)

proc encodeCounter(value: uint64): array[8, byte] =
  for index in 0 ..< 8:
    result[index] = byte(value shr (8 * index))

proc decodeCounter(bytes: openArray[byte]): uint64 =
  if bytes.len != 8:
    raise newException(ValueError, "leanXMSS state store: malformed counter")
  for index in 0 ..< 8:
    result = result or (uint64(bytes[index]) shl (8 * index))

proc readCounter(dir: string): uint64 =
  decodeCounter(readExactFile(dir / "counter", 8, "reading counter"))

proc counterPath(dir: string): string = dir / "counter"

proc usedPath(dir: string): string = dir / "used"

proc bitmapPath(dir: string; bucket: uint32): string =
  usedPath(dir) / ($bucket & ".bitmap")

proc readBitmap(dir: string; bucket: uint32): seq[byte] =
  let path = bitmapPath(dir, bucket)
  if fileExists(path):
    readExactFile(path, LeanXmssBucketBytes, "reading used-index bitmap")
  else:
    # A missing bucket has never had a leaf reserved in it.
    newSeq[byte](LeanXmssBucketBytes)

proc ensureCounterAndLedger(dir: string) =
  if not fileExists(counterPath(dir)):
    writeFileAtomic(counterPath(dir), encodeCounter(0), "initialising counter")
  if not dirExists(usedPath(dir)):
    createDir(usedPath(dir))

proc initialiseOrValidate(
    dir: string; publicKey: LeanXmssPublicKey,
) =
  let metaPath = dir / "meta"
  if not fileExists(metaPath):
    # An existing key directory with no meta is never reinitialised: state may
    # have existed and been lost, so fail closed.
    raise newException(
      ValueError,
      "leanXMSS state store: meta is missing for " & dir,
    )
  let stored = readMeta(dir)
  if stored.publicKey != publicKeyBytes(publicKey):
    raise newException(
      ValueError,
      "leanXMSS state store: public key does not match stored state",
    )
  let mode = stored.mode
  case mode
  of LeanXmssModeUnset:
    discard
  of LeanXmssModeAuto:
    if not fileExists(counterPath(dir)):
      raise newException(
        ValueError, "leanXMSS state store: auto mode counter is missing",
      )
    discard readCounter(dir)
  of LeanXmssModeExplicit:
    if not dirExists(usedPath(dir)):
      raise newException(
        ValueError, "leanXMSS state store: explicit mode ledger is missing",
      )
  else:
    raise newException(ValueError, "leanXMSS state store: malformed meta mode")

proc createKeyDirectory(
    dir: string; publicKey: LeanXmssPublicKey,
) =
  ## Creates the key directory with its initial meta in one atomic rename, so a
  ## key directory that exists without meta can only be corruption.
  if dirExists(dir):
    return
  let staging = dir & ".init-" & bytesToHexString(urandomBytes[8]())
  createDir(staging)
  try:
    writeMeta(staging, LeanXmssModeUnset, publicKey)
    if cRename(staging.cstring, dir.cstring) != 0:
      # Another process may have created the directory first.
      if not dirExists(dir):
        raise stateIoError("creating key directory")
      removeDir(staging)
    else:
      syncDirectory(parentDir(dir), "creating key directory")
  except:
    if dirExists(staging):
      removeDir(staging)
    raise

proc lockKeyState(
    store: LeanXmssStateStore; publicKey: LeanXmssPublicKey,
): tuple[dir: string, fd: cint] =
  let dir = keyDirectory(store, publicKey)
  createDir(store.root)
  createDir(store.root / LeanXmssProfile)
  createKeyDirectory(dir, publicKey)
  let fd = posix.open(
    (dir / "lock").cstring,
    O_RDWR or O_CREAT,
    S_IRUSR or S_IWUSR,
  )
  if fd < 0:
    raise stateIoError("opening lock")
  if cFlock(fd, LOCK_EX) != 0:
    discard posix.close(fd)
    raise stateIoError("locking state")
  try:
    initialiseOrValidate(dir, publicKey)
  except:
    discard posix.close(fd)
    raise
  (dir: dir, fd: fd)

proc stateDirectory*(
    store: LeanXmssStateStore; publicKey: LeanXmssPublicKey,
): string =
  ## Advanced/testing helper: the on-disk directory for one key.
  keyDirectory(store, publicKey)

proc reserveAuto(
    store: LeanXmssStateStore; publicKey: LeanXmssPublicKey,
): uint32 =
  let (dir, fd) = lockKeyState(store, publicKey)
  defer:
    discard posix.close(fd)
  var mode = readMeta(dir).mode
  if mode == LeanXmssModeExplicit:
    raise newException(
      ValueError,
      "leanXMSS state store: explicit-index mode is already in use for this key",
    )
  if mode == LeanXmssModeUnset:
    ensureCounterAndLedger(dir)
    writeMeta(dir, LeanXmssModeAuto, publicKey)
    mode = LeanXmssModeAuto
  let counter = readCounter(dir)
  if counter >= LeanXmssExhausted:
    raise newException(
      ValueError, "leanXMSS state store: all 2^32 leaf indices are exhausted",
    )
  writeFileAtomic(counterPath(dir), encodeCounter(counter + 1), "updating counter")
  uint32(counter)

proc reserveExplicit(
    store: LeanXmssStateStore; publicKey: LeanXmssPublicKey; leafIndex: uint32,
): uint32 =
  let (dir, fd) = lockKeyState(store, publicKey)
  defer:
    discard posix.close(fd)
  var mode = readMeta(dir).mode
  if mode == LeanXmssModeAuto:
    raise newException(
      ValueError,
      "leanXMSS state store: sequential mode is already in use for this key",
    )
  if mode == LeanXmssModeUnset:
    createDir(usedPath(dir))
    writeMeta(dir, LeanXmssModeExplicit, publicKey)
    mode = LeanXmssModeExplicit
  let bucket = leafIndex div uint32(LeanXmssBucketBits)
  let bit = int(leafIndex mod uint32(LeanXmssBucketBits))
  var bitmap = readBitmap(dir, bucket)
  let byteIndex = bit div 8
  let mask = byte(1 shl (bit mod 8))
  if (bitmap[byteIndex] and mask) != 0:
    raise newException(
      ValueError,
      "leanXMSS state store: leaf index " & $leafIndex & " was already used",
    )
  bitmap[byteIndex] = bitmap[byteIndex] or mask
  writeFileAtomic(bitmapPath(dir, bucket), bitmap, "updating used-index bitmap")
  leafIndex

proc reserveLeafForTest*(
    store: LeanXmssStateStore;
    publicKey: LeanXmssPublicKey;
    leafIndex: uint32,
) =
  ## Advanced/testing helper: durably reserve an explicit-mode leaf without
  ## signing. Used to simulate a crash between reservation and signature.
  discard reserveExplicit(store, publicKey, leafIndex)

proc setAutoCounterForTest*(
    store: LeanXmssStateStore;
    publicKey: LeanXmssPublicKey;
    counter: uint64,
) =
  ## Advanced/testing helper: force the sequential high-water counter. The key
  ## is switched to auto mode if it has no mode yet.
  let (dir, fd) = lockKeyState(store, publicKey)
  defer:
    discard posix.close(fd)
  let mode = readMeta(dir).mode
  if mode == LeanXmssModeExplicit:
    raise newException(
      ValueError,
      "leanXMSS state store: cannot set an auto counter in explicit mode",
    )
  if mode == LeanXmssModeUnset:
    ensureCounterAndLedger(dir)
    writeMeta(dir, LeanXmssModeAuto, publicKey)
  writeFileAtomic(counterPath(dir), encodeCounter(counter), "setting counter")

proc openStateStore*(path: string): LeanXmssStateStore =
  ## Opens (creating if needed) a durable state store rooted at `path`.
  if path.len == 0:
    raise newException(ValueError, "leanXMSS state store path must not be empty")
  let root = absolutePath(path)
  createDir(root)
  let profile = root / LeanXmssProfile
  let existed = dirExists(profile)
  createDir(profile)
  if not existed:
    syncDirectory(root, "creating profile directory")
  LeanXmssStateStore(root: root)

##############################################################
# High-level API
##############################################################

proc raiseStatus(status: cint; operation: string) =
  if status != RustCryptoOk:
    raise newException(
      ValueError, operation & " failed with status " & $status,
    )

proc handleIsNil(handle: LeanXmssSecretKeyHandle): bool =
  cast[pointer](handle).isNil

proc publicKeyOfHandle(handle: LeanXmssSecretKeyHandle): LeanXmssPublicKey =
  var output: array[LeanXmssPublicKeyLen, byte]
  let status = leanXmssSecretKeyPublicKeyRaw(
    handle, addr output[0], csize_t(output.len),
  )
  raiseStatus(status, "rustcrypto_lean_xmss_secret_key_public_key")
  LeanXmssPublicKey(output)

proc seedOfHandle(handle: LeanXmssSecretKeyHandle): LeanXmssSeed =
  var output: array[LeanXmssSeedLen, byte]
  let status = leanXmssSecretKeyToSeedRaw(
    handle, addr output[0], csize_t(output.len),
  )
  raiseStatus(status, "rustcrypto_lean_xmss_secret_key_to_seed")
  LeanXmssSeed(output)

proc newSecretKey(
    store: LeanXmssStateStore;
    handle: LeanXmssSecretKeyHandle;
    publicKey: LeanXmssPublicKey,
): LeanXmssSecretKey =
  if handleIsNil(handle):
    raise newException(ValueError, "leanXMSS native secret key is null")
  if store.isNil:
    leanXmssSecretKeyDestroyRaw(handle)
    raise newException(ValueError, "leanXMSS state store must not be nil")
  try:
    # Fail closed on missing/corrupt state before handing out a signer.
    let (_, fd) = lockKeyState(store, publicKey)
    discard posix.close(fd)
  except:
    leanXmssSecretKeyDestroyRaw(handle)
    raise
  LeanXmssSecretKey(handle: handle, store: store, publicKey: publicKey)

proc generateSecretKey*(
    T: type LeanXmss; store: LeanXmssStateStore,
): LeanXmssSecretKey =
  ## A fresh key from OS entropy, bound to `store`.
  var handle: LeanXmssSecretKeyHandle
  let status = leanXmssGenerateSecretKeyRaw(addr handle)
  raiseStatus(status, "rustcrypto_lean_xmss_generate_secret_key")
  let publicKey = publicKeyOfHandle(handle)
  newSecretKey(store, handle, publicKey)

proc privateKeyFromSeed*(
    T: type LeanXmss;
    seed: LeanXmssSeed;
    store: LeanXmssStateStore,
): LeanXmssSecretKey =
  ## Deterministic key from a 32-byte seed. The seed is the entire secret; never
  ## derive a second signer from it.
  let seedArray = seedBytes(seed)
  var handle: LeanXmssSecretKeyHandle
  let status = leanXmssSecretKeyFromSeedRaw(
    bytesPtr(seedArray), csize_t(seedArray.len), addr handle,
  )
  raiseStatus(status, "rustcrypto_lean_xmss_secret_key_from_seed")
  let publicKey = publicKeyOfHandle(handle)
  newSecretKey(store, handle, publicKey)

proc publicKey*(
    T: type LeanXmss; secretKey: LeanXmssSecretKey,
): LeanXmssPublicKey =
  if handleIsNil(secretKey.handle):
    raise newException(ValueError, "leanXMSS secret key is closed")
  publicKeyOfHandle(secretKey.handle)

proc signAtReserved(
    secretKey: var LeanXmssSecretKey;
    message: LeanXmssMessageDigest;
    leafIndex: uint32,
): LeanXmssSignature =
  if handleIsNil(secretKey.handle):
    raise newException(ValueError, "leanXMSS secret key is closed")
  let messageArray = messageBytes(message)
  var signature: array[LeanXmssSignatureLen, byte]
  let status = leanXmssSecretKeySignRaw(
    secretKey.handle,
    bytesPtr(messageArray),
    csize_t(messageArray.len),
    leafIndex,
    addr signature[0],
    csize_t(signature.len),
  )
  raiseStatus(status, "rustcrypto_lean_xmss_secret_key_sign")
  LeanXmssSignature(signature)

proc sign*(
    T: type LeanXmss;
    message: LeanXmssMessageDigest;
    secretKey: var LeanXmssSecretKey,
): LeanXmssSignature =
  ## Signs at the next sequential leaf. The index is durably reserved *before*
  ## the signature is produced; a failed signing attempt still consumes it.
  if handleIsNil(secretKey.handle):
    raise newException(ValueError, "leanXMSS secret key is closed")
  let leafIndex = reserveAuto(secretKey.store, secretKey.publicKey)
  signAtReserved(secretKey, message, leafIndex)

proc signAt*(
    T: type LeanXmss;
    message: LeanXmssMessageDigest;
    secretKey: var LeanXmssSecretKey;
    leafIndex: uint32,
): LeanXmssSignature =
  ## Signs at an explicit leaf index (consensus fixed-index mode). Reusing an
  ## index raises `ValueError`; switching a sequential key to explicit mode, or
  ## the reverse, also raises.
  if handleIsNil(secretKey.handle):
    raise newException(ValueError, "leanXMSS secret key is closed")
  let reserved = reserveExplicit(secretKey.store, secretKey.publicKey, leafIndex)
  signAtReserved(secretKey, message, reserved)

proc verify*(
    T: type LeanXmss;
    message: LeanXmssMessageDigest;
    publicKey: LeanXmssPublicKey;
    signature: LeanXmssSignature,
): bool =
  ## Cryptographic validity only. Never raises for a wrong message, key or
  ## signature; returns false instead.
  let messageArray = messageBytes(message)
  let publicKeyArray = publicKeyBytes(publicKey)
  let signatureArray = signatureBytes(signature)
  let status = leanXmssVerifyRaw(
    bytesPtr(messageArray),
    csize_t(messageArray.len),
    bytesPtr(publicKeyArray),
    csize_t(publicKeyArray.len),
    bytesPtr(signatureArray),
    csize_t(signatureArray.len),
  )
  case status
  of RustCryptoOk:
    true
  of RustCryptoErrVerificationFailed:
    false
  else:
    raise newException(
      ValueError, "rustcrypto_lean_xmss_verify failed with status " & $status,
    )

proc leafIndex*(
    T: type LeanXmss; signature: LeanXmssSignature,
): uint32 =
  ## The leaf index encoded in the signature (little-endian bytes 0..3).
  let signatureArray = signatureBytes(signature)
  var output: uint32
  let status = leanXmssSignatureLeafIndexRaw(
    bytesPtr(signatureArray), csize_t(signatureArray.len), addr output,
  )
  raiseStatus(status, "rustcrypto_lean_xmss_signature_leaf_index")
  output

proc verifyAt*(
    T: type LeanXmss;
    message: LeanXmssMessageDigest;
    publicKey: LeanXmssPublicKey;
    signature: LeanXmssSignature;
    expectedLeafIndex: uint32,
): bool =
  ## Verifies the signature and additionally checks the leaf index embedded in
  ## it. leaf policy itself remains the caller's responsibility.
  if not verify(T, message, publicKey, signature):
    return false
  leafIndex(T, signature) == expectedLeafIndex

proc cacheToBytes*(secretKey: LeanXmssSecretKey): seq[byte] =
  ## The tree cache (top tree plus cached bottom trees); contains no secret.
  ## It records no signature history: used leaf indices are reserved in the
  ## state store, never in the cache.
  if handleIsNil(secretKey.handle):
    raise newException(ValueError, "leanXMSS secret key is closed")
  var cacheLen: csize_t
  var status = leanXmssSecretKeyCacheSizeRaw(secretKey.handle, addr cacheLen)
  raiseStatus(status, "rustcrypto_lean_xmss_secret_key_cache_size")
  result = newSeq[byte](int(cacheLen))
  status = leanXmssSecretKeyCacheToBytesRaw(
    secretKey.handle, bytesPtr(result), csize_t(result.len),
  )
  raiseStatus(status, "rustcrypto_lean_xmss_secret_key_cache_to_bytes")

proc secretKeyFromCache*(
    T: type LeanXmss;
    seed: LeanXmssSeed;
    publicKey: LeanXmssPublicKey;
    cache: openArray[byte];
    store: LeanXmssStateStore,
): LeanXmssSecretKey =
  ## Loads the expanded key from a checked cache. The cache is validated
  ## against the seed/public key by the Rust layer; the store is validated
  ## against the public key here.
  if cache.len == 0:
    raise newException(ValueError, "leanXMSS cache must not be empty")
  if cache.len > LeanXmssMaxCacheLen:
    raise newException(ValueError, "leanXMSS cache exceeds 16 MiB")
  let seedArray = seedBytes(seed)
  let publicKeyArray = publicKeyBytes(publicKey)
  var handle: LeanXmssSecretKeyHandle
  let status = leanXmssSecretKeyFromCacheRaw(
    bytesPtr(seedArray),
    csize_t(seedArray.len),
    bytesPtr(publicKeyArray),
    csize_t(publicKeyArray.len),
    bytesPtr(cache),
    csize_t(cache.len),
    addr handle,
  )
  raiseStatus(status, "rustcrypto_lean_xmss_secret_key_from_cache")
  try:
    let actual = publicKeyOfHandle(handle)
    if actual != publicKey:
      raise newException(
        ValueError, "leanXMSS cache does not match the requested public key",
      )
    newSecretKey(store, handle, publicKey)
  except:
    leanXmssSecretKeyDestroyRaw(handle)
    raise

proc secretKeyToSeed*(secretKey: LeanXmssSecretKey): LeanXmssSeed =
  ## SECRET KEY MATERIAL: explicitly exports the 32-byte seed.
  if handleIsNil(secretKey.handle):
    raise newException(ValueError, "leanXMSS secret key is closed")
  seedOfHandle(secretKey.handle)

proc prepare*(secretKey: LeanXmssSecretKey; leafIndex: uint32) =
  ## Builds the bottom tree holding `leafIndex` ahead of signing there.
  if handleIsNil(secretKey.handle):
    raise newException(ValueError, "leanXMSS secret key is closed")
  let status = leanXmssSecretKeyPrepareRaw(secretKey.handle, leafIndex)
  raiseStatus(status, "rustcrypto_lean_xmss_secret_key_prepare")

proc setBottomTreeCacheSize*(secretKey: LeanXmssSecretKey; size: int) =
  ## Sets how many recently used bottom trees the native key keeps.
  if size < 0:
    raise newException(ValueError, "leanXMSS cache size must not be negative")
  if handleIsNil(secretKey.handle):
    raise newException(ValueError, "leanXMSS secret key is closed")
  let status = leanXmssSecretKeySetBottomTreeCacheSizeRaw(
    secretKey.handle, csize_t(size),
  )
  raiseStatus(status, "rustcrypto_lean_xmss_secret_key_set_bottom_tree_cache_size")

##############################################################
# Compile-time ABI checks
##############################################################

static:
  doAssert LeanXmssSeedLen == 32
  doAssert LeanXmssPublicKeyLen == 32
  doAssert LeanXmssMessageDigestLen == 32
  doAssert LeanXmssSignatureLen == 2404
  doAssert LeanXmssBucketBytes * 8 == LeanXmssBucketBits
  doAssert LeanXmssExhausted == 0x1_0000_0000'u64
