## leanXMSS high-level API and durable state-store tests.
##
## Every test uses a fresh temporary directory and removes it afterwards. The
## tests exercise real files (fsync/rename paths), not mocks.

import std/[algorithm, os, posix, strutils, unittest]
import ../support/test_event_formatter

import rustcrypto/algorithm/lean_xmss
import rustcrypto/algorithm/ffi/lean_xmss
import rustcrypto/algorithm/ffi/types

var tempCounter = 0

proc freshRoot(label: string): string =
  inc tempCounter
  result = getTempDir() / "rustcrypto-lean-xmss-tests" /
    (label & "-" & $getCurrentProcessId() & "-" & $tempCounter)
  if dirExists(result):
    removeDir(result)
  createDir(result)

proc testSeed(value: byte): LeanXmssSeed =
  var bytes: array[LeanXmssSeedLen, byte]
  for index in 0 ..< bytes.len:
    bytes[index] = value
  LeanXmssSeed(bytes)

proc testMessage(value: byte): LeanXmssMessageDigest =
  var bytes: array[LeanXmssMessageDigestLen, byte]
  for index in 0 ..< bytes.len:
    bytes[index] = value
  LeanXmssMessageDigest(bytes)

proc wrongPublicKey(): LeanXmssPublicKey =
  var bytes: array[LeanXmssPublicKeyLen, byte]
  for index in 0 ..< bytes.len:
    bytes[index] = 0xEE
  LeanXmssPublicKey(bytes)

suite "leanXMSS ABI sizes":
  test "fixed lengths match the upstream profile":
    check leanXmssSeedLenRaw() == 32
    check leanXmssPublicKeyLenRaw() == 32
    check leanXmssMessageLenRaw() == 32
    check leanXmssSignatureLenRaw() == 2404
    check leanXmssLogLifetimeRaw() == 32

suite "leanXMSS durable state":
  test "seed keygen, sequential auto signing, and persistence":
    let root = freshRoot("auto")
    try:
      let store = openStateStore(root)
      let seed = testSeed(0x11)
      var secretKey = LeanXmss.privateKeyFromSeed(seed, store)
      let publicKey = LeanXmss.publicKey(secretKey)
      check LeanXmss.publicKey(secretKey) == publicKey
      check secretKeyToSeed(secretKey) == seed

      let firstMessage = testMessage(0x31)
      let secondMessage = testMessage(0x32)
      let firstSignature = LeanXmss.sign(firstMessage, secretKey)
      check LeanXmss.leafIndex(firstSignature) == 0'u32
      check LeanXmss.verify(firstMessage, publicKey, firstSignature)
      check not LeanXmss.verify(secondMessage, publicKey, firstSignature)

      let secondSignature = LeanXmss.sign(secondMessage, secretKey)
      check LeanXmss.leafIndex(secondSignature) == 1'u32
      check LeanXmss.verify(secondMessage, publicKey, secondSignature)

      # A new key object over a freshly opened store must see the counter and
      # continue at the next index: reservation is on disk, not in the object.
      var reopened = LeanXmss.privateKeyFromSeed(seed, openStateStore(root))
      let thirdSignature = LeanXmss.sign(firstMessage, reopened)
      check LeanXmss.leafIndex(thirdSignature) == 2'u32
      check LeanXmss.verify(firstMessage, publicKey, thirdSignature)
    finally:
      removeDir(root)

  test "explicit signAt, reuse rejection, and mode mixing":
    let root = freshRoot("explicit")
    try:
      let store = openStateStore(root)
      let seed = testSeed(0x12)
      let message = testMessage(0x41)
      var secretKey = LeanXmss.privateKeyFromSeed(seed, store)
      let publicKey = LeanXmss.publicKey(secretKey)

      let signature = LeanXmss.signAt(message, secretKey, 7'u32)
      check LeanXmss.leafIndex(signature) == 7'u32
      check LeanXmss.verify(message, publicKey, signature)
      check LeanXmss.verifyAt(message, publicKey, signature, 7'u32)
      check not LeanXmss.verifyAt(message, publicKey, signature, 8'u32)

      expect ValueError:
        discard LeanXmss.signAt(message, secretKey, 7'u32)

      # Reuse is rejected for a new key object too.
      var reopened = LeanXmss.privateKeyFromSeed(seed, openStateStore(root))
      expect ValueError:
        discard LeanXmss.signAt(message, reopened, 7'u32)

      # Mixing explicit and sequential mode is forbidden.
      expect ValueError:
        discard LeanXmss.sign(message, reopened)
    finally:
      removeDir(root)

  test "sequential mode rejects a later explicit index":
    let root = freshRoot("mix-auto")
    try:
      let store = openStateStore(root)
      var secretKey = LeanXmss.privateKeyFromSeed(testSeed(0x13), store)
      let message = testMessage(0x42)
      discard LeanXmss.sign(message, secretKey)
      expect ValueError:
        discard LeanXmss.signAt(message, secretKey, 5'u32)
    finally:
      removeDir(root)

  test "wrong message, wrong key, and tampered signature":
    let root = freshRoot("wrong")
    try:
      let store = openStateStore(root)
      var secretKey = LeanXmss.privateKeyFromSeed(testSeed(0x14), store)
      let publicKey = LeanXmss.publicKey(secretKey)
      let message = testMessage(0x43)
      var signature = LeanXmss.sign(message, secretKey)
      check LeanXmss.verify(message, publicKey, signature)
      check not LeanXmss.verify(testMessage(0x44), publicKey, signature)
      check not LeanXmss.verify(message, wrongPublicKey(), signature)
      check not LeanXmss.verifyAt(testMessage(0x44), publicKey, signature, 0'u32)

      let bytes = signatureBytes(signature)
      var tampered: array[LeanXmssSignatureLen, byte]
      for index in 0 ..< bytes.len:
        tampered[index] = bytes[index]
      tampered[4] = tampered[4] xor 1
      signature = LeanXmssSignature(tampered)
      check not LeanXmss.verify(message, publicKey, signature)
    finally:
      removeDir(root)

  test "cache cold/warm round trip and mismatch rejection":
    let root = freshRoot("cache")
    try:
      let store = openStateStore(root)
      let seed = testSeed(0x15)
      let message = testMessage(0x45)
      var secretKey = LeanXmss.privateKeyFromSeed(seed, store)
      let publicKey = LeanXmss.publicKey(secretKey)
      let first = LeanXmss.sign(message, secretKey)
      check LeanXmss.leafIndex(first) == 0'u32

      let cache = cacheToBytes(secretKey)
      check cache.len >= 4096

      var warmed = LeanXmss.secretKeyFromCache(seed, publicKey, cache, openStateStore(root))
      check LeanXmss.publicKey(warmed) == publicKey
      check secretKeyToSeed(warmed) == seed
      let second = LeanXmss.sign(message, warmed)
      check LeanXmss.leafIndex(second) == 1'u32
      check LeanXmss.verify(message, publicKey, second)

      expect ValueError:
        discard LeanXmss.secretKeyFromCache(
          seed, wrongPublicKey(), cache, openStateStore(root),
        )

      var corruptCache = newSeq[byte](cache.len)
      for index in 0 ..< cache.len:
        corruptCache[index] = cache[index]
      corruptCache[0] = corruptCache[0] xor 1
      expect ValueError:
        discard LeanXmss.secretKeyFromCache(
          seed, publicKey, corruptCache, openStateStore(root),
        )
    finally:
      removeDir(root)

  test "crash before signing still consumes a reserved explicit leaf":
    let root = freshRoot("crash")
    try:
      let store = openStateStore(root)
      let seed = testSeed(0x16)
      let message = testMessage(0x46)
      var secretKey = LeanXmss.privateKeyFromSeed(seed, store)
      let publicKey = LeanXmss.publicKey(secretKey)

      # Reserve as a separate transaction, then "crash" before signing.
      reserveLeafForTest(store, publicKey, 9'u32)
      close(secretKey)

      var reopened = LeanXmss.privateKeyFromSeed(seed, openStateStore(root))
      expect ValueError:
        discard LeanXmss.signAt(message, reopened, 9'u32)

      # The reservation only consumed index 9; the next free index works.
      let signature = LeanXmss.signAt(message, reopened, 10'u32)
      check LeanXmss.leafIndex(signature) == 10'u32
      check LeanXmss.verify(message, publicKey, signature)
    finally:
      removeDir(root)

  test "auto mode exhaustion at 2^32 leaf indices":
    let root = freshRoot("exhaust")
    try:
      let store = openStateStore(root)
      let seed = testSeed(0x17)
      let message = testMessage(0x47)
      var secretKey = LeanXmss.privateKeyFromSeed(seed, store)
      let publicKey = LeanXmss.publicKey(secretKey)

      setAutoCounterForTest(store, publicKey, 0xFFFF_FFFF'u64)
      let last = LeanXmss.sign(message, secretKey)
      check LeanXmss.leafIndex(last) == 0xFFFF_FFFF'u32
      check LeanXmss.verify(message, publicKey, last)

      expect ValueError:
        discard LeanXmss.sign(message, secretKey)
    finally:
      removeDir(root)

  test "missing or malformed meta fails closed":
    let root = freshRoot("corrupt")
    try:
      let store = openStateStore(root)
      let seed = testSeed(0x18)
      var secretKey = LeanXmss.privateKeyFromSeed(seed, store)
      let publicKey = LeanXmss.publicKey(secretKey)
      discard LeanXmss.sign(testMessage(0x48), secretKey)
      let directory = stateDirectory(store, publicKey)
      check fileExists(directory / "meta")
      close(secretKey)

      removeFile(directory / "meta")
      expect ValueError:
        discard LeanXmss.privateKeyFromSeed(seed, store)

      writeFile(directory / "meta", "junk")
      expect ValueError:
        discard LeanXmss.privateKeyFromSeed(seed, store)

      # A well-formed meta records the key identity. If that identity does not
      # match the seed-derived public key, the store fails closed.
      var wrongMeta = newString(38)
      wrongMeta[0] = 'L'
      wrongMeta[1] = 'X'
      wrongMeta[2] = 'M'
      wrongMeta[3] = 'S'
      wrongMeta[4] = char(1)
      wrongMeta[5] = char(0)
      for index in 6 ..< 38:
        wrongMeta[index] = char(0xEE)
      writeFile(directory / "meta", wrongMeta)
      expect ValueError:
        discard LeanXmss.privateKeyFromSeed(seed, store)
    finally:
      removeDir(root)

  test "close is idempotent":
    let root = freshRoot("close")
    try:
      let store = openStateStore(root)
      var secretKey = LeanXmss.privateKeyFromSeed(testSeed(0x19), store)
      check LeanXmss.verify(
        testMessage(0x49), LeanXmss.publicKey(secretKey),
        LeanXmss.sign(testMessage(0x49), secretKey),
      )
      close(secretKey)
      close(secretKey)
      expect ValueError:
        discard LeanXmss.publicKey(secretKey)
    finally:
      removeDir(root)

# ---------------------------------------------------------------------------
# Cross-process reservations
# ---------------------------------------------------------------------------

proc childExitedOk(status: cint): bool =
  (status and 0x7f) == 0

proc childExitCode(status: cint): int =
  int((status shr 8) and 0xff)

proc waitChild(pid: Pid): int =
  var status: cint
  let waited = waitpid(pid, status, 0)
  if waited < 0:
    return -1
  if not childExitedOk(status):
    return -1
  childExitCode(status)

suite "leanXMSS cross-process reservation":
  test "exactly one process reserves an explicit leaf":
    let root = freshRoot("concurrent-explicit")
    try:
      let seed = testSeed(0x1A)
      var setupKey = LeanXmss.privateKeyFromSeed(seed, openStateStore(root))
      let publicKey = LeanXmss.publicKey(setupKey)
      close(setupKey)

      var children: seq[Pid]
      for _ in 0 ..< 4:
        let pid = fork()
        if pid == 0:
          var code: cint = 0
          try:
            let store = openStateStore(root)
            var childKey = LeanXmss.privateKeyFromSeed(seed, store)
            reserveLeafForTest(store, publicKey, 42'u32)
            close(childKey)
          except CatchableError:
            code = 1
          # A forked worker must not run the parent's inherited exit hooks
          # (including the structured unittest summary) or flush its buffers.
          posix.exitnow(code)
        check pid > 0
        if pid > 0:
          children.add(pid)

      var successes = 0
      for pid in children:
        if waitChild(pid) == 0:
          inc successes
      check successes == 1
    finally:
      removeDir(root)

  test "concurrent sequential signing gets distinct leaf indices":
    let root = freshRoot("concurrent-auto")
    try:
      let seed = testSeed(0x1B)
      var setupKey = LeanXmss.privateKeyFromSeed(seed, openStateStore(root))
      close(setupKey)

      const ChildCount = 4
      var children: seq[Pid]
      for index in 0 ..< ChildCount:
        let pid = fork()
        if pid == 0:
          var code: cint = 0
          try:
            let store = openStateStore(root)
            var childKey = LeanXmss.privateKeyFromSeed(seed, store)
            let signature = LeanXmss.sign(testMessage(byte(0x50 + index)), childKey)
            writeFile(root / ("leaf-" & $index), $LeanXmss.leafIndex(signature))
            close(childKey)
          except CatchableError:
            code = 1
          # A forked worker must not run the parent's inherited exit hooks
          # (including the structured unittest summary) or flush its buffers.
          posix.exitnow(code)
        check pid > 0
        if pid > 0:
          children.add(pid)

      var leaves: seq[int]
      for pid in children:
        if waitChild(pid) != 0:
          check false
        else:
          discard
      for index in 0 ..< ChildCount:
        let path = root / ("leaf-" & $index)
        check fileExists(path)
        if fileExists(path):
          leaves.add(parseInt(readFile(path).strip))
      leaves.sort()
      check leaves == @[0, 1, 2, 3]
    finally:
      removeDir(root)

suite "leanXMSS rollback limitations":
  test "full snapshot restore is documented as undetectable rollback":
    # A general filesystem cannot tell a restored snapshot from the current
    # state. The contract is fail-closed on missing/corrupt state, not
    # anti-rollback; operators must rotate a key after restoring an old backup.
    # This test pins that limitation so it cannot be mistaken for protection.
    let root = freshRoot("rollback")
    let backup = freshRoot("rollback-backup")
    try:
      let seed = testSeed(0x1C)
      let message = testMessage(0x5C)
      var secretKey = LeanXmss.privateKeyFromSeed(seed, openStateStore(root))
      let publicKey = LeanXmss.publicKey(secretKey)
      let first = LeanXmss.sign(message, secretKey)
      check LeanXmss.leafIndex(first) == 0'u32
      close(secretKey)
      copyDir(root, backup)
      var advanced = LeanXmss.privateKeyFromSeed(seed, openStateStore(root))
      let second = LeanXmss.sign(message, advanced)
      check LeanXmss.leafIndex(second) == 1'u32
      close(advanced)

      removeDir(root)
      copyDir(backup, root)
      var restored = LeanXmss.privateKeyFromSeed(seed, openStateStore(root))
      let reusedIndex = LeanXmss.sign(message, restored)
      check LeanXmss.leafIndex(reusedIndex) == 1'u32
      check LeanXmss.verify(message, publicKey, reusedIndex)
      close(restored)
    finally:
      removeDir(root)
      removeDir(backup)
