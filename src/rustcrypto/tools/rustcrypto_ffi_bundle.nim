## Shared validation / installation helpers for the per-algorithm RustCrypto
## FFI distribution bundle.
##
## A bundle is a directory that contains `manifest.json` plus every archive
## referenced by the manifest.  This module deliberately does not know how the
## bundle was produced (release download, local build, repository dist) so the
## fetch and sync tools can apply the same schema / checksum checks before any
## file is installed into the Nim vendor directory or the versioned cache.

import std/[json, os, strutils, times]

import ./rustcrypto_ffi_paths

const
  RustCryptoManifestSchemaVersion* = 1
  RustCryptoManifestPackage* = "rustcrypto-ffi"
  LegacyAggregateArchiveName* = "librust_crypto_ffi.a"
  LegacyArchivePrefix* = "librust_crypto_ffi-"

type
  BundleError* = object of CatchableError

# ---------------------------------------------------------------------------
# SHA-256 (used to verify release tarballs and manifest archive checksums)
# ---------------------------------------------------------------------------

const Sha256K = [
  0x428a2f98'u32, 0x71374491'u32, 0xb5c0fbcf'u32, 0xe9b5dba5'u32,
  0x3956c25b'u32, 0x59f111f1'u32, 0x923f82a4'u32, 0xab1c5ed5'u32,
  0xd807aa98'u32, 0x12835b01'u32, 0x243185be'u32, 0x550c7dc3'u32,
  0x72be5d74'u32, 0x80deb1fe'u32, 0x9bdc06a7'u32, 0xc19bf174'u32,
  0xe49b69c1'u32, 0xefbe4786'u32, 0x0fc19dc6'u32, 0x240ca1cc'u32,
  0x2de92c6f'u32, 0x4a7484aa'u32, 0x5cb0a9dc'u32, 0x76f988da'u32,
  0x983e5152'u32, 0xa831c66d'u32, 0xb00327c8'u32, 0xbf597fc7'u32,
  0xc6e00bf3'u32, 0xd5a79147'u32, 0x06ca6351'u32, 0x14292967'u32,
  0x27b70a85'u32, 0x2e1b2138'u32, 0x4d2c6dfc'u32, 0x53380d13'u32,
  0x650a7354'u32, 0x766a0abb'u32, 0x81c2c92e'u32, 0x92722c85'u32,
  0xa2bfe8a1'u32, 0xa81a664b'u32, 0xc24b8b70'u32, 0xc76c51a3'u32,
  0xd192e819'u32, 0xd6990624'u32, 0xf40e3585'u32, 0x106aa070'u32,
  0x19a4c116'u32, 0x1e376c08'u32, 0x2748774c'u32, 0x34b0bcb5'u32,
  0x391c0cb3'u32, 0x4ed8aa4a'u32, 0x5b9cca4f'u32, 0x682e6ff3'u32,
  0x748f82ee'u32, 0x78a5636f'u32, 0x84c87814'u32, 0x8cc70208'u32,
  0x90befffa'u32, 0xa4506ceb'u32, 0xbef9a3f7'u32, 0xc67178f2'u32,
]

proc rotateRight(value: uint32; count: int): uint32 {.inline.} =
  (value shr count) or (value shl (32 - count))

proc sha256Compress(state: var array[8, uint32]; chunk: array[64, byte]) =
  var schedule: array[64, uint32]
  for index in 0 ..< 16:
    let offset = index * 4
    schedule[index] =
      (uint32(chunk[offset]) shl 24) or
      (uint32(chunk[offset + 1]) shl 16) or
      (uint32(chunk[offset + 2]) shl 8) or
      uint32(chunk[offset + 3])
  for index in 16 ..< 64:
    let s0 = rotateRight(schedule[index - 15], 7) xor
      rotateRight(schedule[index - 15], 18) xor
      (schedule[index - 15] shr 3)
    let s1 = rotateRight(schedule[index - 2], 17) xor
      rotateRight(schedule[index - 2], 19) xor
      (schedule[index - 2] shr 10)
    schedule[index] = schedule[index - 16] + s0 + schedule[index - 7] + s1

  var a = state[0]
  var b = state[1]
  var c = state[2]
  var d = state[3]
  var e = state[4]
  var f = state[5]
  var g = state[6]
  var h = state[7]

  for index in 0 ..< 64:
    let s1 = rotateRight(e, 6) xor rotateRight(e, 11) xor rotateRight(e, 25)
    let ch = (e and f) xor ((not e) and g)
    let temp1 = h + s1 + ch + Sha256K[index] + schedule[index]
    let s0 = rotateRight(a, 2) xor rotateRight(a, 13) xor rotateRight(a, 22)
    let maj = (a and b) xor (a and c) xor (b and c)
    let temp2 = s0 + maj

    h = g
    g = f
    f = e
    e = d + temp1
    d = c
    c = b
    b = a
    a = temp1 + temp2

  state[0] = state[0] + a
  state[1] = state[1] + b
  state[2] = state[2] + c
  state[3] = state[3] + d
  state[4] = state[4] + e
  state[5] = state[5] + f
  state[6] = state[6] + g
  state[7] = state[7] + h

proc sha256Hex*(data: string): string =
  var state: array[8, uint32] = [
    0x6a09e667'u32, 0xbb67ae85'u32, 0x3c6ef372'u32, 0xa54ff53a'u32,
    0x510e527f'u32, 0x9b05688c'u32, 0x1f83d9ab'u32, 0x5be0cd19'u32,
  ]
  var chunk: array[64, byte]
  var offset = 0
  while offset + 64 <= data.len:
    for index in 0 ..< 64:
      chunk[index] = byte(data[offset + index])
    sha256Compress(state, chunk)
    offset += 64

  var tail: seq[byte]
  for index in offset ..< data.len:
    tail.add byte(data[index])
  tail.add 0x80'u8
  while tail.len mod 64 != 56:
    tail.add 0'u8
  let bitLength = uint64(data.len) * 8'u64
  for shift in countdown(7, 0):
    tail.add byte((bitLength shr (shift * 8)) and 0xFF'u64)

  var tailOffset = 0
  while tailOffset < tail.len:
    for index in 0 ..< 64:
      chunk[index] = tail[tailOffset + index]
    sha256Compress(state, chunk)
    tailOffset += 64

  var digest = newStringOfCap(64)
  for value in state:
    digest.add toHex(value, 8).toLowerAscii
  result = digest

proc sha256File*(path: string): string =
  sha256Hex(readFile(path))

proc parseSha256Sidecar*(path: string): string =
  for line in lines(path):
    let trimmed = line.strip
    if trimmed.len == 0 or trimmed.startsWith("#"):
      continue
    let token = trimmed.splitWhitespace()[0].toLowerAscii
    if token.len == 64:
      var valid = true
      for character in token:
        if character notin {'0'..'9', 'a'..'f'}:
          valid = false
          break
      if valid:
        return token
  raise newException(BundleError, "no SHA-256 digest found in " & path)

proc verifyFileSha256*(filePath, sidecarPath: string) =
  let expected = parseSha256Sidecar(sidecarPath)
  let actual = sha256File(filePath)
  if actual != expected:
    raise newException(
      BundleError,
      "SHA-256 mismatch for " & filePath & ": expected " & expected & ", got " & actual,
    )

# ---------------------------------------------------------------------------
# Manifest / bundle validation
# ---------------------------------------------------------------------------

proc isLegacyArchiveName*(name: string): bool =
  let base = name.extractFilename
  base == LegacyAggregateArchiveName or
    (base.startsWith(LegacyArchivePrefix) and base.endsWith(".a"))

proc migrationMessage*(path: string): string =
  "legacy aggregate Rust FFI archive found at " & path & ". rustcrypto 0.2+ " &
    "requires the per-algorithm manifest bundle (manifest.json + " &
    "librust_crypto_ffi_<algorithm>.a + librust_crypto_ffi_common.a). " &
    "Run `nimble fetchRustFfi` with network access, or " &
    "`nimble buildRustFfiLocal` to regenerate the bundle."

proc collectLegacyArchives(dir: string; depth: int; acc: var seq[string]) =
  if depth < 0 or not dirExists(dir):
    return
  for kind, path in walkDir(dir):
    case kind
    of pcFile:
      if isLegacyArchiveName(path):
        acc.add path
    of pcDir:
      collectLegacyArchives(path, depth - 1, acc)
    else:
      discard

proc legacyArchives*(dir: string): seq[string] =
  collectLegacyArchives(dir, 3, result)

proc collectRejectedBundleFiles(
    dir: string;
    depth: int;
    oldAssets: var seq[string];
    retiredArchives: var seq[string];
) =
  if depth < 0 or not dirExists(dir):
    return
  for kind, path in walkDir(dir):
    case kind
    of pcFile:
      let base = path.extractFilename
      if isOldBn254AssetName(base):
        oldAssets.add path
      if base.startsWith("librust_crypto_ffi_") and base.endsWith(".a"):
        let id = base["librust_crypto_ffi_".len ..< base.len - 2]
        if isRetiredArchiveId(id):
          retiredArchives.add path
    of pcDir:
      collectRejectedBundleFiles(path, depth - 1, oldAssets, retiredArchives)
    else:
      discard

proc collectArchiveFiles(dir: string; depth: int; acc: var seq[string]) =
  if depth < 0 or not dirExists(dir):
    return
  for kind, path in walkDir(dir):
    case kind
    of pcFile:
      if path.extractFilename.endsWith(".a"):
        acc.add path
    of pcDir:
      collectArchiveFiles(path, depth - 1, acc)
    else:
      discard

proc rejectRetiredBundleFiles(
    bundleDir: string; depth = 2,
) =
  var oldAssets: seq[string]
  var retiredArchives: seq[string]
  collectRejectedBundleFiles(bundleDir, depth, oldAssets, retiredArchives)
  if oldAssets.len > 0:
    raise newException(
      BundleError,
      "removed BN254 legacy/field-only release asset name found in bundle: " &
        oldAssets[0],
    )
  if retiredArchives.len > 0:
    raise newException(
      BundleError,
      "retired 0.4.0 BN254 archive found in bundle: " & retiredArchives[0],
    )

proc manifestSymbolNames(manifest: JsonNode): seq[string] =
  let symbolOwners = manifest{"symbolOwners"}
  if symbolOwners != nil and symbolOwners.kind == JObject:
    for symbol, _ in symbolOwners:
      result.add symbol
  let archives = manifest{"archives"}
  if archives != nil and archives.kind == JObject:
    for _, entry in archives:
      if entry.kind != JObject:
        continue
      let symbols = entry{"symbols"}
      if symbols != nil and symbols.kind == JArray:
        for symbol in symbols:
          if symbol.kind == JString:
            result.add symbol.getStr("")

proc profileFromManifest(manifest: JsonNode; manifestPath: string): string =
  let profileNode = manifest{"profile"}
  if profileNode == nil or profileNode.kind != JString:
    raise newException(
      BundleError,
      "manifest at " & manifestPath & " has no profile entry",
    )
  let profile = profileNode.getStr("").strip
  if profile.len == 0:
    raise newException(
      BundleError,
      "manifest at " & manifestPath & " has an empty profile entry",
    )
  if isRetiredProfileName(profile):
    raise newException(
      BundleError,
      "manifest at " & manifestPath & " uses removed profile '" & profile &
        "'; the standalone BN254 profile is 'bn254' (`nimble fetchRustFfiBn254`)",
    )
  result = profile

proc validateManifestPolicy*(
    manifest: JsonNode;
    manifestPath: string;
    bundleDir: string;
    expectedProfile = "",
): string =
  ## Enforce the 0.4.0 profile/archive/root boundary for every bundle or
  ## manifest consumed by the Nim tools.  Returns the validated manifest
  ## profile label.
  if manifest.kind != JObject:
    raise newException(BundleError, "manifest at " & manifestPath & " is not an object")
  if isRetiredProfileName(bundleDir.lastPathPart):
    raise newException(
      BundleError,
      "bundle directory uses removed profile '" & bundleDir.lastPathPart &
        "' at " & bundleDir & "; use the standalone 'bn254' profile instead",
    )
  let manifestProfile = profileFromManifest(manifest, manifestPath)
  let expected = expectedProfile.strip
  if expected.len > 0:
    if isRetiredProfileName(expected):
      raise newException(
        BundleError,
        "profile '" & expected & "' is removed in rustcrypto 0.4.0; use " &
          "profile 'bn254' (`nimble fetchRustFfiBn254`) for standalone BN254",
      )
    if manifestProfile != expected:
      raise newException(
        BundleError,
        "manifest profile mismatch at " & manifestPath & ": expected '" &
          expected & "', found '" & manifestProfile & "'",
      )
  let effectiveProfile =
    if expected.len > 0: expected else: manifestProfile

  let algorithmsNode = manifest{"algorithms"}
  if algorithmsNode == nil or algorithmsNode.kind != JArray:
    raise newException(
      BundleError, "manifest at " & manifestPath & " has no algorithms array",
    )
  let archivesNode = manifest{"archives"}
  if archivesNode == nil or archivesNode.kind != JObject:
    raise newException(
      BundleError, "manifest at " & manifestPath & " has no archives object",
    )

  var algorithmIds: seq[string]
  for item in algorithmsNode:
    if item.kind != JString:
      raise newException(
        BundleError, "manifest at " & manifestPath & " has a non-string algorithm id",
      )
    let id = item.getStr("")
    if id.len == 0:
      raise newException(
        BundleError, "manifest at " & manifestPath & " has an empty algorithm id",
      )
    if isRetiredArchiveId(id):
      raise newException(
        BundleError,
        "manifest at " & manifestPath & " contains retired 0.4.0 archive id '" &
          id & "'",
      )
    algorithmIds.add id

  var archiveIds: seq[string]
  for id, _ in archivesNode:
    if isRetiredArchiveId(id):
      raise newException(
        BundleError,
        "manifest at " & manifestPath & " contains retired 0.4.0 archive id '" &
          id & "'",
      )
    archiveIds.add id

  for symbol in manifestSymbolNames(manifest):
    if isRetiredRootSymbol(symbol):
      raise newException(
        BundleError,
        "manifest at " & manifestPath & " contains retired 0.4.0 root symbol '" &
          symbol & "'",
      )

  let symbolOwners = manifest{"symbolOwners"}
  if symbolOwners != nil and symbolOwners.kind == JObject:
    for symbol, owner in symbolOwners:
      if isRetiredRootSymbol(symbol):
        raise newException(
          BundleError,
          "manifest at " & manifestPath & " contains retired 0.4.0 root symbol '" &
            symbol & "'",
        )
      if owner.kind == JString and isRetiredArchiveId(owner.getStr("")):
        raise newException(
          BundleError,
          "manifest at " & manifestPath & " maps root '" & symbol &
            "' to retired 0.4.0 archive '" & owner.getStr("") & "'",
        )

  rejectRetiredBundleFiles(bundleDir)

  if effectiveProfile == RustCryptoBn254Profile:
    if archivesNode.len != Bn254StandaloneArchiveIds.len:
      raise newException(
        BundleError,
        "bn254 bundle manifest at " & manifestPath & " must contain exactly " &
          Bn254StandaloneArchiveIds.join(", ") & "; found " &
          archiveIds.join(", "),
      )
    for id in Bn254StandaloneArchiveIds:
      if not archivesNode.hasKey(id):
        raise newException(
          BundleError,
          "bn254 bundle manifest at " & manifestPath &
            " is missing required archive '" & id & "'",
        )
    for id in archiveIds:
      if not isBn254StandaloneArchiveId(id):
        raise newException(
          BundleError,
          "bn254 bundle manifest at " & manifestPath &
            " contains unexpected archive '" & id & "'",
        )

    var seenAlgorithms: seq[string]
    for id in algorithmIds:
      if id notin Bn254StandaloneAlgorithmIds:
        raise newException(
          BundleError,
          "bn254 bundle manifest at " & manifestPath &
            " contains unexpected algorithm '" & id & "'",
        )
      if id in seenAlgorithms:
        raise newException(
          BundleError,
          "bn254 bundle manifest at " & manifestPath &
            " lists duplicate algorithm '" & id & "'",
        )
      seenAlgorithms.add id
    if seenAlgorithms.len != Bn254StandaloneAlgorithmIds.len:
      raise newException(
        BundleError,
        "bn254 bundle manifest at " & manifestPath & " must list algorithms " &
          Bn254StandaloneAlgorithmIds.join(", ") & "; found " &
          algorithmIds.join(", "),
      )

    let commonId = manifest{"commonArchive"}.getStr("common")
    if commonId != "common":
      raise newException(
        BundleError,
        "bn254 bundle manifest at " & manifestPath &
          " must use common archive 'common', found '" & commonId & "'",
      )

    var declaredFiles: seq[string]
    for id in Bn254StandaloneArchiveIds:
      let entry = archivesNode[id]
      if entry.kind != JObject:
        continue
      let file = entry{"file"}.getStr("")
      if file.len > 0:
        declaredFiles.add file.extractFilename
    var archiveFiles: seq[string]
    collectArchiveFiles(bundleDir, 3, archiveFiles)
    for path in archiveFiles:
      if path.extractFilename notin declaredFiles:
        raise newException(
          BundleError,
          "bn254 bundle at " & bundleDir &
            " contains unexpected archive file " & path.extractFilename,
        )
  else:
    for id in ["bn254", "bn254_field"]:
      if id in algorithmIds or archivesNode.hasKey(id):
        raise newException(
          BundleError,
          "non-BN254 profile '" & effectiveProfile &
            "' manifest at " & manifestPath &
            " must not contain standalone BN254 archive '" & id & "'",
        )
    for symbol in manifestSymbolNames(manifest):
      if symbol.startsWith("rustcrypto_bn254_"):
        raise newException(
          BundleError,
          "non-BN254 profile '" & effectiveProfile &
            "' manifest at " & manifestPath &
            " must not contain BN254 root symbol '" & symbol & "'",
        )
    var archiveFiles: seq[string]
    collectArchiveFiles(bundleDir, 3, archiveFiles)
    for path in archiveFiles:
      let base = path.extractFilename
      if base in ["librust_crypto_ffi_bn254.a", "librust_crypto_ffi_bn254_field.a"]:
        raise newException(
          BundleError,
          "non-BN254 profile '" & effectiveProfile &
            "' bundle at " & bundleDir & " must not contain " & base,
        )

  result = manifestProfile

proc collectManifests(dir: string; depth: int; acc: var seq[string]) =
  if depth < 0 or not dirExists(dir):
    return
  for kind, path in walkDir(dir):
    case kind
    of pcFile:
      if path.extractFilename == RustCryptoManifestFile:
        acc.add path
    of pcDir:
      collectManifests(path, depth - 1, acc)
    else:
      discard

proc findExtractedBundleDir*(extractRoot, targetId, profile: string): string =
  ## Locate the bundle directory inside an extracted release tarball.
  ##
  ## Release archives are expected to contain `<target>/<profile>/...` (a
  ## leading `rustcrypto-ffi/` component is tolerated).  We accept a manifest
  ## directly at the extraction root as well, but never guess when several
  ## manifests are present.
  if isRetiredProfileName(profile):
    raise newException(
      BundleError,
      "profile '" & profile & "' is removed in rustcrypto 0.4.0; use profile " &
        "'bn254' (`nimble fetchRustFfiBn254`) for standalone BN254",
    )
  rejectRetiredBundleFiles(extractRoot, 4)
  var manifests: seq[string]
  collectManifests(extractRoot, 4, manifests)

  for manifestPath in manifests:
    let bundleDir = manifestPath.parentDir
    if isRetiredProfileName(bundleDir.lastPathPart):
      raise newException(
        BundleError,
        "release bundle contains removed profile directory '" &
          bundleDir.lastPathPart & "' at " & manifestPath,
      )
    if bundleDir.lastPathPart == profile and
        bundleDir.parentDir.lastPathPart == targetId:
      return bundleDir

  if manifests.len == 1:
    return manifests[0].parentDir

  for manifestPath in manifests:
    try:
      let manifest = parseFile(manifestPath)
      if manifest{"target"}.getStr("") == targetId:
        return manifestPath.parentDir
    except CatchableError:
      discard

  if manifests.len > 1:
    raise newException(
      BundleError,
      "release bundle contains several manifests and none matches target '" &
        targetId & "' profile '" & profile & "': " & manifests.join(", "),
    )

  let legacy = legacyArchives(extractRoot)
  if legacy.len > 0:
    raise newException(BundleError, migrationMessage(legacy[0]))
  raise newException(
    BundleError,
    "release bundle does not contain " & RustCryptoManifestFile & " for target '" &
      targetId & "' profile '" & profile & "' under " & extractRoot,
  )

proc requireObject(manifest: JsonNode; key, manifestPath: string): JsonNode =
  if manifest.kind != JObject or not manifest.hasKey(key):
    raise newException(
      BundleError, "manifest at " & manifestPath & " is missing '" & key & "'",
    )
  result = manifest[key]

proc validateBundleDir*(
    bundleDir: string;
    expectedTarget: string;
    allowedVersions: openArray[string];
    expectedProfile = "",
): JsonNode =
  ## Validate schema, package name, version, target, profile, archive
  ## presence/size and every per-archive SHA-256.  Returns the parsed manifest.
  if expectedProfile.len > 0 and isRetiredProfileName(expectedProfile):
    raise newException(
      BundleError,
      "profile '" & expectedProfile & "' is removed in rustcrypto 0.4.0; use " &
        "profile 'bn254' (`nimble fetchRustFfiBn254`) for standalone BN254",
    )
  let manifestPath = bundleDir / RustCryptoManifestFile
  if not fileExists(manifestPath):
    let legacy = legacyArchives(bundleDir)
    if legacy.len > 0:
      raise newException(BundleError, migrationMessage(legacy[0]))
    raise newException(
      BundleError, "rustcrypto FFI manifest not found at " & manifestPath,
    )

  var manifest: JsonNode
  try:
    manifest = parseFile(manifestPath)
  except CatchableError as error:
    raise newException(
      BundleError,
      "failed to parse rustcrypto FFI manifest " & manifestPath & ": " & error.msg,
    )

  let schema = requireObject(manifest, "schemaVersion", manifestPath).getInt(-1)
  if schema != RustCryptoManifestSchemaVersion:
    raise newException(
      BundleError,
      "unsupported rustcrypto FFI manifest schemaVersion " & $schema & " at " &
        manifestPath & " (expected " & $RustCryptoManifestSchemaVersion & ")",
    )

  let packageName = requireObject(manifest, "package", manifestPath).getStr("")
  if packageName != RustCryptoManifestPackage:
    raise newException(
      BundleError,
      "manifest package mismatch at " & manifestPath & ": expected '" &
        RustCryptoManifestPackage & "', found '" & packageName & "'",
    )

  let packageVersion = requireObject(manifest, "packageVersion", manifestPath).getStr("")
  if allowedVersions.len > 0 and packageVersion notin allowedVersions:
    raise newException(
      BundleError,
      "manifest packageVersion mismatch at " & manifestPath & ": expected " &
        allowedVersions.join(" or ") & ", found '" & packageVersion & "'",
    )

  let target = requireObject(manifest, "target", manifestPath).getStr("")
  if target != expectedTarget:
    raise newException(
      BundleError,
      "manifest target mismatch at " & manifestPath & ": expected '" &
        expectedTarget & "', found '" & target & "'",
    )

  discard validateManifestPolicy(
    manifest, manifestPath, bundleDir, expectedProfile,
  )

  let algorithms = requireObject(manifest, "algorithms", manifestPath)
  if algorithms.kind != JArray or algorithms.len == 0:
    raise newException(
      BundleError, "manifest at " & manifestPath & " has no algorithms array",
    )

  let archives = requireObject(manifest, "archives", manifestPath)
  if archives.kind != JObject or archives.len == 0:
    let legacy = legacyArchives(bundleDir)
    if legacy.len > 0:
      raise newException(BundleError, migrationMessage(legacy[0]))
    raise newException(
      BundleError,
      "manifest at " & manifestPath & " has no per-algorithm archives; " &
        "the legacy single-archive bundle is no longer supported",
    )

  for item in algorithms:
    let id = item.getStr("")
    if id.len == 0 or not archives.hasKey(id):
      raise newException(
        BundleError,
        "manifest at " & manifestPath & " lists algorithm '" & id &
          "' without a matching archive entry",
      )

  let commonId = manifest{"commonArchive"}.getStr("common")
  if commonId.len > 0 and not archives.hasKey(commonId):
    raise newException(
      BundleError,
      "manifest at " & manifestPath & " has no common archive '" & commonId & "'",
    )

  for id, entry in archives:
    if entry.kind != JObject:
      raise newException(
        BundleError, "manifest archive '" & id & "' at " & manifestPath & " is not an object",
      )
    let file = entry{"file"}.getStr("")
    if file.len == 0:
      raise newException(
        BundleError, "manifest archive '" & id & "' at " & manifestPath & " has no file",
      )
    if isLegacyArchiveName(file):
      raise newException(BundleError, migrationMessage(bundleDir / file))

    let archivePath = bundleDir / file
    if not fileExists(archivePath):
      raise newException(
        BundleError,
        "manifest archive '" & id & "' is missing on disk: " & archivePath,
      )
    let size = getFileSize(archivePath)
    if size <= 0:
      raise newException(
        BundleError, "manifest archive '" & id & "' is empty: " & archivePath,
      )
    let expectedSize = entry{"size"}.getInt(-1)
    if expectedSize >= 0 and expectedSize != size:
      raise newException(
        BundleError,
        "manifest archive '" & id & "' size mismatch for " & archivePath &
          ": expected " & $expectedSize & ", got " & $size,
      )

    let expectedSha = entry{"sha256"}.getStr("").toLowerAscii
    if expectedSha.len != 64:
      raise newException(
        BundleError,
        "manifest archive '" & id & "' has an invalid sha256 entry at " & manifestPath,
      )
    let actualSha = sha256File(archivePath)
    if actualSha != expectedSha:
      raise newException(
        BundleError,
        "manifest archive '" & id & "' checksum mismatch for " & archivePath &
          ": expected " & expectedSha & ", got " & actualSha,
      )

  result = manifest

proc bundleIsValid*(
    bundleDir: string;
    expectedTarget: string;
    allowedVersions: openArray[string];
    expectedProfile = "",
): bool =
  try:
    discard validateBundleDir(
      bundleDir, expectedTarget, allowedVersions, expectedProfile,
    )
    result = true
  except BundleError:
    result = false

# ---------------------------------------------------------------------------
# Atomic installation
# ---------------------------------------------------------------------------

proc installBundle*(
    sourceDir: string;
    destinationDir: string;
    expectedTarget: string;
    allowedVersions: openArray[string];
    expectedProfile = "",
): JsonNode =
  ## Validate `sourceDir`, stage only the manifest and the archives it lists,
  ## then atomically replace `destinationDir`.  Stray files (including a legacy
  ## aggregate archive) are never carried into the destination.
  result = validateBundleDir(
    sourceDir, expectedTarget, allowedVersions, expectedProfile,
  )

  let suffix = "-" & $getCurrentProcessId() & "-" &
    $int64(epochTime() * 1_000_000)
  let parentDir = destinationDir.parentDir
  let stagingDir = parentDir / ("." & destinationDir.lastPathPart & ".staging" & suffix)
  let backupDir = parentDir / ("." & destinationDir.lastPathPart & ".old" & suffix)

  if dirExists(stagingDir):
    removeDir(stagingDir)

  try:
    createDir(parentDir)
    createDir(stagingDir)
    copyFile(
      sourceDir / RustCryptoManifestFile,
      stagingDir / RustCryptoManifestFile,
    )
    for _, entry in result["archives"]:
      let file = entry{"file"}.getStr("")
      let stagingPath = stagingDir / file
      createDir(stagingPath.parentDir)
      copyFile(sourceDir / file, stagingPath)
  except CatchableError as error:
    if dirExists(stagingDir):
      removeDir(stagingDir)
    raise newException(
      BundleError,
      "failed to stage rustcrypto FFI bundle from " & sourceDir & " for " &
        destinationDir & ": " & error.msg,
    )

  if dirExists(backupDir):
    removeDir(backupDir)
  if dirExists(destinationDir):
    try:
      moveDir(destinationDir, backupDir)
    except OSError as error:
      removeDir(stagingDir)
      raise newException(
        BundleError,
        "failed to move the previous rustcrypto FFI bundle " & destinationDir &
          " aside: " & error.msg,
      )

  try:
    moveDir(stagingDir, destinationDir)
  except OSError as error:
    if dirExists(backupDir):
      moveDir(backupDir, destinationDir)
    removeDir(stagingDir)
    raise newException(
      BundleError,
      "failed to install rustcrypto FFI bundle at " & destinationDir & ": " & error.msg,
    )

  if dirExists(backupDir):
    removeDir(backupDir)

# ---------------------------------------------------------------------------
# Version helpers
# ---------------------------------------------------------------------------

proc crateVersion*(packageRoot: string): string =
  ## The manifest `packageVersion` is emitted from rustcrypto-ffi/Cargo.toml.
  ## During the 0.2 transition the Nimble and Cargo versions may be bumped
  ## separately; callers use this to tolerate the local crate version while the
  ## release download still requires the exact Nimble version.
  let cargoToml = packageRoot / "rustcrypto-ffi" / "Cargo.toml"
  if not fileExists(cargoToml):
    return ""
  var inPackage = false
  for line in lines(cargoToml):
    let trimmed = line.strip
    if trimmed.startsWith("["):
      inPackage = trimmed == "[package]"
      continue
    if inPackage and trimmed.startsWith("version"):
      let firstQuote = trimmed.find('"')
      let lastQuote = trimmed.rfind('"')
      if firstQuote >= 0 and lastQuote > firstQuote:
        return trimmed[firstQuote + 1 ..< lastQuote]
  ""

proc allowedInstalledVersions*(packageRoot: string): seq[string] =
  ## Versions accepted for bundles that are already installed locally.
  let nimbleVersion = versionFromNimble(packageRoot)
  result.add nimbleVersion
  let cargoVersion = crateVersion(packageRoot)
  if cargoVersion.len > 0 and cargoVersion != nimbleVersion:
    result.add cargoVersion
