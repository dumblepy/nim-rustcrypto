import std/[json, os, osproc, strutils, tables]

import ./rustcrypto_ffi_paths
import ./rustcrypto_ffi_bundle

type
  ResolveError* = object of CatchableError

proc normalizeTarget(targetArg: string): tuple[targetId, legacyArchiveName: string] =
  case targetArg.strip.toLowerAscii
  of "", "linux", "linux-x86_64":
    (RustCryptoTargetId, RustCryptoArchiveName)
  of "macos-arm64", "darwin-arm64", "apple-silicon", "aarch64-apple-darwin":
    (RustCryptoMacosArm64TargetId, RustCryptoMacosArm64ArchiveName)
  of "wasm", "wasm32", "wasm32-unknown-unknown":
    (RustCryptoWasmTargetId, RustCryptoWasmArchiveName)
  of "wasi", "wasm32-wasi", "wasm32-wasip1":
    (RustCryptoWasiTargetId, RustCryptoWasiArchiveName)
  else:
    ("", "")

proc defaultTargetArg(): string =
  when defined(linux) and defined(amd64):
    RustCryptoTargetId
  elif defined(macosx) and defined(arm64):
    RustCryptoMacosArm64TargetId
  elif defined(wasi) or defined(rustcryptoWasi):
    RustCryptoWasiTargetId
  elif defined(wasm32):
    RustCryptoWasmTargetId
  else:
    RustCryptoTargetId

proc manifestCandidates(
    packageRoot, targetId, profile: string,
): seq[string] =
  let version = versionFromNimble(packageRoot)
  @[
    moduleVendorManifestPath(packageRoot, targetId, profile),
    cacheManifestPath(version, targetId, profile),
    repoDistManifestPath(packageRoot, targetId, profile),
  ]

proc legacyCandidates(packageRoot, targetId: string): seq[string] =
  let version = versionFromNimble(packageRoot)
  @[
    moduleVendorArchivePath(packageRoot, targetId,
      case targetId
      of RustCryptoMacosArm64TargetId: RustCryptoMacosArm64ArchiveName
      of RustCryptoWasmTargetId: RustCryptoWasmArchiveName
      of RustCryptoWasiTargetId: RustCryptoWasiArchiveName
      else: RustCryptoArchiveName),
    cacheArchivePath(version, targetId,
      case targetId
      of RustCryptoMacosArm64TargetId: RustCryptoMacosArm64ArchiveName
      of RustCryptoWasmTargetId: RustCryptoWasmArchiveName
      of RustCryptoWasiTargetId: RustCryptoWasiArchiveName
      else: RustCryptoArchiveName),
  ]

proc missingHint(targetId, profile: string): string =
  "rustcrypto FFI archives for target '" & targetId & "' profile '" & profile &
    "' were not found. Run `nimble fetchRustFfi` (or `nimble buildRustFfiLocal` " &
    "while developing) from the package root. The deprecated single " &
    "librust_crypto_ffi.a archive is rejected; use the per-algorithm bundle."

proc findManifest(packageRoot, targetId, profile: string): string =
  if isRetiredProfileName(profile):
    raise newException(
      ResolveError,
      "rustcrypto FFI profile '" & profile & "' is removed in 0.4.0; use " &
        "profile 'bn254' (`nimble fetchRustFfiBn254`) for standalone BN254",
    )
  for candidate in manifestCandidates(packageRoot, targetId, profile):
    if fileExists(candidate):
      return candidate
  for candidate in legacyCandidates(packageRoot, targetId):
    if fileExists(candidate):
      raise newException(
        ResolveError,
        "legacy aggregate archive found at " & candidate &
          ", but rustcrypto 0.2+ requires the per-algorithm manifest bundle at " &
          manifestCandidates(packageRoot, targetId, profile)[0] &
          ". Run `nimble fetchRustFfi` or `nimble buildRustFfiLocal` to replace it.",
      )
  raise newException(ResolveError, missingHint(targetId, profile))

proc loadManifest(path: string): JsonNode =
  result = parseFile(path)
  let schema = result{"schemaVersion"}.getInt(-1)
  if schema != RustCryptoManifestSchemaVersion:
    raise newException(
      ResolveError,
      "unsupported rustcrypto FFI manifest schema " & $schema & " at " & path,
    )

proc quoteShellArg(value: string): string =
  # Nim's `quoteShell` is close enough for POSIX shells; the resolver output is
  # consumed by Nim's own staticExec on the same host.
  quoteShell(value)

proc archivePath(manifestPath, file: string): string =
  manifestPath.parentDir / file

## Keyed by `<manifest path>\t<archive id>` so repeated link-table queries
## within one resolver process hash each archive at most once.
var verifiedArchiveSha256 = initTable[string, string]()

proc hostSha256(path: string): string =
  ## Hash with a host tool instead of embedding a SHA-256 implementation in
  ## the resolver.  Both Linux (`sha256sum`) and macOS (`shasum -a 256`) are
  ## covered; if neither exists the resolver fails closed.
  var command: string
  let sha256sum = findExe("sha256sum")
  if sha256sum.len > 0:
    command = quoteShell(sha256sum) & " " & quoteShell(path)
  else:
    let shasum = findExe("shasum")
    if shasum.len == 0:
      raise newException(
        ResolveError,
        "cannot verify archive checksum: neither sha256sum nor shasum is " &
          "available to hash " & path,
      )
    command = quoteShell(shasum) & " -a 256 " & quoteShell(path)
  let (output, exitCode) = execCmdEx(command)
  if exitCode != 0:
    raise newException(
      ResolveError,
      "failed to compute sha256 for " & path & " (exit " & $exitCode & "): " &
        output.strip,
    )
  let fields = output.strip.splitWhitespace
  if fields.len == 0:
    raise newException(
      ResolveError, "failed to compute sha256 for " & path & ": empty output",
    )
  let digest = fields[0].toLowerAscii
  if digest.len != 64:
    raise newException(
      ResolveError,
      "failed to compute sha256 for " & path & ": unexpected digest " &
        quoteShell(digest),
    )
  digest

proc verifyArchive(
    manifestPath, id, path: string; entry: JsonNode,
) =
  ## Fail closed when the bytes on disk do not match the manifest entry.
  ## An archive without `size`/`sha256` is rejected rather than trusted.
  let declaredSize = entry{"size"}
  if declaredSize == nil or declaredSize.kind != JInt:
    raise newException(
      ResolveError,
      "manifest archive '" & id & "' has no size entry; refusing to link " &
        "unverified archive " & path,
    )
  let actualSize = getFileSize(path)
  if actualSize != declaredSize.getInt:
    raise newException(
      ResolveError,
      "archive size mismatch for '" & id & "': manifest declares " &
        $declaredSize.getInt & " bytes, on-disk is " & $actualSize &
        " bytes at " & path,
    )

  let declaredSha256 = entry{"sha256"}
  if declaredSha256 == nil or declaredSha256.kind != JString or
      declaredSha256.getStr("").len == 0:
    raise newException(
      ResolveError,
      "manifest archive '" & id & "' has no sha256 entry; refusing to link " &
        "unverified archive " & path,
    )
  let expected = declaredSha256.getStr("").toLowerAscii

  let cacheKey = manifestPath & "\t" & id
  var actual: string
  if verifiedArchiveSha256.hasKey(cacheKey):
    actual = verifiedArchiveSha256[cacheKey]
  else:
    actual = hostSha256(path)
    verifiedArchiveSha256[cacheKey] = actual

  if actual != expected:
    raise newException(
      ResolveError,
      "archive checksum mismatch for '" & id & "': manifest declares " &
        expected & ", on-disk is " & actual & " at " & path,
    )

proc orderArchiveIds(
    manifest: JsonNode, startId: string, groupCycle: bool,
): seq[string] =
  ## Return a dependency-first order.  The build tool already emits a
  ## dependency/SCC aware `linkOrder`; fall back to a simple traversal for
  ## hand-written manifests.
  let archives = manifest["archives"]
  if archives.hasKey(startId):
    let order = archives[startId]{"linkOrder"}
    if order != nil and order.kind == JArray:
      for item in order:
        result.add(item.getStr)
      if result.len > 0:
        return
  var seen = @[startId]
  result.add startId
  var idx = 0
  while idx < result.len:
    let current = result[idx]
    inc idx
    if not archives.hasKey(current):
      continue
    let deps = archives[current]{"dependencies"}
    if deps == nil or deps.kind != JArray:
      continue
    for dep in deps:
      let depId = dep.getStr
      if depId notin seen:
        seen.add depId
        result.add depId
  if "common" notin seen:
    result.add "common"

proc archiveFiles(manifestPath: string; manifest: JsonNode; ids: openArray[string]): seq[string] =
  let archives = manifest["archives"]
  for id in ids:
    if isRetiredArchiveId(id):
      raise newException(
        ResolveError,
        "archive id '" & id & "' was removed in rustcrypto 0.4.0 and cannot be linked",
      )
    if not archives.hasKey(id):
      raise newException(ResolveError, "manifest has no archive id '" & id & "'")
    let file = archives[id]{"file"}.getStr("")
    if file.len == 0:
      raise newException(ResolveError, "archive '" & id & "' has no file entry")
    let path = archivePath(manifestPath, file)
    if not fileExists(path):
      raise newException(ResolveError, "manifest archive is missing on disk: " & path)
    if getFileSize(path) <= 0:
      raise newException(ResolveError, "manifest archive is empty: " & path)
    verifyArchive(manifestPath, id, path, archives[id])
    result.add path

proc systemFlags(manifest: JsonNode): seq[string] =
  let flags = manifest{"systemLinkFlags"}
  if flags != nil and flags.kind == JArray:
    for flag in flags:
      result.add flag.getStr

proc linkArgs(
    manifestPath: string; manifest: JsonNode; ids: seq[string]; targetId: string,
): string =
  var parts: seq[string]
  let files = archiveFiles(manifestPath, manifest, ids)
  # Section GC is part of the distribution contract: algorithm archives share
  # generic runtime objects with `common`, and unreferenced sections must not
  # reach the final executable.
  let useWasm = targetId in [RustCryptoWasmTargetId, RustCryptoWasiTargetId]
  let useGroup = targetId == RustCryptoTargetId
  if useGroup:
    parts.add "-Wl,--gc-sections"
    parts.add "-Wl,--start-group"
  elif useWasm:
    # wasm-ld resolves lazy archive members without GNU ld archive groups.
    parts.add "-Wl,--gc-sections"
  else:
    parts.add "-Wl,-dead_strip"
  for path in files:
    parts.add quoteShellArg(path)
  if useGroup:
    parts.add "-Wl,--end-group"
  elif not useWasm:
    # Preserve the existing ld64 two-pass archive link order.
    for path in files:
      parts.add quoteShellArg(path)
  for flag in systemFlags(manifest):
    parts.add flag
  when not defined(wasm32):
    if "-lm" notin parts:
      parts.add "-lm"
  parts.join(" ")

proc emitLinkTable(
    manifestPath: string; manifest: JsonNode; requestedIds: seq[string],
    targetId: string,
) =
  let archives = manifest["archives"]
  let ids =
    if requestedIds.len > 0: requestedIds
    else:
      block:
        var all: seq[string]
        for item in manifest["algorithms"]:
          all.add item.getStr
        all.add "common"
        all
  for id in ids:
    if id == "common":
      continue
    if isRetiredArchiveId(id):
      raise newException(
        ResolveError,
        "archive id '" & id & "' was removed in rustcrypto 0.4.0 and cannot be linked",
      )
    if not archives.hasKey(id):
      raise newException(ResolveError, "manifest has no archive id '" & id & "'")
    let order = orderArchiveIds(manifest, id, targetId == RustCryptoTargetId)
    echo id, "\t", linkArgs(manifestPath, manifest, order, targetId)
  if requestedIds.len == 0:
    var allIds: seq[string]
    for item in manifest["algorithms"]:
      allIds.add item.getStr
    allIds.add "common"
    echo "__all__", "\t", linkArgs(manifestPath, manifest, allIds, targetId)
    echo "__manifest__", "\t", quoteShellArg(manifestPath)
    echo "__system__", "\t", systemFlags(manifest).join(" ")

proc firstPositionalArg(): string =
  for idx in 1 .. paramCount():
    let arg = paramStr(idx).strip
    if arg in ["--link-table", "--archive-path", "--manifest-path", "--all-link-args"]:
      continue
    if arg.len > 0 and not arg.startsWith("--"):
      return arg
  ""

proc hasOption(name: string): bool =
  for idx in 1 .. paramCount():
    if paramStr(idx) == name:
      return true
  false

proc main() =
  let packageRootPath = packageRoot(currentSourcePath)
  if packageRootPath.len == 0:
    stderr.writeLine("failed to locate rustcrypto.nimble from " & currentSourcePath)
    quit(QuitFailure)

  let targetArg = block:
    let positional = firstPositionalArg()
    if positional.len > 0: positional else: defaultTargetArg()
  var profile = RustCryptoProfile
  for idx in 1 .. paramCount():
    let arg = paramStr(idx)
    if arg.startsWith("--profile="):
      profile = arg.split("=", 1)[1].strip
  if isRetiredProfileName(profile):
    stderr.writeLine(
      "rustcrypto FFI profile '" & profile & "' is removed in 0.4.0; use " &
        "profile 'bn254' (`nimble fetchRustFfiBn254`) for standalone BN254",
    )
    quit(QuitFailure)
  let (targetId, _) = normalizeTarget(targetArg)
  if targetId.len == 0:
    stderr.writeLine(
      "unsupported rustcrypto FFI target '" & targetArg & "'. Use linux, linux-x86_64, " &
        "macos-arm64, aarch64-apple-darwin, wasm, wasm32, wasm32-unknown-unknown, wasi, " &
        "wasm32-wasi, or wasm32-wasip1.",
    )
    quit(QuitFailure)

  var manifestPath: string
  try:
    manifestPath = findManifest(packageRootPath, targetId, profile)
  except ResolveError as error:
    stderr.writeLine(error.msg)
    quit(QuitFailure)

  let manifest = loadManifest(manifestPath)
  let manifestPackage = manifest{"package"}.getStr("")
  if manifestPackage != RustCryptoManifestPackage:
    stderr.writeLine(
      "rustcrypto FFI manifest package mismatch: expected '" &
        RustCryptoManifestPackage & "', found '" & manifestPackage & "' at " &
        manifestPath,
    )
    quit(QuitFailure)
  let manifestTarget = manifest{"target"}.getStr("")
  if manifestTarget != targetId:
    stderr.writeLine(
      "rustcrypto FFI manifest target mismatch: expected '" & targetId & "', found '" &
        manifestTarget & "' at " & manifestPath,
    )
    quit(QuitFailure)
  try:
    discard validateManifestPolicy(manifest, manifestPath, manifestPath.parentDir, profile)
  except BundleError as error:
    stderr.writeLine(error.msg)
    quit(QuitFailure)

  let requestedIds = block:
    var ids: seq[string]
    for idx in 1 .. paramCount():
      let arg = paramStr(idx)
      if arg.startsWith("--algorithm="):
        for value in arg.split("=", 1)[1].split(','):
          if value.strip.len > 0:
            ids.add value.strip
    if ids.len > 0:
      ids
    else:
      block:
        var positionalIds: seq[string]
        for idx in 1 .. paramCount() - 1:
          let arg = paramStr(idx)
          if not arg.startsWith("--"):
            positionalIds.add arg.strip
        positionalIds
  # The first positional argument is the target, never an algorithm id.
  var algorithmIds: seq[string]
  for id in requestedIds:
    if id != targetArg:
      algorithmIds.add id

  try:
    if hasOption("--manifest-path"):
      echo quoteShellArg(manifestPath)
    elif hasOption("--archive-path") or hasOption("--all-link-args"):
      let ids =
        if algorithmIds.len > 0: algorithmIds
        else:
          block:
            var all: seq[string]
            for item in manifest["algorithms"]:
              all.add item.getStr
            all.add "common"
            all
      echo linkArgs(manifestPath, manifest, ids, targetId)
    else:
      emitLinkTable(manifestPath, manifest, algorithmIds, targetId)
  except ResolveError as error:
    stderr.writeLine(error.msg)
    quit(QuitFailure)

main()
