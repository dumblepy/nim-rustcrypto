import std/[json, os, osproc, strutils]

import ./rustcrypto_ffi_paths

const
  RustCryptoManifestSchemaVersion = 1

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
    result.add path

proc systemFlags(manifest: JsonNode): seq[string] =
  let flags = manifest{"systemLinkFlags"}
  if flags != nil and flags.kind == JArray:
    for flag in flags:
      result.add flag.getStr

proc linkArgs(
    manifestPath: string; manifest: JsonNode; ids: seq[string]; useGroup: bool,
): string =
  var parts: seq[string]
  let files = archiveFiles(manifestPath, manifest, ids)
  # Section GC is part of the distribution contract: algorithm archives share
  # generic runtime objects with `common`, and unreferenced sections must not
  # reach the final executable.
  if useGroup:
    parts.add "-Wl,--gc-sections"
    parts.add "-Wl,--start-group"
  else:
    parts.add "-Wl,-dead_strip"
  for path in files:
    parts.add quoteShellArg(path)
  if useGroup:
    parts.add "-Wl,--end-group"
  else:
    # ld64 has no archive groups.  Dependency-first followed by the reverse
    # order resolves every archive-internal edge in one of the two passes.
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
    useGroup: bool,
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
    if not archives.hasKey(id):
      raise newException(ResolveError, "manifest has no archive id '" & id & "'")
    let order = orderArchiveIds(manifest, id, useGroup)
    echo id, "\t", linkArgs(manifestPath, manifest, order, useGroup)
  if requestedIds.len == 0:
    var allIds: seq[string]
    for item in manifest["algorithms"]:
      allIds.add item.getStr
    allIds.add "common"
    echo "__all__", "\t", linkArgs(manifestPath, manifest, allIds, useGroup)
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
  var profile = "release"
  for idx in 1 .. paramCount():
    let arg = paramStr(idx)
    if arg.startsWith("--profile="):
      profile = arg.split("=", 1)[1]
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
  let manifestTarget = manifest{"target"}.getStr("")
  if manifestTarget != targetId:
    stderr.writeLine(
      "rustcrypto FFI manifest target mismatch: expected '" & targetId & "', found '" &
        manifestTarget & "' at " & manifestPath,
    )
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

  let useGroup = targetId != RustCryptoMacosArm64TargetId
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
      echo linkArgs(manifestPath, manifest, ids, useGroup)
    else:
      emitLinkTable(manifestPath, manifest, algorithmIds, useGroup)
  except ResolveError as error:
    stderr.writeLine(error.msg)
    quit(QuitFailure)

main()
