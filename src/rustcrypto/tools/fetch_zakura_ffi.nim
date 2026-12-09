## Fetch the opt-in Zakura RustCrypto FFI bundle from a GitHub release and
## install it into the Nim module vendor tree plus the versioned user cache.
##
## Zakura is not part of the standard bundle.  It is published separately as
## `rustcrypto-ffi-zakura-v<version>-<target>.tar.gz` (+ `.sha256`).
##
## This tool deliberately never builds locally.  When the download is
## unavailable it fails closed with instructions instead of silently linking a
## stale or partial archive.
##
## stdout is the resolved vendor manifest path for the host target so tooling
## can parse it.  All diagnostics go to stderr.

import std/[os, osproc, strutils]

import ./rustcrypto_ffi_paths
import ./rustcrypto_ffi_bundle

when not ((defined(linux) and defined(amd64)) or (defined(macosx) and defined(arm64))):
  {.error: "rustcrypto Zakura FFI download currently supports only Linux x86_64 and macOS arm64.".}
else:
  const HelpText = """Usage: fetch_zakura_ffi [package-root]

Download the opt-in Zakura per-algorithm Rust FFI bundle from the GitHub
release for this host and install it into the Nim vendor tree and cache.

Release asset layout:
  rustcrypto-ffi-zakura-v<version>-<target>.tar.gz
  rustcrypto-ffi-zakura-v<version>-<target>.tar.gz.sha256

Targets:
  Linux x86_64 : linux-x86_64 (required), wasm32-unknown-unknown, wasm32-wasip1
  macOS arm64  : macos-arm64 (required), wasm32-unknown-unknown, wasm32-wasip1

Environment:
  RUSTCRYPTO_GITHUB_REPOSITORY  Override the owner/repo used for downloads."""

  type TargetSpec = object
    id: string
    required: bool

  proc hostTargets(): seq[TargetSpec] =
    when defined(linux) and defined(amd64):
      @[
        TargetSpec(id: RustCryptoTargetId, required: true),
        TargetSpec(id: RustCryptoWasmTargetId, required: false),
        TargetSpec(id: RustCryptoWasiTargetId, required: false),
      ]
    else:
      @[
        TargetSpec(id: RustCryptoMacosArm64TargetId, required: true),
        TargetSpec(id: RustCryptoWasmTargetId, required: false),
        TargetSpec(id: RustCryptoWasiTargetId, required: false),
      ]

  proc zakuraArchiveFileName(version, targetId: string): string =
    "rustcrypto-ffi-zakura-v" & version & "-" & targetId & ".tar.gz"

  proc zakuraChecksumFileName(version, targetId: string): string =
    zakuraArchiveFileName(version, targetId) & ".sha256"

  proc zakuraArchiveUrl(repositorySlug: string; version, targetId: string): string =
    releaseBaseUrl(repositorySlug, version) & "/" &
      zakuraArchiveFileName(version, targetId)

  proc zakuraChecksumUrl(repositorySlug: string; version, targetId: string): string =
    releaseBaseUrl(repositorySlug, version) & "/" &
      zakuraChecksumFileName(version, targetId)

  proc runCommand(command: string; workingDir = ""): tuple[success: bool; output: string] =
    let commandResult = execCmdEx(
      command,
      workingDir = workingDir,
      options = {poUsePath, poStdErrToStdOut},
    )
    if commandResult.output.len > 0:
      stderr.write(commandResult.output)
    (commandResult.exitCode == 0, commandResult.output)

  proc downloadFile(url, destination: string): bool =
    let command = "curl -fsSL --retry 2 -o " & quoteShell(destination) &
      " " & quoteShell(url)
    if not runCommand(command).success:
      stderr.writeLine("rustcrypto Zakura FFI: failed to download " & url)
      return false
    fileExists(destination) and getFileSize(destination) > 0

  proc extractArchive(archivePath, destinationDir: string): bool =
    createDir(destinationDir)
    runCommand(
      "tar -xzf " & quoteShell(archivePath) & " -C " & quoteShell(destinationDir),
    ).success

  proc createWorkRoot(): string =
    let tempDirResult = runCommand(
      "mktemp -d " & quoteShell(getTempDir() / "rustcrypto-zakura-ffi.XXXXXX"),
    )
    if not tempDirResult.success:
      return ""
    tempDirResult.output.strip

  proc bundleHasZakura(bundleDir: string): bool =
    ## The standard bundle is valid but does NOT contain zakura.  Never treat
    ## it as the opted-in Zakura bundle.
    let manifest = bundleDir / RustCryptoManifestFile
    fileExists(bundleDir / "librust_crypto_ffi_zakura.a") and
      fileExists(manifest) and readFile(manifest).contains("\"zakura\"")

  proc installDownloaded(
      packageRoot, version, repositorySlugValue, workRoot, targetId, profile: string,
  ): bool =
    let targetWork = workRoot / "downloads" / targetId
    createDir(targetWork)
    let archivePath = targetWork / zakuraArchiveFileName(version, targetId)
    let checksumPath = targetWork / zakuraChecksumFileName(version, targetId)

    if not downloadFile(
      zakuraArchiveUrl(repositorySlugValue, version, targetId), archivePath,
    ):
      return false
    if not downloadFile(
      zakuraChecksumUrl(repositorySlugValue, version, targetId), checksumPath,
    ):
      stderr.writeLine(
        "rustcrypto Zakura FFI: checksum asset is missing for " & targetId,
      )
      return false

    try:
      verifyFileSha256(archivePath, checksumPath)
    except BundleError as error:
      stderr.writeLine(error.msg)
      return false

    let extractDir = targetWork / "extract"
    if not extractArchive(archivePath, extractDir):
      stderr.writeLine("rustcrypto Zakura FFI: failed to extract " & archivePath)
      return false

    var bundleDir: string
    try:
      bundleDir = findExtractedBundleDir(extractDir, targetId, profile)
    except BundleError as error:
      stderr.writeLine(error.msg)
      return false
    if not bundleHasZakura(bundleDir):
      stderr.writeLine(
        "rustcrypto Zakura FFI: downloaded " & targetId &
          " bundle does not contain librust_crypto_ffi_zakura.a",
      )
      return false

    let vendorDir = moduleVendorBundleDir(packageRoot, targetId, profile)
    let cacheDir = cacheBundleDir(version, targetId, profile)
    try:
      discard installBundle(bundleDir, vendorDir, targetId, @[version], profile)
      discard installBundle(bundleDir, cacheDir, targetId, @[version], profile)
    except BundleError as error:
      stderr.writeLine(
        "rustcrypto Zakura FFI: rejected downloaded " & targetId & " bundle: " &
          error.msg,
      )
      return false

    stderr.writeLine("rustcrypto Zakura FFI: installed downloaded " & targetId & " bundle")
    stderr.writeLine("  vendor: " & vendorDir)
    stderr.writeLine("  cache:  " & cacheDir)
    true

  proc installFromExisting(
      packageRoot, version, targetId, profile: string,
  ): bool =
    ## Reuse a valid vendor/cache bundle without touching the network.  This is
    ## not a local build fallback: the bytes must already satisfy the manifest
    ## schema and checksums for the exact release version.
    let vendorDir = moduleVendorBundleDir(packageRoot, targetId, profile)
    let cacheDir = cacheBundleDir(version, targetId, profile)
    if bundleIsValid(vendorDir, targetId, @[version], profile) and
        bundleHasZakura(vendorDir):
      if not (bundleIsValid(cacheDir, targetId, @[version], profile) and
        bundleHasZakura(cacheDir)):
        try:
          discard installBundle(
            vendorDir, cacheDir, targetId, @[version], profile,
          )
        except BundleError as error:
          stderr.writeLine(
            "rustcrypto Zakura FFI: could not populate the cache for " &
              targetId & ": " & error.msg,
          )
      stderr.writeLine("rustcrypto Zakura FFI: reusing installed " & targetId & " bundle")
      return true
    if bundleIsValid(cacheDir, targetId, @[version], profile) and
        bundleHasZakura(cacheDir):
      try:
        discard installBundle(cacheDir, vendorDir, targetId, @[version], profile)
        stderr.writeLine("rustcrypto Zakura FFI: restored " & targetId & " bundle from cache")
        return true
      except BundleError as error:
        stderr.writeLine(
          "rustcrypto Zakura FFI: could not restore " & targetId & " from cache: " &
            error.msg,
        )
    false

  proc main(): int =
    for index in 1 .. paramCount():
      let argument = paramStr(index).strip
      if argument in ["--help", "-h"]:
        echo HelpText
        return QuitSuccess

    var rootArg = ""
    for index in 1 .. paramCount():
      let argument = paramStr(index).strip
      if argument.len > 0 and not argument.startsWith("-"):
        rootArg = argument
        break

    let resolvedPackageRoot =
      if rootArg.len > 0: rootArg else: packageRoot(currentSourcePath)
    if resolvedPackageRoot.len == 0:
      stderr.writeLine("failed to locate rustcrypto.nimble from " & currentSourcePath)
      return QuitFailure

    let version = versionFromNimble(resolvedPackageRoot)
    let repositorySlugValue = repositorySlug(resolvedPackageRoot)
    let profile = RustCryptoProfile
    let targets = hostTargets()
    let firstTarget = targets[0]
    let baseUrl = releaseBaseUrl(repositorySlugValue, version)

    var missing: seq[TargetSpec]
    for target in targets:
      if not installFromExisting(
        resolvedPackageRoot, version, target.id, profile,
      ):
        missing.add target

    if missing.len == 0:
      echo moduleVendorManifestPath(resolvedPackageRoot, firstTarget.id, profile)
      return QuitSuccess

    let workRoot = createWorkRoot()
    if workRoot.len == 0:
      stderr.writeLine("rustcrypto Zakura FFI: failed to create a temporary directory")
      return QuitFailure
    defer:
      removeDir(workRoot)

    var requiredFailed = false
    for target in missing:
      if installDownloaded(
        resolvedPackageRoot, version, repositorySlugValue, workRoot, target.id,
        profile,
      ):
        continue
      if target.required:
        requiredFailed = true
        stderr.writeLine(
          "rustcrypto Zakura FFI: required host asset '" &
            zakuraArchiveFileName(version, target.id) & "' is unavailable from " &
            baseUrl,
        )
      else:
        stderr.writeLine(
          "rustcrypto Zakura FFI: optional target " & target.id &
            " is unavailable; skipping",
        )

    if requiredFailed:
      stderr.writeLine(
        "rustcrypto Zakura FFI: no Zakura bundle could be installed. Check " &
          "network access and that the release at " & baseUrl &
          " contains rustcrypto-ffi-zakura-v" & version & "-<target>.tar.gz " &
          "assets. This tool never falls back to a local build; build the " &
          "bundle explicitly with `nimble testZakura` (or " &
          "`cargo build --features full,zakura` plus the archive splitter) if " &
          "you intend to test an unreleased archive.",
      )
      return QuitFailure

    var allRequiredInstalled = true
    for target in targets:
      if not target.required:
        continue
      let vendorDir = moduleVendorBundleDir(resolvedPackageRoot, target.id, profile)
      if not (bundleIsValid(vendorDir, target.id, @[version], profile) and
          bundleHasZakura(vendorDir)):
        allRequiredInstalled = false
        stderr.writeLine(
          "rustcrypto Zakura FFI: required target " & target.id &
            " has no valid bundle at " & vendorDir,
        )

    if not allRequiredInstalled:
      stderr.writeLine(
        "rustcrypto Zakura FFI: installation did not produce a valid host bundle.",
      )
      return QuitFailure

    echo moduleVendorManifestPath(resolvedPackageRoot, firstTarget.id, profile)
    QuitSuccess

  quit(main())
