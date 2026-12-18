## Fetch the independent BN254 RustCrypto FFI bundle from a GitHub release and
## install it into the Nim module vendor tree plus the versioned user cache.
##
## BN254 is not part of the standard bundle.  The standalone bundle is published
## separately as:
##   rustcrypto-ffi-bn254-v<version>-<target>.tar.gz (+ .sha256)
##
## The bundle profile label, vendor directory and cache directory are all
## `bn254`, and the manifest must contain exactly the standalone archive set
## {bn254, bn254_field, field_profile, common}.  This tool deliberately never
## falls back to the standard bundle, the removed legacy/field-only bundles or
## a local build.  When the download is unavailable or the bundle does not match
## the exact profile/archive contract, it fails closed.
##
## stdout is the resolved vendor manifest path for the host target so tooling
## can parse it.  All diagnostics go to stderr.

import std/[json, os, osproc, strutils]

import ./rustcrypto_ffi_paths
import ./rustcrypto_ffi_bundle

when not ((defined(linux) and defined(amd64)) or (defined(macosx) and defined(arm64))):
  {.error: "rustcrypto BN254 FFI download currently supports only Linux x86_64 and macOS arm64.".}
else:
  const HelpText = """Usage: fetch_bn254_ffi [package-root]

Download the standalone BN254 per-algorithm Rust FFI bundle from the GitHub
release for this host and install it into the Nim vendor tree and cache.

Release asset layout:
  rustcrypto-ffi-bn254-v<version>-<target>.tar.gz
  rustcrypto-ffi-bn254-v<version>-<target>.tar.gz.sha256

The bundle manifest profile, vendor directory and cache directory are `bn254`.
The manifest must contain exactly the archives bn254, bn254_field,
field_profile and common (Cargo feature: minimal,bn254).  The removed
legacy/field-only profiles and asset names are rejected; this tool never falls
back to the standard bundle or a local build.

Targets:
  Linux x86_64 : linux-x86_64 (required), wasm32-unknown-unknown, wasm32-wasip1
  macOS arm64  : macos-arm64 (required), wasm32-unknown-unknown, wasm32-wasip1

Environment:
  RUSTCRYPTO_GITHUB_REPOSITORY  Override the owner/repo used for downloads."""

  type
    TargetSpec = object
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

  proc runCommand(
      command: string; workingDir = "",
  ): tuple[success: bool; output: string] =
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
      stderr.writeLine("rustcrypto BN254 FFI: failed to download " & url)
      return false
    fileExists(destination) and getFileSize(destination) > 0

  proc extractArchive(archivePath, destinationDir: string): bool =
    createDir(destinationDir)
    runCommand(
      "tar -xzf " & quoteShell(archivePath) & " -C " & quoteShell(destinationDir),
    ).success

  proc createWorkRoot(): string =
    let tempDirResult = runCommand(
      "mktemp -d " &
        quoteShell(getTempDir() / "rustcrypto-bn254-ffi.XXXXXX"),
    )
    if not tempDirResult.success:
      return ""
    tempDirResult.output.strip

  proc validateBn254Bundle(
      bundleDir, targetId, version: string,
  ): JsonNode =
    ## Validate manifest schema/version/target/profile, archive presence and
    ## checksums, then enforce the exact standalone BN254 archive contract.
    let manifest = validateBundleDir(
      bundleDir, targetId, @[version], RustCryptoBn254Profile,
    )
    let manifestPath = bundleDir / RustCryptoManifestFile
    let manifestProfile = manifest{"profile"}.getStr("")
    if manifestProfile != RustCryptoBn254Profile:
      raise newException(
        BundleError,
        "manifest profile mismatch at " & manifestPath & ": expected '" &
          RustCryptoBn254Profile & "', found '" & manifestProfile & "'",
      )

    let archives = manifest["archives"]
    if archives.len != Bn254StandaloneArchiveIds.len:
      raise newException(
        BundleError,
        "BN254 bundle manifest at " & manifestPath & " must contain exactly " &
          Bn254StandaloneArchiveIds.join(", ") & "; found " &
          $archives.len & " archives",
      )
    for id in Bn254StandaloneArchiveIds:
      if not archives.hasKey(id):
        raise newException(
          BundleError,
          "BN254 bundle is missing required archive '" & id & "' in " &
            manifestPath,
        )
      let entry = archives[id]
      let expectedFile = "librust_crypto_ffi_" & id & ".a"
      let actualFile =
        if entry.kind == JObject:
          entry{"file"}.getStr("")
        else:
          ""
      if actualFile != expectedFile:
        raise newException(
          BundleError,
          "BN254 bundle archive '" & id & "' must be '" & expectedFile &
            "', found '" & actualFile & "' in " & manifestPath,
        )
    for id, _ in archives:
      if not isBn254StandaloneArchiveId(id):
        raise newException(
          BundleError,
          "BN254 bundle contains unexpected archive '" & id & "' in " &
            manifestPath,
        )
      if isRetiredArchiveId(id):
        raise newException(
          BundleError,
          "BN254 bundle contains retired 0.4.0 archive '" & id & "' in " &
            manifestPath,
        )

    let algorithms = manifest["algorithms"]
    if algorithms.len != Bn254StandaloneAlgorithmIds.len:
      raise newException(
        BundleError,
        "BN254 bundle manifest at " & manifestPath & " must list algorithms " &
          Bn254StandaloneAlgorithmIds.join(", ") & "; found " &
          $algorithms.len,
      )
    var seenAlgorithms: seq[string]
    for item in algorithms:
      let id = item.getStr("")
      if id notin Bn254StandaloneAlgorithmIds:
        raise newException(
          BundleError,
          "BN254 bundle manifest at " & manifestPath &
            " contains unexpected algorithm '" & id & "'",
        )
      if id in seenAlgorithms:
        raise newException(
          BundleError,
          "BN254 bundle manifest at " & manifestPath &
            " contains duplicate algorithm '" & id & "'",
        )
      seenAlgorithms.add id

    let commonId = manifest{"commonArchive"}.getStr("common")
    if commonId != "common" or not archives.hasKey("common"):
      raise newException(
        BundleError,
        "BN254 bundle manifest at " & manifestPath &
          " must use common archive 'common'",
      )

    result = manifest

  proc bundleHasBn254(
      bundleDir, targetId, version: string,
  ): bool =
    ## The standard bundle is valid but never counts as a standalone BN254
    ## bundle.  Reuse is allowed only for the exact `bn254` profile contract.
    try:
      discard validateBn254Bundle(bundleDir, targetId, version)
      result = true
    except BundleError:
      result = false

  proc installDownloaded(
      packageRoot, version, repositorySlugValue, workRoot, targetId: string,
  ): bool =
    let targetWork = workRoot / "downloads" / targetId
    createDir(targetWork)
    let archiveName = bn254ReleaseArchiveFileName(version, targetId)
    if isOldBn254AssetName(archiveName):
      stderr.writeLine(
        "rustcrypto BN254 FFI: rejected removed BN254 asset name " & archiveName,
      )
      return false
    let archivePath = targetWork / archiveName
    let checksumPath = targetWork / bn254ReleaseChecksumFileName(version, targetId)

    if not downloadFile(
      bn254ReleaseArchiveUrl(repositorySlugValue, version, targetId),
      archivePath,
    ):
      return false
    if not downloadFile(
      bn254ReleaseChecksumUrl(repositorySlugValue, version, targetId),
      checksumPath,
    ):
      stderr.writeLine(
        "rustcrypto BN254 FFI: checksum asset is missing for " & targetId,
      )
      return false

    try:
      verifyFileSha256(archivePath, checksumPath)
    except BundleError as error:
      stderr.writeLine(error.msg)
      return false

    let extractDir = targetWork / "extract"
    if not extractArchive(archivePath, extractDir):
      stderr.writeLine(
        "rustcrypto BN254 FFI: failed to extract " & archivePath,
      )
      return false

    var bundleDir: string
    try:
      bundleDir = findExtractedBundleDir(
        extractDir, targetId, RustCryptoBn254Profile,
      )
    except BundleError as error:
      stderr.writeLine(error.msg)
      return false

    try:
      discard validateBn254Bundle(bundleDir, targetId, version)
    except BundleError as error:
      stderr.writeLine(
        "rustcrypto BN254 FFI: rejected downloaded " & targetId &
          " bundle: " & error.msg,
      )
      return false

    let vendorDir = moduleVendorBundleDir(
      packageRoot, targetId, RustCryptoBn254Profile,
    )
    let cacheDir = cacheBundleDir(
      version, targetId, RustCryptoBn254Profile,
    )
    try:
      discard installBundle(
        bundleDir, vendorDir, targetId, @[version], RustCryptoBn254Profile,
      )
      discard installBundle(
        bundleDir, cacheDir, targetId, @[version], RustCryptoBn254Profile,
      )
    except BundleError as error:
      stderr.writeLine(
        "rustcrypto BN254 FFI: rejected downloaded " & targetId &
          " bundle: " & error.msg,
      )
      return false

    stderr.writeLine(
      "rustcrypto BN254 FFI: installed downloaded " & targetId & " bundle",
    )
    stderr.writeLine("  vendor: " & vendorDir)
    stderr.writeLine("  cache:  " & cacheDir)
    true

  proc installFromExisting(
      packageRoot, version, targetId: string,
  ): bool =
    ## Reuse a valid vendor/cache bundle for profile `bn254` without touching
    ## the network.  This is not a fallback to the standard bundle, the removed
    ## legacy/field-only profiles, or a local build: the bytes must already
    ## satisfy the manifest schema/checksums, exact release version and exact
    ## standalone BN254 archive contract.
    let vendorDir = moduleVendorBundleDir(
      packageRoot, targetId, RustCryptoBn254Profile,
    )
    let cacheDir = cacheBundleDir(
      version, targetId, RustCryptoBn254Profile,
    )
    if bundleHasBn254(vendorDir, targetId, version):
      if not bundleHasBn254(cacheDir, targetId, version):
        try:
          discard installBundle(
            vendorDir, cacheDir, targetId, @[version], RustCryptoBn254Profile,
          )
        except BundleError as error:
          stderr.writeLine(
            "rustcrypto BN254 FFI: could not populate the cache for " &
              targetId & ": " & error.msg,
          )
      stderr.writeLine(
        "rustcrypto BN254 FFI: reusing installed " & targetId & " bundle",
      )
      return true
    if bundleHasBn254(cacheDir, targetId, version):
      try:
        discard installBundle(
          cacheDir, vendorDir, targetId, @[version], RustCryptoBn254Profile,
        )
        stderr.writeLine(
          "rustcrypto BN254 FFI: restored " & targetId & " bundle from cache",
        )
        return true
      except BundleError as error:
        stderr.writeLine(
          "rustcrypto BN254 FFI: could not restore " & targetId &
            " from cache: " & error.msg,
        )
    false

  proc main(): int =
    var positional: seq[string]
    for index in 1 .. paramCount():
      let argument = paramStr(index).strip
      if argument in ["--help", "-h"]:
        echo HelpText
        return QuitSuccess
      if argument.len > 0 and not argument.startsWith("-"):
        positional.add argument

    if positional.len > 1:
      stderr.writeLine(HelpText)
      return QuitFailure

    var rootArg = ""
    if positional.len == 1:
      let argument = positional[0]
      if isRetiredProfileName(argument):
        stderr.writeLine(
          "rustcrypto BN254 FFI: profile '" & argument &
            "' is removed in 0.4.0; use the standalone BN254 bundle via " &
            "`nimble fetchRustFfiBn254` (no profile argument).",
        )
        return QuitFailure
      rootArg = argument

    let resolvedPackageRoot =
      if rootArg.len > 0: rootArg else: packageRoot(currentSourcePath)
    if resolvedPackageRoot.len == 0:
      stderr.writeLine("failed to locate rustcrypto.nimble from " & currentSourcePath)
      return QuitFailure

    let version = versionFromNimble(resolvedPackageRoot)
    let repositorySlugValue = repositorySlug(resolvedPackageRoot)
    let profile = RustCryptoBn254Profile
    if isRetiredProfileName(profile):
      stderr.writeLine(
        "rustcrypto BN254 FFI: removed profile '" & profile & "'",
      )
      return QuitFailure
    let targets = hostTargets()
    let firstTarget = targets[0]
    let baseUrl = releaseBaseUrl(repositorySlugValue, version)

    var missing: seq[TargetSpec]
    for target in targets:
      if not installFromExisting(resolvedPackageRoot, version, target.id):
        missing.add target

    if missing.len == 0:
      echo moduleVendorManifestPath(resolvedPackageRoot, firstTarget.id, profile)
      return QuitSuccess

    let workRoot = createWorkRoot()
    if workRoot.len == 0:
      stderr.writeLine(
        "rustcrypto BN254 FFI: failed to create a temporary directory",
      )
      return QuitFailure
    defer:
      removeDir(workRoot)

    var requiredFailed = false
    for target in missing:
      if installDownloaded(
        resolvedPackageRoot, version, repositorySlugValue, workRoot, target.id,
      ):
        continue
      if target.required:
        requiredFailed = true
        stderr.writeLine(
          "rustcrypto BN254 FFI: required host asset '" &
            bn254ReleaseArchiveFileName(version, target.id) &
            "' is unavailable from " & baseUrl,
        )
      else:
        stderr.writeLine(
          "rustcrypto BN254 FFI: optional target " & target.id &
            " is unavailable; skipping",
        )

    if requiredFailed:
      stderr.writeLine(
        "rustcrypto BN254 FFI: no matching standalone BN254 bundle could be " &
          "installed. Check network access and that the release at " & baseUrl &
          " contains " & bn254ReleaseArchiveFileName(version, "<target>") &
          " assets. This tool never falls back to the standard bundle, the " &
          "removed legacy/field-only bundles, or a local build; build the " &
          "standalone bundle explicitly with " &
          "`cargo build --locked --release --lib --no-default-features " &
          "--features minimal,bn254` plus tools/build_archives.py " &
          "--profile release --profile-label bn254 (`nimble buildRustFfiBn254`).",
      )
      return QuitFailure

    var allRequiredInstalled = true
    for target in targets:
      if not target.required:
        continue
      let vendorDir = moduleVendorBundleDir(
        resolvedPackageRoot, target.id, profile,
      )
      if not bundleHasBn254(vendorDir, target.id, version):
        allRequiredInstalled = false
        stderr.writeLine(
          "rustcrypto BN254 FFI: required target " & target.id &
            " has no valid bn254 bundle at " & vendorDir,
        )

    if not allRequiredInstalled:
      stderr.writeLine(
        "rustcrypto BN254 FFI: installation did not produce a valid host bundle.",
      )
      return QuitFailure

    echo moduleVendorManifestPath(resolvedPackageRoot, firstTarget.id, profile)
    QuitSuccess

  quit(main())
