## Fetch the per-algorithm RustCrypto FFI bundle from a GitHub release (or
## build it locally as a fallback) and install it into the Nim module vendor
## tree plus the versioned user cache.
##
## stdout is the resolved manifest path for the first (host) target so that
## tooling can parse it.  All diagnostics, including command output, go to
## stderr.

import std/[os, osproc, strutils]

import ./rustcrypto_ffi_paths
import ./rustcrypto_ffi_bundle

when not ((defined(linux) and defined(amd64)) or (defined(macosx) and defined(arm64))):
  {.error: "rustcrypto FFI download currently supports only Linux x86_64 and macOS arm64.".}
else:
  type TargetSpec = object
    id: string
    required: bool

  proc hostTargets(): seq[TargetSpec] =
    when defined(linux) and defined(amd64):
      @[
        TargetSpec(id: RustCryptoTargetId, required: true),
        TargetSpec(id: RustCryptoWasmTargetId, required: true),
        TargetSpec(id: RustCryptoWasiTargetId, required: true),
      ]
    else:
      @[
        TargetSpec(id: RustCryptoMacosArm64TargetId, required: true),
        TargetSpec(id: RustCryptoWasmTargetId, required: false),
        TargetSpec(id: RustCryptoWasiTargetId, required: false),
      ]

  proc cargoTriple(targetId: string): string =
    case targetId
    of RustCryptoMacosArm64TargetId:
      RustCryptoMacosArm64CargoTriple
    of RustCryptoWasmTargetId:
      RustCryptoWasmTargetId
    of RustCryptoWasiTargetId:
      RustCryptoWasiTargetId
    else:
      ""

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
      stderr.writeLine("rustcrypto FFI: failed to download " & url)
      return false
    fileExists(destination) and getFileSize(destination) > 0

  proc extractArchive(archivePath, destinationDir: string): bool =
    createDir(destinationDir)
    runCommand(
      "tar -xzf " & quoteShell(archivePath) & " -C " & quoteShell(destinationDir),
    ).success

  proc createWorkRoot(): string =
    let tempDirResult = runCommand("mktemp -d " & quoteShell(getTempDir() / "rustcrypto-ffi.XXXXXX"))
    if not tempDirResult.success:
      return ""
    tempDirResult.output.strip

  proc installBundlePair(
      sourceDir, packageRoot, version, targetId, profile: string;
      allowedVersions: openArray[string],
  ): string =
    let vendorDir = moduleVendorBundleDir(packageRoot, targetId, profile)
    let cacheDir = cacheBundleDir(version, targetId, profile)
    discard installBundle(sourceDir, vendorDir, targetId, allowedVersions, profile)
    discard installBundle(sourceDir, cacheDir, targetId, allowedVersions, profile)
    vendorDir / RustCryptoManifestFile

  proc installDownloaded(
      packageRoot, version, repositorySlugValue, workRoot, targetId, profile: string,
  ): bool =
    let targetWork = workRoot / "downloads" / targetId
    createDir(targetWork)
    let archivePath = targetWork / releaseArchiveFileName(version, targetId)
    let checksumPath = targetWork / releaseChecksumFileName(version, targetId)

    if not downloadFile(
      releaseArchiveUrl(repositorySlugValue, version, targetId), archivePath,
    ):
      return false
    if not downloadFile(
      releaseChecksumUrl(repositorySlugValue, version, targetId), checksumPath,
    ):
      return false

    try:
      verifyFileSha256(archivePath, checksumPath)
    except BundleError as error:
      stderr.writeLine(error.msg)
      return false

    let extractDir = targetWork / "extract"
    if not extractArchive(archivePath, extractDir):
      stderr.writeLine("rustcrypto FFI: failed to extract " & archivePath)
      return false

    var bundleDir: string
    try:
      bundleDir = findExtractedBundleDir(extractDir, targetId, profile)
    except BundleError as error:
      stderr.writeLine(error.msg)
      return false

    try:
      discard installBundlePair(
        bundleDir, packageRoot, version, targetId, profile, @[version],
      )
    except BundleError as error:
      stderr.writeLine(
        "rustcrypto FFI: rejected downloaded " & targetId & " bundle: " & error.msg,
      )
      return false

    stderr.writeLine("rustcrypto FFI: installed downloaded " & targetId & " bundle")
    true

  proc buildTarget(sourceRoot, targetId: string): bool =
    let crateDir = sourceRoot / "rustcrypto-ffi"
    if not fileExists(crateDir / "Cargo.toml"):
      stderr.writeLine("rustcrypto FFI crate not found at " & crateDir)
      return false
    var command = "cargo build --locked --release --lib"
    let triple = cargoTriple(targetId)
    if triple.len > 0:
      command.add " --target " & quoteShell(triple)
    if not runCommand(command, crateDir).success:
      stderr.writeLine("rustcrypto FFI: cargo build failed for " & targetId)
      return false
    true

  proc buildLocalBundle(
      sourceRoot, targetId, outputDir: string,
  ): bool =
    let script = sourceRoot / "rustcrypto-ffi" / "tools" / "build_archives.py"
    if not fileExists(script):
      stderr.writeLine("rustcrypto FFI archive split tool not found at " & script)
      return false
    createDir(outputDir)
    let command = "python3 " & quoteShell(script) &
      " --target " & quoteShell(targetId) &
      " --profile release --profile-label release" &
      " --output " & quoteShell(outputDir)
    if not runCommand(command, sourceRoot).success:
      stderr.writeLine("rustcrypto FFI: build_archives.py failed for " & targetId)
      return false
    true

  proc installLocal(
      packageRoot, version, sourceRoot, workRoot, targetId, profile: string;
      allowedVersions: openArray[string],
  ): bool =
    if not buildTarget(sourceRoot, targetId):
      return false
    let outputDir = workRoot / "build" / targetId / profile
    if not buildLocalBundle(sourceRoot, targetId, outputDir):
      return false
    try:
      discard installBundlePair(
        outputDir, packageRoot, version, targetId, profile, allowedVersions,
      )
    except BundleError as error:
      stderr.writeLine(
        "rustcrypto FFI: rejected locally built " & targetId & " bundle: " & error.msg,
      )
      return false
    stderr.writeLine("rustcrypto FFI: installed locally built " & targetId & " bundle")
    true

  proc prepareLocalSource(
      packageRoot, repositorySlugValue, version, workRoot: string,
  ): string =
    ## Prefer the current checkout (it contains tools/build_archives.py), and
    ## otherwise clone the release source.  The caller already decided that a
    ## local build is needed.
    if fileExists(packageRoot / "rustcrypto-ffi" / "tools" / "build_archives.py"):
      return packageRoot

    let cloneDir = workRoot / "source"
    let repositoryUrl = "https://github.com/" & repositorySlugValue & ".git"
    let releaseTag = "v" & version
    if runCommand(
      "git clone --depth 1 --branch " & quoteShell(releaseTag) & " " &
        quoteShell(repositoryUrl) & " " & quoteShell(cloneDir),
    ).success:
      return cloneDir

    if dirExists(cloneDir):
      removeDir(cloneDir)
    if runCommand(
      "git clone --depth 1 " & quoteShell(repositoryUrl) & " " & quoteShell(cloneDir),
    ).success:
      return cloneDir
    ""

  proc reportLegacyVendor(packageRoot, version, targetId, profile: string) =
    let searchDirs = [
      moduleVendorBundleDir(packageRoot, targetId, profile).parentDir,
      cacheBundleDir(version, targetId, profile).parentDir,
    ]
    for searchDir in searchDirs:
      let legacy = legacyArchives(searchDir)
      if legacy.len > 0:
        stderr.writeLine(migrationMessage(legacy[0]))
        return

  proc main(): int =
    let rootArg = if paramCount() >= 1: paramStr(1).strip else: ""
    let resolvedPackageRoot =
      if rootArg.len > 0: rootArg else: packageRoot(currentSourcePath)
    if resolvedPackageRoot.len == 0:
      stderr.writeLine("failed to locate rustcrypto.nimble from " & currentSourcePath)
      return QuitFailure

    let version = versionFromNimble(resolvedPackageRoot)
    let repositorySlugValue = repositorySlug(resolvedPackageRoot)
    let profile = RustCryptoProfile
    if isRetiredProfileName(profile):
      stderr.writeLine(
        "rustcrypto FFI profile '" & profile & "' is removed in 0.4.0; use " &
          "profile 'bn254' (`nimble fetchRustFfiBn254`) for standalone BN254",
      )
      return QuitFailure
    let targets = hostTargets()
    let firstTarget = targets[0]
    let allowedInstalled = allowedInstalledVersions(resolvedPackageRoot)

    # Offline fast path: reuse a valid vendor/cache bundle and mirror it to the
    # other location without touching the network.
    var missing: seq[TargetSpec]
    for target in targets:
      let vendorDir = moduleVendorBundleDir(resolvedPackageRoot, target.id, profile)
      let cacheDir = cacheBundleDir(version, target.id, profile)
      if bundleIsValid(vendorDir, target.id, allowedInstalled, profile):
        if not bundleIsValid(cacheDir, target.id, allowedInstalled, profile):
          try:
            discard installBundle(
              vendorDir, cacheDir, target.id, allowedInstalled, profile,
            )
          except BundleError as error:
            stderr.writeLine(
              "rustcrypto FFI: could not populate the cache for " & target.id &
                ": " & error.msg,
            )
        continue
      if bundleIsValid(cacheDir, target.id, allowedInstalled, profile):
        try:
          discard installBundle(
            cacheDir, vendorDir, target.id, allowedInstalled, profile,
          )
          continue
        except BundleError as error:
          stderr.writeLine(
            "rustcrypto FFI: could not restore " & target.id & " from cache: " &
              error.msg,
          )
      missing.add target

    if missing.len == 0:
      echo moduleVendorManifestPath(resolvedPackageRoot, firstTarget.id, profile)
      return QuitSuccess

    let workRoot = createWorkRoot()
    if workRoot.len == 0:
      stderr.writeLine("rustcrypto FFI: failed to create a temporary directory")
      return QuitFailure
    defer:
      removeDir(workRoot)

    # 1. Release download.
    var remaining: seq[TargetSpec]
    for target in missing:
      if installDownloaded(
        resolvedPackageRoot, version, repositorySlugValue, workRoot, target.id, profile,
      ):
        continue
      remaining.add target

    # 2. Local build fallback (current checkout or cloned release source).
    if remaining.len > 0:
      let sourceRoot = prepareLocalSource(
        resolvedPackageRoot, repositorySlugValue, version, workRoot,
      )
      if sourceRoot.len == 0:
        stderr.writeLine(
          "rustcrypto FFI: no local source available and the release download failed",
        )
      else:
        for target in remaining:
          if installLocal(
            resolvedPackageRoot, version, sourceRoot, workRoot, target.id, profile,
            allowedInstalled,
          ):
            continue
          if not target.required:
            stderr.writeLine(
              "rustcrypto FFI: optional target " & target.id & " is unavailable; skipping",
            )

    var allRequiredInstalled = true
    for target in targets:
      let vendorDir = moduleVendorBundleDir(resolvedPackageRoot, target.id, profile)
      if not bundleIsValid(vendorDir, target.id, allowedInstalled, profile):
        if target.required:
          allRequiredInstalled = false
          stderr.writeLine(
            "rustcrypto FFI: required target " & target.id &
              " has no valid bundle at " & vendorDir,
          )
          reportLegacyVendor(resolvedPackageRoot, version, target.id, profile)

    if not allRequiredInstalled:
      stderr.writeLine(
        "Run `nimble fetchRustFfi` with network access, or " &
          "`nimble buildRustFfiLocal` from the package root.",
      )
      return QuitFailure

    echo moduleVendorManifestPath(resolvedPackageRoot, firstTarget.id, profile)
    QuitSuccess

  quit(main())
