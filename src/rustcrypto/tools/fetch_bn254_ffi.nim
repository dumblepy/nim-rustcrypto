## Fetch an opt-in BN254 RustCrypto FFI bundle from a GitHub release and
## install it into the Nim module vendor tree plus the versioned user cache.
##
## BN254 is not part of the standard bundle.  The two opt-in profiles are
## published separately as:
##   rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz (+ .sha256)
##   rustcrypto-ffi-bn254-field-only-v<version>-<target>.tar.gz (+ .sha256)
##
## This tool deliberately never falls back to the standard bundle or builds
## locally.  When the download is unavailable or the bundle does not match the
## requested profile, it fails closed instead of silently linking stale,
## partial or mismatched archives.
##
## stdout is the resolved vendor manifest path for the host target so tooling
## can parse it.  All diagnostics go to stderr.

import std/[json, os, osproc, strutils]

import ./rustcrypto_ffi_paths
import ./rustcrypto_ffi_bundle

when not ((defined(linux) and defined(amd64)) or (defined(macosx) and defined(arm64))):
  {.error: "rustcrypto BN254 FFI download currently supports only Linux x86_64 and macOS arm64.".}
else:
  const HelpText = """Usage: fetch_bn254_ffi <legacy|field-only> [package-root]

Download an opt-in BN254 per-algorithm Rust FFI bundle from the GitHub release
for this host and install it into the Nim vendor tree and cache.

Profiles:
  legacy       BN254 curve/proof plus field/hash surface (Cargo: full,bn254-legacy)
  field-only   BN254 field/hash surface only (Cargo: full,bn254-field-only)

Release asset layout:
  rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz
  rustcrypto-ffi-bn254-field-only-v<version>-<target>.tar.gz
  (+ matching .sha256 sidecar for each target)

Targets:
  Linux x86_64 : linux-x86_64 (required), wasm32-unknown-unknown, wasm32-wasip1
  macOS arm64  : macos-arm64 (required), wasm32-unknown-unknown, wasm32-wasip1

Environment:
  RUSTCRYPTO_GITHUB_REPOSITORY  Override the owner/repo used for downloads."""

  type
    TargetSpec = object
      id: string
      required: bool
    Bn254ProfileSpec = object
      cliName: string
      assetTag: string
      displayName: string

  const
    Bn254LegacyArchives = [
      "bn254", "bn254_field", "poseidon", "poseidon2",
      "groth16", "groth16_prover", "plonk_bn254", "halo2_kzg", "halo2_ipa",
    ]
    Bn254FieldOnlyArchives = ["bn254_field", "poseidon", "poseidon2"]
    Bn254FieldOnlyForbidden = [
      "bn254", "groth16", "groth16_prover", "plonk_bn254",
      "halo2_kzg", "halo2_ipa",
    ]

  proc parseProfile(argument: string; spec: var Bn254ProfileSpec): bool =
    case argument.strip.toLowerAscii
    of "legacy":
      spec = Bn254ProfileSpec(
        cliName: "legacy", assetTag: "bn254-legacy", displayName: "BN254 legacy",
      )
      true
    of "field-only":
      spec = Bn254ProfileSpec(
        cliName: "field-only", assetTag: "bn254-field-only",
        displayName: "BN254 field-only",
      )
      true
    else:
      false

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

  proc bn254ArchiveFileName(
      spec: Bn254ProfileSpec; version, targetId: string,
  ): string =
    "rustcrypto-ffi-" & spec.assetTag & "-v" & version & "-" & targetId &
      ".tar.gz"

  proc bn254ChecksumFileName(
      spec: Bn254ProfileSpec; version, targetId: string,
  ): string =
    bn254ArchiveFileName(spec, version, targetId) & ".sha256"

  proc bn254ArchiveUrl(
      spec: Bn254ProfileSpec; repositorySlug: string; version, targetId: string,
  ): string =
    releaseBaseUrl(repositorySlug, version) & "/" &
      bn254ArchiveFileName(spec, version, targetId)

  proc bn254ChecksumUrl(
      spec: Bn254ProfileSpec; repositorySlug: string; version, targetId: string,
  ): string =
    releaseBaseUrl(repositorySlug, version) & "/" &
      bn254ChecksumFileName(spec, version, targetId)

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

  proc downloadFile(
      spec: Bn254ProfileSpec; url, destination: string,
  ): bool =
    let command = "curl -fsSL --retry 2 -o " & quoteShell(destination) &
      " " & quoteShell(url)
    if not runCommand(command).success:
      stderr.writeLine(
        "rustcrypto " & spec.displayName & " FFI: failed to download " & url,
      )
      return false
    fileExists(destination) and getFileSize(destination) > 0

  proc extractArchive(archivePath, destinationDir: string): bool =
    createDir(destinationDir)
    runCommand(
      "tar -xzf " & quoteShell(archivePath) & " -C " & quoteShell(destinationDir),
    ).success

  proc createWorkRoot(spec: Bn254ProfileSpec): string =
    let tempDirResult = runCommand(
      "mktemp -d " &
        quoteShell(getTempDir() / ("rustcrypto-" & spec.assetTag & "-ffi.XXXXXX")),
    )
    if not tempDirResult.success:
      return ""
    tempDirResult.output.strip

  proc validateBn254Bundle(
      bundleDir, targetId, version, profile: string;
      spec: Bn254ProfileSpec,
  ): JsonNode =
    ## Validate manifest schema/version/target/profile, archive presence and
    ## checksums, then enforce the exact BN254 profile archive contract.
    let manifest = validateBundleDir(bundleDir, targetId, @[version], profile)
    let manifestPath = bundleDir / RustCryptoManifestFile
    let manifestProfile = manifest{"profile"}.getStr("")
    if manifestProfile != profile:
      raise newException(
        BundleError,
        "manifest profile mismatch at " & manifestPath & ": expected '" &
          profile & "', found '" & manifestProfile & "'",
      )
    let archives = manifest["archives"]
    if spec.cliName == "legacy":
      for id in Bn254LegacyArchives:
        if not archives.hasKey(id):
          raise newException(
            BundleError,
            "BN254 legacy bundle is missing expected archive '" & id &
              "' in " & manifestPath,
          )
    else:
      for id in Bn254FieldOnlyArchives:
        if not archives.hasKey(id):
          raise newException(
            BundleError,
            "BN254 field-only bundle is missing expected archive '" & id &
              "' in " & manifestPath,
          )
      for id in Bn254FieldOnlyForbidden:
        if archives.hasKey(id):
          raise newException(
            BundleError,
            "BN254 field-only bundle must not contain archive '" & id &
              "' in " & manifestPath,
          )
        let forbiddenPath = bundleDir / ("librust_crypto_ffi_" & id & ".a")
        if fileExists(forbiddenPath):
          raise newException(
            BundleError,
            "BN254 field-only bundle must not contain " & forbiddenPath,
          )
    result = manifest

  proc bundleHasBn254(
      bundleDir, targetId, version, profile: string;
      spec: Bn254ProfileSpec,
  ): bool =
    ## The standard bundle is valid but never counts as an opted-in BN254
    ## bundle.  Reuse is allowed only for the exact requested profile.
    try:
      discard validateBn254Bundle(
        bundleDir, targetId, version, profile, spec,
      )
      result = true
    except BundleError:
      result = false

  proc installDownloaded(
      packageRoot, version, repositorySlugValue, workRoot, targetId, profile: string;
      spec: Bn254ProfileSpec,
  ): bool =
    let targetWork = workRoot / "downloads" / targetId
    createDir(targetWork)
    let archivePath = targetWork / bn254ArchiveFileName(spec, version, targetId)
    let checksumPath = targetWork / bn254ChecksumFileName(spec, version, targetId)

    if not downloadFile(
      spec, bn254ArchiveUrl(spec, repositorySlugValue, version, targetId),
      archivePath,
    ):
      return false
    if not downloadFile(
      spec, bn254ChecksumUrl(spec, repositorySlugValue, version, targetId),
      checksumPath,
    ):
      stderr.writeLine(
        "rustcrypto " & spec.displayName &
          " FFI: checksum asset is missing for " & targetId,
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
        "rustcrypto " & spec.displayName &
          " FFI: failed to extract " & archivePath,
      )
      return false

    var bundleDir: string
    try:
      bundleDir = findExtractedBundleDir(extractDir, targetId, profile)
    except BundleError as error:
      stderr.writeLine(error.msg)
      return false

    try:
      discard validateBn254Bundle(
        bundleDir, targetId, version, profile, spec,
      )
    except BundleError as error:
      stderr.writeLine(
        "rustcrypto " & spec.displayName & " FFI: rejected downloaded " &
          targetId & " bundle: " & error.msg,
      )
      return false

    let vendorDir = moduleVendorBundleDir(packageRoot, targetId, profile)
    let cacheDir = cacheBundleDir(version, targetId, profile)
    try:
      discard installBundle(bundleDir, vendorDir, targetId, @[version], profile)
      discard installBundle(bundleDir, cacheDir, targetId, @[version], profile)
    except BundleError as error:
      stderr.writeLine(
        "rustcrypto " & spec.displayName & " FFI: rejected downloaded " &
          targetId & " bundle: " & error.msg,
      )
      return false

    stderr.writeLine(
      "rustcrypto " & spec.displayName & " FFI: installed downloaded " &
        targetId & " bundle",
    )
    stderr.writeLine("  vendor: " & vendorDir)
    stderr.writeLine("  cache:  " & cacheDir)
    true

  proc installFromExisting(
      packageRoot, version, targetId, profile: string;
      spec: Bn254ProfileSpec,
  ): bool =
    ## Reuse a valid vendor/cache bundle without touching the network.  This is
    ## not a fallback to the standard bundle or a local build: the bytes must
    ## already satisfy the manifest schema/checksums, exact release version and
    ## requested BN254 profile archive contract.
    let vendorDir = moduleVendorBundleDir(packageRoot, targetId, profile)
    let cacheDir = cacheBundleDir(version, targetId, profile)
    if bundleHasBn254(vendorDir, targetId, version, profile, spec):
      if not bundleHasBn254(cacheDir, targetId, version, profile, spec):
        try:
          discard installBundle(
            vendorDir, cacheDir, targetId, @[version], profile,
          )
        except BundleError as error:
          stderr.writeLine(
            "rustcrypto " & spec.displayName &
              " FFI: could not populate the cache for " & targetId & ": " &
              error.msg,
          )
      stderr.writeLine(
        "rustcrypto " & spec.displayName & " FFI: reusing installed " &
          targetId & " bundle",
      )
      return true
    if bundleHasBn254(cacheDir, targetId, version, profile, spec):
      try:
        discard installBundle(
          cacheDir, vendorDir, targetId, @[version], profile,
        )
        stderr.writeLine(
          "rustcrypto " & spec.displayName & " FFI: restored " & targetId &
            " bundle from cache",
        )
        return true
      except BundleError as error:
        stderr.writeLine(
          "rustcrypto " & spec.displayName & " FFI: could not restore " &
            targetId & " from cache: " & error.msg,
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

    if positional.len < 1 or positional.len > 2:
      stderr.writeLine(HelpText)
      return QuitFailure

    var spec: Bn254ProfileSpec
    if not parseProfile(positional[0], spec):
      stderr.writeLine(
        "rustcrypto BN254 FFI: unknown profile '" & positional[0] &
          "' (expected legacy or field-only)",
      )
      stderr.writeLine(HelpText)
      return QuitFailure

    let rootArg = if positional.len == 2: positional[1] else: ""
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
        resolvedPackageRoot, version, target.id, profile, spec,
      ):
        missing.add target

    if missing.len == 0:
      echo moduleVendorManifestPath(resolvedPackageRoot, firstTarget.id, profile)
      return QuitSuccess

    let workRoot = createWorkRoot(spec)
    if workRoot.len == 0:
      stderr.writeLine(
        "rustcrypto " & spec.displayName &
          " FFI: failed to create a temporary directory",
      )
      return QuitFailure
    defer:
      removeDir(workRoot)

    var requiredFailed = false
    for target in missing:
      if installDownloaded(
        resolvedPackageRoot, version, repositorySlugValue, workRoot, target.id,
        profile, spec,
      ):
        continue
      if target.required:
        requiredFailed = true
        stderr.writeLine(
          "rustcrypto " & spec.displayName & " FFI: required host asset '" &
            bn254ArchiveFileName(spec, version, target.id) &
            "' is unavailable from " & baseUrl,
        )
      else:
        stderr.writeLine(
          "rustcrypto " & spec.displayName & " FFI: optional target " &
            target.id & " is unavailable; skipping",
        )

    if requiredFailed:
      stderr.writeLine(
        "rustcrypto " & spec.displayName &
          " FFI: no matching BN254 bundle could be installed. Check network " &
          "access and that the release at " & baseUrl & " contains " &
          bn254ArchiveFileName(spec, version, "<target>") &
          " assets. This tool never falls back to the standard bundle or a " &
          "local build; build the opt-in bundle explicitly with " &
          "`cargo build --features full," & spec.assetTag &
          "` plus the archive splitter if you intend to test an unreleased " &
          "archive.",
      )
      return QuitFailure

    var allRequiredInstalled = true
    for target in targets:
      if not target.required:
        continue
      let vendorDir = moduleVendorBundleDir(resolvedPackageRoot, target.id, profile)
      if not bundleHasBn254(vendorDir, target.id, version, profile, spec):
        allRequiredInstalled = false
        stderr.writeLine(
          "rustcrypto " & spec.displayName & " FFI: required target " &
            target.id & " has no valid " & spec.cliName & " bundle at " &
            vendorDir,
        )

    if not allRequiredInstalled:
      stderr.writeLine(
        "rustcrypto " & spec.displayName &
          " FFI: installation did not produce a valid host bundle.",
      )
      return QuitFailure

    echo moduleVendorManifestPath(resolvedPackageRoot, firstTarget.id, profile)
    QuitSuccess

  quit(main())
