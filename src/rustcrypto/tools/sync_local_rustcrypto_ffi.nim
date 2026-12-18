## Copy locally built per-algorithm RustCrypto FFI bundles from
## `rustcrypto-ffi/dist/<target>/<profile>/` into the Nim module vendor tree
## and the versioned user cache.
##
## Every source bundle is validated (schema, package version, target, archive
## presence and per-archive SHA-256) before it is installed.  The legacy single
## aggregate archive is never copied.

import std/[os, osproc, strutils]

import ./rustcrypto_ffi_paths
import ./rustcrypto_ffi_bundle

when not ((defined(linux) and defined(amd64)) or (defined(macosx) and defined(arm64))):
  {.error: "rustcrypto FFI local sync currently supports only Linux x86_64 and macOS arm64 hosts.".}
else:
  type SyncTarget = object
    id: string
    required: bool

  proc hostTargets(): seq[SyncTarget] =
    when defined(linux) and defined(amd64):
      @[
        SyncTarget(id: RustCryptoTargetId, required: true),
        SyncTarget(id: RustCryptoWasmTargetId, required: false),
        SyncTarget(id: RustCryptoWasiTargetId, required: false),
      ]
    else:
      @[
        SyncTarget(id: RustCryptoMacosArm64TargetId, required: true),
        SyncTarget(id: RustCryptoWasmTargetId, required: false),
        SyncTarget(id: RustCryptoWasiTargetId, required: false),
      ]

  proc runCommand(command: string; workingDir = ""): tuple[success: bool; output: string] =
    let commandResult = execCmdEx(
      command,
      workingDir = workingDir,
      options = {poUsePath, poStdErrToStdOut},
    )
    if commandResult.output.len > 0:
      # Keep stdout reserved for the installed manifest paths.
      stderr.write(commandResult.output)
    (commandResult.exitCode == 0, commandResult.output)

  proc selectedProfile(): string =
    result = RustCryptoProfile
    for index in 1 .. paramCount():
      let argument = paramStr(index)
      if argument.startsWith("--profile="):
        let value = argument.split("=", 1)[1].strip
        if value.len > 0:
          result = value

  proc cargoBuildProfile(profile: string): string =
    if profile in ["release", "debug"]:
      profile
    else:
      "release"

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

  proc cargoStaticlibPath(packageRoot, targetId, profile: string): string =
    ## Mirror build_archives.py's staticlib lookup, including a relative
    ## CARGO_TARGET_DIR (resolved against rustcrypto-ffi/, not the cwd).
    let crateDir = packageRoot / "rustcrypto-ffi"
    let configured = getEnv("CARGO_TARGET_DIR").strip
    let targetRoot =
      if configured.len == 0:
        crateDir / "target"
      elif configured.isAbsolute:
        configured
      else:
        (crateDir / configured).absolutePath
    let triple = cargoTriple(targetId)
    let cargoProfile = cargoBuildProfile(profile)
    if triple.len > 0:
      targetRoot / triple / cargoProfile / RustCryptoCargoArchiveName
    else:
      targetRoot / cargoProfile / RustCryptoCargoArchiveName

  proc buildArchives(
      packageRoot, targetId, profile, outputDir: string,
  ): bool =
    let script = packageRoot / "rustcrypto-ffi" / "tools" / "build_archives.py"
    if not fileExists(script):
      stderr.writeLine("rustcrypto FFI archive split tool not found at " & script)
      return false
    let cargoProfile = cargoBuildProfile(profile)
    var command = "python3 " & quoteShell(script) &
      " --target " & quoteShell(targetId) &
      " --profile " & quoteShell(cargoProfile)
    if profile != cargoProfile:
      command.add " --profile-label " & quoteShell(profile)
    if outputDir.len > 0:
      command.add " --output " & quoteShell(outputDir)
    runCommand(command, packageRoot).success

  proc buildDistFromStaticlib(
      packageRoot, targetId, profile, distDir: string;
      allowedVersions: openArray[string],
  ): tuple[ok: bool; error: string] =
    let staticlib = cargoStaticlibPath(packageRoot, targetId, profile)
    if not fileExists(staticlib):
      return (false, "staticlib not found at " & staticlib)
    stderr.writeLine(
      "rustcrypto FFI: building " & targetId & " bundle from " & staticlib,
    )
    if not buildArchives(packageRoot, targetId, profile, distDir):
      return (false, "build_archives.py failed for " & targetId)
    try:
      discard validateBundleDir(distDir, targetId, allowedVersions, profile)
      result = (true, "")
    except BundleError as error:
      result = (false, error.msg)

  proc syncTarget(
      packageRoot, version, profile: string; target: SyncTarget,
  ): bool =
    let allowedVersions = allowedInstalledVersions(packageRoot)
    let distDir = packageRoot / "rustcrypto-ffi" / "dist" / target.id / profile
    let vendorDir = moduleVendorBundleDir(packageRoot, target.id, profile)
    let cacheDir = cacheBundleDir(version, target.id, profile)

    var sourceDir = ""
    var validationError = ""

    if dirExists(distDir):
      try:
        discard validateBundleDir(distDir, target.id, allowedVersions, profile)
        sourceDir = distDir
      except BundleError as error:
        # An existing stale or mismatched dist bundle fails closed.  Never
        # overwrite it or fall back to an older profile/cache.
        stderr.writeLine(
          "rustcrypto FFI bundle for target '" & target.id & "' at " &
            distDir & " is invalid for profile '" & profile & "': " & error.msg,
        )
        return false
    else:
      validationError = "bundle not found at " & distDir

    if sourceDir.len == 0:
      if not dirExists(distDir) and
          bundleIsValid(vendorDir, target.id, allowedVersions, profile):
        # A missing dist directory is normal for optional wasm targets.  Keep
        # the installed vendor bundle and make sure the cache is populated.
        stderr.writeLine(
          "rustcrypto FFI: dist bundle for " & target.id &
            " is absent; keeping the installed vendor bundle",
        )
        if not bundleIsValid(cacheDir, target.id, allowedVersions, profile):
          try:
            discard installBundle(
              vendorDir, cacheDir, target.id, allowedVersions, profile,
            )
          except BundleError as error:
            stderr.writeLine(
              "rustcrypto FFI: could not populate the cache for " & target.id &
                ": " & error.msg,
            )
        echo vendorDir / RustCryptoManifestFile
        return true
      let built = buildDistFromStaticlib(
        packageRoot, target.id, profile, distDir, allowedVersions,
      )
      if built.ok:
        sourceDir = distDir
      else:
        validationError = validationError & "; " & built.error

    if sourceDir.len == 0:
      if target.required:
        stderr.writeLine(
          "rustcrypto FFI bundle for required target '" & target.id &
            "' is unavailable: " & validationError,
        )
        let buildHint =
          if profile == RustCryptoBn254Profile:
            "`nimble buildRustFfiBn254` (cargo build --locked --release --lib " &
              "--no-default-features --features minimal,bn254, then " &
              "tools/build_archives.py --profile-label bn254)"
          else:
            "`nimble buildRustFfiLocal` (cargo build --locked --release --lib " &
              "in rustcrypto-ffi, then tools/build_archives.py)"
        stderr.writeLine(
          "Build it with " & buildHint & ", or fix the existing dist bundle.",
        )
        return false
      stderr.writeLine(
        "rustcrypto FFI bundle for optional target '" & target.id &
          "' is unavailable; skipping: " & validationError,
      )
      return true

    try:
      discard installBundle(
        sourceDir, vendorDir, target.id, allowedVersions, profile,
      )
      discard installBundle(
        sourceDir, cacheDir, target.id, allowedVersions, profile,
      )
    except BundleError as error:
      stderr.writeLine(
        "failed to install rustcrypto FFI bundle for " & target.id & ": " & error.msg,
      )
      return not target.required

    stderr.writeLine("rustcrypto FFI: installed " & target.id & " bundle")
    echo vendorDir / RustCryptoManifestFile
    true

  proc main() =
    let resolvedPackageRoot = packageRoot(currentSourcePath)
    if resolvedPackageRoot.len == 0:
      stderr.writeLine("failed to locate rustcrypto.nimble from " & currentSourcePath)
      quit(QuitFailure)

    let version = versionFromNimble(resolvedPackageRoot)
    let profile = selectedProfile()
    if isRetiredProfileName(profile):
      stderr.writeLine(
        "rustcrypto FFI profile '" & profile & "' is removed in 0.4.0; use " &
          "profile 'bn254' (`nimble fetchRustFfiBn254`) for standalone BN254",
      )
      quit(QuitFailure)
    var allRequiredInstalled = true
    for target in hostTargets():
      if not syncTarget(resolvedPackageRoot, version, profile, target):
        allRequiredInstalled = false

    if not allRequiredInstalled:
      quit(QuitFailure)

  main()
