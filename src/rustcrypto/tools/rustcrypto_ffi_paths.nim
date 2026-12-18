import std/[os, osproc, strutils]

const
  RustCryptoProfile* = "release"
  RustCryptoBn254Profile* = "bn254"
  RustCryptoManifestFile* = "manifest.json"
  RustCryptoTargetId* = "linux-x86_64"
  RustCryptoCargoArchiveName* = "librust_crypto_ffi.a"
  RustCryptoArchiveName* = "librust_crypto_ffi-linux-x86_64.a"
  RustCryptoMacosArm64TargetId* = "macos-arm64"
  RustCryptoMacosArm64ArchiveName* = "librust_crypto_ffi-macos-arm64.a"
  RustCryptoMacosArm64CargoTriple* = "aarch64-apple-darwin"
  RustCryptoWasmTargetId* = "wasm32-unknown-unknown"
  RustCryptoWasmArchiveName* = "librust_crypto_ffi-wasm32-unknown-unknown.a"
  RustCryptoWasiTargetId* = "wasm32-wasip1"
  RustCryptoWasiArchiveName* = "librust_crypto_ffi-wasm32-wasip1.a"

const
  ## Retired 0.4.0 archive IDs.  Bundles, manifests, caches and assets carrying
  ## any of these must fail closed.
  RetiredArchiveIds* = [
    "poseidon", "poseidon2", "groth16", "groth16_prover",
    "plonk_bn254", "halo2_kzg", "halo2_ipa",
  ]
  RetiredRootPrefixes* = [
    "rustcrypto_groth16_bn254_",
    "rustcrypto_plonk_bn254_",
    "rustcrypto_halo2_kzg_bn254_",
    "rustcrypto_halo2_ipa_",
    "rustcrypto_poseidon_",
    "rustcrypto_poseidon2_",
    "rustcrypto_poseidon_bn254_",
    "rustcrypto_poseidon2_bn254_",
  ]
  Bn254StandaloneArchiveIds* = ["bn254", "bn254_field", "field_profile", "common"]
  Bn254StandaloneAlgorithmIds* = ["bn254", "bn254_field", "field_profile"]

proc isRetiredProfileName*(profile: string): bool =
  let normalized = profile.strip.toLowerAscii
  normalized in [
    "legacy", "field-only", "bn254-legacy", "bn254-field-only",
  ]

proc isRetiredArchiveId*(id: string): bool =
  let normalized = id.strip.toLowerAscii
  for retired in RetiredArchiveIds:
    if normalized == retired:
      return true
  false

proc isRetiredRootSymbol*(symbol: string): bool =
  for prefix in RetiredRootPrefixes:
    if symbol.startsWith(prefix):
      return true
  false

proc isOldBn254AssetName*(name: string): bool =
  let base = extractFilename(name).strip.toLowerAscii
  base.startsWith("rustcrypto-ffi-bn254-legacy-") or
    base.startsWith("rustcrypto-ffi-bn254-field-only-")

proc isBn254StandaloneArchiveId*(id: string): bool =
  id in Bn254StandaloneArchiveIds

proc requireSupportedProfile*(profile: string) =
  if isRetiredProfileName(profile):
    raise newException(
      ValueError,
      "rustcrypto FFI profile '" & profile & "' is removed in 0.4.0; use " &
        "profile 'bn254' (`nimble fetchRustFfiBn254`) for standalone BN254",
    )

proc packageRoot*(scriptSourcePath: string): string =
  var dir = scriptSourcePath.parentDir
  while true:
    if fileExists(dir / "rustcrypto.nimble"):
      return dir
    let parent = dir.parentDir
    if parent == dir:
      return ""
    dir = parent

proc moduleRoot*(packageRoot: string): string =
  if dirExists(packageRoot / "src" / "rustcrypto"):
    packageRoot / "src" / "rustcrypto"
  else:
    packageRoot / "rustcrypto"

proc moduleVendorArchivePath*(packageRoot: string; targetId, archiveName: string): string =
  moduleRoot(packageRoot) / "vendor" / "rustcrypto-ffi" / targetId / archiveName

proc moduleVendorBundleDir*(
    packageRoot: string; targetId: string; profile = RustCryptoProfile,
): string =
  requireSupportedProfile(profile)
  moduleRoot(packageRoot) / "vendor" / "rustcrypto-ffi" / targetId / profile

proc moduleVendorManifestPath*(
    packageRoot: string; targetId: string; profile = RustCryptoProfile,
): string =
  moduleVendorBundleDir(packageRoot, targetId, profile) / RustCryptoManifestFile

proc repoDistManifestPath*(
    packageRoot: string; targetId: string; profile = RustCryptoProfile,
): string =
  requireSupportedProfile(profile)
  packageRoot / "rustcrypto-ffi" / "dist" / targetId / profile / RustCryptoManifestFile

proc versionFromNimble*(packageRoot: string): string =
  let nimblePath = packageRoot / "rustcrypto.nimble"
  for line in readFile(nimblePath).splitLines:
    let trimmed = line.strip
    if trimmed.startsWith("version"):
      let firstQuote = trimmed.find('"')
      let lastQuote = trimmed.rfind('"')
      if firstQuote >= 0 and lastQuote > firstQuote:
        return trimmed[firstQuote + 1 ..< lastQuote]
  raise newException(ValueError, "failed to parse version from " & nimblePath)

proc cacheRoot*(version: string): string =
  let base =
    if getEnv("XDG_CACHE_HOME").len > 0:
      getEnv("XDG_CACHE_HOME")
    else:
      getHomeDir() / ".cache"
  base / "rustcrypto" / "ffi" / ("v" & version)

proc cacheArchivePath*(version: string; targetId, archiveName: string): string =
  cacheRoot(version) / targetId / archiveName

proc cacheArchivePath*(version: string): string =
  cacheArchivePath(version, RustCryptoTargetId, RustCryptoArchiveName)

proc cacheBundleDir*(
    version: string; targetId: string; profile = RustCryptoProfile,
): string =
  requireSupportedProfile(profile)
  cacheRoot(version) / targetId / profile

proc cacheManifestPath*(
    version: string; targetId: string; profile = RustCryptoProfile,
): string =
  cacheBundleDir(version, targetId, profile) / RustCryptoManifestFile

proc moduleVendorArchivePath*(packageRoot: string): string =
  moduleVendorArchivePath(packageRoot, RustCryptoTargetId, RustCryptoArchiveName)

proc vendorArchivePath*(packageRoot: string): string =
  let moduleVendor = moduleVendorArchivePath(packageRoot)
  if fileExists(moduleVendor):
    return moduleVendor

  let rootVendor = packageRoot / "vendor" / "rustcrypto-ffi" / RustCryptoTargetId / RustCryptoArchiveName
  if fileExists(rootVendor):
    return rootVendor

  moduleVendor

proc repositorySlug*(packageRoot: string): string =
  let overrideRepo = getEnv("RUSTCRYPTO_GITHUB_REPOSITORY")
  if overrideRepo.len > 0:
    return overrideRepo

  let fallbackRepo = "itsumura-h/nim-rustcrypto"
  let gitUrl = execCmdEx(
    "git -C " & packageRoot & " remote get-url origin",
    options = {poUsePath, poStdErrToStdOut},
  )
  if gitUrl.exitCode != 0:
    return fallbackRepo

  let remote = gitUrl.output.strip
  if remote.len == 0:
    return fallbackRepo

  if remote.startsWith("git@github.com:"):
    result = remote["git@github.com:".len .. ^1]
    if result.endsWith(".git"):
      result.setLen(result.len - 4)
    return result

  let marker = "github.com/"
  let idx = remote.find(marker)
  if idx >= 0:
    result = remote[idx + marker.len .. ^1]
    if result.endsWith(".git"):
      result.setLen(result.len - 4)
    return result

  fallbackRepo

proc releaseBaseUrl*(repositorySlug: string; version: string): string =
  "https://github.com/" & repositorySlug & "/releases/download/v" & version

proc releaseArchiveFileName*(version: string; targetId: string): string =
  "rustcrypto-ffi-v" & version & "-" & targetId & ".tar.gz"

proc releaseChecksumFileName*(version: string; targetId: string): string =
  releaseArchiveFileName(version, targetId) & ".sha256"

proc releaseArchiveUrl*(repositorySlug: string; version: string; targetId: string): string =
  releaseBaseUrl(repositorySlug, version) & "/" & releaseArchiveFileName(version, targetId)

proc releaseChecksumUrl*(repositorySlug: string; version: string; targetId: string): string =
  releaseBaseUrl(repositorySlug, version) & "/" & releaseChecksumFileName(version, targetId)

proc bn254ReleaseArchiveFileName*(version: string; targetId: string): string =
  "rustcrypto-ffi-bn254-v" & version & "-" & targetId & ".tar.gz"

proc bn254ReleaseChecksumFileName*(version: string; targetId: string): string =
  bn254ReleaseArchiveFileName(version, targetId) & ".sha256"

proc bn254ReleaseArchiveUrl*(
    repositorySlug: string; version: string; targetId: string,
): string =
  releaseBaseUrl(repositorySlug, version) & "/" &
    bn254ReleaseArchiveFileName(version, targetId)

proc bn254ReleaseChecksumUrl*(
    repositorySlug: string; version: string; targetId: string,
): string =
  releaseBaseUrl(repositorySlug, version) & "/" &
    bn254ReleaseChecksumFileName(version, targetId)

proc resolveWritableArchivePath*(packageRoot: string; version: string): string =
  let modulePath = moduleVendorArchivePath(packageRoot)
  try:
    createDir(modulePath.parentDir)
    return modulePath
  except CatchableError:
    discard

  let cachePath = cacheArchivePath(version)
  createDir(cachePath.parentDir)
  cachePath
