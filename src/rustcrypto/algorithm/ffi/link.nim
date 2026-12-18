## Manifest-aware static archive resolution.
##
## Every `ffi/<algorithm>.nim` module imports this module and calls
## `linkRustCryptoArchive("<algorithm>")`.  The resolver reads
## `manifest.json` for the current target/profile and emits the dependency
## closure (algorithm archives + `common`) in a safe link order.  Only the
## archives actually needed by imported raw modules are registered.

import std/[os, strutils]

when defined(rustCryptoPlonky3Archive):
  {.error: "-d:rustCryptoPlonky3Archive is removed. The fixed v1 Plonky3 adapter now lives in examples/plonky3-legacy-air; use the generic application API for new consumers.".}
when defined(rustCryptoBulletproofsArchive):
  {.error: "-d:rustCryptoBulletproofsArchive is removed. Build the bulletproofs_r1cs archive bundle and import rustcrypto/algorithm/bulletproofs_r1cs normally.".}

# Retired BN254 opt-in defines.  Always emit a deprecated/removed diagnostic
# naming the replacement and then fail compilation, even when the new
# `rustcryptoBn254` define is also present.
when defined(rustcryptoBn254Legacy):
  {.warning: "-d:rustcryptoBn254Legacy is removed in rustcrypto 0.4.0. Use -d:rustcryptoBn254 with `nimble fetchRustFfiBn254` and the standalone Cargo feature `minimal,bn254` instead.".}
  {.error: "-d:rustcryptoBn254Legacy is removed in rustcrypto 0.4.0. Use -d:rustcryptoBn254 with `nimble fetchRustFfiBn254` and the standalone Cargo feature `minimal,bn254` instead.".}
when defined(rustcryptoBn254FieldOnly):
  {.warning: "-d:rustcryptoBn254FieldOnly is removed in rustcrypto 0.4.0. Use -d:rustcryptoBn254 with `nimble fetchRustFfiBn254` and the standalone Cargo feature `minimal,bn254` instead.".}
  {.error: "-d:rustcryptoBn254FieldOnly is removed in rustcrypto 0.4.0. Use -d:rustcryptoBn254 with `nimble fetchRustFfiBn254` and the standalone Cargo feature `minimal,bn254` instead.".}

const
  retiredBn254DefineActive =
    defined(rustcryptoBn254Legacy) or defined(rustcryptoBn254FieldOnly)
  rustCryptoProfile {.strdefine.} =
    when defined(rustcryptoBn254):
      "bn254"
    else:
      "release"
  rustCryptoResolverScript =
    currentSourcePath.parentDir / ".." / ".." / "tools" / "resolve_rustcrypto_ffi.nim"

  rustCryptoTargetArg =
    when defined(linux) and defined(amd64):
      "linux-x86_64"
    elif defined(wasi) or defined(rustcryptoWasi):
      "wasm32-wasip1"
    elif defined(wasm32):
      "wasm32-unknown-unknown"
    elif defined(macosx) and defined(arm64):
      "macos-arm64"
    elif defined(macosx):
      {.error: "rustcrypto FFI on macOS is supported only on Apple Silicon (arm64). macOS x86_64 is not supported.".}
    else:
      {.error: "rustcrypto FFI static archives currently support only Linux x86_64, macOS arm64, wasm32-unknown-unknown, and wasm32-wasip1.".}

  rustCryptoLinkTableText =
    when retiredBn254DefineActive:
      ""
    else:
      staticExec(
        "nim r --hints:off --warnings:off " & quoteShell(rustCryptoResolverScript) &
          " --link-table --profile=" & rustCryptoProfile & " " & rustCryptoTargetArg
      )

  rustCryptoLinkTable = block:
    var table: seq[(string, string)]
    for line in rustCryptoLinkTableText.splitLines:
      let trimmed = line.strip
      if trimmed.len == 0:
        continue
      let tab = trimmed.find('\t')
      if tab <= 0:
        continue
      table.add((trimmed[0 ..< tab], trimmed[tab + 1 .. ^1]))
    table

  rustCryptoManifestPath* = block:
    var value = ""
    for (key, payload) in rustCryptoLinkTable:
      if key == "__manifest__":
        value = payload.strip(chars = {'\''})
    value

proc rustCryptoLinkArgsFor(id: string): string {.compileTime.} =
  for (key, payload) in rustCryptoLinkTable:
    if key == id:
      return payload
  raise newException(
    ValueError,
    "rustcrypto FFI archive '" & id & "' is not present in the " & rustCryptoTargetArg &
      "/" & rustCryptoProfile & " manifest. Rebuild the archive bundle with " &
      "`nimble buildRustFfiLocal` (including optional groups if needed).",
  )

template linkRustCryptoArchive*(id: static[string]) =
  ## Register the manifest dependency closure for one algorithm archive.
  ## Duplicate registrations are idempotent: the linker extracts an archive
  ## member at most once.
  when retiredBn254DefineActive:
    discard
  else:
    {.passL: rustCryptoLinkArgsFor(id).}

when not defined(wasm32):
  # Rust objects are function-sectioned; make the C side match so --gc-sections
  # can drop unused wrappers as well.
  {.passC: "-ffunction-sections -fdata-sections".}
