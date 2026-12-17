## Manifest-aware link registration for the consumer-owned Halo2 KZG
## migration staticlib (`examples/halo2-kzg-migration`).
##
## This example-local link module resolves the consumer-owned manifest through
## a fail-closed Python resolver and emits one `{.passL.}` argument string.
## Application code never writes `--passL`, an archive path, or a system
## library name.  Target selection is compile-time (`defined(wasm32)`), and the
## optional `-d:halo2KzgMigrationVerifyOnly` switch selects the separate
## verify-only manifest/archive paths without touching the prover manifest.

import std/[os, strutils]

type
  Halo2KzgMigrationError* = object of CatchableError
    ## Common base for the example-local Halo2 KZG migration C ABI errors.
    status*: cint

when defined(wasm32):
  when defined(rustcryptoBare):
    const halo2KzgMigrationTarget* = "wasm32-unknown-unknown"
  else:
    const halo2KzgMigrationTarget* = "wasm32-wasip1"
elif defined(linux) and defined(amd64):
  const halo2KzgMigrationTarget* = "linux-x86_64"
else:
  {.error: "unsupported host target for the Halo2 KZG migration Nim consumer (supported: linux-x86_64, wasm32-wasip1, wasm32-unknown-unknown)".}

const
  halo2KzgMigrationTargetLabel* =
    when defined(rustcryptoBare):
      "bare"
    elif defined(wasm32):
      "wasi"
    else:
      "native"
  halo2KzgMigrationOtherTargetLabel* =
    when defined(rustcryptoBare):
      "other"
    elif defined(wasm32):
      "native"
    else:
      "wasi"
  halo2KzgMigrationProfileLabel* =
    when defined(halo2KzgMigrationVerifyOnly):
      "verify-only"
    else:
      "prover"

const
  halo2KzgMigrationManifest {.strdefine.} = ""
  consumerManifestName =
    when defined(halo2KzgMigrationVerifyOnly):
      "halo2_kzg_migration_verifyonly_manifest.json"
    else:
      "halo2_kzg_migration_manifest.json"
  manifestPath =
    when halo2KzgMigrationManifest.len > 0:
      halo2KzgMigrationManifest
    else:
      currentSourcePath.parentDir / consumerManifestName
  manifestProfile =
    when defined(halo2KzgMigrationVerifyOnly):
      when defined(rustcryptoBare):
        "halo2-kzg-migration-verify-only"
      else:
        "verify-only"
    else:
      "prover"
  resolverPath = currentSourcePath.parentDir / "resolve_halo2_kzg_migration_manifest.py"

const resolverRun = gorgeEx(
  "python3 " & quoteShell(resolverPath) & " " & quoteShell(manifestPath) &
    " --target " & quoteShell(halo2KzgMigrationTarget) &
    " --profile " & quoteShell(manifestProfile)
)

when resolverRun.exitCode != 0:
  {.error: "Halo2 KZG migration archive resolver failed: " & resolverRun.output.}

const halo2KzgMigrationLinkArgs = resolverRun.output.strip

when halo2KzgMigrationLinkArgs.len == 0:
  {.error: "Halo2 KZG migration archive resolver produced empty link arguments".}

{.passL: halo2KzgMigrationLinkArgs.}
