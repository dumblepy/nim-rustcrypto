## Manifest-aware link registration for the consumer-owned Halo2 KZG
## migration staticlib (`examples/plonk-bn254-migration`).
##
## This example-local link module resolves the consumer-owned manifest through
## a fail-closed Python resolver and emits one `{.passL.}` argument string.
## Application code never writes `--passL`, an archive path, or a system
## library name.  Target selection is compile-time (`defined(wasm32)`), and the
## optional `-d:plonkBn254MigrationVerifyOnly` switch selects the separate
## verify-only manifest/archive paths without touching the prover manifest.

import std/[os, strutils]

type
  PlonkBn254MigrationError* = object of CatchableError
    ## Common base for the example-local PLONK/BN254 migration C ABI errors.
    status*: cint

when defined(wasm32):
  when defined(rustcryptoBare):
    const plonkBn254MigrationTarget* = "wasm32-unknown-unknown"
  else:
    const plonkBn254MigrationTarget* = "wasm32-wasip1"
elif defined(linux) and defined(amd64):
  const plonkBn254MigrationTarget* = "linux-x86_64"
else:
  {.error: "unsupported host target for the PLONK/BN254 migration Nim consumer (supported: linux-x86_64, wasm32-wasip1, wasm32-unknown-unknown)".}

const
  plonkBn254MigrationTargetLabel* =
    when defined(rustcryptoBare):
      "bare"
    elif defined(wasm32):
      "wasi"
    else:
      "native"
  plonkBn254MigrationOtherTargetLabel* =
    when defined(rustcryptoBare):
      "other"
    elif defined(wasm32):
      "native"
    else:
      "wasi"
  plonkBn254MigrationProfileLabel* =
    when defined(plonkBn254MigrationVerifyOnly):
      "verify-only"
    else:
      "prover"

const
  plonkBn254MigrationManifest {.strdefine.} = ""
  consumerManifestName =
    when defined(plonkBn254MigrationVerifyOnly):
      "plonk_bn254_migration_verifyonly_manifest.json"
    else:
      "plonk_bn254_migration_manifest.json"
  manifestPath =
    when plonkBn254MigrationManifest.len > 0:
      plonkBn254MigrationManifest
    else:
      currentSourcePath.parentDir / consumerManifestName
  manifestProfile =
    when defined(plonkBn254MigrationVerifyOnly):
      when defined(rustcryptoBare):
        "plonk-bn254-migration-verify-only"
      else:
        "verify-only"
    else:
      "prover"
  resolverPath = currentSourcePath.parentDir / "resolve_plonk_bn254_migration_manifest.py"

const resolverRun = gorgeEx(
  "python3 " & quoteShell(resolverPath) & " " & quoteShell(manifestPath) &
    " --target " & quoteShell(plonkBn254MigrationTarget) &
    " --profile " & quoteShell(manifestProfile)
)

when resolverRun.exitCode != 0:
  {.error: "PLONK/BN254 migration archive resolver failed: " & resolverRun.output.}

const plonkBn254MigrationLinkArgs = resolverRun.output.strip

when plonkBn254MigrationLinkArgs.len == 0:
  {.error: "PLONK/BN254 migration archive resolver produced empty link arguments".}

{.passL: plonkBn254MigrationLinkArgs.}
