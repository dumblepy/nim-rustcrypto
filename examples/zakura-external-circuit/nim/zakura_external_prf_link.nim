## Manifest-aware link registration for the consumer-owned C ABI staticlib.
##
## The core `rustcrypto/algorithm/ffi/link` resolver only knows the installed
## `rustcrypto-ffi` bundle.  This module is the *example-local* extension for
## the additional consumer archive; it reads `zakura_external_prf_manifest.json`
## through a small fail-closed resolver and emits one `{.passL.}`.  Application
## code never sees `--passL`, an archive path, or a system library name.
##
## The core `zakura` archive is still linked through the normal manifest
## resolver (`rustcrypto/algorithm/ffi/zakura`), not through this file.

import std/[os, strutils]

const
  manifestPath = currentSourcePath.parentDir / "zakura_external_prf_manifest.json"
  resolverPath = currentSourcePath.parentDir / "resolve_external_manifest.py"

const externalLinkArgs = staticExec(
  "python3 " & quoteShell(resolverPath) & " " & quoteShell(manifestPath)
).strip

when externalLinkArgs.len == 0:
  {.error: "consumer archive resolver produced empty link arguments".}

{.passL: externalLinkArgs.}
