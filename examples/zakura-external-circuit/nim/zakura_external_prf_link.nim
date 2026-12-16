## Manifest-aware link registration for the consumer-owned C ABI staticlib.
##
## The core `rustcrypto/algorithm/ffi/link` resolver only knows the installed
## `rustcrypto-ffi` bundle.  This module is the *example-local* extension for
## the consumer archive; it reads `zakura_external_prf_manifest.json` through a
## small fail-closed resolver and emits one `{.passL.}`.  The resolver selects
## the target-specific archive/flags (`linux-x86_64` native or
## `wasm32-wasip1`), and the Rust staticlib is self-contained, so no second core
## archive is linked.  Application code never sees `--passL`, an archive path,
## or a system library name.

import std/[os, strutils]

type
  ZakuraExternalConsumerError* = object of CatchableError
    ## Common base for the example-local external-circuit C ABI errors.
    status*: cint

when defined(wasm32):
  const externalConsumerTarget = "wasm32-wasip1"
elif defined(linux) and defined(amd64):
  const externalConsumerTarget = "linux-x86_64"
else:
  {.error: "unsupported host target for the Zakura external Nim consumer (supported: linux-x86_64, wasm32-wasip1)".}

const
  manifestPath = currentSourcePath.parentDir / "zakura_external_prf_manifest.json"
  resolverPath = currentSourcePath.parentDir / "resolve_external_manifest.py"

const externalLinkArgs = staticExec(
  "python3 " & quoteShell(resolverPath) & " " & quoteShell(manifestPath) &
    " --target " & externalConsumerTarget
).strip

when externalLinkArgs.len == 0:
  {.error: "consumer archive resolver produced empty link arguments".}

{.passL: externalLinkArgs.}
