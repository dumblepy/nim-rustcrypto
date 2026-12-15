## Freestanding Bare Wasm consumer/link probe (S3 build compatibility only).
##
## This module is compiled with the Nim C backend for wasm32-unknown-unknown.
## Its exported entrypoints call public rustcrypto Nim APIs so the manifest
## resolver emits the per-algorithm archive closure and the linker has live
## references to the representative Rust FFI roots.  The final Wasm module is
## inspected statically and is never executed by Browser/Node/PocketIC.

import rustcrypto/algorithm/sha256
import rustcrypto/algorithm/ed25519
import rustcrypto/algorithm/bls

proc nim_probe_sha256*(): cint {.exportc: "nim_probe_sha256", cdecl.} =
  ## Public SHA-256 API (high-level Nim wrapper) -> rustcrypto_sha256.
  let digest = sha256("abc")
  result = cint(digest[0])

proc nim_probe_ed25519*(): cint {.exportc: "nim_probe_ed25519", cdecl.} =
  ## Public Ed25519 API -> public_key_from_secret_key / sign / verify roots.
  let secret = fromHexSecretKey(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
  )
  let publicKey = Ed25519.publicKey(secret)
  let signature = Ed25519.sign("", secret)
  let valid = Ed25519.verify("", publicKey, signature)
  result = if valid: cint(signature[0]) else: cint(-1)

proc nim_probe_bls*(): cint {.exportc: "nim_probe_bls", cdecl.} =
  ## Public BLS12-381 API -> generator FFI root.
  let point = Bls.g1Generator(BlsG1Compressed)
  result = cint(point[0])
