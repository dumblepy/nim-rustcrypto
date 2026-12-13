#!/usr/bin/env python3
"""Minimal consumer-manifest resolver used by the Nim example only.

The core Nim resolver (`src/rustcrypto/tools/resolve_rustcrypto_ffi.nim`) only
knows the installed core archive bundle.  This script adds exactly the missing
piece for a consumer-owned external-circuit staticlib without editing the core
manifest or `src/rustcrypto`:

* it validates `schemaVersion == 1`,
* resolves `archive` relative to the manifest directory,
* fails closed if the archive is missing or the flags are not a string list,
* prints the linker args consumed by `{.passL.}` in the Nim link module.

Usage: python3 resolve_external_manifest.py <manifest.json>
"""
import json
import os
import sys


def fail(message: str) -> "NoReturn":
    print(f"external manifest error: {message}", file=sys.stderr)
    raise SystemExit(1)


def main() -> None:
    if len(sys.argv) != 2:
        fail("usage: resolve_external_manifest.py <manifest.json>")
    manifest_path = os.path.abspath(sys.argv[1])
    try:
        with open(manifest_path, encoding="utf-8") as handle:
            manifest = json.load(handle)
    except OSError as error:
        fail(f"cannot read {manifest_path}: {error}")
    except json.JSONDecodeError as error:
        fail(f"invalid JSON in {manifest_path}: {error}")

    if manifest.get("schemaVersion") != 1:
        fail("unsupported schemaVersion")
    archive = manifest.get("archive")
    if not isinstance(archive, str) or not archive:
        fail("archive must be a non-empty string")
    flags = manifest.get("systemLinkFlags", [])
    if not isinstance(flags, list) or not all(isinstance(flag, str) for flag in flags):
        fail("systemLinkFlags must be a string list")

    resolved = os.path.normpath(os.path.join(os.path.dirname(manifest_path), archive))
    if not os.path.isfile(resolved):
        fail(f"archive missing: {resolved} (build with cargo build --locked --release --lib)")
    print(" ".join([resolved, *flags]))


if __name__ == "__main__":
    main()
