#!/usr/bin/env python3
"""Minimal consumer-manifest resolver used by the Nim external consumer.

The core Nim resolver (`src/rustcrypto/tools/resolve_rustcrypto_ffi.nim`) only
knows the installed core archive bundle.  This script adds exactly the missing
piece for a consumer-owned external-circuit staticlib without editing the core
manifest or `src/rustcrypto`:

* validates `schemaVersion == 1`,
* when `targets` is present, selects the archive/flags for the requested target
  and fails closed if that target is absent or malformed,
* resolves `archive` relative to the manifest directory,
* fails closed if the archive is missing or the flags are not a string list,
* prints the linker args consumed by `{.passL.}` in the Nim link module.

Usage:
  python3 resolve_external_manifest.py <manifest.json> [--target TARGET]
"""
import json
import os
import sys


def fail(message: str) -> "NoReturn":
    print(f"external manifest error: {message}", file=sys.stderr)
    raise SystemExit(1)


def parse_args(argv: list[str]) -> tuple[str, str | None]:
    if not argv:
        fail("usage: resolve_external_manifest.py <manifest.json> [--target TARGET]")
    manifest = None
    target = None
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--target":
            if index + 1 >= len(argv):
                fail("--target requires a value")
            if target is not None:
                fail("--target specified more than once")
            target = argv[index + 1]
            index += 2
        elif manifest is None:
            manifest = arg
            index += 1
        else:
            fail(f"unexpected argument: {arg}")
    if manifest is None:
        fail("usage: resolve_external_manifest.py <manifest.json> [--target TARGET]")
    if target is not None and (not target or "/" in target or ".." in target):
        fail(f"invalid target name: {target!r}")
    return manifest, target


def main() -> None:
    manifest_arg, requested_target = parse_args(sys.argv[1:])
    manifest_path = os.path.abspath(manifest_arg)
    try:
        with open(manifest_path, encoding="utf-8") as handle:
            manifest = json.load(handle)
    except OSError as error:
        fail(f"cannot read {manifest_path}: {error}")
    except json.JSONDecodeError as error:
        fail(f"invalid JSON in {manifest_path}: {error}")

    if manifest.get("schemaVersion") != 1:
        fail("unsupported schemaVersion")

    if "targets" in manifest:
        targets = manifest["targets"]
        if not isinstance(targets, dict) or not targets:
            fail("targets must be a non-empty object")
        if requested_target is None:
            fail("manifest uses target-specific archives; --target is required")
        if requested_target not in targets:
            known = ", ".join(sorted(targets))
            fail(f"target {requested_target!r} is not in manifest (have: {known})")
        entry = targets[requested_target]
        if not isinstance(entry, dict):
            fail(f"target entry for {requested_target!r} must be an object")
    else:
        if requested_target is not None:
            fail("manifest has no target-specific entries; omit --target")
        entry = manifest

    archive = entry.get("archive")
    if not isinstance(archive, str) or not archive:
        fail("archive must be a non-empty string")
    flags = entry.get("systemLinkFlags", [])
    if not isinstance(flags, list) or not all(isinstance(flag, str) for flag in flags):
        fail("systemLinkFlags must be a string list")

    resolved = os.path.normpath(os.path.join(os.path.dirname(manifest_path), archive))
    if not os.path.isfile(resolved):
        hint = "cargo build --locked --release --lib"
        if requested_target == "wasm32-wasip1":
            hint = "cargo build --locked --release --target wasm32-wasip1 --lib"
        fail(f"archive missing: {resolved} (build with {hint})")
    print(" ".join([resolved, *flags]))


if __name__ == "__main__":
    main()
