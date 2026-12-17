#!/usr/bin/env python3
"""Fail-closed consumer-manifest resolver for the Halo2 KZG migration example.

This is example-local: it resolves the consumer-owned staticlib manifests under
`examples/halo2-kzg-migration/nim/` and never reads or edits the core
`rustcrypto-ffi` archive manifest.  The Nim link module consumes the printed
linker arguments through `{.passL.}` so applications never pass `--passL`.

Usage:
  python3 resolve_halo2_kzg_migration_manifest.py <manifest.json> --target TARGET
"""
from __future__ import annotations

import json
import os
import sys


def fail(message: str) -> "NoReturn":
    print(f"halo2-kzg-migration manifest error: {message}", file=sys.stderr)
    raise SystemExit(1)


def parse_args(argv: list[str]) -> tuple[str, str]:
    if not argv:
        fail("usage: resolve_halo2_kzg_migration_manifest.py <manifest.json> --target TARGET")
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
            if not arg or arg.startswith("--"):
                fail(f"invalid manifest path argument: {arg!r}")
            manifest = arg
            index += 1
        else:
            fail(f"unexpected argument: {arg}")
    if manifest is None:
        fail("usage: resolve_halo2_kzg_migration_manifest.py <manifest.json> --target TARGET")
    if target is None:
        fail("--target is required (target selection is fail-closed)")
    if not target or "/" in target or "\\" in target or ".." in target or any(c.isspace() for c in target):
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

    if not isinstance(manifest, dict) or manifest.get("schemaVersion") != 1:
        fail("unsupported schemaVersion (expected 1)")

    targets = manifest.get("targets")
    if not isinstance(targets, dict) or not targets:
        fail("targets must be a non-empty object")
    if requested_target not in targets:
        known = ", ".join(sorted(targets))
        fail(f"target {requested_target!r} is not in manifest (have: {known})")
    entry = targets[requested_target]
    if not isinstance(entry, dict):
        fail(f"target entry for {requested_target!r} must be an object")

    archive = entry.get("archive")
    if not isinstance(archive, str) or not archive or any(c in archive for c in "\r\n\0"):
        fail("archive must be a non-empty single-line string")
    flags = entry.get("systemLinkFlags", [])
    if not isinstance(flags, list) or not all(isinstance(flag, str) for flag in flags):
        fail("systemLinkFlags must be a string list")
    for flag in flags:
        if not flag or any(c.isspace() or c in "\0" for c in flag):
            fail(f"invalid systemLinkFlags entry: {flag!r}")
        if flag in ("--whole-archive", "-Wl,--whole-archive", "-Wl,--no-gc-sections"):
            fail(f"forbidden whole-archive/duplicate-definition flag: {flag!r}")

    resolved = os.path.normpath(os.path.join(os.path.dirname(manifest_path), archive))
    if not os.path.isfile(resolved):
        hint = "cargo build --locked --release --lib"
        if requested_target == "wasm32-wasip1":
            hint = "cargo build --locked --release --target wasm32-wasip1 --lib"
        elif requested_target == "wasm32-unknown-unknown":
            hint = "cargo build --locked --release --lib --features verify-only --target wasm32-unknown-unknown"
        fail(f"archive missing: {resolved} (build with {hint})")
    if os.path.getsize(resolved) <= 0:
        fail(f"archive is empty: {resolved}")
    if not resolved.endswith(".a"):
        fail(f"archive must be a static archive (.a): {resolved}")

    print(" ".join([resolved, *flags]))


if __name__ == "__main__":
    main()
