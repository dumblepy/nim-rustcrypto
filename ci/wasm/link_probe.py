#!/usr/bin/env python3
"""Compile the Nim C units for wasm32-unknown-unknown and link the final probe.

The Nim compiler is invoked with --compileOnly, so this helper performs the
actual C compilation with a freestanding target and the final wasm link with
rust-lld/wasm-ld (--no-entry, explicit exports, section GC).  It never passes
--allow-undefined or --whole-archive and refuses archives outside the resolved
manifest bundle or legacy aggregate archives.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import shlex
import subprocess
import sys
from typing import NoReturn


def fail(message: str) -> NoReturn:
    print(f"link_probe: FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def run(command: list[str], *, what: str) -> None:
    result = subprocess.run(command)
    if result.returncode != 0:
        fail(f"{what} failed with exit status {result.returncode}: {' '.join(shlex.quote(a) for a in command)}")


def normalize_compile_args(
    original: list[str],
    *,
    clang: str,
    target: str,
    include_dir: pathlib.Path,
    source: pathlib.Path,
    output: pathlib.Path,
) -> list[str]:
    """Keep Nim include/macro flags but force our freestanding Wasm compile mode."""
    if len(original) < 2:
        fail(f"malformed Nim compile command for {source}")
    filtered: list[str] = []
    index = 1
    skip_next = False
    while index < len(original):
        arg = original[index]
        index += 1
        if skip_next:
            skip_next = False
            continue
        if arg == "-o":
            if index >= len(original):
                fail(f"dangling -o in Nim compile command for {source}")
            skip_next = True
            continue
        if arg == "-c":
            continue
        if arg.startswith("--target="):
            continue
        if arg in {"-ffreestanding", "-fno-builtin", "-ffunction-sections", "-fdata-sections"}:
            continue
        if arg == "-O3":
            continue
        if pathlib.Path(arg).resolve() == source.resolve():
            continue
        filtered.append(arg)
    return [
        clang,
        "-c",
        f"--target={target}",
        "-ffreestanding",
        "-fno-builtin",
        "-O3",
        "-ffunction-sections",
        "-fdata-sections",
        f"-I{include_dir}",
        *filtered,
        "-o",
        str(output),
        str(source),
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nimcache-json", required=True, type=pathlib.Path)
    parser.add_argument("--bundle-dir", required=True, type=pathlib.Path)
    parser.add_argument("--target", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--linker", required=True)
    parser.add_argument("--include-dir", required=True, type=pathlib.Path)
    parser.add_argument("--support-source", required=True, type=pathlib.Path)
    parser.add_argument("--out-wasm", required=True, type=pathlib.Path)
    parser.add_argument("--link-json", required=True, type=pathlib.Path)
    parser.add_argument("--export", action="append", default=[])
    parser.add_argument("--require-archive-id", action="append", default=[])
    args = parser.parse_args()

    if args.target != "wasm32-unknown-unknown":
        fail(f"unsupported target {args.target!r}; expected wasm32-unknown-unknown")
    if not args.export:
        fail("at least one --export is required")

    nimcache_json = args.nimcache_json.resolve()
    if not nimcache_json.is_file() or nimcache_json.stat().st_size == 0:
        fail(f"Nim build record is missing or empty: {nimcache_json}")
    try:
        record = json.loads(nimcache_json.read_text(encoding="utf-8"))
    except Exception as error:
        fail(f"failed to parse Nim build record {nimcache_json}: {error}")

    compile_entries = record.get("compile")
    if not isinstance(compile_entries, list) or not compile_entries:
        fail("Nim build record has no C compile units")

    bundle_dir = args.bundle_dir.resolve()
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.is_file():
        fail(f"manifest missing from resolved bundle: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as error:
        fail(f"failed to parse manifest {manifest_path}: {error}")
    local_kind = manifest.get("manifestKind")
    local_manifest = local_kind in (
        "example-local-consumer-staticlib",
        "example-local-plonky3-bundle",
    )
    local_link_order: list[str] = []
    if local_manifest:
        if manifest.get("schemaVersion") != 2:
            fail("example-local manifest schemaVersion must be 2")
        if manifest.get("target") != args.target:
            fail(
                f"example-local manifest target mismatch: {manifest.get('target')!r} "
                f"!= {args.target!r}"
            )
        if local_kind == "example-local-consumer-staticlib":
            archive_entry = manifest.get("archive")
            if not isinstance(archive_entry, dict):
                fail("example-local manifest archive must be an object")
            archive_id = archive_entry.get("id")
            file_name = archive_entry.get("file")
            if not isinstance(archive_id, str) or not archive_id:
                fail("example-local manifest archive.id is missing")
            if not isinstance(file_name, str) or not file_name:
                fail("example-local manifest archive.file is missing")
            if "/" in file_name or "\\" in file_name or not file_name.endswith(".a"):
                fail(f"example-local manifest archive has invalid file {file_name!r}")
            if archive_entry.get("profile") != "verify-only":
                fail(
                    f"example-local archive profile must be verify-only, found "
                    f"{archive_entry.get('profile')!r}"
                )
            archives_map = {
                archive_id: {
                    "file": file_name,
                    "size": archive_entry.get("size"),
                    "sha256": archive_entry.get("sha256"),
                }
            }
            allowed_archive_files = {file_name}
            local_link_order = [archive_id]
        else:
            if manifest.get("package") != "plonky3-external-air":
                fail(f"example-local bundle package mismatch: {manifest.get('package')!r}")
            if manifest.get("profile") != "plonky3-app-verify-only":
                fail(f"example-local bundle profile mismatch: {manifest.get('profile')!r}")
            if manifest.get("consumerFeatures") != ["verify-only"]:
                fail(
                    "example-local bundle consumerFeatures mismatch: "
                    f"{manifest.get('consumerFeatures')!r}"
                )
            link_order = manifest.get("linkOrder")
            if link_order != ["plonky3_app", "common"]:
                fail(f"example-local bundle linkOrder mismatch: {link_order!r}")
            local_link_order = list(link_order)
            archives_entries = manifest.get("archives")
            if not isinstance(archives_entries, dict) or sorted(archives_entries) != sorted(
                local_link_order
            ):
                fail("example-local bundle archives table is invalid")
            expected_files = {
                "plonky3_app": "librust_crypto_ffi_plonky3_app.a",
                "common": "librust_crypto_ffi_common.a",
            }
            archives_map = {}
            allowed_archive_files = set()
            for aid in local_link_order:
                entry = archives_entries.get(aid)
                if not isinstance(entry, dict):
                    fail(f"example-local bundle archive {aid!r} must be an object")
                if entry.get("id") != aid:
                    fail(f"example-local bundle archive id mismatch for {aid!r}")
                if entry.get("file") != expected_files[aid]:
                    fail(
                        f"example-local bundle archive file mismatch for {aid!r}: "
                        f"{entry.get('file')!r}"
                    )
                if entry.get("profile") != "plonky3-app-verify-only":
                    fail(f"example-local bundle archive profile mismatch for {aid!r}")
                if entry.get("features") != ["verify-only"]:
                    fail(f"example-local bundle archive features mismatch for {aid!r}")
                if "/" in entry["file"] or "\\" in entry["file"]:
                    fail(f"example-local bundle archive has invalid file {entry.get('file')!r}")
                archives_map[aid] = {
                    "file": entry["file"],
                    "size": entry.get("size"),
                    "sha256": entry.get("sha256"),
                }
                allowed_archive_files.add(entry["file"])
    else:
        if manifest.get("manifestKind") is not None:
            fail(f"unsupported manifestKind: {manifest.get('manifestKind')!r}")
        archives_map = manifest.get("archives")
        if not isinstance(archives_map, dict) or not archives_map:
            fail("manifest archives table is empty or invalid")
        allowed_archive_files = set()
        for archive_id, entry in archives_map.items():
            if not isinstance(entry, dict) or not isinstance(entry.get("file"), str):
                fail(f"manifest archive entry {archive_id!r} has no file")
            file_name = entry["file"]
            if "/" in file_name or "\\" in file_name or not file_name.endswith(".a"):
                fail(f"manifest archive entry {archive_id!r} has invalid file {file_name!r}")
            allowed_archive_files.add(file_name)

    nimcache_dir = nimcache_json.parent
    objects_dir = nimcache_dir / "objects"
    objects_dir.mkdir(parents=True, exist_ok=True)

    include_dir = args.include_dir.resolve()
    if not include_dir.is_dir():
        fail(f"freestanding include directory is missing: {include_dir}")
    object_paths: list[pathlib.Path] = []
    compile_commands: list[list[str]] = []

    for index, entry in enumerate(compile_entries):
        if not isinstance(entry, list) or len(entry) != 2:
            fail(f"malformed compile entry #{index} in Nim build record")
        source_name, command_text = entry
        source = pathlib.Path(source_name)
        if not source.is_file():
            fail(f"Nim generated C source is missing: {source}")
        original = shlex.split(command_text)
        output = objects_dir / f"{index:03d}_{source.name}.o"
        command = normalize_compile_args(
            original,
            clang=args.clang,
            target=args.target,
            include_dir=include_dir,
            source=source,
            output=output,
        )
        run(command, what=f"clang -c for {source.name}")
        if not output.is_file() or output.stat().st_size == 0:
            fail(f"compiler did not produce a non-empty object for {source.name}")
        object_paths.append(output)
        compile_commands.append(command)

    support_source = args.support_source.resolve()
    if not support_source.is_file():
        fail(f"freestanding support source is missing: {support_source}")
    support_object = objects_dir / "freestanding_support.o"
    support_command = [
        args.clang,
        "-c",
        f"--target={args.target}",
        "-ffreestanding",
        "-fno-builtin",
        "-O3",
        "-ffunction-sections",
        "-fdata-sections",
        f"-I{include_dir}",
        "-o",
        str(support_object),
        str(support_source),
    ]
    run(support_command, what="clang -c for freestanding_support.c")
    if not support_object.is_file() or support_object.stat().st_size == 0:
        fail("compiler did not produce freestanding_support.o")
    object_paths.append(support_object)
    compile_commands.append(support_command)

    link_text = record.get("linkcmd")
    if not isinstance(link_text, str) or not link_text.strip():
        fail("Nim build record has no linkcmd")
    raw_tokens = shlex.split(link_text)
    archive_tokens = [token for token in raw_tokens if token.endswith(".a")]
    if not archive_tokens:
        fail("Nim linkcmd contains no manifest-resolved archives")

    legacy_archive = re.compile(r"^librust_crypto_ffi(?:\.a|-.+\.a)$")
    linked_archives: list[pathlib.Path] = []
    seen: set[pathlib.Path] = set()
    for token in archive_tokens:
        archive = pathlib.Path(token)
        if not archive.is_file():
            fail(f"manifest-resolved archive is missing: {archive}")
        resolved = archive.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if legacy_archive.match(resolved.name):
            fail(f"legacy aggregate archive is forbidden in link closure: {resolved}")
        if resolved.parent != bundle_dir:
            fail(
                f"archive {resolved} is outside the resolved manifest bundle {bundle_dir}"
            )
        if resolved.name not in allowed_archive_files:
            fail(
                f"archive {resolved.name} is not listed by the resolved manifest "
                f"{manifest_path}"
            )
        if resolved.stat().st_size <= 0:
            fail(f"archive is empty: {resolved}")
        if local_manifest:
            matching = [
                entry
                for entry in archives_map.values()
                if entry.get("file") == resolved.name
            ]
            if len(matching) != 1:
                fail(
                    f"example-local archive selection ambiguous/missing in manifest: "
                    f"{resolved.name}"
                )
            entry = matching[0]
            declared_size = entry.get("size")
            declared_sha = entry.get("sha256")
            if not isinstance(declared_size, int) or isinstance(declared_size, bool) or declared_size <= 0:
                fail("example-local manifest archive.size is invalid")
            if resolved.stat().st_size != declared_size:
                fail(
                    f"archive size mismatch: manifest declares {declared_size} bytes, "
                    f"on-disk is {resolved.stat().st_size} bytes at {resolved}"
                )
            actual_sha = hashlib.sha256(resolved.read_bytes()).hexdigest()
            if not isinstance(declared_sha, str) or actual_sha != declared_sha:
                fail(
                    f"archive checksum mismatch: manifest declares {declared_sha!r}, "
                    f"on-disk is {actual_sha} at {resolved}"
                )
        linked_archives.append(resolved)

    if local_manifest:
        expected_linked = [
            archives_map[aid]["file"] for aid in local_link_order
        ]
        actual_linked = [path.name for path in linked_archives]
        if actual_linked != expected_linked:
            fail(
                f"example-local archive link selection/order mismatch: "
                f"actual={actual_linked!r} expected={expected_linked!r}"
            )
    linked_names = {path.name for path in linked_archives}
    for archive_id in args.require_archive_id:
        entry = archives_map.get(archive_id)
        if not isinstance(entry, dict) or not isinstance(entry.get("file"), str):
            fail(f"required archive id {archive_id!r} is not in manifest")
        expected_name = entry["file"]
        if expected_name not in linked_names:
            fail(
                f"manifest link closure is missing required archive "
                f"{archive_id} ({expected_name}); linked={sorted(linked_names)}"
            )

    linker_path = pathlib.Path(args.linker)
    if not linker_path.is_file():
        fail(f"linker is missing: {linker_path}")
    linker_name = linker_path.name
    linker_flavor: list[str]
    if "rust-lld" in linker_name:
        linker_flavor = ["-flavor", "wasm"]
    elif "wasm-ld" in linker_name:
        linker_flavor = []
    else:
        fail(f"unexpected linker name {linker_name!r}; expected rust-lld or wasm-ld")

    out_wasm = args.out_wasm.resolve()
    out_wasm.parent.mkdir(parents=True, exist_ok=True)
    if out_wasm.exists():
        out_wasm.unlink()

    link_command = [
        str(linker_path),
        *linker_flavor,
        "--no-entry",
        "--gc-sections",
        "--export-memory",
        "--stack-first",
        "-z",
        "stack-size=1048576",
        "-O3",
        "--strip-debug",
    ]
    for export_name in args.export:
        if not re.match(r"^[A-Za-z0-9_.$-]+$", export_name):
            fail(f"invalid export name: {export_name!r}")
        link_command.append(f"--export={export_name}")
    link_command += ["-o", str(out_wasm), *map(str, object_paths)]
    # wasm-ld has no --start-group; repeat the manifest-ordered archive list
    # once so later archives can satisfy earlier undefined symbols without
    # --whole-archive or --allow-undefined.
    link_command += [*map(str, linked_archives), *map(str, linked_archives)]

    forbidden_linker_flags = {
        "--allow-undefined",
        "--import-undefined",
        "--whole-archive",
        "--no-gc-sections",
    }
    for token in link_command:
        for forbidden in forbidden_linker_flags:
            if token == forbidden or token.endswith("=" + forbidden):
                fail(f"forbidden linker flag in generated command: {token}")
    if not any(token == "--gc-sections" for token in link_command):
        fail("section GC is required")

    run(link_command, what="final wasm link")
    if not out_wasm.is_file() or out_wasm.stat().st_size == 0:
        fail(f"final wasm was not produced: {out_wasm}")

    output_option_index = link_command.index("-o")
    link_record = {
        "target": args.target,
        "linker": str(linker_path),
        "linker_flags": link_command[1 + len(linker_flavor):output_option_index],
        "exports": list(args.export),
        "linked_archives": [path.name for path in linked_archives],
        "required_archive_ids": list(args.require_archive_id),
        "object_count": len(object_paths),
        "compile_commands": compile_commands,
        "link_command": link_command,
        "out_wasm": str(out_wasm),
        "size": out_wasm.stat().st_size,
    }
    args.link_json.parent.mkdir(parents=True, exist_ok=True)
    args.link_json.write_text(
        json.dumps(link_record, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(
        f"link_probe: linked {len(object_paths)} objects + "
        f"{len(linked_archives)} archives -> {out_wasm.name} "
        f"({out_wasm.stat().st_size} bytes)"
    )


if __name__ == "__main__":
    main()
