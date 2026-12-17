#!/usr/bin/env python3
"""Strict minimal validator for the final Bare Wasm link probe.

No wasm-tools binary is required: this module parses the core Wasm binary
directly (magic/version, canonical section framing, types/imports/functions/
memory/exports/code counts), enforces the documented import allowlist, checks
required exports and local symbols (via llvm-nm), and rejects forbidden symbols
for verify-only profiles.  It never executes the module.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys
from typing import Any, NoReturn

MAGIC = b"\x00asm"
SUPPORTED_VERSION = 1
SECTION_RANK = {
    1: 1,   # type
    2: 2,   # import
    3: 3,   # function
    4: 4,   # table
    5: 5,   # memory
    6: 6,   # global
    7: 7,   # export
    8: 8,   # start
    9: 9,   # element
    12: 10, # data count (must precede code)
    10: 11, # code
    11: 12, # data
}
SECTION_NAMES = {
    0: "custom",
    1: "type",
    2: "import",
    3: "function",
    4: "table",
    5: "memory",
    6: "global",
    7: "export",
    8: "start",
    9: "element",
    10: "code",
    11: "data",
    12: "data-count",
}
IMPORT_KIND_NAMES = {0: "func", 1: "table", 2: "memory", 3: "global", 4: "tag"}
EXPORT_KIND_NAMES = {0: "func", 1: "table", 2: "memory", 3: "global", 4: "tag"}
VALUE_TYPES = {0x7F, 0x7E, 0x7D, 0x7C, 0x7B, 0x70, 0x6F}


class ValidationError(Exception):
    pass


def fail(message: str) -> NoReturn:
    print(f"validate_wasm: FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_u32(data: bytes, pos: int, end: int, what: str) -> tuple[int, int]:
    result = 0
    shift = 0
    for index in range(5):
        if pos >= end:
            raise ValidationError(f"truncated u32 LEB128 while reading {what}")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            if index == 4 and (byte & 0x70) != 0:
                raise ValidationError(f"u32 LEB128 overflow while reading {what}")
            if result > 0xFFFFFFFF:
                raise ValidationError(f"u32 LEB128 out of range while reading {what}")
            return result, pos
        shift += 7
    raise ValidationError(f"u32 LEB128 is too long while reading {what}")


def read_name(data: bytes, pos: int, end: int, what: str) -> tuple[str, int]:
    length, pos = read_u32(data, pos, end, f"{what} length")
    if pos + length > end:
        raise ValidationError(f"truncated string while reading {what}")
    raw = data[pos:pos + length]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValidationError(f"invalid UTF-8 in {what}: {error}") from error
    return text, pos + length


def read_limits(data: bytes, pos: int, end: int, what: str) -> tuple[int, int, bool, int]:
    flags, pos = read_u32(data, pos, end, f"{what} limits flags")
    if flags & ~0x3:
        raise ValidationError(f"unsupported limits flags 0x{flags:x} in {what}")
    if flags & 0x2:
        raise ValidationError(f"shared memory is not allowed in bare wasm {what}")
    minimum, pos = read_u32(data, pos, end, f"{what} minimum")
    maximum = -1
    if flags & 0x1:
        maximum, pos = read_u32(data, pos, end, f"{what} maximum")
        if maximum < minimum:
            raise ValidationError(f"{what} maximum {maximum} < minimum {minimum}")
    return flags, minimum, bool(flags & 0x1), maximum


def parse_limits_pos(data: bytes, pos: int, end: int, what: str) -> tuple[int, dict[str, Any]]:
    flags, minimum, has_max, maximum = read_limits(data, pos, end, what)
    info = {"flags": flags, "min": minimum, "has_max": has_max}
    if has_max:
        info["max"] = maximum
    # Recompute consumed length by re-reading (limits are tiny).
    cursor = pos
    _, cursor = read_u32(data, cursor, end, f"{what} flags")
    _, cursor = read_u32(data, cursor, end, f"{what} min")
    if has_max:
        _, cursor = read_u32(data, cursor, end, f"{what} max")
    return cursor, info


def parse_type_section(data: bytes, start: int, end: int) -> int:
    pos = start
    count, pos = read_u32(data, pos, end, "type count")
    for index in range(count):
        if pos >= end:
            raise ValidationError("truncated type section")
        form = data[pos]
        pos += 1
        if form != 0x60:
            raise ValidationError(f"type #{index}: expected functype 0x60, got 0x{form:x}")
        param_count, pos = read_u32(data, pos, end, f"type #{index} param count")
        for _ in range(param_count):
            if pos >= end:
                raise ValidationError(f"type #{index}: truncated params")
            if data[pos] not in VALUE_TYPES:
                raise ValidationError(f"type #{index}: invalid param value type 0x{data[pos]:x}")
            pos += 1
        result_count, pos = read_u32(data, pos, end, f"type #{index} result count")
        for _ in range(result_count):
            if pos >= end:
                raise ValidationError(f"type #{index}: truncated results")
            if data[pos] not in VALUE_TYPES:
                raise ValidationError(f"type #{index}: invalid result value type 0x{data[pos]:x}")
            pos += 1
    if pos != end:
        raise ValidationError("type section has trailing bytes")
    return count


def parse_import_section(
    data: bytes, start: int, end: int
) -> tuple[list[dict[str, Any]], int, int]:
    pos = start
    count, pos = read_u32(data, pos, end, "import count")
    imports: list[dict[str, Any]] = []
    imported_memories = 0
    for index in range(count):
        module, pos = read_name(data, pos, end, f"import #{index} module")
        name, pos = read_name(data, pos, end, f"import #{index} name")
        if pos >= end:
            raise ValidationError(f"import #{index}: missing kind")
        kind = data[pos]
        pos += 1
        extra: dict[str, Any] = {}
        if kind == 0:
            type_index, pos = read_u32(data, pos, end, f"import #{index} type index")
            extra["type_index"] = type_index
        elif kind == 1:
            if pos >= end:
                raise ValidationError(f"import #{index}: missing table reftype")
            reftype = data[pos]
            pos += 1
            if reftype not in (0x70, 0x6F):
                raise ValidationError(f"import #{index}: invalid table reftype 0x{reftype:x}")
            pos, limits = parse_limits_pos(data, pos, end, f"import #{index} table")
            extra["reftype"] = reftype
            extra["limits"] = limits
        elif kind == 2:
            pos, limits = parse_limits_pos(data, pos, end, f"import #{index} memory")
            extra["limits"] = limits
            imported_memories += 1
        elif kind == 3:
            if pos + 2 > end:
                raise ValidationError(f"import #{index}: truncated global type")
            valtype = data[pos]
            mutability = data[pos + 1]
            pos += 2
            if valtype not in VALUE_TYPES or mutability not in (0, 1):
                raise ValidationError(f"import #{index}: invalid global type")
            extra["valtype"] = valtype
            extra["mutability"] = mutability
        elif kind == 4:
            if pos >= end:
                raise ValidationError(f"import #{index}: missing tag attribute")
            attr = data[pos]
            pos += 1
            if attr != 0:
                raise ValidationError(f"import #{index}: invalid tag attribute {attr}")
            type_index, pos = read_u32(data, pos, end, f"import #{index} tag type index")
            extra["type_index"] = type_index
        else:
            raise ValidationError(f"import #{index}: unknown import kind {kind}")
        imports.append(
            {
                "module": module,
                "name": name,
                "kind": IMPORT_KIND_NAMES[kind],
                **extra,
            }
        )
    if pos != end:
        raise ValidationError("import section has trailing bytes")
    return imports, imported_memories, pos


def parse_function_section(data: bytes, start: int, end: int, type_count: int) -> int:
    pos = start
    count, pos = read_u32(data, pos, end, "function count")
    for index in range(count):
        type_index, pos = read_u32(data, pos, end, f"function #{index} type index")
        if type_index >= type_count:
            raise ValidationError(
                f"function #{index}: type index {type_index} out of range ({type_count})"
            )
    if pos != end:
        raise ValidationError("function section has trailing bytes")
    return count


def parse_memory_section(data: bytes, start: int, end: int) -> list[dict[str, Any]]:
    pos = start
    count, pos = read_u32(data, pos, end, "memory count")
    memories: list[dict[str, Any]] = []
    for index in range(count):
        pos, limits = parse_limits_pos(data, pos, end, f"memory #{index}")
        if limits["min"] > 65536:
            raise ValidationError(f"memory #{index}: minimum pages exceed wasm32 limit")
        memories.append(limits)
    if pos != end:
        raise ValidationError("memory section has trailing bytes")
    return memories


def parse_export_section(data: bytes, start: int, end: int) -> list[dict[str, Any]]:
    pos = start
    count, pos = read_u32(data, pos, end, "export count")
    exports: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for index in range(count):
        name, pos = read_name(data, pos, end, f"export #{index} name")
        if name in seen_names:
            raise ValidationError(f"duplicate export name {name!r}")
        seen_names.add(name)
        if pos >= end:
            raise ValidationError(f"export #{index}: missing kind")
        kind = data[pos]
        pos += 1
        if kind not in EXPORT_KIND_NAMES:
            raise ValidationError(f"export {name!r}: invalid kind {kind}")
        item_index, pos = read_u32(data, pos, end, f"export {name!r} index")
        exports.append(
            {
                "name": name,
                "kind": EXPORT_KIND_NAMES[kind],
                "index": item_index,
            }
        )
    if pos != end:
        raise ValidationError("export section has trailing bytes")
    return exports


def parse_code_section(
    data: bytes, start: int, end: int, function_count: int, type_count: int
) -> tuple[int, int]:
    pos = start
    count, pos = read_u32(data, pos, end, "code body count")
    if count != function_count:
        raise ValidationError(
            f"code body count {count} does not match function section count {function_count}"
        )
    total_locals = 0
    for index in range(count):
        body_size, pos = read_u32(data, pos, end, f"code body #{index} size")
        body_end = pos + body_size
        if body_end > end:
            raise ValidationError(f"code body #{index} extends past section end")
        if body_size == 0:
            raise ValidationError(f"code body #{index} is empty")
        cursor = pos
        local_groups, cursor = read_u32(data, cursor, body_end, f"code body #{index} local groups")
        for group in range(local_groups):
            local_count, cursor = read_u32(
                data, cursor, body_end, f"code body #{index} local group #{group} count"
            )
            if cursor >= body_end:
                raise ValidationError(f"code body #{index} local group #{group}: missing type")
            if data[cursor] not in VALUE_TYPES:
                raise ValidationError(
                    f"code body #{index} local group #{group}: invalid valtype 0x{data[cursor]:x}"
                )
            cursor += 1
            total_locals += local_count
            if total_locals > 1_000_000:
                raise ValidationError(f"code body #{index}: too many locals")
        if cursor >= body_end:
            raise ValidationError(f"code body #{index}: missing instructions")
        if data[body_end - 1] != 0x0B:
            raise ValidationError(f"code body #{index}: missing final end opcode")
        pos = body_end
    if pos != end:
        raise ValidationError("code section has trailing bytes")
    return count, total_locals


def parse_custom_section(data: bytes, start: int, end: int) -> tuple[str, dict[str, Any]]:
    name, pos = read_name(data, start, end, "custom section name")
    info: dict[str, Any] = {"name": name, "size": end - start}
    if name == "target_features":
        features: list[dict[str, Any]] = []
        count, pos = read_u32(data, pos, end, "target_features count")
        for index in range(count):
            if pos >= end:
                raise ValidationError(f"target_features #{index}: missing prefix")
            prefix_byte = data[pos]
            pos += 1
            if prefix_byte in (0x2B,):  # '+' used
                prefix = "+"
            elif prefix_byte in (0x2D,):  # '-' disallowed
                prefix = "-"
            elif prefix_byte in (0x3D,):  # '=' used
                prefix = "="
            else:
                raise ValidationError(f"target_features #{index}: invalid prefix 0x{prefix_byte:x}")
            feature, pos = read_name(data, pos, end, f"target_features #{index} name")
            features.append({"prefix": prefix, "name": feature})
        if pos != end:
            raise ValidationError("target_features custom section has trailing bytes")
        info["features"] = features
        for feature in features:
            if feature["prefix"] == "+" and feature["name"] == "memory64":
                raise ValidationError("wasm32 architecture required, found +memory64")
    return name, info


def parse_wasm(data: bytes) -> dict[str, Any]:
    if len(data) < 8:
        raise ValidationError("file is shorter than 8 bytes")
    if data[:4] != MAGIC:
        raise ValidationError(f"bad Wasm magic: {data[:4]!r}")
    version = int.from_bytes(data[4:8], "little")
    if version != SUPPORTED_VERSION:
        raise ValidationError(f"unsupported Wasm binary version {version} (expected 1)")
    pos = 8
    seen_sections: set[int] = set()
    last_rank = 0
    imports: list[dict[str, Any]] = []
    imported_memories = 0
    exports: list[dict[str, Any]] = []
    memories: list[dict[str, Any]] = []
    function_count = 0
    type_count = 0
    code_bodies = 0
    total_locals = 0
    sections: list[dict[str, Any]] = []
    custom_sections: list[dict[str, Any]] = []
    while pos < len(data):
        section_start = pos
        section_id = data[pos]
        pos += 1
        size, pos = read_u32(data, pos, len(data), "section size")
        section_end = pos + size
        if section_end > len(data):
            raise ValidationError(
                f"section {section_id} at offset {section_start} extends past EOF"
            )
        if section_id == 0:
            custom_name, custom_info = parse_custom_section(data, pos, section_end)
            custom_sections.append(custom_info)
            sections.append(
                {
                    "id": 0,
                    "name": f"custom:{custom_name}",
                    "size": size,
                    "offset": section_start,
                }
            )
            pos = section_end
            continue
        if section_id not in SECTION_RANK:
            raise ValidationError(f"unknown/unsupported section id {section_id} at offset {section_start}")
        if section_id in seen_sections:
            raise ValidationError(f"duplicate section id {section_id}")
        seen_sections.add(section_id)
        rank = SECTION_RANK[section_id]
        if rank < last_rank:
            raise ValidationError(
                f"section {SECTION_NAMES[section_id]} out of order at offset {section_start}"
            )
        last_rank = rank
        if section_id == 1:
            type_count = parse_type_section(data, pos, section_end)
        elif section_id == 2:
            imports, imported_memories, _ = parse_import_section(data, pos, section_end)
        elif section_id == 3:
            function_count = parse_function_section(data, pos, section_end, type_count)
        elif section_id == 5:
            memories = parse_memory_section(data, pos, section_end)
        elif section_id == 7:
            exports = parse_export_section(data, pos, section_end)
        elif section_id == 10:
            code_bodies, total_locals = parse_code_section(
                data, pos, section_end, function_count, type_count
            )
        sections.append(
            {
                "id": section_id,
                "name": SECTION_NAMES[section_id],
                "size": size,
                "offset": section_start,
            }
        )
        pos = section_end
    if pos != len(data):
        raise ValidationError("trailing bytes after final section")
    if not memories and imported_memories == 0:
        raise ValidationError("module has no linear memory")
    if code_bodies == 0:
        raise ValidationError("module has no function bodies (empty modules are rejected)")
    for index, export in enumerate(exports):
        # Indices are validated lightly by kind; function/global/table/memory
        # indices are far below 2^32 and the linker emits them, so just verify
        # memory exports point at an existing memory.
        if export["kind"] == "memory":
            total_memories = len(memories) + imported_memories
            if export["index"] >= total_memories:
                raise ValidationError(
                    f"memory export {export['name']!r} index {export['index']} out of range"
                )
    target_features = next(
        (item.get("features", []) for item in custom_sections if item["name"] == "target_features"),
        [],
    )
    return {
        "magic": "00 61 73 6d",
        "version": version,
        "architecture": "wasm32",
        "sections": sections,
        "custom_sections": [item["name"] for item in custom_sections],
        "target_features": target_features,
        "types": type_count,
        "functions": function_count,
        "code_bodies": code_bodies,
        "locals": total_locals,
        "imports": imports,
        "exports": exports,
        "memory": {
            "defined": memories,
            "imported_count": imported_memories,
        },
    }


def read_allowlist(path: pathlib.Path) -> list[str]:
    if not path.is_file():
        fail(f"import allowlist is missing: {path}")
    entries: list[str] = []
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if "::" not in line:
            fail(f"{path}:{line_number}: allowlist entry must be module::name, got {line!r}")
        module, name = line.split("::", 1)
        if not module or not name:
            fail(f"{path}:{line_number}: allowlist entry has empty module/name: {line!r}")
        entries.append(line)
    return entries


def read_regex_file(path: pathlib.Path, what: str) -> list[re.Pattern[str]]:
    if not path.is_file():
        fail(f"{what} file is missing: {path}")
    patterns: list[re.Pattern[str]] = []
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            patterns.append(re.compile(line))
        except re.error as error:
            fail(f"{path}:{line_number}: invalid regex {line!r}: {error}")
    return patterns


def collect_symbols(nm_tool: pathlib.Path, wasm: pathlib.Path) -> tuple[dict[str, str], list[str]]:
    if not nm_tool.is_file():
        fail(f"llvm-nm tool is missing: {nm_tool}")
    result = subprocess.run(
        [str(nm_tool), "--defined-only", str(wasm)],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        fail(f"llvm-nm failed (exit {result.returncode}): {result.stderr.strip()}")
    defined: dict[str, str] = {}
    for raw in result.stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 2)
        if len(parts) == 2:
            symbol_type, symbol_name = parts
        elif len(parts) == 3:
            _, symbol_type, symbol_name = parts
        else:
            fail(f"unexpected llvm-nm output line: {raw!r}")
        if symbol_name in defined:
            # Local symbols (`t`, `d`, ...) are distinct function/data entries
            # in the final Wasm even when two archive objects share a mangled
            # name (e.g. monomorphized crate helpers). Global/external symbol
            # duplication remains an error.
            if defined[symbol_name].isupper() or symbol_type.isupper():
                fail(f"duplicate defined global symbol in wasm: {symbol_name}")
            continue
        defined[symbol_name] = symbol_type
    undef = subprocess.run(
        [str(nm_tool), "--undefined-only", str(wasm)],
        capture_output=True,
        text=True,
    )
    if undef.returncode != 0:
        fail(f"llvm-nm --undefined-only failed (exit {undef.returncode}): {undef.stderr.strip()}")
    undefined = [
        line.strip().split()[-1]
        for line in undef.stdout.splitlines()
        if line.strip()
    ]
    return defined, undefined


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wasm", required=True, type=pathlib.Path)
    parser.add_argument("--import-allowlist", required=True, type=pathlib.Path)
    parser.add_argument("--nm", required=True, type=pathlib.Path)
    parser.add_argument("--manifest", type=pathlib.Path)
    parser.add_argument("--require-export", action="append", default=[])
    parser.add_argument("--require-func-export", action="append", default=[])
    parser.add_argument("--require-symbol", action="append", default=[])
    parser.add_argument("--forbid-symbol-regex", action="append", default=[])
    parser.add_argument("--forbid-symbol-file", action="append", default=[])
    parser.add_argument("--json-out", type=pathlib.Path)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    wasm_path = args.wasm.resolve()
    if not wasm_path.is_file() or wasm_path.stat().st_size == 0:
        fail(f"wasm file missing or empty: {wasm_path}")
    data = wasm_path.read_bytes()

    errors: list[str] = []
    try:
        parsed = parse_wasm(data)
    except ValidationError as error:
        fail(f"invalid wasm {wasm_path}: {error}")

    allowlist = read_allowlist(args.import_allowlist.resolve())
    allowset = set(allowlist)
    imports = parsed["imports"]
    import_ids = [f"{item['module']}::{item['name']}" for item in imports]
    for item, import_id in zip(imports, import_ids):
        if import_id not in allowset:
            errors.append(
                f"unexpected import: {item['module']}::{item['name']} "
                f"(kind={item['kind']}); allowed={sorted(allowset)}"
            )
    unused_allowlist = sorted(allowset - set(import_ids))

    export_by_name = {item["name"]: item for item in parsed["exports"]}
    for name in args.require_export:
        if name not in export_by_name:
            errors.append(f"required export missing: {name}")
    for name in args.require_func_export:
        export = export_by_name.get(name)
        if export is None:
            errors.append(f"required function export missing: {name}")
        elif export["kind"] != "func":
            errors.append(
                f"required function export {name} has kind {export['kind']}, expected func"
            )

    defined_symbols, undefined_symbols = collect_symbols(args.nm.resolve(), wasm_path)
    for symbol in args.require_symbol:
        if symbol not in defined_symbols:
            errors.append(f"required local symbol missing from final wasm: {symbol}")

    forbidden_patterns: list[re.Pattern[str]] = [
        re.compile(pattern) for pattern in args.forbid_symbol_regex
    ]
    for path_text in args.forbid_symbol_file:
        forbidden_patterns.extend(read_regex_file(pathlib.Path(path_text), "forbidden-symbol regex"))

    from verify_only_policy import (
        PolicyError,
        check_bundle,
        check_wasm,
        fingerprint,
        looks_verify_only_profile,
        policy,
        run_cargo_tree,
        validate_cargo_graph,
    )
    policy_digest = None
    policy_id = None
    manifest_symbols: list[tuple[str, str]] = []
    if args.manifest is not None:
        manifest_path = args.manifest.resolve()
        if not manifest_path.is_file():
            fail(f"manifest file missing: {manifest_path}")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as error:
            fail(f"failed to parse manifest {manifest_path}: {error}")
        try:
            spec = policy(manifest.get("profile"))
        except PolicyError as error:
            fail(str(error))
        if spec is not None:
            try:
                graph_text = run_cargo_tree(spec, spec.get("cargo", {}).get("default_variant", "default"))
                validate_cargo_graph(
                    spec,
                    graph_text,
                    spec.get("cargo", {}).get("default_variant", "default"),
                )
                policy_digest = check_bundle(spec, manifest_path, args.nm.resolve())
                check_wasm(spec, wasm_path, args.nm.resolve())
                policy_id = spec["id"]
            except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
                fail(f"verify-only bundle rejected: {error}")
            # Broad archive-scoped patterns (for example the lowercase
            # `prover` module token) are enforced on the scheme archive by
            # check_bundle(); final wasm still gets the high-confidence
            # create_proof/keygen_pk/PK/secret-RNG patterns, mirroring
            # check_wasm().  Upstream keygen_vk helpers such as
            # SynthesisBackend/WitnessCollection remain allowed.
            scoped = set(spec.get("archive_scoped_patterns", []))
            forbidden_patterns.extend(
                re.compile(p) for p in spec["patterns"] if p not in scoped
            )
            forbidden_patterns.extend(
                re.compile(p) for p in spec.get("final_patterns", [])
            )
        elif looks_verify_only_profile(manifest.get("profile")):
            fail("unregistered verify-only policy")
        for archive_id, entry in sorted(manifest.get("archives", {}).items()):
            if not isinstance(entry, dict) or not isinstance(entry.get("symbols"), list):
                fail(f"manifest archive entry {archive_id!r} has invalid symbols list")
            for symbol in entry["symbols"]:
                if not isinstance(symbol, str):
                    fail(f"manifest archive {archive_id!r} has non-string symbol")
                manifest_symbols.append((symbol, f"manifest archive {archive_id}"))
        for symbol, owner in sorted(manifest.get("symbolOwners", {}).items()):
            manifest_symbols.append((symbol, f"manifest symbolOwners[{owner}]"))

    forbidden_hits: list[str] = []
    seen_forbidden: set[tuple[str, str]] = set()
    candidates: list[tuple[str, str]] = [
        (name, "wasm local symbol") for name in defined_symbols
    ] + [(name, "wasm export") for name in export_by_name] + manifest_symbols
    for symbol, where in candidates:
        for pattern in forbidden_patterns:
            if pattern.search(symbol):
                key = (symbol, where)
                if key not in seen_forbidden:
                    seen_forbidden.add(key)
                    forbidden_hits.append(f"{symbol} ({where}) matches /{pattern.pattern}/")
    for hit in forbidden_hits:
        errors.append(f"forbidden prover symbol present: {hit}")

    if errors:
        print(f"validate_wasm: FAIL: {wasm_path}", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        raise SystemExit(1)

    wasm_sha256 = hashlib.sha256(data).hexdigest()
    result = {
        "ok": True,
        "wasm": str(wasm_path),
        "size": len(data),
        "sha256": wasm_sha256,
        "magic": parsed["magic"],
        "version": parsed["version"],
        "architecture": parsed["architecture"],
        "target_features": parsed["target_features"],
        "sections": parsed["sections"],
        "custom_sections": parsed["custom_sections"],
        "types": parsed["types"],
        "functions": parsed["functions"],
        "code_bodies": parsed["code_bodies"],
        "locals": parsed["locals"],
        "imports": imports,
        "import_allowlist": allowlist,
        "unused_allowlist": unused_allowlist,
        "exports": parsed["exports"],
        "required_exports": list(args.require_export),
        "required_function_exports": list(args.require_func_export),
        "required_symbols": {
            symbol: defined_symbols.get(symbol) for symbol in args.require_symbol
        },
        "defined_symbol_count": len(defined_symbols),
        "undefined_symbols": undefined_symbols,
        "forbidden_symbol_hits": forbidden_hits,
        "manifest_checked": args.manifest is not None,
        "verify_only_policy_id": policy_id,
        "verify_only_policy_sha256": policy_digest,
    }
    if args.json_out is not None:
        out = args.json_out.resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(result, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    print(
        f"validate_wasm: OK {wasm_path.name} ({len(data)} bytes, sha256={wasm_sha256[:16]}...)\n"
        f"  architecture: {result['architecture']} core version {result['version']} "
        f"(magic {result['magic']})\n"
        f"  sections: {len(result['sections'])}; types={result['types']} "
        f"functions={result['functions']} code_bodies={result['code_bodies']}\n"
        f"  imports: {len(imports)} (allowlist entries: {len(allowlist)}, "
        f"unused allowlist: {len(unused_allowlist)})\n"
        f"  exports: {', '.join(item['name'] for item in result['exports'])}\n"
        f"  required symbols: "
        f"{', '.join(f'{name}={defined_symbols[name]}' for name in args.require_symbol)}\n"
        f"  forbidden symbol hits: {len(forbidden_hits)}\n"
        f"  manifest checked: {args.manifest is not None}"
    )


if __name__ == "__main__":
    main()
