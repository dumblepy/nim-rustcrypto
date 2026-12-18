#!/usr/bin/env python3
"""Split the RustCrypto FFI staging staticlib into per-algorithm archives.

The Rust facade is compiled once with a unified dependency graph.  The
`profile.release.package.rustcrypto-ffi.codegen-units` override makes the
facade emit module-level object files, so every object that defines a public
C ABI entry point belongs to exactly one algorithm family.

For a target/profile the tool:

1. extracts every object member of the staging staticlib,
2. resolves the global symbol graph (`nm`) from the algorithm roots declared
   in ``tools/archives.json``,
3. assigns each object to the single algorithm that owns it, to ``common``
   when several algorithms reach it, and drops objects that no algorithm
   reaches,
4. writes ``librust_crypto_ffi_<id>.a`` / ``librust_crypto_ffi_common.a``
   plus ``manifest.json`` under ``dist/<target>/<profile>``.

Every object is written exactly once, so linking any combination of the
resulting archives cannot produce duplicate definitions from this tool.  The
manifest records symbol ownership, archive dependencies, the safe link order
(dependencies first, ``common`` last) and checksums.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent
CRATE_DIR = TOOL_DIR.parent
REPO_ROOT = CRATE_DIR.parent
CONFIG_PATH = TOOL_DIR / "archives.json"

TARGETS = {
    "linux-x86_64": None,
    "macos-arm64": "aarch64-apple-darwin",
    "wasm32-unknown-unknown": "wasm32-unknown-unknown",
    "wasm32-wasip1": "wasm32-wasip1",
}

WEAK_TYPES = set("WwVvu")
UNDEFINED_TYPES = {"U"}
COMMON_TYPES = {"C"}


def log(message: str) -> None:
    print(f"[archives] {message}", file=sys.stderr)


def run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **kwargs)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def package_version() -> str:
    text = (CRATE_DIR / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise SystemExit("failed to read package version from Cargo.toml")
    return match.group(1)


def rust_toolchain() -> str:
    try:
        first = run(["rustc", "-Vv"]).stdout.splitlines()[0]
        return first.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def rust_host_triple() -> str:
    try:
        output = subprocess.run(
            ["rustc", "-vV"], check=True, text=True, capture_output=True
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return ""
    for line in output.splitlines():
        if line.startswith("host: "):
            return line.split(": ", 1)[1].strip()
    return ""


def rustup_llvm_tool(name: str) -> str | None:
    """Return the LLVM tool shipped by the active rustup toolchain.

    Xcode's nm/ar (LLVM 17) cannot read objects produced by a newer rustc
    (for example LLVM 23 on macOS).  `rustup component add llvm-tools-preview`
    installs a matching llvm-nm/llvm-ar under the toolchain sysroot.
    """
    try:
        sysroot = subprocess.run(
            ["rustc", "--print", "sysroot"], check=True, text=True, capture_output=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None
    host = rust_host_triple()
    if not sysroot or not host:
        return None
    candidate = Path(sysroot) / "lib" / "rustlib" / host / "bin" / name
    if candidate.is_file():
        return str(candidate)
    return None


def find_llvm_tool(name: str) -> str | None:
    override = os.environ.get(
        "NM" if name.endswith("nm") else "AR"
    )
    if override:
        return override
    for finder in (
        lambda: rustup_llvm_tool(name),
        lambda: shutil.which(name),
    ):
        try:
            found = finder()
        except OSError:
            found = None
        if found:
            return found
    # Versioned distro packages (llvm-nm-21, ...).
    for pattern in sorted(
        Path("/usr/lib").glob(f"llvm-*/bin/{name}"), key=lambda path: str(path)
    ):
        if pattern.is_file():
            return str(pattern)
    try:
        result = subprocess.run(
            ["xcrun", "-f", name], text=True, capture_output=True
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except OSError:
        pass
    return None


def find_nm(target: str) -> str:
    path = find_llvm_tool("llvm-nm")
    if path:
        return path
    if "wasm32" in target:
        raise SystemExit(
            "llvm-nm is required to inspect wasm32 archives and Mach-O objects "
            "produced by newer rustc; run `rustup component add llvm-tools-preview` "
            "or set NM=/path/to/llvm-nm"
        )
    return shutil.which("nm") or "nm"


def find_ar() -> str:
    path = find_llvm_tool("llvm-ar")
    if path:
        return path
    path = shutil.which("ar")
    if not path:
        raise SystemExit("ar/llvm-ar is required")
    return path


def target_staticlib(target: str, profile: str) -> Path:
    triple = TARGETS[target]
    cargo_target_dir = Path(os.environ.get("CARGO_TARGET_DIR", CRATE_DIR / "target"))
    if not cargo_target_dir.is_absolute():
        cargo_target_dir = (CRATE_DIR / cargo_target_dir).resolve()
    base = cargo_target_dir / triple / profile if triple else cargo_target_dir / profile
    return base / "librust_crypto_ffi.a"


def nm_output(nm: str, path: Path) -> str:
    try:
        return run([nm, "-g", str(path)]).stdout
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or "") + (error.stdout or "")
        if "Unknown attribute kind" in detail or "Unknown file format" in detail:
            raise SystemExit(
                f"{nm} cannot read objects produced by this rustc (LLVM version "
                "mismatch). Run `rustup component add llvm-tools-preview` so the "
                "matching llvm-nm is used, or set NM=/path/to/matching/llvm-nm."
            ) from error
        raise


def normalize_macho_symbol(symbol: str, strip_underscore: bool) -> str:
    # Mach-O prefixes C symbols with `_` (`_rustcrypto_sha256`); Itanium
    # mangled Rust symbols get one more `_` (`__ZN...`).  Strip exactly one so
    # symbol ownership matches the same names used on ELF/wasm.
    if strip_underscore and symbol.startswith("_"):
        return symbol[1:]
    return symbol


def parse_nm(
    output: str, strip_underscore: bool = False
) -> tuple[dict[str, str], set[str]]:
    """Return (defined symbol -> type, undefined symbols)."""
    defined: dict[str, str] = {}
    undefined: set[str] = set()
    for line in output.splitlines():
        line = line.rstrip()
        if not line:
            continue
        parts = line.split(None, 2)
        if len(parts) == 2:
            # undefined: "                 U symbol"
            kind, symbol = parts
            symbol = normalize_macho_symbol(symbol, strip_underscore)
            if kind in UNDEFINED_TYPES:
                undefined.add(symbol)
            continue
        if len(parts) != 3:
            continue
        _address, kind, symbol = parts
        symbol = normalize_macho_symbol(symbol, strip_underscore)
        if kind in UNDEFINED_TYPES:
            undefined.add(symbol)
        else:
            defined[symbol] = kind
    return defined, undefined


class ObjectInfo:
    __slots__ = ("member", "path", "defined", "undefined", "strong", "weak")

    def __init__(self, member: str, path: Path, defined: dict[str, str], undefined: set[str]):
        self.member = member
        self.path = path
        self.defined = defined
        self.undefined = undefined
        self.strong = {s for s, t in defined.items() if t not in WEAK_TYPES and t not in COMMON_TYPES}
        self.weak = {s for s, t in defined.items() if t in WEAK_TYPES or t in COMMON_TYPES}


def extract_objects(
    archive: Path,
    work: Path,
    nm: str,
    strip_underscore: bool = False,
    ar_tool: str = "ar",
) -> list[ObjectInfo]:
    archive = archive.resolve()
    members = [
        line
        for line in run([ar_tool, "t", str(archive)]).stdout.splitlines()
        if line
    ]
    duplicates = {m for m in members if members.count(m) > 1}
    if duplicates:
        raise SystemExit(f"staging archive has duplicate member names: {sorted(duplicates)[:5]}")
    object_dir = work / "objects"
    object_dir.mkdir(parents=True)
    run([ar_tool, "x", str(archive)], cwd=object_dir)
    objects: list[ObjectInfo] = []
    for index, member in enumerate(members):
        path = object_dir / member
        if not path.is_file():
            raise SystemExit(f"archive member was not extracted: {member}")
        if not member.endswith(".o"):
            continue
        output = nm_output(nm, path)
        defined, undefined = parse_nm(output, strip_underscore)
        objects.append(ObjectInfo(member, path, defined, undefined))
    if not objects:
        raise SystemExit("staging archive contained no object members")
    return objects


def load_config(extra_configs: list[Path] | None = None) -> dict:
    with CONFIG_PATH.open(encoding="utf-8") as handle:
        config = json.load(handle)
    # Optional external application bundles add trusted C ABI roots whose
    # source lives outside rustcrypto-ffi.  Relative paths in an extra config
    # are resolved against its declared `baseDir` (default: the config's own
    # directory).  Only the build tool's owner may supply this file; it is not
    # read from proofs, manifests or any runtime input.
    for extra in extra_configs or []:
        with extra.open(encoding="utf-8") as handle:
            payload = json.load(handle)
        base = (extra.parent / payload.get("baseDir", ".")).resolve()
        for entry in payload["algorithms"]:
            entry = dict(entry)
            entry["_baseDir"] = base
            config["algorithms"].append(entry)
    return config


def scan_roots(config: dict) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Return (algorithm id -> roots, missing files).

    Roots are the `#[no_mangle] pub extern "C" fn` names declared in the files
    assigned to each algorithm.  Scanning source text keeps the manifest
    independent of a particular build (optional features simply contribute no
    roots).
    """
    roots: dict[str, list[str]] = {}
    for entry in config["algorithms"]:
        names: set[str] = set()
        for relative in entry["files"]:
            path = entry.get("_baseDir", CRATE_DIR) / relative
            if not path.is_file():
                raise SystemExit(f"archives.json references missing source file: {relative}")
            text = path.read_text(encoding="utf-8")
            for match in re.finditer(
                r'#\[(?:unsafe\()?no_mangle\)?\]\s*pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+'
                r'(rustcrypto_[A-Za-z0-9_]+)',
                text,
            ):
                names.add(match.group(1))
        roots[entry["id"]] = sorted(names)
    return roots, {}


def build_provider_maps(objects: list[ObjectInfo]):
    strong: dict[str, list[int]] = {}
    weak: dict[str, list[int]] = {}
    undefined: dict[int, set[str]] = {}
    for index, obj in enumerate(objects):
        undefined[index] = obj.undefined
        for symbol in obj.strong:
            strong.setdefault(symbol, []).append(index)
        for symbol in obj.weak:
            weak.setdefault(symbol, []).append(index)
    return strong, weak, undefined


def providers_for(symbol: str, strong, weak) -> list[int]:
    found = strong.get(symbol)
    if found:
        return found
    return weak.get(symbol, [])


def closure(roots: list[str], objects, strong, weak, undefined, label: str):
    missing: list[str] = []
    seen: set[int] = set()
    queue: list[int] = []
    for symbol in roots:
        found = strong.get(symbol) or weak.get(symbol)
        if not found:
            missing.append(symbol)
            continue
        if len(found) > 1 and len(set(found)) > 1:
            raise SystemExit(
                f"root symbol {symbol} ({label}) is defined by multiple objects: "
                + ", ".join(objects[i].member for i in found[:4])
            )
        for index in found:
            if index not in seen:
                seen.add(index)
                queue.append(index)
    while queue:
        index = queue.pop()
        for symbol in undefined[index]:
            for provider in providers_for(symbol, strong, weak):
                if provider not in seen:
                    seen.add(provider)
                    queue.append(provider)
    return seen, missing


def dependency_closure(algorithm: str, dependencies: dict[str, set[str]]) -> set[str]:
    seen: set[str] = set()
    stack = [algorithm]
    while stack:
        node = stack.pop()
        for dependency in dependencies.get(node, set()):
            if dependency not in seen:
                seen.add(dependency)
                stack.append(dependency)
    return seen


def scc_link_order(algorithm: str, dependencies: dict[str, set[str]]) -> list[str]:
    """Return a dependency-first order, collapsing cyclic archives into SCCs.

    Archives inside one strongly connected component are listed together and
    are linked through a linker group (ELF/wasm) or a repeated list (ld64).
    """
    nodes = {algorithm} | dependency_closure(algorithm, dependencies)
    index_counter = 0
    stack: list[str] = []
    on_stack: set[str] = set()
    indices: dict[str, int] = {}
    low: dict[str, int] = {}
    components: list[list[str]] = []

    def strongconnect(node: str) -> None:
        nonlocal index_counter
        indices[node] = index_counter
        low[node] = index_counter
        index_counter += 1
        stack.append(node)
        on_stack.add(node)
        for dependency in sorted(dependencies.get(node, set())):
            if dependency not in indices:
                strongconnect(dependency)
                low[node] = min(low[node], low[dependency])
            elif dependency in on_stack:
                low[node] = min(low[node], indices[dependency])
        if low[node] == indices[node]:
            component: list[str] = []
            while True:
                member = stack.pop()
                on_stack.discard(member)
                component.append(member)
                if member == node:
                    break
            components.append(sorted(component))

    strongconnect(algorithm)
    # Tarjan emits components in reverse topological order, which is exactly
    # dependency-first for our purposes.
    order: list[str] = []
    for component in reversed(components):
        order.extend(component)
    if "common" in order:
        order.remove("common")
    order.append("common")
    return order


def ar_create(ar: str, destination: Path, object_paths: list[Path], work: Path) -> None:
    if destination.exists():
        destination.unlink()
    def create(flags: str) -> None:
        if destination.exists():
            destination.unlink()
        run([ar, flags, str(destination)] + [str(path) for path in object_paths], cwd=work)

    if not object_paths:
        try:
            create("rcsD")
        except subprocess.CalledProcessError:
            create("rcs")
        return
    try:
        create("rcsD")
    except subprocess.CalledProcessError:
        # cctools ar (older Xcode) has no deterministic `D` modifier.  The
        # bundle validator still checks checksums, and rustup llvm-ar is
        # preferred above whenever it is available.
        create("rcs")
    # ar uses basenames; verify the member list matches the input.
    members = [
        line
        for line in run([ar, "t", str(destination)]).stdout.splitlines()
        if line
    ]
    if len(members) != len(object_paths):
        raise SystemExit(
            f"archive member count mismatch for {destination.name}: "
            f"{len(members)} != {len(object_paths)}"
        )


def verify_output(
    output: Path,
    config: dict,
    nm: str,
    strip_underscore: bool = False,
    ar_tool: str = "ar",
) -> int:
    manifest_path = output / "manifest.json"
    if not manifest_path.is_file():
        raise SystemExit(f"manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schemaVersion") != 1:
        raise SystemExit(f"unsupported manifest schema in {manifest_path}")
    if manifest.get("package") != "rustcrypto-ffi":
        raise SystemExit(f"manifest package mismatch in {manifest_path}")
    archives = manifest.get("archives", {})
    if not archives:
        raise SystemExit("manifest has no archives")
    legacy = output / "librust_crypto_ffi.a"
    if legacy.exists():
        raise SystemExit(f"legacy aggregate archive must not be distributed: {legacy}")

    members: dict[str, str] = {}
    owned_roots: dict[str, str] = {}
    total_size = 0
    for archive_id, entry in sorted(archives.items()):
        path = output / entry["file"]
        if not path.is_file():
            raise SystemExit(f"manifest archive missing: {path}")
        if path.stat().st_size != entry["size"]:
            raise SystemExit(f"size mismatch for {path.name}")
        if sha256_file(path) != entry["sha256"]:
            raise SystemExit(f"checksum mismatch for {path.name}")
        if entry["size"] <= 0:
            raise SystemExit(f"empty archive: {path.name}")
        total_size += entry["size"]
        member_list = [
            line
            for line in run([ar_tool, "t", str(path)]).stdout.splitlines()
            if line
        ]
        if len(member_list) != entry.get("objectCount", len(member_list)):
            raise SystemExit(f"objectCount mismatch for {path.name}")
        if len(set(member_list)) != len(member_list):
            raise SystemExit(f"duplicate members inside {path.name}")
        for member in member_list:
            if member in members:
                raise SystemExit(
                    f"object {member} appears in both {members[member]} and {archive_id}"
                )
            members[member] = archive_id

    # Root ownership must match the physical archives exactly.
    for archive_id, entry in files_manifest_archives(archives).items():
        path = output / entry["file"]
        for line in nm_output(nm, path).splitlines():
            parts = line.split(None, 2)
            if len(parts) != 3:
                continue
            _, kind, symbol = parts
            symbol = normalize_macho_symbol(symbol, strip_underscore)
            if not symbol.startswith("rustcrypto_") or kind in UNDEFINED_TYPES | WEAK_TYPES:
                continue
            if symbol in owned_roots:
                raise SystemExit(f"C ABI symbol {symbol} defined in two archives")
            owned_roots[symbol] = archive_id
    expected = manifest.get("symbolOwners", {})
    if owned_roots != expected:
        missing = sorted(set(expected) - set(owned_roots))
        extra = sorted(set(owned_roots) - set(expected))
        raise SystemExit(
            f"symbol ownership mismatch (missing={missing[:5]}, extra={extra[:5]})"
        )
    if not expected:
        raise SystemExit("manifest symbolOwners is empty")
    log(
        f"verify: {len(archives)} archives, {len(members)} unique objects, "
        f"{len(expected)} C ABI roots, {total_size} bytes"
    )
    return 0


def files_manifest_archives(archives: dict) -> dict:
    return {key: value for key, value in archives.items() if key != "common"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=sorted(TARGETS))
    parser.add_argument("--profile", default="release", choices=["release", "debug"])
    parser.add_argument("--staging", type=Path, help="use this staticlib instead of target/<triple>/<profile>")
    parser.add_argument("--output", type=Path, help="defaults to rustcrypto-ffi/dist/<target>/<profile>")
    parser.add_argument("--target-id", help="manifest target id (defaults to --target)")
    parser.add_argument("--check-only", action="store_true", help="validate without writing archives")
    parser.add_argument("--verify", action="store_true", help="verify an existing output directory")
    parser.add_argument(
        "--allow-missing-roots",
        action="store_true",
        help="profile build (for example a verifier-only profile) omits some C ABI roots",
    )
    parser.add_argument(
        "--extra-config",
        type=Path,
        action="append",
        help="additional trusted algorithm config for an external application bundle",
    )
    parser.add_argument(
        "--profile-label",
        help="manifest profile label (defaults to --profile; does not change cargo build settings)",
    )
    args = parser.parse_args()

    config = load_config(args.extra_config)
    roots_by_id, _ = scan_roots(config)
    nm = find_nm(args.target)
    ar = find_ar()

    output = (args.output or (CRATE_DIR / "dist" / args.target / args.profile)).resolve()
    strip_underscore = args.target.startswith("macos")
    if args.verify:
        return verify_output(output, config, nm, strip_underscore, ar)

    staging = args.staging or target_staticlib(args.target, args.profile)
    if not staging.is_file():
        raise SystemExit(f"staging staticlib not found: {staging}")
    log(f"staging: {staging}")
    log(f"output:  {output}")

    with tempfile.TemporaryDirectory(prefix="rustcrypto-ffi-archives-") as temp:
        work = Path(temp)
        objects = extract_objects(staging, work, nm, strip_underscore, ar)
        log(f"objects: {len(objects)}")
        strong, weak, undefined = build_provider_maps(objects)

        # Validate that every declared root exists at most once.
        root_owner: dict[str, str] = {}
        for entry in config["algorithms"]:
            algorithm = entry["id"]
            roots = roots_by_id[algorithm]
            if not roots:
                if not entry.get("optional"):
                    raise SystemExit(f"algorithm {algorithm} has no #[no_mangle] roots")
                continue
            for root in roots:
                if root in root_owner:
                    raise SystemExit(f"root {root} declared by both {root_owner[root]} and {algorithm}")
                root_owner[root] = algorithm

        reachable: dict[str, set[int]] = {}
        missing_roots: dict[str, list[str]] = {}
        present_roots: dict[str, list[str]] = {}
        for entry in config["algorithms"]:
            algorithm = entry["id"]
            roots = roots_by_id[algorithm]
            present_roots[algorithm] = list(roots)
            if not roots:
                reachable[algorithm] = set()
                continue
            reach, missing = closure(roots, objects, strong, weak, undefined, algorithm)
            if missing:
                if args.allow_missing_roots:
                    log(
                        f"profile build {algorithm}: omitting roots {missing[:4]}"
                        + (" ..." if len(missing) > 4 else "")
                    )
                    present_roots[algorithm] = [
                        root for root in roots if root not in set(missing)
                    ]
                    if not present_roots[algorithm]:
                        reachable[algorithm] = set()
                        continue
                elif entry.get("optional"):
                    log(f"optional algorithm {algorithm} not present in this build")
                    reachable[algorithm] = set()
                    continue
                else:
                    raise SystemExit(
                        f"algorithm {algorithm} roots missing from staging archive: {missing[:8]}"
                    )
            reachable[algorithm] = reach
            log(f"{algorithm}: {len(reach)} reachable objects")

        # Root-defining objects always belong to the algorithm that owns the
        # C ABI symbol.  Rust places generic monomorphisations next to
        # unrelated modules, so a root object can still be referenced by other
        # algorithms; those references become cross-archive dependencies and
        # are removed from final consumers by section GC.
        algorithm_order = [entry["id"] for entry in config["algorithms"]]
        owner: dict[int, str] = {}
        mixed_root_objects: list[tuple[str, list[str]]] = []
        for index, obj in enumerate(objects):
            owning = sorted(
                {root_owner[symbol] for symbol in obj.defined if symbol in root_owner},
                key=algorithm_order.index,
            )
            if owning:
                owner[index] = owning[0]
                if len(owning) > 1:
                    mixed_root_objects.append((obj.member, owning))
        if mixed_root_objects:
            raise SystemExit(
                "object files mix roots from several algorithms; split the Rust module: "
                + ", ".join(f"{member}:{algos}" for member, algos in mixed_root_objects[:4])
            )

        # Non-root objects are owned by the only algorithm that needs them, or
        # by `common` when several algorithms need them.
        for index, obj in enumerate(objects):
            if index in owner:
                continue
            needing = [algorithm for algorithm, reach in reachable.items() if index in reach]
            if not needing:
                continue
            owner[index] = needing[0] if len(needing) == 1 else "common"

        # Manifest symbol ownership: C ABI root symbol -> archive that
        # physically defines it.  Internal Rust symbols are intentionally not
        # exported in the manifest; they are covered by the object provenance
        # report and the checksum of the archive.
        symbol_owners: dict[str, str] = {}
        duplicate_definitions: set[str] = set()
        for index, obj in enumerate(objects):
            target = owner.get(index)
            if target is None:
                continue
            for symbol in obj.strong:
                if symbol not in root_owner:
                    continue
                if symbol in symbol_owners:
                    duplicate_definitions.add(symbol)
                else:
                    symbol_owners[symbol] = target
        if duplicate_definitions:
            sample = sorted(duplicate_definitions)[:8]
            raise SystemExit(f"duplicate C ABI definitions across objects: {sample}")
        expected_roots = {
            symbol
            for entry in config["algorithms"]
            if reachable.get(entry["id"])
            for symbol in present_roots[entry["id"]]
        }
        missing_ownership = sorted(expected_roots - set(symbol_owners))
        if missing_ownership:
            raise SystemExit(
                f"root symbols not found in staging archive: {missing_ownership[:8]}"
            )

        # Archive dependencies are derived from real undefined symbols.  A
        # cycle is possible because shared generic objects reference several
        # algorithm archives; the manifest records it and the Nim link layer
        # emits link groups (ELF/wasm) rather than pretending the graph is a
        # DAG.
        internal_owners: dict[str, str] = {}
        for index, obj in enumerate(objects):
            target = owner.get(index)
            if target is None:
                continue
            for symbol, kind in obj.defined.items():
                internal_owners.setdefault(symbol, target)
        dependencies: dict[str, set[str]] = {}
        for index, obj in enumerate(objects):
            source = owner.get(index)
            if source is None:
                continue
            dependencies.setdefault(source, set())
            for symbol in obj.undefined:
                target = internal_owners.get(symbol)
                if target is not None and target != source:
                    dependencies[source].add(target)
        for algorithm in algorithm_order:
            dependencies.setdefault(algorithm, set())

        algorithms_in_build: list[str] = []
        archives: dict[str, dict] = {}
        archive_objects: dict[str, list[int]] = {}
        for entry in config["algorithms"]:
            algorithm = entry["id"]
            if not reachable.get(algorithm):
                if not entry.get("optional"):
                    raise SystemExit(f"algorithm {algorithm} produced no reachable objects")
                continue
            ids = sorted(
                (index for index in reachable[algorithm] if owner.get(index) == algorithm),
                key=lambda index: objects[index].member,
            )
            if not ids:
                raise SystemExit(f"algorithm {algorithm} owns no objects")
            archive_objects[algorithm] = ids
            algorithms_in_build.append(algorithm)

        common_ids = sorted(
            (index for index, target in owner.items() if target == "common"),
            key=lambda index: objects[index].member,
        )
        if not common_ids:
            raise SystemExit("common archive would be empty")
        archive_objects["common"] = common_ids

        # Dependency validation: every undefined rustcrypto_* symbol of an
        # archive must be resolved by its own archive, a dependency closure,
        # or common.
        all_ids = set(archive_objects)
        for archive_id, ids in archive_objects.items():
            available: set[str] = set()
            if archive_id == "common":
                available.update(symbol_owners)
            else:
                for dependency in {archive_id} | dependency_closure(archive_id, dependencies):
                    if dependency in archive_objects:
                        available.update(
                            symbol
                            for index in archive_objects[dependency]
                            for symbol in objects[index].defined
                        )
            unresolved = set()
            for index in ids:
                for symbol in objects[index].undefined:
                    if symbol.startswith("rustcrypto_") and symbol not in available:
                        unresolved.add(symbol)
            if unresolved:
                raise SystemExit(
                    f"archive {archive_id} has unresolved rustcrypto symbols: {sorted(unresolved)[:8]}"
                )

        # Link order and per-algorithm dependencies as archive ids.
        common_deps = sorted(dependencies.get("common", set()))
        link_orders = {}
        for algorithm in algorithms_in_build:
            order = scc_link_order(algorithm, dependencies)
            # `common` can reference a few shared algorithm archives.  Keep the
            # explicit closure complete for linkers without archive groups.
            order = [item for item in order if item != "common"]
            for dependency in common_deps:
                if dependency != algorithm and dependency not in order:
                    order.append(dependency)
            order.append("common")
            link_orders[algorithm] = order
        for algorithm in algorithms_in_build:
            for dependency in link_orders[algorithm]:
                if dependency != "common" and dependency not in archive_objects:
                    raise SystemExit(
                        f"algorithm {algorithm} depends on absent archive {dependency}"
                    )

        # Forbidden-symbol checks on the physical archive contents.
        for entry in config["algorithms"]:
            algorithm = entry["id"]
            if algorithm not in archive_objects:
                continue
            forbidden = tuple(entry.get("forbiddenSymbolPrefixes", ()))
            if not forbidden:
                continue
            offenders = sorted(
                {
                    symbol
                    for index in archive_objects[algorithm]
                    for symbol in objects[index].defined
                    if symbol.startswith(forbidden)
                }
            )
            if offenders:
                raise SystemExit(
                    f"archive {algorithm} contains forbidden owned symbols: {offenders[:8]}"
                )

        if args.check_only:
            log("check-only: all archive boundary invariants hold")
            return 0

        output.mkdir(parents=True, exist_ok=True)
        manifest_archives: dict[str, dict] = {}
        for archive_id, ids in archive_objects.items():
            destination = output / f"librust_crypto_ffi_{archive_id}.a"
            ar_create(ar, destination, [objects[index].path for index in ids], work)
            defined_roots = sorted(
                symbol
                for index in ids
                for symbol in objects[index].defined
                if symbol in root_owner and root_owner[symbol] == archive_id
            )
            manifest_archives[archive_id] = {
                "file": destination.name,
                "sha256": sha256_file(destination),
                "size": destination.stat().st_size,
                "objectCount": len(ids),
                "objects": [objects[index].member for index in ids],
                "symbols": defined_roots,
                "dependencies": sorted(dependencies.get(archive_id, set())),
                "linkOrder": (
                    [] if archive_id == "common" else link_orders[archive_id]
                ),
            }

        manifest = {
            "schemaVersion": 1,
            "package": "rustcrypto-ffi",
            "packageVersion": package_version(),
            "target": args.target_id or args.target,
            "cargoTarget": args.target,
            "profile": args.profile_label or args.profile,
            "rustToolchain": rust_toolchain(),
            "codegenUnits": 1024,
            "stagingStaticlib": {
                "sha256": sha256_file(staging),
                "size": staging.stat().st_size,
                "objectCount": len(objects),
            },
            "commonArchive": "common",
            "algorithms": algorithms_in_build,
            "archives": manifest_archives,
            "symbolOwners": symbol_owners,
            "systemLinkFlags": sorted(
                {
                    flag
                    for entry in config["algorithms"]
                    if entry["id"] in archive_objects
                    for flag in entry.get("systemLinkFlags", [])
                }
            ),
        }
        (output / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        log(f"wrote {len(manifest_archives)} archives + manifest.json to {output}")
        log(
            "sizes: "
            + ", ".join(
                f"{name}={data['size']}"
                for name, data in sorted(manifest_archives.items())
            )
        )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as error:
        if error.stdout:
            sys.stderr.write(error.stdout)
        if error.stderr:
            sys.stderr.write(error.stderr)
        sys.exit(error.returncode or 1)
