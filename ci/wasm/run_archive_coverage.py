#!/usr/bin/env python3
"""Link every distributed Bare Wasm archive through a representative Nim API.

The runner never executes a generated wasm module.  For each applicable
profile it resolves the real manifest, validates manifest/inventory
completeness, builds one final-link probe per non-common archive through
ci/build_wasm.sh, re-verifies the report with ci/wasm/verify_report.py, checks
the final artifacts directly (hashes, imports, exports, root symbols, link
closure, manifest stability), and writes a fail-closed coverage summary.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]
TARGET = "wasm32-unknown-unknown"
INVENTORY_RELATIVE = Path("ci/wasm/archive_probe_inventory.json")
PROBE_SOURCE_DEFAULT = "ci/wasm/archive_probes.nim"
LEGACY_ARCHIVE_RE = re.compile(r"^librust_crypto_ffi(?:\.a|-.+\.a)$")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_manifest_unchanged(manifest_path: Path, expected_sha256: str) -> None:
    if not manifest_path.is_file():
        raise ValueError(f"manifest disappeared during archive coverage: {manifest_path}")
    actual = sha256_file(manifest_path)
    if actual != expected_sha256:
        raise ValueError(
            f"manifest changed during archive coverage: expected {expected_sha256}, got {actual}"
        )


def validate_profile_name(profile: str) -> None:
    if not profile or not PROFILE_RE.fullmatch(profile) or profile in (".", ".."):
        raise ValueError(f"invalid profile: {profile!r}")


def validate_manifest(manifest: Any, target: str = TARGET, profile: str | None = None) -> None:
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    if manifest.get("schemaVersion") != 1:
        raise ValueError(f"unsupported manifest schemaVersion: {manifest.get('schemaVersion')!r}")
    if manifest.get("package") != "rustcrypto-ffi":
        raise ValueError(f"unexpected manifest package: {manifest.get('package')!r}")
    if manifest.get("target") != target:
        raise ValueError(
            f"manifest target mismatch: expected {target!r}, got {manifest.get('target')!r}"
        )
    if profile is not None and manifest.get("profile") != profile:
        raise ValueError(
            f"manifest profile mismatch: expected {profile!r}, got {manifest.get('profile')!r}"
        )
    if manifest.get("cargoTarget") not in (None, target):
        raise ValueError(
            f"manifest cargoTarget mismatch: expected {target!r}, got {manifest.get('cargoTarget')!r}"
        )
    archives = manifest.get("archives")
    if not isinstance(archives, dict) or not archives:
        raise ValueError("manifest archives must be a non-empty object")
    algorithms = manifest.get("algorithms")
    if not isinstance(algorithms, list) or not algorithms:
        raise ValueError("manifest algorithms must be a non-empty array")
    owners = manifest.get("symbolOwners")
    if not isinstance(owners, dict) or not owners:
        raise ValueError("manifest symbolOwners must be a non-empty object")
    if "common" not in archives:
        raise ValueError("manifest is missing the common archive")
    for archive_id, entry in archives.items():
        if not isinstance(archive_id, str) or not archive_id:
            raise ValueError(f"invalid archive id: {archive_id!r}")
        if not isinstance(entry, dict):
            raise ValueError(f"archives[{archive_id!r}] must be an object")
        file_name = entry.get("file")
        if not isinstance(file_name, str) or not file_name:
            raise ValueError(f"archives[{archive_id!r}].file must be a non-empty string")
        if "/" in file_name or "\\" in file_name:
            raise ValueError(f"archives[{archive_id!r}] has a path in file: {file_name!r}")
        if LEGACY_ARCHIVE_RE.match(file_name):
            raise ValueError(f"legacy aggregate archive referenced by manifest: {file_name}")
        expected_file = f"librust_crypto_ffi_{archive_id}.a"
        if file_name != expected_file:
            raise ValueError(
                f"archives[{archive_id!r}].file must be {expected_file}, got {file_name!r}"
            )
        symbols = entry.get("symbols")
        if not isinstance(symbols, list) or not all(isinstance(s, str) for s in symbols):
            raise ValueError(f"archives[{archive_id!r}].symbols must be an array of strings")
        deps = entry.get("dependencies", [])
        if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
            raise ValueError(f"archives[{archive_id!r}].dependencies must be an array of strings")
    for symbol, owner in owners.items():
        if not isinstance(symbol, str) or not isinstance(owner, str):
            raise ValueError("manifest symbolOwners must map strings to archive ids")
        if owner not in archives:
            raise ValueError(f"symbolOwners[{symbol!r}] references unknown archive {owner!r}")
    for archive_id in algorithms:
        if not isinstance(archive_id, str) or archive_id not in archives:
            raise ValueError(f"manifest algorithm {archive_id!r} has no archive entry")


def validate_inventory(inventory: Any, target: str = TARGET) -> None:
    if not isinstance(inventory, dict):
        raise ValueError("archive probe inventory must be a JSON object")
    if inventory.get("schema_version") != 1:
        raise ValueError(
            f"unsupported inventory schema_version: {inventory.get('schema_version')!r}"
        )
    if inventory.get("target") != target:
        raise ValueError(
            f"inventory target mismatch: expected {target!r}, got {inventory.get('target')!r}"
        )
    probe_source = inventory.get("probe_source")
    if not isinstance(probe_source, str) or not probe_source:
        raise ValueError("inventory probe_source must be a non-empty string")
    common = inventory.get("common_archive")
    if common != "common":
        raise ValueError(f"inventory common_archive must be 'common', got {common!r}")
    archives = inventory.get("archives")
    if not isinstance(archives, dict) or not archives:
        raise ValueError("inventory archives must be a non-empty object")
    profiles = inventory.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        raise ValueError("inventory profiles must be a non-empty object")
    if common in archives:
        raise ValueError("common archive must not have a per-archive probe entry")
    defines: dict[str, str] = {}
    exports: dict[str, str] = {}
    for archive_id, entry in archives.items():
        if not isinstance(archive_id, str) or not archive_id:
            raise ValueError(f"invalid inventory archive id: {archive_id!r}")
        if not isinstance(entry, dict):
            raise ValueError(f"inventory archives[{archive_id!r}] must be an object")
        for field in ("probe", "define", "export", "root"):
            value = entry.get(field)
            if not isinstance(value, str) or not value:
                raise ValueError(f"inventory archives[{archive_id!r}].{field} must be non-empty")
        if not IDENT_RE.fullmatch(entry["define"]):
            raise ValueError(f"inventory archives[{archive_id!r}] has invalid define")
        if not IDENT_RE.fullmatch(entry["export"]):
            raise ValueError(f"inventory archives[{archive_id!r}] has invalid export")
        if entry["define"] in defines:
            raise ValueError(
                f"duplicate probe define {entry['define']!r} for {defines[entry['define']]} and {archive_id}"
            )
        if entry["export"] in exports:
            raise ValueError(
                f"duplicate probe export {entry['export']!r} for {exports[entry['export']]} and {archive_id}"
            )
        defines[entry["define"]] = archive_id
        exports[entry["export"]] = archive_id
        deps = entry.get("dependencies")
        if not isinstance(deps, list) or not deps or not all(isinstance(d, str) and d for d in deps):
            raise ValueError(f"inventory archives[{archive_id!r}].dependencies must be non-empty strings")
        if common not in deps:
            raise ValueError(f"inventory archives[{archive_id!r}] dependencies must include common")
        icf_aliases = entry.get("icf_aliases", [])
        if not isinstance(icf_aliases, list):
            raise ValueError(f"inventory archives[{archive_id!r}].icf_aliases must be a list")
        for alias in icf_aliases:
            if not isinstance(alias, dict):
                raise ValueError(f"inventory archives[{archive_id!r}] has malformed icf_aliases entry")
            symbol = alias.get("root", alias.get("symbol"))
            canonical = alias.get("canonical")
            justification = alias.get("justification")
            if symbol != entry["root"]:
                raise ValueError(
                    f"inventory archives[{archive_id!r}] icf alias must describe its root {entry['root']!r}"
                )
            if not isinstance(canonical, str) or not canonical:
                raise ValueError(f"inventory archives[{archive_id!r}] icf alias lacks canonical symbol")
            if not isinstance(justification, str) or not justification.strip():
                raise ValueError(f"inventory archives[{archive_id!r}] icf alias lacks justification")
        if len(icf_aliases) > 1:
            raise ValueError(f"inventory archives[{archive_id!r}] declares multiple ICF aliases")
    for profile_name, cfg in profiles.items():
        if not isinstance(profile_name, str) or not profile_name:
            raise ValueError(f"invalid inventory profile name: {profile_name!r}")
        validate_profile_name(profile_name)
        if not isinstance(cfg, dict):
            raise ValueError(f"inventory profiles[{profile_name!r}] must be an object")
        status = cfg.get("status")
        if status not in ("applicable", "unsupported", "not_distributed"):
            raise ValueError(f"inventory profiles[{profile_name!r}] has invalid status {status!r}")
        if status != "applicable":
            reason = cfg.get("reason")
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(
                    f"inventory profiles[{profile_name!r}] must state a non-empty reason"
                )
            continue
        if cfg.get("manifest_profile") != profile_name:
            raise ValueError(
                f"inventory profiles[{profile_name!r}] manifest_profile must match the profile"
            )
        profile_archives = cfg.get("archives")
        if (
            not isinstance(profile_archives, list)
            or not profile_archives
            or not all(isinstance(a, str) for a in profile_archives)
        ):
            raise ValueError(
                f"inventory profiles[{profile_name!r}].archives must be a non-empty string list"
            )
        if len(set(profile_archives)) != len(profile_archives):
            raise ValueError(f"inventory profiles[{profile_name!r}].archives has duplicates")
        if common not in profile_archives:
            raise ValueError(f"inventory profiles[{profile_name!r}].archives must include common")
        for archive_id in profile_archives:
            if archive_id != common and archive_id not in archives:
                raise ValueError(
                    f"inventory profiles[{profile_name!r}] references unknown archive {archive_id!r}"
                )
        excludes = cfg.get("exempt", [])
        if not isinstance(excludes, list) or excludes:
            raise ValueError(
                f"inventory profiles[{profile_name!r}] must not mark applicable archives exempt"
            )
        profile_defines = cfg.get("defines", [])
        if not isinstance(profile_defines, list) or not all(
            isinstance(d, str) and IDENT_RE.fullmatch(d) for d in profile_defines
        ):
            raise ValueError(f"inventory profiles[{profile_name!r}].defines must be identifiers")


def profile_config(inventory: dict[str, Any], profile: str) -> dict[str, Any]:
    validate_profile_name(profile)
    profiles = inventory.get("profiles")
    if not isinstance(profiles, dict) or profile not in profiles:
        raise ValueError(f"profile not registered in archive probe inventory: {profile}")
    cfg = profiles[profile]
    if not isinstance(cfg, dict):
        raise ValueError(f"invalid inventory profile entry: {profile}")
    if cfg.get("status") != "applicable":
        raise ValueError(
            f"profile {profile!r} is not an applicable Bare profile "
            f"(status={cfg.get('status')!r}): {cfg.get('reason', 'no reason recorded')}"
        )
    return cfg


def plan(
    manifest: dict[str, Any],
    inventory: dict[str, Any],
    profile: str | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """Validate manifest/inventory completeness and return per-archive rows.

    Also accepts the historic flat inventory mapping for small unit fixtures.
    """
    new_style = isinstance(inventory, dict) and "archives" in inventory and "profiles" in inventory
    archives = manifest.get("archives")
    owners = manifest.get("symbolOwners")
    if not isinstance(archives, dict) or not archives:
        raise ValueError("manifest archives must be a non-empty object")
    if not isinstance(owners, dict) or not owners:
        raise ValueError("manifest symbolOwners must be a non-empty object")

    if new_style:
        validate_inventory(inventory)
        if profile is None:
            profile = manifest.get("profile")
        if not isinstance(profile, str):
            raise ValueError("profile is required for archive coverage planning")
        cfg = profile_config(inventory, profile)
        expected = set(cfg["archives"])
        manifest_ids = set(archives)
        extra = sorted(manifest_ids - expected)
        missing_expected = sorted(expected - manifest_ids)
        if extra:
            raise ValueError(
                f"profile {profile!r} manifest contains unregistered archive(s): {extra}"
            )
        if missing_expected:
            raise ValueError(
                f"profile {profile!r} manifest is missing expected archive(s): {missing_expected}"
            )
        common = inventory["common_archive"]
        declared_exempt = cfg.get("exempt", [])
        if declared_exempt:
            raise ValueError(
                f"profile {profile!r} marks applicable archives exempt: {declared_exempt}"
            )
        archive_entries = inventory["archives"]
        probe_source = inventory["probe_source"]
    else:
        archive_entries = inventory
        common = "common"
        probe_source = None

    if common not in archives or len(archives) < 2:
        raise ValueError("no complete algorithm/common archive bundle")
    if not isinstance(archive_entries, dict):
        raise ValueError("inventory archive entries must be an object")

    missing = sorted((set(archives) - {common}) - set(archive_entries))
    if missing:
        raise ValueError(f"archive probes missing: {missing}")

    rows: list[tuple[str, dict[str, Any]]] = []
    for name in sorted(set(archives) - {common}):
        entry = archive_entries[name]
        if not isinstance(entry, dict):
            raise ValueError(f"{name}: inventory entry must be an object")
        root = entry.get("root")
        entry_manifest = archives[name]
        symbols = entry_manifest.get("symbols", [])
        if not isinstance(root, str) or root not in symbols or owners.get(root) != name:
            raise ValueError(f"{name}: representative root not owned: {root}")
        if new_style:
            for field in ("define", "export", "probe"):
                if not isinstance(entry.get(field), str) or not entry[field]:
                    raise ValueError(f"{name}: inventory entry missing {field}")
            if entry["probe"] != probe_source:
                raise ValueError(
                    f"{name}: probe source {entry['probe']!r} does not match {probe_source!r}"
                )
            declared_deps = set(entry["dependencies"])
            expected_deps = set(entry_manifest.get("dependencies", [])) | {common}
            if declared_deps != expected_deps:
                raise ValueError(
                    f"{name}: dependency inventory mismatch: declared={sorted(declared_deps)} "
                    f"manifest={sorted(expected_deps)}"
                )
            aliases = entry.get("icf_aliases", [])
            for alias in aliases:
                canonical = alias.get("canonical") if isinstance(alias, dict) else None
                if (
                    not isinstance(canonical, str)
                    or canonical not in symbols
                    or owners.get(canonical) != name
                ):
                    raise ValueError(
                        f"{name}: ICF alias canonical symbol is not owned by the archive: {canonical}"
                    )
        rows.append((name, entry))
    return rows


def _required_symbol(archive: str, entry: dict[str, Any], manifest: dict[str, Any]) -> str:
    root = entry["root"]
    aliases = entry.get("icf_aliases", [])
    if not aliases:
        return root
    alias = aliases[0]
    if not isinstance(alias, dict):
        raise ValueError(f"{archive}: malformed ICF alias declaration")
    canonical = alias.get("canonical")
    justification = alias.get("justification")
    symbols = manifest["archives"][archive].get("symbols", [])
    owners = manifest.get("symbolOwners", {})
    if (
        not isinstance(canonical, str)
        or canonical not in symbols
        or owners.get(canonical) != archive
        or not isinstance(justification, str)
        or not justification.strip()
    ):
        raise ValueError(f"{archive}: invalid ICF alias declaration for root {root}")
    return canonical


def validate_probe_result(
    *,
    report_path: Path,
    manifest: dict[str, Any],
    manifest_path: Path,
    manifest_sha256: str,
    archive: str,
    entry: dict[str, Any],
    profile: str,
) -> dict[str, Any]:
    """Fail-closed validation of one probe report/wasm pair."""
    report_path = report_path.resolve()
    if not report_path.is_file():
        raise ValueError(f"{archive}: report missing: {report_path}")
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except Exception as error:
        raise ValueError(f"{archive}: failed to parse report {report_path}: {error}") from error
    if not isinstance(report, dict):
        raise ValueError(f"{archive}: report must be a JSON object")
    errors: list[str] = []
    if report.get("status") != "ok":
        errors.append(f"status is not ok: {report.get('status')!r}")
    if report.get("target") != TARGET:
        errors.append(f"target mismatch: {report.get('target')!r}")
    if report.get("profile") != profile:
        errors.append(f"profile mismatch: {report.get('profile')!r}")
    if report.get("manifest_sha256") != manifest_sha256:
        errors.append("manifest sha256 mismatch")
    try:
        reported_manifest = Path(str(report.get("manifest", ""))).resolve()
    except OSError:
        reported_manifest = Path("")
    if reported_manifest != manifest_path.resolve():
        errors.append(f"manifest path mismatch: {report.get('manifest')!r}")
    summary = report.get("manifest_summary")
    if isinstance(summary, dict):
        if summary.get("target") not in (None, TARGET):
            errors.append(f"manifest_summary target mismatch: {summary.get('target')!r}")
        if summary.get("profile") not in (None, profile):
            errors.append(f"manifest_summary profile mismatch: {summary.get('profile')!r}")

    validation = report.get("wasm_validation")
    if not isinstance(validation, dict):
        errors.append("wasm_validation is missing")
        validation = {}
    if validation.get("ok") is not True:
        errors.append("wasm_validation.ok is not true")
    if validation.get("architecture") not in (None, "wasm32"):
        errors.append(f"wasm architecture mismatch: {validation.get('architecture')!r}")
    if validation.get("imports") != []:
        errors.append(f"unexpected imports: {validation.get('imports')!r}")
    if validation.get("unused_allowlist", []) != []:
        errors.append(f"unused allowlist entries: {validation.get('unused_allowlist')!r}")
    try:
        code_bodies = int(validation.get("code_bodies", 0))
        functions = int(validation.get("functions", 0))
    except (TypeError, ValueError):
        code_bodies = 0
        functions = 0
    if code_bodies <= 0 or functions <= 0:
        errors.append("empty module (no function/code bodies)")

    exports_items = validation.get("exports")
    if not isinstance(exports_items, list):
        errors.append("exports list is missing")
        exports_items = []
    exports_by_name: dict[str, dict[str, Any]] = {}
    for item in exports_items:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            exports_by_name[item["name"]] = item
    if "memory" not in exports_by_name:
        errors.append("missing export: memory")
    expected_export = entry.get("export")
    if expected_export not in exports_by_name:
        errors.append(f"missing export: {expected_export}")
    elif exports_by_name[expected_export].get("kind") not in (None, "func"):
        errors.append(
            f"export {expected_export} has kind {exports_by_name[expected_export].get('kind')!r}"
        )

    try:
        required_symbol = _required_symbol(archive, entry, manifest)
    except ValueError as error:
        errors.append(str(error))
        required_symbol = entry.get("root", "")
    required_symbols = validation.get("required_symbols")
    if not isinstance(required_symbols, dict):
        errors.append("required_symbols is missing")
        required_symbols = {}
    if not required_symbols.get(required_symbol):
        errors.append(f"missing required symbol: {required_symbol}")
    forbidden_hits = validation.get("forbidden_symbol_hits")
    if forbidden_hits not in ([], 0):
        errors.append(f"forbidden symbol hits: {forbidden_hits!r}")

    link = report.get("link")
    if not isinstance(link, dict):
        errors.append("link section is missing")
        link = {}
    linked_archives = link.get("linked_archives")
    if not isinstance(linked_archives, list) or not all(
        isinstance(name, str) for name in linked_archives
    ):
        errors.append("linked_archives is missing or invalid")
        linked_archives = []
    archive_files = {
        archive_id: item.get("file")
        for archive_id, item in manifest.get("archives", {}).items()
        if isinstance(item, dict)
    }
    allowed_files = {name for name in archive_files.values() if isinstance(name, str)}
    linked_set = set(linked_archives)
    for name in linked_archives:
        if LEGACY_ARCHIVE_RE.match(name):
            errors.append(f"legacy aggregate archive in link closure: {name}")
        if name not in allowed_files:
            errors.append(f"linked archive is not in the manifest: {name}")
    required_ids = {archive, "common"}
    for dependency in entry.get("dependencies", []):
        if isinstance(dependency, str):
            required_ids.add(dependency)
    for archive_id in sorted(required_ids):
        file_name = archive_files.get(archive_id)
        if not isinstance(file_name, str) or file_name not in linked_set:
            errors.append(
                f"manifest link closure is missing required archive {archive_id} ({file_name})"
            )
    link_exports = link.get("exports")
    if isinstance(link_exports, list) and expected_export not in link_exports:
        errors.append(f"link exports are missing {expected_export}")
    required_ids_report = link.get("required_archive_ids")
    if isinstance(required_ids_report, list):
        if archive not in required_ids_report or "common" not in required_ids_report:
            errors.append("link report does not record archive+common requirements")

    wasm_path = report_path.parent / "probe.wasm"
    if not wasm_path.is_file() or wasm_path.stat().st_size <= 0:
        errors.append("actual probe.wasm is missing or empty")
        wasm_bytes = b""
    else:
        wasm_bytes = wasm_path.read_bytes()
    wasm_sha = sha256_bytes(wasm_bytes) if wasm_bytes else ""
    if wasm_bytes and not wasm_bytes.startswith(b"\x00asm"):
        errors.append("probe.wasm has invalid magic")
    if wasm_sha != report.get("wasm_sha256") or wasm_sha != validation.get("sha256"):
        errors.append("wasm sha256 mismatch")
    if report.get("wasm_size") != len(wasm_bytes):
        errors.append("wasm size mismatch")
    try:
        reported_wasm = Path(str(report.get("wasm", ""))).resolve()
    except OSError:
        reported_wasm = Path("")
    if reported_wasm != wasm_path.resolve():
        errors.append(f"wasm path mismatch: {report.get('wasm')!r}")

    check_manifest_unchanged(manifest_path, manifest_sha256)

    if errors:
        raise ValueError(
            f"{archive}: probe report/wasm validation failed: " + "; ".join(errors)
        )

    export_names = sorted(exports_by_name)
    linked_ids = sorted(
        archive_id
        for archive_id, file_name in archive_files.items()
        if isinstance(file_name, str) and file_name in linked_set
    )
    return {
        "kind": "probe",
        "status": "covered",
        "root": entry["root"],
        "required_symbol": required_symbol,
        "define": entry.get("define"),
        "export": expected_export,
        "probe_source": entry.get("probe"),
        "public_api": entry.get("public_api"),
        "dependencies": sorted(entry.get("dependencies", [])),
        "icf_aliases": entry.get("icf_aliases", []),
        "wasm": str(wasm_path),
        "wasm_sha256": wasm_sha,
        "wasm_size": len(wasm_bytes),
        "exports": export_names,
        "required_symbols": {required_symbol: required_symbols.get(required_symbol)},
        "imports": validation.get("imports", []),
        "linked_archives": sorted(linked_set),
        "linked_archive_ids": linked_ids,
        "closure": linked_ids,
        "report": str(report_path),
    }


def resolve_manifest(repo_root: Path, profile: str, env: dict[str, str]) -> Path:
    resolver = repo_root / "src/rustcrypto/tools/resolve_rustcrypto_ffi.nim"
    if not resolver.is_file():
        raise ValueError(f"manifest resolver is missing: {resolver}")
    result = subprocess.run(
        [
            "nim",
            "r",
            "--hints:off",
            "--warnings:off",
            str(resolver),
            "--manifest-path",
            "--profile=" + profile,
            TARGET,
        ],
        cwd=repo_root,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    paths = shlex.split(result.stdout)
    if len(paths) != 1 or not paths[0]:
        raise ValueError(f"invalid resolver result: {result.stdout!r}")
    manifest_path = (repo_root / paths[0]).resolve()
    if not manifest_path.is_file():
        raise ValueError(f"resolved manifest is missing: {manifest_path}")
    if manifest_path.name != "manifest.json":
        raise ValueError(f"resolved manifest has unexpected filename: {manifest_path}")
    return manifest_path


def execute_probe(
    *,
    repo_root: Path,
    profile: str,
    archive: str,
    entry: dict[str, Any],
    out_dir: Path,
    env: dict[str, str],
    manifest: dict[str, Any],
    manifest_path: Path,
    manifest_sha256: str,
    profile_defines: list[str],
) -> dict[str, Any]:
    probe_out = out_dir / archive
    if probe_out.exists():
        shutil.rmtree(probe_out)
    probe_out.mkdir(parents=True, exist_ok=True)
    probe_source = entry.get("probe") or PROBE_SOURCE_DEFAULT
    if not (repo_root / probe_source).is_file():
        raise ValueError(f"{archive}: probe source is missing: {probe_source}")
    required_symbol = _required_symbol(archive, entry, manifest)
    command = [
        "bash",
        str(repo_root / "ci/build_wasm.sh"),
        "--target",
        TARGET,
        "--profile",
        profile,
        "--probe",
        probe_source,
        "--out-dir",
        str(probe_out),
        "--nim-define",
        entry["define"],
        "--export",
        entry["export"],
        "--require-archive-id",
        archive,
        "--require-archive-id",
        "common",
        "--require-symbol",
        required_symbol,
    ]
    for define_name in profile_defines:
        command += ["--nim-define", define_name]
    build = subprocess.run(
        command,
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
    )
    (probe_out / "build.log").write_text(
        build.stdout + ("\n" + build.stderr if build.stderr else ""), encoding="utf-8"
    )
    if build.returncode != 0:
        tail = "\n".join((build.stdout + build.stderr).splitlines()[-20:])
        raise ValueError(
            f"{archive}: build_wasm failed (exit {build.returncode}): {tail}"
        )
    report_path = probe_out / "report.json"
    verify = subprocess.run(
        [
            sys.executable,
            str(repo_root / "ci/wasm/verify_report.py"),
            str(report_path),
            "--target",
            TARGET,
            "--profile",
            profile,
            "--export",
            entry["export"],
            "--require-symbol",
            required_symbol,
        ],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
    )
    (probe_out / "verify_report.log").write_text(
        verify.stdout + ("\n" + verify.stderr if verify.stderr else ""), encoding="utf-8"
    )
    if verify.returncode != 0:
        tail = "\n".join((verify.stdout + verify.stderr).splitlines()[-20:])
        raise ValueError(
            f"{archive}: verify_report failed (exit {verify.returncode}): {tail}"
        )
    try:
        return validate_probe_result(
            report_path=report_path,
            manifest=manifest,
            manifest_path=manifest_path,
            manifest_sha256=manifest_sha256,
            archive=archive,
            entry=entry,
            profile=profile,
        )
    finally:
        check_manifest_unchanged(manifest_path, manifest_sha256)


def run_coverage(
    profile: str = "release",
    out_dir: Path | None = None,
    *,
    repo_root: Path | None = None,
    inventory_path: Path | None = None,
    resolver: Callable[..., Path] | None = None,
    probe_runner: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    validate_profile_name(profile)
    repo_root = (repo_root or ROOT).resolve()
    inventory_path = (inventory_path or (repo_root / INVENTORY_RELATIVE)).resolve()
    if not inventory_path.is_file():
        raise ValueError(f"archive probe inventory is missing: {inventory_path}")
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    validate_inventory(inventory)
    profile_cfg = profile_config(inventory, profile)
    probe_source = inventory["probe_source"]
    if not (repo_root / probe_source).is_file():
        raise ValueError(f"archive probe source is missing: {probe_source}")
    out = (out_dir or (repo_root / "build/wasm/archive-coverage" / profile)).resolve()
    out.mkdir(parents=True, exist_ok=True)
    summary_path = out / "coverage.json"
    summary_path.unlink(missing_ok=True)
    temp_summary = out / ".coverage.json.tmp"
    temp_summary.unlink(missing_ok=True)

    resolver_fn = resolver or resolve_manifest
    probe_fn = probe_runner or execute_probe
    profile_defines = list(profile_cfg.get("defines", []))

    with tempfile.TemporaryDirectory(prefix="rustcrypto-archive-coverage-") as temp_cache:
        env = dict(os.environ)
        # Isolate Nim's compile cache (including link.nim's staticExec resolver)
        # so parallel profile runs cannot corrupt each other.
        env["XDG_CACHE_HOME"] = temp_cache
        manifest_path = Path(resolver_fn(repo_root, profile, env)).resolve()
        check_manifest_unchanged(manifest_path, sha256_file(manifest_path))
        manifest_bytes = manifest_path.read_bytes()
        manifest_sha256 = sha256_bytes(manifest_bytes)
        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
        except Exception as error:
            raise ValueError(f"failed to parse manifest {manifest_path}: {error}") from error
        validate_manifest(manifest, TARGET, profile)
        rows = plan(manifest, inventory, profile)
        for archive, entry in rows:
            if not (repo_root / entry["probe"]).is_file():
                raise ValueError(f"{archive}: probe source is missing: {entry['probe']}")

        coverage: dict[str, Any] = {}
        manifest_changed = False
        for archive, entry in rows:
            result = probe_fn(
                repo_root=repo_root,
                profile=profile,
                archive=archive,
                entry=entry,
                out_dir=out,
                env=env,
                manifest=manifest,
                manifest_path=manifest_path,
                manifest_sha256=manifest_sha256,
                profile_defines=profile_defines,
            )
            try:
                check_manifest_unchanged(manifest_path, manifest_sha256)
            except ValueError:
                manifest_changed = True
                raise
            if not isinstance(result, dict):
                raise ValueError(f"{archive}: probe runner returned invalid result")
            common_file = manifest["archives"]["common"]["file"]
            archive_file = manifest["archives"][archive]["file"]
            linked = result.get("linked_archives", [])
            if archive_file not in linked or common_file not in linked:
                raise ValueError(f"{archive}: linked closure is missing archive+common")
            if result.get("status") != "covered" or not result.get("wasm_sha256"):
                raise ValueError(f"{archive}: probe result is not covered or lacks wasm hash")
            coverage[archive] = result

        expected_ids = sorted(manifest["archives"])
        covered_ids = sorted(set(coverage) | {"common"})
        missing_ids = sorted(set(expected_ids) - set(covered_ids))
        exempt_ids = sorted(profile_cfg.get("exempt", []))
        if missing_ids or set(covered_ids) != set(expected_ids):
            raise ValueError(
                f"coverage incomplete for {profile}: missing={missing_ids}, "
                f"unexpected={sorted(set(covered_ids) - set(expected_ids))}"
            )
        check_manifest_unchanged(manifest_path, manifest_sha256)
        coverage["common"] = {
            "kind": "required_dependency",
            "status": "covered",
            "file": manifest["archives"]["common"]["file"],
            "linked_in_all_probes": True,
            "linked_count": len(coverage),
            "required_by": sorted(coverage),
        }
        inventory_digest = sha256_file(inventory_path)
        summary = {
            "schema_version": 1,
            "target": TARGET,
            "profile": profile,
            "status": "ok",
            "profile_pass": not manifest_changed,
            "archive_coverage": {
                "expected": len(expected_ids),
                "covered": len(covered_ids),
                "missing": len(missing_ids),
                "exempt": len(exempt_ids),
            },
            "manifest": str(manifest_path),
            "manifest_sha256": manifest_sha256,
            "inventory": str(inventory_path),
            "inventory_sha256": inventory_digest,
            "probe_source": probe_source,
            "expected_ids": expected_ids,
            "covered_ids": covered_ids,
            "missing_ids": missing_ids,
            "exempt_ids": exempt_ids,
            "archives": coverage,
        }
        temp_summary.write_text(
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        temp_summary.replace(summary_path)
    print(f"archive coverage PASS {profile}: {len(covered_ids)}/{len(expected_ids)}")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default="release")
    parser.add_argument("--out-dir", type=Path)
    args = parser.parse_args(argv)
    try:
        run_coverage(args.profile, args.out_dir)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(f"archive coverage FAIL: {exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
