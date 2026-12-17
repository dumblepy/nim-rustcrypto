#!/usr/bin/env python3
"""Verify a Bare Wasm S3 report.json produced by ci/build_wasm.sh.

Usage:
  python3 ci/wasm/verify_report.py REPORT
      --target wasm32-unknown-unknown --profile PROFILE
      [--export NAME ...] [--require-symbol NAME ...]

The check is intentionally strict: it binds the report to the actual final
Wasm bytes and resolved manifest, rejects imports, re-checks exports/symbols
with nm, recomputes forbidden symbols from the scheme-specific policy instead
of trusting the self-reported hit count, and requires the policy ID/hash for
registered verify-only profiles.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys

from verify_only_policy import (
    PolicyError,
    _format_hits,
    check_bundle,
    check_wasm,
    defined_symbols,
    fingerprint,
    hits,
    looks_verify_only_profile,
    policy,
    undefined_symbols,
)

try:
    import validate_wasm
except Exception:  # pragma: no cover - only used when validate_wasm import fails
    validate_wasm = None


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _resolve_wasm(
    report: dict,
    report_dir: pathlib.Path,
    wasm_arg: pathlib.Path | None,
) -> pathlib.Path:
    if wasm_arg is not None:
        return wasm_arg.resolve()
    report_wasm = report.get("wasm")
    names: list[str] = []
    if isinstance(report_wasm, str) and report_wasm:
        names.append(pathlib.Path(report_wasm).name)
    names.append("probe.wasm")
    candidates: list[pathlib.Path] = []
    if isinstance(report_wasm, str) and report_wasm:
        value = pathlib.Path(report_wasm)
        if not value.is_absolute():
            value = report_dir / value
        candidates.append(value.resolve())
    for name in names:
        candidate = (report_dir / name).resolve()
        if candidate not in candidates:
            candidates.append(candidate)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0] if candidates else (report_dir / "probe.wasm").resolve()


def _resolve_manifest(
    report: dict,
    report_dir: pathlib.Path,
    manifest_arg: pathlib.Path | None,
) -> pathlib.Path | None:
    if manifest_arg is not None:
        return manifest_arg.resolve()
    value = report.get("manifest")
    if isinstance(value, str) and value:
        path = pathlib.Path(value)
        if not path.is_absolute():
            path = report_dir / path
        path = path.resolve()
        if path.is_file():
            return path
    fallback = (report_dir / "manifest.json").resolve()
    if fallback.is_file():
        return fallback
    return path.resolve() if isinstance(value, str) and value else None


def _resolve_nm(report: dict, nm_arg: pathlib.Path | None) -> pathlib.Path | None:
    if nm_arg is not None:
        path = nm_arg.resolve()
        return path if path.is_file() else None
    tools = report.get("tools")
    if isinstance(tools, dict):
        raw = tools.get("llvm_nm")
        if isinstance(raw, str) and raw:
            candidate_text = raw.split(": ", 1)[0] if ": " in raw else raw
            candidate = pathlib.Path(candidate_text).resolve()
            if candidate.is_file():
                return candidate
    for name in ("llvm-nm",):
        found = shutil.which(name)
        if found:
            return pathlib.Path(found)
    try:
        sysroot = subprocess.run(
            ["rustc", "--print", "sysroot"], check=True, capture_output=True, text=True
        ).stdout.strip()
        host = subprocess.run(
            ["rustc", "-vV"], check=True, capture_output=True, text=True
        ).stdout
        triple = next(line.split(": ", 1)[1].strip() for line in host.splitlines()
                      if line.startswith("host: "))
        candidate = pathlib.Path(sysroot) / "lib/rustlib" / triple / "bin/llvm-nm"
        if candidate.is_file():
            return candidate
    except Exception:
        pass
    found = shutil.which("nm")
    return pathlib.Path(found) if found else None


def verify_report(
    report_path: pathlib.Path,
    target: str,
    profile: str,
    exports: list[str],
    require_symbols: list[str],
    *,
    manifest: pathlib.Path | None = None,
    wasm: pathlib.Path | None = None,
    report_dir: pathlib.Path | None = None,
    nm: pathlib.Path | None = None,
) -> tuple[list[str], dict]:
    errors: list[str] = []
    summary: dict = {"exports": [], "symbols": {}}
    report_path = pathlib.Path(report_path).resolve()
    if not report_path.is_file():
        return [f"report missing: {report_path}"], summary
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except Exception as error:
        return [f"failed to parse report {report_path}: {error}"], summary
    if not isinstance(report, dict):
        return ["report is not a JSON object"], summary
    resolved_dir = report_dir.resolve() if report_dir is not None else report_path.parent.resolve()

    if report.get("status") != "ok":
        errors.append(f"status is not ok: {report.get('status')!r}")
    if report.get("target") != target:
        errors.append(f"target mismatch: {report.get('target')!r}")
    if report.get("profile") != profile:
        errors.append(f"profile mismatch: {report.get('profile')!r}")

    # Resolve and bind the manifest.
    manifest_path = _resolve_manifest(report, resolved_dir, manifest)
    manifest_data: dict | None = None
    manifest_symbols: set[str] = set()
    manifest_valid = False
    if manifest_path is None:
        errors.append("report manifest path is missing")
    elif not manifest_path.is_file():
        errors.append(f"manifest missing: {manifest_path}")
    else:
        try:
            manifest_bytes = manifest_path.read_bytes()
            manifest_data = json.loads(manifest_bytes.decode("utf-8"))
        except Exception as error:
            errors.append(f"failed to parse manifest {manifest_path}: {error}")
            manifest_data = None
        if isinstance(manifest_data, dict):
            manifest_valid = True
            manifest_digest = _sha256_bytes(manifest_bytes)
            if report.get("manifest_sha256") != manifest_digest:
                errors.append("manifest sha256 mismatch")
            manifest_kind = manifest_data.get("manifestKind")
            is_local_staticlib = manifest_kind == "example-local-consumer-staticlib"
            is_local_bundle = manifest_kind == "example-local-plonky3-bundle"
            if is_local_staticlib:
                if manifest_data.get("schemaVersion") != 2:
                    errors.append("local manifest schemaVersion is not 2")
                if manifest_data.get("package") not in (
                    "halo2-kzg-migration",
                    "plonk-bn254-migration",
                ):
                    errors.append(
                        f"local manifest package mismatch: {manifest_data.get('package')!r}"
                    )
                if manifest_data.get("target") != target:
                    errors.append(
                        f"local manifest target mismatch: {manifest_data.get('target')!r}"
                    )
                if manifest_data.get("profile") != profile:
                    errors.append(
                        f"local manifest profile mismatch: {manifest_data.get('profile')!r}"
                    )
                archive = manifest_data.get("archive")
                ownership = archive.get("ownership") if isinstance(archive, dict) else None
                summary_data = report.get("manifest_summary")
                if not isinstance(summary_data, dict):
                    errors.append("manifest_summary is missing")
                else:
                    expected_summary = {
                        "path": str(manifest_path),
                        "manifestKind": manifest_data.get("manifestKind"),
                        "package": manifest_data.get("package"),
                        "packageVersion": manifest_data.get("packageVersion"),
                        "schemaVersion": manifest_data.get("schemaVersion"),
                        "target": manifest_data.get("target"),
                        "profile": manifest_data.get("profile"),
                        "consumerFeatures": manifest_data.get("consumerFeatures"),
                        "archiveId": archive.get("id") if isinstance(archive, dict) else None,
                        "archiveFile": archive.get("file") if isinstance(archive, dict) else None,
                        "archiveSize": archive.get("size") if isinstance(archive, dict) else None,
                        "archiveSha256": archive.get("sha256")
                        if isinstance(archive, dict)
                        else None,
                        "roots": len(ownership.get("rootOwners", {}))
                        if isinstance(ownership, dict)
                        and isinstance(ownership.get("rootOwners"), dict)
                        else None,
                        "verificationRoots": len(ownership.get("verificationRoots", []))
                        if isinstance(ownership, dict)
                        and isinstance(ownership.get("verificationRoots"), list)
                        else None,
                        "proveStubRoots": len(ownership.get("proveStubRoots", []))
                        if isinstance(ownership, dict)
                        and isinstance(ownership.get("proveStubRoots"), list)
                        else None,
                        "sharedRoots": len(ownership.get("sharedRoots", []))
                        if isinstance(ownership, dict)
                        and isinstance(ownership.get("sharedRoots"), list)
                        else None,
                    }
                    for key, expected in expected_summary.items():
                        if summary_data.get(key) != expected:
                            errors.append(
                                f"manifest summary mismatch for {key}: "
                                f"report={summary_data.get(key)!r} actual={expected!r}"
                            )
                if isinstance(ownership, dict) and isinstance(
                    ownership.get("rootOwners"), dict
                ):
                    manifest_symbols.update(
                        s for s in ownership["rootOwners"] if isinstance(s, str)
                    )
                if isinstance(archive, dict):
                    summary["archives"] = [archive.get("id")]
                link = report.get("link")
                if not isinstance(link, dict):
                    errors.append("report link metadata is missing")
                else:
                    linked = link.get("linked_archives")
                    if not isinstance(linked, list) or not all(
                        isinstance(x, str) for x in linked
                    ):
                        errors.append("link.linked_archives is missing or invalid")
                        linked = []
                    archive_file = (
                        archive.get("file") if isinstance(archive, dict) else None
                    )
                    if linked != [archive_file]:
                        errors.append(
                            f"link linked_archives mismatch: {linked!r} != {[archive_file]!r}"
                        )
                    required_ids = link.get("required_archive_ids")
                    if not isinstance(required_ids, list) or not all(
                        isinstance(x, str) for x in required_ids
                    ):
                        errors.append("link.required_archive_ids is missing or invalid")
                    else:
                        archive_id = (
                            archive.get("id") if isinstance(archive, dict) else None
                        )
                        if required_ids != [archive_id]:
                            errors.append(
                                f"link required_archive_ids mismatch: "
                                f"{required_ids!r} != {[archive_id]!r}"
                            )
            elif is_local_bundle:
                expected_link_order = ["plonky3_app", "common"]
                expected_files = {
                    "plonky3_app": "librust_crypto_ffi_plonky3_app.a",
                    "common": "librust_crypto_ffi_common.a",
                }
                if manifest_data.get("schemaVersion") != 2:
                    errors.append("local bundle manifest schemaVersion is not 2")
                if manifest_data.get("package") != "plonky3-external-air":
                    errors.append(
                        f"local bundle manifest package mismatch: {manifest_data.get('package')!r}"
                    )
                if manifest_data.get("packageVersion") != "0.1.0":
                    errors.append(
                        f"local bundle manifest packageVersion mismatch: "
                        f"{manifest_data.get('packageVersion')!r}"
                    )
                if manifest_data.get("target") != target:
                    errors.append(
                        f"local bundle manifest target mismatch: {manifest_data.get('target')!r}"
                    )
                if manifest_data.get("profile") != profile:
                    errors.append(
                        f"local bundle manifest profile mismatch: {manifest_data.get('profile')!r}"
                    )
                if manifest_data.get("consumerFeatures") != ["verify-only"]:
                    errors.append(
                        f"local bundle consumerFeatures mismatch: "
                        f"{manifest_data.get('consumerFeatures')!r}"
                    )
                link_order = manifest_data.get("linkOrder")
                if link_order != expected_link_order:
                    errors.append(f"local bundle linkOrder mismatch: {link_order!r}")
                    link_order = expected_link_order
                archives = manifest_data.get("archives")
                if not isinstance(archives, dict) or sorted(archives) != sorted(expected_link_order):
                    errors.append("local bundle archives table mismatch")
                    archives = {}
                for aid in expected_link_order:
                    entry = archives.get(aid)
                    if not isinstance(entry, dict):
                        errors.append(f"local bundle archive {aid!r} must be an object")
                        continue
                    if entry.get("id") != aid:
                        errors.append(f"local bundle archive id mismatch for {aid!r}")
                    if entry.get("file") != expected_files[aid]:
                        errors.append(f"local bundle archive file mismatch for {aid!r}")
                    if entry.get("profile") != "plonky3-app-verify-only":
                        errors.append(f"local bundle archive profile mismatch for {aid!r}")
                    if entry.get("features") != ["verify-only"]:
                        errors.append(f"local bundle archive features mismatch for {aid!r}")
                    if not isinstance(entry.get("size"), int) or isinstance(entry.get("size"), bool) or entry.get("size", 0) <= 0:
                        errors.append(f"local bundle archive size invalid for {aid!r}")
                    sha = entry.get("sha256")
                    if not isinstance(sha, str) or len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
                        errors.append(f"local bundle archive sha256 invalid for {aid!r}")
                symbol_owners = manifest_data.get("symbolOwners")
                ownership = manifest_data.get("ownership")
                summary_data = report.get("manifest_summary")
                if not isinstance(summary_data, dict):
                    errors.append("manifest_summary is missing")
                else:
                    expected_summary = {
                        "path": str(manifest_path),
                        "manifestKind": manifest_data.get("manifestKind"),
                        "package": manifest_data.get("package"),
                        "packageVersion": manifest_data.get("packageVersion"),
                        "schemaVersion": manifest_data.get("schemaVersion"),
                        "target": manifest_data.get("target"),
                        "profile": manifest_data.get("profile"),
                        "consumerFeatures": manifest_data.get("consumerFeatures"),
                        "linkOrder": link_order,
                        "archives": list(expected_link_order),
                        "archiveFiles": {
                            aid: archives.get(aid, {}).get("file")
                            for aid in expected_link_order
                        },
                        "archiveSizes": {
                            aid: archives.get(aid, {}).get("size")
                            for aid in expected_link_order
                        },
                        "archiveSha256": {
                            aid: archives.get(aid, {}).get("sha256")
                            for aid in expected_link_order
                        },
                        "symbolOwners": len(symbol_owners)
                        if isinstance(symbol_owners, dict)
                        else None,
                        "rootOwners": len(ownership.get("rootOwners", {}))
                        if isinstance(ownership, dict)
                        and isinstance(ownership.get("rootOwners"), dict)
                        else None,
                        "roots": len(symbol_owners)
                        if isinstance(symbol_owners, dict)
                        else None,
                    }
                    for key, expected in expected_summary.items():
                        if summary_data.get(key) != expected:
                            errors.append(
                                f"manifest summary mismatch for {key}: "
                                f"report={summary_data.get(key)!r} actual={expected!r}"
                            )
                if isinstance(symbol_owners, dict):
                    manifest_symbols.update(
                        s for s in symbol_owners if isinstance(s, str)
                    )
                if isinstance(ownership, dict) and isinstance(
                    ownership.get("rootOwners"), dict
                ):
                    manifest_symbols.update(
                        s for s in ownership["rootOwners"] if isinstance(s, str)
                    )
                summary["archives"] = list(expected_link_order)
                link = report.get("link")
                if not isinstance(link, dict):
                    errors.append("report link metadata is missing")
                else:
                    linked = link.get("linked_archives")
                    if not isinstance(linked, list) or not all(
                        isinstance(x, str) for x in linked
                    ):
                        errors.append("link.linked_archives is missing or invalid")
                        linked = []
                    expected_linked = [expected_files[aid] for aid in expected_link_order]
                    if linked != expected_linked:
                        errors.append(
                            f"link linked_archives mismatch: {linked!r} != {expected_linked!r}"
                        )
                    required_ids = link.get("required_archive_ids")
                    if not isinstance(required_ids, list) or not all(
                        isinstance(x, str) for x in required_ids
                    ):
                        errors.append("link.required_archive_ids is missing or invalid")
                    elif required_ids != expected_link_order:
                        errors.append(
                            f"link required_archive_ids mismatch: "
                            f"{required_ids!r} != {expected_link_order!r}"
                        )
            else:
                if manifest_data.get("schemaVersion") != 1:
                    errors.append("manifest schemaVersion is not 1")
                if manifest_data.get("manifestKind") is not None:
                    errors.append(
                        f"unexpected local manifestKind for core profile: "
                        f"{manifest_data.get('manifestKind')!r}"
                    )
                if manifest_data.get("package") != "rustcrypto-ffi":
                    errors.append(
                        f"manifest package mismatch: {manifest_data.get('package')!r}"
                    )
                if manifest_data.get("target") != target:
                    errors.append(
                        f"manifest target mismatch: {manifest_data.get('target')!r}"
                    )
                if manifest_data.get("profile") != profile:
                    errors.append(
                        f"manifest profile mismatch: {manifest_data.get('profile')!r}"
                    )
                summary_data = report.get("manifest_summary")
                if not isinstance(summary_data, dict):
                    errors.append("manifest_summary is missing")
                else:
                    expected_summary = {
                        "target": manifest_data.get("target"),
                        "profile": manifest_data.get("profile"),
                        "cargoTarget": manifest_data.get("cargoTarget"),
                        "package": manifest_data.get("package"),
                        "packageVersion": manifest_data.get("packageVersion"),
                        "schemaVersion": manifest_data.get("schemaVersion"),
                        "archives": len(manifest_data.get("archives", {}))
                        if isinstance(manifest_data.get("archives"), dict) else None,
                        "roots": len(manifest_data.get("symbolOwners", {}))
                        if isinstance(manifest_data.get("symbolOwners"), dict) else None,
                        "algorithms": len(manifest_data.get("algorithms", []))
                        if isinstance(manifest_data.get("algorithms"), list) else None,
                    }
                    for key, expected in expected_summary.items():
                        if summary_data.get(key) != expected:
                            errors.append(
                                f"manifest summary mismatch for {key}: "
                                f"report={summary_data.get(key)!r} actual={expected!r}"
                            )
                archives = manifest_data.get("archives")
                if isinstance(archives, dict):
                    for entry in archives.values():
                        if isinstance(entry, dict):
                            for symbol in entry.get("symbols", []):
                                if isinstance(symbol, str):
                                    manifest_symbols.add(symbol)
                    summary["archives"] = sorted(archives)
                owners = manifest_data.get("symbolOwners")
                if isinstance(owners, dict):
                    manifest_symbols.update(s for s in owners if isinstance(s, str))
                # Bind report link metadata to the manifest.
                link = report.get("link")
                if not isinstance(link, dict):
                    errors.append("report link metadata is missing")
                else:
                    linked = link.get("linked_archives")
                    if not isinstance(linked, list) or not all(isinstance(x, str) for x in linked):
                        errors.append("link.linked_archives is missing or invalid")
                        linked = []
                    archive_files = {
                        entry.get("file")
                        for entry in archives.values()
                        if isinstance(entry, dict) and isinstance(entry.get("file"), str)
                    } if isinstance(archives, dict) else set()
                    unknown = [name for name in linked if name not in archive_files]
                    if unknown:
                        errors.append(f"link contains archives absent from manifest: {unknown}")
                    required_ids = link.get("required_archive_ids")
                    if not isinstance(required_ids, list) or not all(isinstance(x, str) for x in required_ids):
                        errors.append("link.required_archive_ids is missing or invalid")
                    else:
                        for archive_id in required_ids:
                            entry = archives.get(archive_id) if isinstance(archives, dict) else None
                            if not isinstance(entry, dict):
                                errors.append(f"link requires archive absent from manifest: {archive_id}")
                            elif entry.get("file") not in linked:
                                errors.append(f"link required archive not linked: {archive_id}")
        elif manifest_data is not None:
            errors.append("manifest is not a JSON object")

    # Resolve and bind the actual final Wasm bytes.
    validation = report.get("wasm_validation")
    if not isinstance(validation, dict):
        errors.append("wasm_validation is missing")
        validation = {}
    if validation.get("ok") is not True:
        errors.append("wasm_validation.ok is not true")
    if validation.get("manifest_checked") is not True:
        errors.append("wasm_validation.manifest_checked is not true")

    wasm_path = _resolve_wasm(report, resolved_dir, wasm)
    actual_symbols: set[str] = set()
    actual_export_map: dict[str, tuple[str, int]] = {}
    actual_imports: list = []
    wasm_valid = False
    if not wasm_path.is_file() or wasm_path.stat().st_size == 0:
        errors.append(f"actual wasm is missing or empty: {wasm_path}")
    else:
        wasm_bytes = wasm_path.read_bytes()
        size = len(wasm_bytes)
        digest = _sha256_bytes(wasm_bytes)
        if report.get("wasm_size") != size:
            errors.append("wasm size mismatch")
        if report.get("wasm_sha256") != digest:
            errors.append("wasm sha256 mismatch")
        if validation.get("size") != size:
            errors.append("wasm_validation.size mismatch")
        if validation.get("sha256") != digest:
            errors.append("wasm_validation.sha256 mismatch")
        if validate_wasm is not None:
            try:
                parsed = validate_wasm.parse_wasm(wasm_bytes)
            except Exception as error:
                errors.append(f"actual wasm is invalid: {error}")
                parsed = None
            if parsed is not None:
                wasm_valid = True
                actual_imports = parsed["imports"]
                if actual_imports:
                    errors.append(f"actual wasm has unexpected imports: {actual_imports!r}")
                reported_imports = validation.get("imports")
                if reported_imports != actual_imports:
                    errors.append("report imports do not match actual wasm")
                elif reported_imports != []:
                    errors.append(f"unexpected imports: {reported_imports!r}")
                unused_allowlist = validation.get("unused_allowlist")
                if unused_allowlist != []:
                    errors.append(f"unused allowlist entries: {unused_allowlist!r}")
                actual_export_map = {
                    item["name"]: (item["kind"], item["index"])
                    for item in parsed["exports"]
                }
                reported_exports = validation.get("exports")
                if not isinstance(reported_exports, list):
                    errors.append("report exports are missing")
                    reported_map = {}
                    reported_names: set[str] = set()
                else:
                    reported_map = {}
                    reported_names = set()
                    for item in reported_exports:
                        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                            errors.append("report exports entry is invalid")
                            continue
                        reported_names.add(item["name"])
                        reported_map[item["name"]] = (item.get("kind"), item.get("index"))
                    if reported_map != actual_export_map:
                        errors.append("report exports do not match actual wasm")
                for name in ["memory", *exports]:
                    if name not in actual_export_map:
                        errors.append(f"missing actual export: {name}")
                    if name not in reported_names:
                        errors.append(f"missing reported export: {name}")
        else:
            errors.append("validate_wasm parser is unavailable")

    nm_path = _resolve_nm(report, nm)
    if nm_path is None:
        errors.append("nm tool is missing or not executable")
    else:
        if wasm_valid:
            try:
                actual_symbols = defined_symbols(nm_path, wasm_path, global_only=False)
                actual_undefined = undefined_symbols(nm_path, wasm_path)
            except (OSError, ValueError, subprocess.CalledProcessError) as error:
                errors.append(f"failed to inspect final wasm symbols: {error}")
                actual_undefined = set()
            if actual_undefined:
                errors.append(f"actual wasm has undefined symbols: {sorted(actual_undefined)[:8]}")
        reported_required = validation.get("required_symbols")
        if not isinstance(reported_required, dict):
            errors.append("required_symbols is missing")
            reported_required = {}
        for name in require_symbols:
            if name not in actual_symbols:
                errors.append(f"missing required symbol in actual wasm: {name}")
            if not reported_required.get(name):
                errors.append(f"missing required symbol in report: {name}")
        for name, value in reported_required.items():
            if value and name not in actual_symbols:
                errors.append(f"report required symbol absent from actual wasm: {name}")
        summary["symbols"] = {name: name in actual_symbols for name in require_symbols}

    if "forbidden_symbol_hits" not in validation:
        errors.append("forbidden_symbol_hits is missing")
    elif validation.get("forbidden_symbol_hits") not in ([], 0):
        errors.append(f"forbidden symbol hits: {validation.get('forbidden_symbol_hits')!r}")

    # Apply the explicit scheme policy and do not trust self-reported hits.
    spec = None
    try:
        spec = policy(profile)
    except PolicyError as error:
        errors.append(str(error))
    except Exception as error:
        errors.append(f"failed to load verify-only policy: {error}")
    if spec is not None:
        policy_digest = fingerprint(spec)
        reported_digest = validation.get("verify_only_policy_sha256")
        if reported_digest is None:
            errors.append("verify-only policy was not applied (missing policy fingerprint)")
        elif reported_digest != policy_digest:
            errors.append("verify-only policy fingerprint mismatch")
        reported_id = validation.get("verify_only_policy_id")
        if reported_id is None:
            errors.append("verify-only policy was not applied (missing policy id)")
        elif reported_id != spec["id"]:
            errors.append(
                f"verify-only policy id mismatch: report={reported_id!r} expected={spec['id']!r}"
            )
        if manifest_valid and manifest_path is not None and manifest_data is not None:
            try:
                check_bundle(spec, manifest_path, nm_path) if nm_path is not None else None
            except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
                errors.append(f"verify-only bundle rejected: {error}")
            if isinstance(manifest_data.get("archives"), dict):
                for required_archive in spec.get(
                    "required_archives", [spec["required_archive"]]
                ):
                    entry = manifest_data.get("archives", {}).get(required_archive)
                    if isinstance(entry, dict) and isinstance(report.get("link"), dict):
                        linked = report["link"].get("linked_archives", [])
                        if entry.get("file") not in linked:
                            errors.append(
                                f"required verify-only archive not linked: {required_archive}"
                            )
                for forbidden_archive in spec.get("forbidden_archives", []):
                    entry = manifest_data.get("archives", {}).get(forbidden_archive)
                    if isinstance(entry, dict) and isinstance(report.get("link"), dict):
                        if entry.get("file") in report["link"].get("linked_archives", []):
                            errors.append(
                                f"forbidden prover archive linked: {forbidden_archive}"
                            )
        if wasm_valid and nm_path is not None:
            try:
                check_wasm(spec, wasm_path, nm_path)
            except (ValueError, OSError, subprocess.CalledProcessError) as error:
                errors.append(f"verify-only wasm rejected: {error}")
        candidates = set(actual_symbols) | set(actual_export_map) | manifest_symbols
        # Mirror check_wasm(): broad archive-scoped tokens (for example the
        # lowercase upstream `prover` module path in keygen_vk helpers) apply
        # only to the scheme archive, not the final module. High-confidence
        # create_proof/keygen_pk/PK/secret-RNG patterns still apply everywhere.
        scoped = set(spec.get("archive_scoped_patterns", []))
        final_spec = dict(spec)
        final_spec["patterns"] = [
            p for p in spec.get("patterns", []) if p not in scoped
        ]
        recomputed_hits = set(hits(final_spec, candidates))
        final_only_patterns = list(spec.get("final_patterns", []))
        if final_only_patterns:
            # final_patterns describe symbols that are allowed in the archive
            # (for example documented verify-only prove ABI stubs) but must not
            # survive into the final linked module.
            final_candidates = set(actual_symbols) | set(actual_export_map)
            recomputed_hits.update(
                hits({"patterns": final_only_patterns}, final_candidates)
            )
        recomputed_hits = sorted(recomputed_hits)
        if recomputed_hits:
            errors.append(f"actual forbidden prover symbols present: {_format_hits(recomputed_hits)}")
    elif looks_verify_only_profile(profile):
        # policy() already raises for unregistered verify-like labels; keep
        # this branch as a second fail-closed guard.
        errors.append(f"unregistered verify-only profile policy: {profile!r}")
    else:
        # Non-policy profiles still must not carry a stale verify-only policy
        # fingerprint pretending that a policy was applied.
        if validation.get("verify_only_policy_sha256") not in (None, ""):
            errors.append("unexpected verify-only policy fingerprint for non-policy profile")
    summary["exports"] = sorted(actual_export_map)
    summary["policy_id"] = spec["id"] if spec is not None else None
    return errors, summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=pathlib.Path)
    parser.add_argument("--target", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--export", action="append", default=[])
    parser.add_argument("--require-symbol", action="append", default=[])
    parser.add_argument("--manifest", type=pathlib.Path)
    parser.add_argument("--wasm", type=pathlib.Path)
    parser.add_argument("--report-dir", type=pathlib.Path)
    parser.add_argument("--nm", type=pathlib.Path)
    args = parser.parse_args()

    errors, summary = verify_report(
        args.report,
        args.target,
        args.profile,
        args.export,
        args.require_symbol,
        manifest=args.manifest,
        wasm=args.wasm,
        report_dir=args.report_dir,
        nm=args.nm,
    )
    if errors:
        for error in errors:
            print(f"verify_report: FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)
    print(
        f"verify_report: OK {args.report} target={args.target} profile={args.profile} "
        f"policy={summary.get('policy_id')} exports={summary['exports']} "
        f"symbols={len(summary['symbols'])}"
    )


if __name__ == "__main__":
    main()
