#!/usr/bin/env python3
"""Early fail-closed preflight for the Plonky3 FRI migration fixtures.

This script runs before Rust/Nim builds in the FRI gate.  It validates only
public fixture metadata and bytes; it never prints fixture contents.

Checks performed:
  * manifest schema/revision/current_air_revision, exact v1 historical and v2
    current identities/roles, exact metadata keys and file allowlist;
  * only the checked-in public fixture files exist: manifest.json plus the
    eight v1/v2 files (fixture.proof, fixture.public, fixture.descriptor,
    fixture.descriptor.sha256).  Legacy extensionless names, extra files,
    symlinks, directories/special files and secret/witness/PK-like names are
    rejected;
  * regular-file sizes and SHA-256 values match the manifest, the frozen v1
    historical hashes/digest, and the v2 descriptor size/digest pin;
  * descriptor digest text is 64 lowercase hex bytes plus newline and matches
    both the descriptor file SHA-256 and manifest metadata;
  * tracked-source proof:
      - auto: use `git ls-files --error-unmatch` in a Git checkout; in a
        non-Git archive/snapshot validate content only (or an explicit
        inventory if supplied);
      - git: require a Git checkout and tracked files;
      - snapshot: require `--tracked-inventory PATH`.

Tracked inventory format: newline-separated paths printed by `git ls-files`,
relative to the repository root.  Paths outside the fixture directory are
ignored; the exact expected nine paths inside the fixture directory must be
present with no missing, duplicate or extra entries.

Typical T12 snapshot usage (Git archive/tarball, no `.git` directory):
  python3 ci/halo2_kzg_migration_fri_fixture_preflight.py \\
    --mode snapshot --tracked-inventory /path/to/fri-tracked-inventory.txt

Generate the inventory from the reviewed commit (or candidate file list) with:
  git ls-files tests/fixtures/halo2_kzg_migration/fri
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, Sequence

DEFAULT_REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURE_RELATIVE = Path("tests/fixtures/halo2_kzg_migration/fri")

MANIFEST_FILE = "manifest.json"
MANIFEST_SCHEMA_VERSION = 1
MANIFEST_REVISION = "halo2-kzg-migration-fri-fixtures-v1"
CURRENT_AIR_REVISION = 2
MANIFEST_SHA256 = "904fda45438770859002391a40f120f6846d8171b7fbaf43112661dfdbab8759"

EXPECTED_ROOT_KEYS = frozenset(
    {
        "schemaVersion",
        "revision",
        "description",
        "generator",
        "witness_policy",
        "current_air_revision",
        "entries",
    }
)
EXPECTED_ENTRY_KEYS = frozenset(
    {
        "role",
        "air_id",
        "air_revision",
        "public_values",
        "witness_bytes",
        "proof",
        "public",
        "descriptor",
        "descriptor_digest",
    }
)
EXPECTED_BASE_META_KEYS = frozenset({"bytes", "file", "sha256"})
EXPECTED_DIGEST_META_KEYS = frozenset({"bytes", "file", "sha256", "hex"})
KINDS = ("proof", "public", "descriptor", "descriptor_digest")
DIGEST_KIND = "descriptor_digest"

EXPECTED_ENTRIES: dict[str, dict[str, Any]] = {
    "v1": {
        "role": "historical",
        "air_id": 10,
        "air_revision": 1,
        "public_values": 4,
        "witness_bytes": 16,
    },
    "v2": {
        "role": "current",
        "air_id": 10,
        "air_revision": 2,
        "public_values": 4,
        "witness_bytes": 16,
    },
}

EXPECTED_FILES: dict[str, dict[str, str]] = {
    "v1": {
        "proof": "v1/fixture.proof",
        "public": "v1/fixture.public",
        "descriptor": "v1/fixture.descriptor",
        "descriptor_digest": "v1/fixture.descriptor.sha256",
    },
    "v2": {
        "proof": "v2/fixture.proof",
        "public": "v2/fixture.public",
        "descriptor": "v2/fixture.descriptor",
        "descriptor_digest": "v2/fixture.descriptor.sha256",
    },
}
ALLOWED_FILES = frozenset(
    path for entry_files in EXPECTED_FILES.values() for path in entry_files.values()
)
EXPECTED_DISPLAY_ORDER = (
    "v1/fixture.proof",
    "v1/fixture.public",
    "v1/fixture.descriptor",
    "v1/fixture.descriptor.sha256",
    "v2/fixture.proof",
    "v2/fixture.public",
    "v2/fixture.descriptor",
    "v2/fixture.descriptor.sha256",
)
LEGACY_PATHS = frozenset(
    {
        "v1/proof",
        "v1/public",
        "v1/descriptor",
        "v1/descriptor_digest",
        "v2/proof",
        "v2/public",
        "v2/descriptor",
        "v2/descriptor_digest",
    }
)
LEGACY_BASENAMES = frozenset(
    {"proof", "public", "descriptor", "descriptor_digest"}
)

# Matches the independent Nim fixture pins in
# tests/algorithm/test_halo2_kzg_migration_fri_support.nim.
EXPECTED_SIZES: dict[str, int] = {
    "v1/fixture.proof": 147179,
    "v1/fixture.public": 94,
    "v1/fixture.descriptor": 330,
    "v1/fixture.descriptor.sha256": 65,
    "v2/fixture.proof": 168755,
    "v2/fixture.public": 94,
    "v2/fixture.descriptor": 334,
    "v2/fixture.descriptor.sha256": 65,
}
PINNED_V1_SHA256: dict[str, str] = {
    "v1/fixture.proof": "0876a9ac3a224de32da85cc4154a3160bd12dd374026748f69b7640101fd04c7",
    "v1/fixture.public": "6912f00b9dba33c73b4b6791c64cffe0d82884be6d2d39e4289a955e6083b6b3",
    "v1/fixture.descriptor": "26fa3058d7c7bf4d20ca158547736628ea8c0e190cd2a67e9fe591445ca180dc",
    "v1/fixture.descriptor.sha256": "2ba7be47a7bd697a84f6e54cd534fa6b5f517349750094c470c3d77974d7e31e",
}
PINNED_DESCRIPTOR_DIGEST: dict[str, str] = {
    "v1": "26fa3058d7c7bf4d20ca158547736628ea8c0e190cd2a67e9fe591445ca180dc",
    "v2": "614a7cb760bfb3b5c5f579ed7057bf8ddea1864ab8945aaa38c8aadbc0d06eed",
}
PINNED_DESCRIPTOR_SHA256: dict[str, str] = {
    "v1": PINNED_DESCRIPTOR_DIGEST["v1"],
    "v2": PINNED_DESCRIPTOR_DIGEST["v2"],
}
DESCRIPTOR_PROFILE_ID = 0x50330003
DESCRIPTOR_PROFILE_REVISION = 1
DESCRIPTOR_MAGIC = b"RCP3AIR2"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_TEXT_RE = re.compile(rb"^[0-9a-f]{64}\n$")
MAX_EXPECTED_FILE_BYTES = 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024

_SECRET_TOKENS = frozenset(
    {
        "witness",
        "witnesses",
        "wtns",
        "secret",
        "secrets",
        "pk",
        "sk",
        "proving",
        "prover",
        "srs",
        "seed",
        "private",
        "key",
        "keys",
        "pem",
    }
)
_SECRET_EXTENSIONS = frozenset(
    {".pk", ".vk", ".key", ".keys", ".secret", ".witness", ".wtns", ".seed", ".pem"}
)


class PreflightError(Exception):
    """Raised by the API helper when requested; CLI uses returned errors."""

    def __init__(self, errors: Sequence[str]):
        self.errors = tuple(errors)
        super().__init__("\n".join(self.errors))


def _safe(value: Any, limit: int = 160) -> str:
    """Render untrusted path/key text on one printable line."""
    text = str(value)
    out: list[str] = []
    for char in text:
        if char in "\r\n\t" or not char.isprintable():
            out.append(f"\\x{ord(char):02x}")
        else:
            out.append(char)
    rendered = "".join(out)
    if len(rendered) > limit:
        rendered = rendered[:limit] + "..."
    return rendered


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _secret_like(name: str) -> bool:
    lower = name.lower()
    suffix = Path(lower).suffix
    if suffix in _SECRET_EXTENSIONS:
        return True
    tokens = [token for token in re.split(r"[^a-z0-9]+", lower) if token]
    if any(token in _SECRET_TOKENS for token in tokens):
        return True
    return lower in {"id_rsa", "id_ed25519"}


def _duplicate_key_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {_safe(key)}")
        result[key] = value
    return result


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant rejected: {_safe(token)}")


def _parse_manifest(raw: bytes, errors: list[str]) -> dict[str, Any] | None:
    if len(raw) > MAX_MANIFEST_BYTES:
        errors.append("manifest.json: file too large")
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        errors.append("manifest.json: must be valid UTF-8")
        return None
    try:
        data = json.loads(
            text,
            object_pairs_hook=_duplicate_key_hook,
            parse_constant=_reject_json_constant,
        )
    except ValueError as exc:
        errors.append(f"manifest.json: invalid JSON: {_safe(exc)}")
        return None
    if not isinstance(data, dict):
        errors.append("manifest.json: top-level value must be an object")
        return None
    return data


def _is_int(value: Any) -> bool:
    return type(value) is int


def _lstat_entry(path: Path, label: str, errors: list[str]) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        errors.append(f"{label}: missing fixture file")
    except OSError as exc:
        reason = exc.strerror or exc.__class__.__name__
        errors.append(f"{label}: cannot stat: {_safe(reason)}")
    return None


def _check_regular_file(
    path: Path, label: str, errors: list[str]
) -> os.stat_result | None:
    st = _lstat_entry(path, label, errors)
    if st is None:
        return None
    if stat.S_ISLNK(st.st_mode):
        errors.append(f"{label}: symlink fixture rejected")
        return None
    if not stat.S_ISREG(st.st_mode):
        errors.append(f"{label}: not a regular file")
        return None
    return st


def _read_regular(path: Path, label: str, errors: list[str]) -> bytes | None:
    st = _check_regular_file(path, label, errors)
    if st is None:
        return None
    if st.st_size > MAX_EXPECTED_FILE_BYTES:
        errors.append(f"{label}: file too large")
        return None
    try:
        return path.read_bytes()
    except OSError as exc:
        reason = exc.strerror or exc.__class__.__name__
        errors.append(f"{label}: cannot read: {_safe(reason)}")
        return None


def _scan_fixture_directories(
    fixture_root: Path, errors: list[str]
) -> tuple[dict[str, set[str]], dict[str, set[str]]] | None:
    root_st = _lstat_entry(fixture_root, "fixture root", errors)
    if root_st is None:
        return None
    if stat.S_ISLNK(root_st.st_mode):
        errors.append("fixture root: symlink directory rejected")
        return None
    if not stat.S_ISDIR(root_st.st_mode):
        errors.append("fixture root: not a directory")
        return None

    allowed_top = {"manifest.json", "v1", "v2"}
    top_names: set[str] = set()
    try:
        top_entries = sorted(os.scandir(fixture_root), key=lambda entry: entry.name)
    except OSError as exc:
        reason = exc.strerror or exc.__class__.__name__
        errors.append(f"fixture root: cannot list directory: {_safe(reason)}")
        return None
    for entry in top_entries:
        name = entry.name
        top_names.add(name)
        if name in allowed_top:
            continue
        label = _safe(name)
        if name in LEGACY_BASENAMES:
            errors.append(f"{label}: legacy extensionless fixture path is not allowed")
        elif _secret_like(name):
            errors.append(f"{label}: unexpected secret/PK/witness-like artifact")
        else:
            errors.append(f"{label}: unexpected extra file in fixture directory")

    if MANIFEST_FILE not in top_names:
        errors.append(f"{MANIFEST_FILE}: missing fixture file")

    per_dir: dict[str, set[str]] = {"v1": set(), "v2": set()}
    allowed_dir_names = {
        "fixture.proof",
        "fixture.public",
        "fixture.descriptor",
        "fixture.descriptor.sha256",
    }
    for version in ("v1", "v2"):
        directory = fixture_root / version
        if version not in top_names:
            errors.append(f"{version}: missing fixture directory")
            continue
        dir_st = _lstat_entry(directory, version, errors)
        if dir_st is None:
            continue
        if stat.S_ISLNK(dir_st.st_mode):
            errors.append(f"{version}: symlink fixture directory rejected")
            continue
        if not stat.S_ISDIR(dir_st.st_mode):
            errors.append(f"{version}: not a directory")
            continue
        try:
            children = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as exc:
            reason = exc.strerror or exc.__class__.__name__
            errors.append(f"{version}: cannot list directory: {_safe(reason)}")
            continue
        for child in children:
            child_name = child.name
            per_dir[version].add(child_name)
            if child_name in allowed_dir_names:
                continue
            rel = f"{version}/{child_name}"
            label = _safe(rel)
            if child_name in LEGACY_BASENAMES:
                errors.append(f"{label}: legacy extensionless fixture path is not allowed")
            elif _secret_like(child_name):
                errors.append(f"{label}: unexpected secret/PK/witness-like artifact")
            else:
                errors.append(f"{label}: unexpected extra file in fixture directory")
        expected_names = {
            Path(rel).name for rel in EXPECTED_FILES[version].values()
        }
        for missing_name in sorted(expected_names - per_dir[version]):
            errors.append(f"{version}/{missing_name}: missing fixture file")
    return top_names, per_dir


def _validate_manifest_structure(
    manifest: dict[str, Any],
    errors: list[str],
) -> tuple[dict[tuple[str, str], dict[str, Any]], dict[str, str]]:
    """Validate manifest schema and return metadata + descriptor hex values."""
    meta_by_slot: dict[tuple[str, str], dict[str, Any]] = {}
    digest_hex_by_entry: dict[str, str] = {}

    root_keys = set(manifest.keys())
    for key in sorted(EXPECTED_ROOT_KEYS - root_keys):
        errors.append(f"manifest.json: missing key: {_safe(key)}")
    for key in sorted(root_keys - EXPECTED_ROOT_KEYS):
        if _secret_like(key):
            errors.append(
                f"manifest.json: unexpected secret/PK/witness-like metadata key: {_safe(key)}"
            )
        else:
            errors.append(f"manifest.json: unexpected metadata key: {_safe(key)}")

    if manifest.get("schemaVersion") != MANIFEST_SCHEMA_VERSION or not _is_int(
        manifest.get("schemaVersion")
    ):
        errors.append(
            f"manifest.json: schemaVersion must be {MANIFEST_SCHEMA_VERSION}"
        )
    if manifest.get("revision") != MANIFEST_REVISION:
        errors.append(
            f"manifest.json: revision must be {MANIFEST_REVISION!r}"
        )
    if manifest.get("current_air_revision") != CURRENT_AIR_REVISION or not _is_int(
        manifest.get("current_air_revision")
    ):
        errors.append(
            f"manifest.json: current_air_revision must be {CURRENT_AIR_REVISION}"
        )
    for key in ("description", "generator", "witness_policy"):
        value = manifest.get(key)
        if not isinstance(value, str) or not value:
            errors.append(f"manifest.json: {key} must be a non-empty string")

    entries = manifest.get("entries")
    if not isinstance(entries, dict):
        errors.append("manifest.json: entries must be an object")
        return meta_by_slot, digest_hex_by_entry

    entry_keys = set(entries.keys())
    expected_entry_keys = set(EXPECTED_ENTRIES.keys())
    for key in sorted(expected_entry_keys - entry_keys):
        errors.append(f"manifest.json: missing entries entry: {_safe(key)}")
    for key in sorted(entry_keys - expected_entry_keys):
        if _secret_like(key):
            errors.append(
                f"manifest.json: unexpected secret/PK/witness-like entries key: {_safe(key)}"
            )
        else:
            errors.append(
                f"manifest.json: unexpected entries key: {_safe(key)}"
            )

    seen_paths: set[str] = set()
    for entry_name in ("v1", "v2"):
        entry = entries.get(entry_name)
        if not isinstance(entry, dict):
            errors.append(f"manifest entries.{entry_name}: must be an object")
            continue
        expected_identity = EXPECTED_ENTRIES[entry_name]
        entry_key_set = set(entry.keys())
        for key in sorted(set(EXPECTED_ENTRY_KEYS) - entry_key_set):
            errors.append(f"manifest entries.{entry_name}: missing key: {_safe(key)}")
        for key in sorted(entry_key_set - set(EXPECTED_ENTRY_KEYS)):
            if _secret_like(key):
                errors.append(
                    f"manifest entries.{entry_name}: unexpected secret/PK/witness-like metadata key: {_safe(key)}"
                )
            else:
                errors.append(
                    f"manifest entries.{entry_name}: unexpected metadata key: {_safe(key)}"
                )

        if entry.get("role") != expected_identity["role"]:
            errors.append(
                f"manifest entries.{entry_name}.role: expected {expected_identity['role']!r}"
            )
        if entry.get("air_id") != expected_identity["air_id"] or not _is_int(
            entry.get("air_id")
        ):
            errors.append(
                f"manifest entries.{entry_name}.air_id: expected {expected_identity['air_id']}"
            )
        if entry.get("air_revision") != expected_identity["air_revision"] or not _is_int(
            entry.get("air_revision")
        ):
            errors.append(
                f"manifest entries.{entry_name}.air_revision: expected {expected_identity['air_revision']}"
            )
        if entry.get("public_values") != expected_identity["public_values"] or not _is_int(
            entry.get("public_values")
        ):
            errors.append(
                f"manifest entries.{entry_name}.public_values: expected {expected_identity['public_values']}"
            )
        if entry.get("witness_bytes") != expected_identity["witness_bytes"] or not _is_int(
            entry.get("witness_bytes")
        ):
            errors.append(
                f"manifest entries.{entry_name}.witness_bytes: expected {expected_identity['witness_bytes']}"
            )

        for kind in KINDS:
            meta = entry.get(kind)
            label = f"manifest entries.{entry_name}.{kind}"
            if not isinstance(meta, dict):
                errors.append(f"{label}: must be an object")
                continue
            meta_key_set = set(meta.keys())
            required = (
                EXPECTED_DIGEST_META_KEYS if kind == DIGEST_KIND else EXPECTED_BASE_META_KEYS
            )
            for key in sorted(required - meta_key_set):
                errors.append(f"{label}: missing key: {_safe(key)}")
            for key in sorted(meta_key_set - required):
                if _secret_like(key):
                    errors.append(
                        f"{label}: unexpected secret/PK/witness-like metadata key: {_safe(key)}"
                    )
                else:
                    errors.append(f"{label}: unexpected metadata key: {_safe(key)}")

            size = meta.get("bytes")
            if not _is_int(size) or size < 0:
                errors.append(f"{label}.bytes: must be a non-negative integer")
            digest = meta.get("sha256")
            if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
                errors.append(
                    f"{label}.sha256: must be 64 lowercase hexadecimal characters"
                )
                digest = None

            expected_rel = EXPECTED_FILES[entry_name][kind]
            rel = meta.get("file")
            rel_label = f"{label}.file"
            if not isinstance(rel, str) or not rel:
                errors.append(f"{rel_label}: must be a non-empty relative path string")
                rel = None
            else:
                if "\x00" in rel:
                    errors.append(f"{rel_label}: NUL byte rejected")
                elif rel.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", rel):
                    errors.append(f"{rel_label}: absolute path rejected: {_safe(rel)}")
                elif ".." in Path(rel).parts:
                    errors.append(
                        f"{rel_label}: parent directory escape rejected: {_safe(rel)}"
                    )
                elif rel in LEGACY_PATHS:
                    errors.append(
                        f"{rel_label}: legacy extensionless path rejected: {_safe(rel)}"
                    )
                elif rel in seen_paths:
                    errors.append(
                        f"{rel_label}: duplicate fixture path in manifest: {_safe(rel)}"
                    )
                else:
                    seen_paths.add(rel)
                    if rel not in ALLOWED_FILES:
                        errors.append(
                            f"{rel_label}: path not in fixture allowlist: {_safe(rel)}"
                        )
                    elif rel != expected_rel:
                        errors.append(
                            f"{rel_label}: unexpected path for {entry_name}/{kind}: {_safe(rel)} (expected {expected_rel})"
                        )

            if kind == DIGEST_KIND:
                hex_value = meta.get("hex")
                if not isinstance(hex_value, str) or not HEX64_RE.fullmatch(hex_value):
                    errors.append(
                        f"{label}.hex: must be 64 lowercase hexadecimal characters"
                    )
                    hex_value = None
                if hex_value is not None:
                    digest_hex_by_entry[entry_name] = hex_value
                    if hex_value != PINNED_DESCRIPTOR_DIGEST[entry_name]:
                        errors.append(
                            f"{label}.hex: does not match pinned {entry_name} descriptor digest"
                        )
                if _is_int(size) and size != 65:
                    errors.append(f"{label}.bytes: expected 65 for descriptor digest")

            if rel == expected_rel and digest is not None:
                meta_by_slot[(entry_name, kind)] = dict(meta)
                if kind == "descriptor":
                    if digest != PINNED_DESCRIPTOR_SHA256[entry_name]:
                        errors.append(
                            f"{label}.sha256: does not match pinned {entry_name} descriptor digest"
                        )
                    if _is_int(size) and size != EXPECTED_SIZES[expected_rel]:
                        errors.append(
                            f"{label}.bytes: expected {EXPECTED_SIZES[expected_rel]}"
                        )
                elif kind == DIGEST_KIND:
                    if digest != PINNED_V1_SHA256.get(expected_rel, digest):
                        errors.append(
                            f"{label}.sha256: does not match pinned {entry_name} digest file hash"
                        )
                elif kind in ("proof", "public"):
                    if _is_int(size) and size != EXPECTED_SIZES[expected_rel]:
                        errors.append(
                            f"{label}.bytes: expected {EXPECTED_SIZES[expected_rel]}"
                        )

        descriptor_meta = entry.get("descriptor")
        digest_meta = entry.get("descriptor_digest")
        if isinstance(descriptor_meta, dict) and isinstance(digest_meta, dict):
            desc_sha = descriptor_meta.get("sha256")
            digest_hex = digest_meta.get("hex")
            if (
                isinstance(desc_sha, str)
                and isinstance(digest_hex, str)
                and desc_sha != digest_hex
            ):
                errors.append(
                    f"manifest entries.{entry_name}.descriptor_digest.hex: does not match descriptor sha256"
                )
            if descriptor_meta.get("bytes") != EXPECTED_SIZES[
                EXPECTED_FILES[entry_name]["descriptor"]
            ]:
                errors.append(
                    f"manifest entries.{entry_name}.descriptor.bytes: expected "
                    f"{EXPECTED_SIZES[EXPECTED_FILES[entry_name]['descriptor']]}"
                )
            if digest_meta.get("bytes") != 65:
                errors.append(
                    f"manifest entries.{entry_name}.descriptor_digest.bytes: expected 65"
                )

    return meta_by_slot, digest_hex_by_entry


def _descriptor_header_errors(rel: str, data: bytes, air_revision: int) -> list[str]:
    errors: list[str] = []
    label = f"{rel}:"
    if len(data) < 24:
        return [f"{label} truncated descriptor header"]
    if data[:8] != DESCRIPTOR_MAGIC:
        errors.append(f"{label} descriptor magic mismatch")
    profile_id, profile_rev, air_id, revision = struct.unpack_from("<4I", data, 8)
    if profile_id != DESCRIPTOR_PROFILE_ID:
        errors.append(f"{label} descriptor profile id mismatch")
    if profile_rev != DESCRIPTOR_PROFILE_REVISION:
        errors.append(f"{label} descriptor profile revision mismatch")
    if air_id != 10:
        errors.append(f"{label} descriptor air id mismatch")
    if revision != air_revision:
        errors.append(f"{label} descriptor air revision mismatch")
    return errors


def _validate_fixture_files(
    fixture_root: Path,
    top_names: set[str],
    per_dir: dict[str, set[str]],
    meta_by_slot: dict[tuple[str, str], dict[str, Any]],
    manifest_present: bool,
    errors: list[str],
) -> None:
    file_data: dict[str, bytes] = {}
    for entry_name in ("v1", "v2"):
        for kind in KINDS:
            rel = EXPECTED_FILES[entry_name][kind]
            parts = rel.split("/")
            name_in_dir = parts[1]
            present = (
                top_names is not None
                and name_in_dir in per_dir.get(entry_name, set())
            )
            if not present:
                continue
            data = _read_regular(fixture_root / rel, rel, errors)
            if data is None:
                continue
            file_data[rel] = data
            actual_size = len(data)
            actual_sha = _sha256_bytes(data)

            expected_size = EXPECTED_SIZES[rel]
            if actual_size != expected_size:
                errors.append(
                    f"{rel}: size mismatch: got {actual_size}, expected {expected_size}"
                )

            if manifest_present:
                meta = meta_by_slot.get((entry_name, kind))
                if meta is not None:
                    if meta.get("bytes") != actual_size:
                        errors.append(f"{rel}: size does not match manifest")
                    if meta.get("sha256") != actual_sha:
                        errors.append(f"{rel}: sha256 does not match manifest")

            if rel in PINNED_V1_SHA256:
                if actual_sha != PINNED_V1_SHA256[rel]:
                    errors.append(
                        f"{rel}: v1 historical fixture hash is immutable (sha256 mismatch)"
                    )
            if rel == EXPECTED_FILES["v2"]["descriptor"]:
                if actual_sha != PINNED_DESCRIPTOR_SHA256["v2"]:
                    errors.append(
                        f"{rel}: v2 descriptor digest pin mismatch (sha256 mismatch)"
                    )

    for entry_name in ("v1", "v2"):
        desc_rel = EXPECTED_FILES[entry_name]["descriptor"]
        digest_rel = EXPECTED_FILES[entry_name]["descriptor_digest"]
        descriptor = file_data.get(desc_rel)
        digest_text = file_data.get(digest_rel)
        if descriptor is not None:
            errors.extend(
                _descriptor_header_errors(
                    desc_rel, descriptor, EXPECTED_ENTRIES[entry_name]["air_revision"]
                )
            )
            desc_sha = _sha256_bytes(descriptor)
            if desc_sha != PINNED_DESCRIPTOR_DIGEST[entry_name]:
                errors.append(
                    f"{desc_rel}: {entry_name} descriptor digest does not match pinned value"
                )
        if digest_text is not None:
            if not DIGEST_TEXT_RE.fullmatch(digest_text):
                errors.append(
                    f"{digest_rel}: descriptor digest must be 64 lowercase hex + newline"
                )
            if descriptor is not None:
                desc_sha = _sha256_bytes(descriptor)
                expected_text = f"{desc_sha}\n".encode("ascii")
                if digest_text != expected_text:
                    errors.append(
                        f"{digest_rel}: descriptor digest text does not match descriptor sha256"
                    )
            manifest_meta = meta_by_slot.get((entry_name, DIGEST_KIND))
            if manifest_meta is not None and isinstance(manifest_meta.get("hex"), str):
                expected_from_manifest = f"{manifest_meta['hex']}\n".encode("ascii")
                if digest_text != expected_from_manifest:
                    errors.append(
                        f"{digest_rel}: descriptor digest text does not match manifest hex"
                    )


def _effective_tracking_token(
    repo_root: Path,
    fixture_root: Path,
    mode: str,
    tracked_inventory: Path | None,
    git_executable: str,
    errors: list[str],
) -> str:
    if mode not in {"auto", "git", "snapshot"}:
        errors.append(f"mode must be auto, git or snapshot (got {_safe(mode)})")
        return "content-only"

    is_git = _is_git_worktree(repo_root, git_executable)
    if mode == "git":
        if not is_git:
            errors.append(
                "mode=git requires a Git work tree (git rev-parse --is-inside-work-tree failed)"
            )
            return "git"
        _check_git_tracked(repo_root, fixture_root, git_executable, errors)
        if tracked_inventory is not None:
            _check_tracked_inventory(
                repo_root, fixture_root, tracked_inventory, errors
            )
            return "git+inventory"
        return "git"

    if mode == "snapshot":
        if tracked_inventory is None:
            errors.append("mode=snapshot requires --tracked-inventory PATH")
            return "inventory"
        _check_tracked_inventory(repo_root, fixture_root, tracked_inventory, errors)
        return "inventory"

    # auto
    if is_git:
        _check_git_tracked(repo_root, fixture_root, git_executable, errors)
        if tracked_inventory is not None:
            _check_tracked_inventory(
                repo_root, fixture_root, tracked_inventory, errors
            )
            return "git+inventory"
        return "git"
    if tracked_inventory is not None:
        _check_tracked_inventory(repo_root, fixture_root, tracked_inventory, errors)
        return "inventory"
    return "content-only"


def _is_git_worktree(repo_root: Path, git_executable: str) -> bool:
    try:
        proc = subprocess.run(
            [
                git_executable,
                "-C",
                str(repo_root),
                "rev-parse",
                "--is-inside-work-tree",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def _fixture_relative_to_repo(
    repo_root: Path,
    fixture_root: Path,
    errors: list[str],
) -> str | None:
    try:
        rel = fixture_root.resolve().relative_to(repo_root.resolve())
    except (OSError, ValueError):
        errors.append(
            "fixture root must be inside the repository root for tracked-source checks"
        )
        return None
    rel_posix = rel.as_posix()
    return "" if rel_posix == "." else rel_posix


def _check_git_tracked(
    repo_root: Path,
    fixture_root: Path,
    git_executable: str,
    errors: list[str],
) -> None:
    fixture_rel = _fixture_relative_to_repo(repo_root, fixture_root, errors)
    if fixture_rel is None:
        return
    expected_rel_paths = [MANIFEST_FILE, *EXPECTED_DISPLAY_ORDER]
    for rel in expected_rel_paths:
        repo_rel = f"{fixture_rel}/{rel}" if fixture_rel else rel
        try:
            proc = subprocess.run(
                [
                    git_executable,
                    "-C",
                    str(repo_root),
                    "ls-files",
                    "--error-unmatch",
                    "--",
                    repo_rel,
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            errors.append(
                f"{_safe(rel)}: cannot run git ls-files --error-unmatch for tracked check"
            )
            return
        if proc.returncode != 0:
            errors.append(f"{_safe(rel)}: fixture file is not tracked by git")


def _check_tracked_inventory(
    repo_root: Path,
    fixture_root: Path,
    inventory_path: Path,
    errors: list[str],
) -> None:
    fixture_rel = _fixture_relative_to_repo(repo_root, fixture_root, errors)
    if fixture_rel is None:
        return

    inv_path = inventory_path
    if not inv_path.is_absolute():
        inv_path = repo_root / inv_path
    st = _lstat_entry(inv_path, "tracked inventory", errors)
    if st is None:
        return
    if stat.S_ISLNK(st.st_mode):
        errors.append("tracked inventory: symlink file rejected")
        return
    if not stat.S_ISREG(st.st_mode):
        errors.append("tracked inventory: not a regular file")
        return
    if st.st_size > MAX_MANIFEST_BYTES:
        errors.append("tracked inventory: file too large")
        return
    try:
        raw = inv_path.read_bytes()
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        reason = getattr(exc, "strerror", None) or exc.__class__.__name__
        errors.append(f"tracked inventory: cannot read: {_safe(reason)}")
        return

    prefix = f"{fixture_rel}/" if fixture_rel else ""
    expected_rel_paths = {
        f"{prefix}{rel}" for rel in (MANIFEST_FILE, *EXPECTED_DISPLAY_ORDER)
    }
    prefix_display = prefix if prefix else ""
    present: set[str] = set()
    duplicates: set[str] = set()
    extras: set[str] = set()
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        if "\x00" in line or line.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", line):
            errors.append(
                f"tracked inventory: malformed absolute/path entry at line {line_no}"
            )
            continue
        if ".." in Path(line).parts:
            errors.append(
                f"tracked inventory: parent escape entry rejected at line {line_no}"
            )
            continue
        if prefix_display and not line.startswith(prefix_display):
            continue
        if line in present:
            duplicates.add(line)
            continue
        present.add(line)
        if line not in expected_rel_paths:
            extras.add(line)

    for rel in sorted(expected_rel_paths - present):
        display = rel[len(prefix) :] if prefix and rel.startswith(prefix) else rel
        errors.append(f"{_safe(display)}: missing from tracked inventory")
    for rel in sorted(extras):
        display = rel[len(prefix) :] if prefix and rel.startswith(prefix) else rel
        errors.append(f"{_safe(display)}: unexpected entry in tracked inventory")
    for rel in sorted(duplicates):
        display = rel[len(prefix) :] if prefix and rel.startswith(prefix) else rel
        errors.append(f"{_safe(display)}: duplicate entry in tracked inventory")


def preflight_details(
    repo_root: Path | str,
    fixture_root: Path | str | None = None,
    *,
    mode: str = "auto",
    tracked_inventory: Path | str | None = None,
    git_executable: str = "git",
) -> tuple[list[str], str]:
    """Validate the FRI fixture tree and return (errors, tracking_mode)."""
    errors: list[str] = []
    repo_root_path = Path(os.path.abspath(str(repo_root)))
    if fixture_root is None:
        fixture_path = repo_root_path / DEFAULT_FIXTURE_RELATIVE
    else:
        fixture_path = Path(fixture_root)
        if not fixture_path.is_absolute():
            fixture_path = repo_root_path / fixture_path
        fixture_path = Path(os.path.abspath(str(fixture_path)))
    inventory_path = Path(tracked_inventory) if tracked_inventory is not None else None

    layout = _scan_fixture_directories(fixture_path, errors)
    if layout is not None:
        top_names, per_dir = layout
        manifest_present = MANIFEST_FILE in top_names
        meta_by_slot: dict[tuple[str, str], dict[str, Any]] = {}
        if manifest_present:
            manifest_path = fixture_path / MANIFEST_FILE
            manifest_raw = _read_regular(manifest_path, MANIFEST_FILE, errors)
            if manifest_raw is not None:
                if _sha256_bytes(manifest_raw) != MANIFEST_SHA256:
                    errors.append(
                        "manifest.json: sha256 mismatch (expected fixed manifest pin)"
                    )
                manifest = _parse_manifest(manifest_raw, errors)
                if manifest is not None:
                    meta_by_slot, _ = _validate_manifest_structure(manifest, errors)
        _validate_fixture_files(
            fixture_path,
            top_names,
            per_dir,
            meta_by_slot,
            manifest_present,
            errors,
        )

    tracking_mode = _effective_tracking_token(
        repo_root_path,
        fixture_path,
        mode,
        inventory_path,
        git_executable,
        errors,
    )
    return errors, tracking_mode


def check(
    repo_root: Path | str,
    fixture_root: Path | str | None = None,
    *,
    mode: str = "auto",
    tracked_inventory: Path | str | None = None,
    git_executable: str = "git",
) -> list[str]:
    """Return a list of fail-closed preflight errors (empty means PASS)."""
    errors, _ = preflight_details(
        repo_root,
        fixture_root,
        mode=mode,
        tracked_inventory=tracked_inventory,
        git_executable=git_executable,
    )
    return errors


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Fail-closed preflight for tests/fixtures/halo2_kzg_migration/fri "
            "(manifest, public fixture bytes/hashes/pins, tracked-source proof). "
            "Never prints fixture contents."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=DEFAULT_REPO_ROOT,
        help="repository root (default: parent directory of ci/)",
    )
    parser.add_argument(
        "--fixture-root",
        type=Path,
        default=None,
        help=(
            "FRI fixture directory (default: <repo-root>/"
            "tests/fixtures/halo2_kzg_migration/fri; relative paths resolve "
            "against --repo-root)"
        ),
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "git", "snapshot"),
        default="auto",
        help=(
            "tracked-source mode: auto uses git when in a work tree and "
            "content-only otherwise; git requires tracked files; snapshot "
            "requires --tracked-inventory"
        ),
    )
    parser.add_argument(
        "--tracked-inventory",
        type=Path,
        default=None,
        help=(
            "newline-separated repo-root-relative paths from git ls-files; "
            "proves the exact expected fixture file set in non-Git snapshots"
        ),
    )
    args = parser.parse_args(argv)
    errors, tracking_mode = preflight_details(
        args.repo_root,
        args.fixture_root,
        mode=args.mode,
        tracked_inventory=args.tracked_inventory,
    )
    if errors:
        for error in errors:
            print(f"FRI_FIXTURE_PREFLIGHT_ERROR: {error}", file=sys.stderr)
        print(
            f"FRI_FIXTURE_PREFLIGHT FAIL errors={len(errors)} mode={args.mode} "
            f"tracking={tracking_mode}",
            file=sys.stderr,
        )
        return 1
    fixture_display = (
        str(args.fixture_root)
        if args.fixture_root is not None
        else str(DEFAULT_FIXTURE_RELATIVE)
    )
    print(
        "FRI_FIXTURE_PREFLIGHT PASS "
        f"fixture={_safe(fixture_display)} files=8+manifest "
        f"entries=v1(historical,air=10,rev=1),v2(current,air=10,rev=2) "
        f"mode={args.mode} tracking={tracking_mode}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
