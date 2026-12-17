#!/usr/bin/env python3
"""Fail-closed local manifest resolver for the FRI migration Bare bundle.

This resolver is example-local and never reads or edits the core
`rustcrypto-ffi` manifest. It validates the generated schemaVersion 2
`example-local-plonky3-bundle` manifest (target, verify-only profile, archive
selection/id/file, measured size/SHA-256, root ownership and link order) and
prints the ordered archive paths for `{.passL.}`.

Usage:
  python3 resolve_halo2_kzg_migration_fri_manifest.py <manifest.json> \
      --target TARGET [--profile PROFILE] [--require-root SYMBOL ...]
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from typing import NoReturn

MANIFEST_KIND = "example-local-plonky3-bundle"
PACKAGE = "plonky3-external-air"
PACKAGE_VERSION = "0.1.0"
TARGET_BARE = "wasm32-unknown-unknown"
PROFILE_BARE = "plonky3-app-verify-only"
USER_FEATURE = "verify-only"

PLONKY3_APP_ID = "plonky3_app"
COMMON_ID = "common"
PLONKY3_APP_FILE = "librust_crypto_ffi_plonky3_app.a"
COMMON_FILE = "librust_crypto_ffi_common.a"
LINK_ORDER = [PLONKY3_APP_ID, COMMON_ID]

VERIFICATION_ROOTS = sorted(
    [
        "rustcrypto_plonky3_app_digest_len",
        "rustcrypto_plonky3_app_header_len",
        "rustcrypto_plonky3_app_inspect",
        "rustcrypto_plonky3_app_max_proof_len",
        "rustcrypto_plonky3_app_max_public_fields",
        "rustcrypto_plonky3_app_merkle",
        "rustcrypto_plonky3_app_profile_id",
        "rustcrypto_plonky3_app_profile_revision",
        "rustcrypto_plonky3_app_proof_validate",
        "rustcrypto_plonky3_app_public_values_validate",
        "rustcrypto_plonky3_app_sponge",
        "rustcrypto_plonky3_app_verify",
    ]
)

FORBIDDEN_ROOT_PATTERN = re.compile(
    r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|"
    r"random_cb|prove_entry|rustcrypto_plonky3_app_prove|"
    r"rustcrypto_plonky3_prove|rustcrypto_fresh_air_prove)"
)
LEGACY_AGGREGATE_PATTERN = re.compile(r"^librust_crypto_ffi(?:\.a|-.+\.a)$")
HEX64_PATTERN = re.compile(r"^[0-9a-f]{64}$")
FORBIDDEN_LINK_FLAGS = {
    "--whole-archive",
    "-Wl,--whole-archive",
    "--no-gc-sections",
    "-Wl,--no-gc-sections",
    "--allow-undefined",
    "--import-undefined",
    "-Wl,--allow-undefined",
    "-Wl,--import-undefined",
    "--start-group",
    "-Wl,--start-group",
}


def fail(message: str) -> NoReturn:
    print(f"fri-bare manifest error: {message}", file=sys.stderr)
    raise SystemExit(1)


def parse_args(argv: list[str]) -> tuple[str, str, str | None, list[str]]:
    if not argv:
        fail(
            "usage: resolve_halo2_kzg_migration_fri_manifest.py <manifest.json> "
            "--target TARGET [--profile PROFILE] [--require-root SYMBOL ...]"
        )
    manifest = None
    target = None
    profile = None
    require_roots: list[str] = []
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
        elif arg == "--profile":
            if index + 1 >= len(argv):
                fail("--profile requires a value")
            if profile is not None:
                fail("--profile specified more than once")
            profile = argv[index + 1]
            index += 2
        elif arg == "--require-root":
            if index + 1 >= len(argv):
                fail("--require-root requires a value")
            require_roots.append(argv[index + 1])
            index += 2
        elif arg.startswith("--"):
            fail(f"unknown option: {arg}")
        elif manifest is None:
            if not arg:
                fail("empty manifest path argument")
            manifest = arg
            index += 1
        else:
            fail(f"unexpected argument: {arg}")
    if manifest is None:
        fail("manifest path is required")
    if target is None:
        fail("--target is required (target selection is fail-closed)")
    if (
        not target
        or "/" in target
        or "\\" in target
        or ".." in target
        or any(c.isspace() for c in target)
    ):
        fail(f"invalid target name: {target!r}")
    if profile is not None and (
        not profile
        or "/" in profile
        or "\\" in profile
        or ".." in profile
        or any(c.isspace() for c in profile)
    ):
        fail(f"invalid profile name: {profile!r}")
    for root in require_roots:
        if not root or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", root):
            fail(f"invalid required root name: {root!r}")
    return manifest, target, profile, require_roots


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_link_flags(flags: object) -> list[str]:
    if not isinstance(flags, list) or not all(isinstance(flag, str) for flag in flags):
        fail("systemLinkFlags must be a string list")
    result: list[str] = []
    for flag in flags:
        if not flag or any(c.isspace() or c in "\0" for c in flag):
            fail(f"invalid systemLinkFlags entry: {flag!r}")
        if flag in FORBIDDEN_LINK_FLAGS:
            fail(f"forbidden whole-archive/duplicate-definition/undefined flag: {flag!r}")
        if flag.endswith(".a") or "--passL" in flag:
            fail(f"archive/passL override is forbidden in systemLinkFlags: {flag!r}")
        result.append(flag)
    if result:
        fail(f"example-local FRI bundle requires empty systemLinkFlags, found {result!r}")
    return result


def exact_string_list(value: object, expected: list[str], what: str) -> None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        fail(f"{what} must be a string list")
    if value != expected:
        missing = sorted(set(expected) - set(value))
        extra = sorted(set(value) - set(expected))
        fail(f"{what} mismatch: missing={missing} extra={extra}")


def main() -> None:
    manifest_arg, requested_target, requested_profile, require_roots = parse_args(
        sys.argv[1:]
    )
    manifest_path = os.path.abspath(manifest_arg)
    try:
        with open(manifest_path, encoding="utf-8") as handle:
            manifest = json.load(handle)
    except OSError as error:
        fail(f"cannot read {manifest_path}: {error}")
    except json.JSONDecodeError as error:
        fail(f"invalid JSON in {manifest_path}: {error}")

    if not isinstance(manifest, dict):
        fail("manifest must be a JSON object")
    if manifest.get("schemaVersion") != 2:
        fail(
            "unsupported schemaVersion (expected 2 for generated local manifest): "
            f"{manifest.get('schemaVersion')!r}"
        )
    if manifest.get("manifestKind") != MANIFEST_KIND:
        fail(f"schemaVersion 2 manifestKind must be {MANIFEST_KIND!r}")
    if manifest.get("package") != PACKAGE:
        fail(f"schemaVersion 2 package must be {PACKAGE!r}")
    if manifest.get("packageVersion") != PACKAGE_VERSION:
        fail(f"schemaVersion 2 packageVersion must be {PACKAGE_VERSION!r}")
    if not isinstance(manifest.get("description"), str) or not manifest["description"]:
        fail("schemaVersion 2 manifest missing description")

    manifest_target = manifest.get("target")
    if manifest_target != TARGET_BARE:
        fail(
            f"generated manifest target {manifest_target!r} is not the required "
            f"Bare target {TARGET_BARE!r}"
        )
    if requested_target != manifest_target:
        fail(
            f"target mismatch: requested {requested_target!r}, manifest declares "
            f"{manifest_target!r}"
        )
    if manifest.get("profile") != PROFILE_BARE:
        fail(
            f"generated manifest profile {manifest.get('profile')!r} is not "
            f"{PROFILE_BARE!r}"
        )
    if requested_profile is not None and requested_profile != PROFILE_BARE:
        fail(
            f"profile mismatch: requested {requested_profile!r}, manifest declares "
            f"{PROFILE_BARE!r}"
        )
    exact_string_list(
        manifest.get("consumerFeatures"), [USER_FEATURE], "consumerFeatures"
    )
    validate_link_flags(manifest.get("systemLinkFlags", []))
    exact_string_list(manifest.get("linkOrder"), LINK_ORDER, "linkOrder")

    archives = manifest.get("archives")
    if not isinstance(archives, dict):
        fail("generated manifest archives must be an object")
    if set(archives) != set(LINK_ORDER):
        fail(
            f"archive id set mismatch: expected {sorted(LINK_ORDER)}, "
            f"found {sorted(archives)}"
        )
    expected_files = {PLONKY3_APP_ID: PLONKY3_APP_FILE, COMMON_ID: COMMON_FILE}
    expected_deps = {PLONKY3_APP_ID: [COMMON_ID], COMMON_ID: []}
    expected_symbols = {PLONKY3_APP_ID: VERIFICATION_ROOTS, COMMON_ID: []}
    resolved: dict[str, str] = {}
    for archive_id in LINK_ORDER:
        entry = archives.get(archive_id)
        if not isinstance(entry, dict):
            fail(f"archive {archive_id!r} must be an object")
        if entry.get("id") != archive_id:
            if isinstance(entry.get("id"), str) and "prover" in entry["id"].lower():
                fail(f"wrong prover archive id selected: {entry.get('id')!r}")
            fail(f"archive id mismatch for {archive_id!r}: found {entry.get('id')!r}")
        file_name = entry.get("file")
        if not isinstance(file_name, str) or not file_name:
            fail(f"archive {archive_id!r} file must be a non-empty string")
        if LEGACY_AGGREGATE_PATTERN.match(os.path.basename(file_name)):
            fail(f"legacy aggregate archive is forbidden: {file_name}")
        if (
            file_name != expected_files[archive_id]
            or "/" in file_name
            or "\\" in file_name
            or ".." in file_name
            or any(c in file_name for c in "\r\n\0")
        ):
            fail(
                f"archive file selection mismatch for {archive_id!r}: expected "
                f"{expected_files[archive_id]!r}, found {file_name!r}"
            )
        if entry.get("profile") != PROFILE_BARE:
            fail(
                f"archive {archive_id!r} profile mismatch: expected {PROFILE_BARE!r}, "
                f"found {entry.get('profile')!r}"
            )
        exact_string_list(
            entry.get("features"), [USER_FEATURE], f"archive {archive_id} features"
        )
        exact_string_list(
            entry.get("dependencies"),
            expected_deps[archive_id],
            f"archive {archive_id} dependencies",
        )
        exact_string_list(
            entry.get("symbols"),
            expected_symbols[archive_id],
            f"archive {archive_id} symbols",
        )
        declared_size = entry.get("size")
        if not isinstance(declared_size, int) or isinstance(declared_size, bool):
            fail(f"archive {archive_id!r} size must be an integer")
        if declared_size <= 0:
            fail(f"archive {archive_id!r} size must be positive, found {declared_size}")
        declared_sha = entry.get("sha256")
        if not isinstance(declared_sha, str) or not HEX64_PATTERN.match(declared_sha):
            fail(f"archive {archive_id!r} sha256 must be 64 lowercase hex characters")

        archive_path = os.path.normpath(
            os.path.join(os.path.dirname(manifest_path), file_name)
        )
        if not os.path.isfile(archive_path):
            fail(f"archive missing: {archive_path}")
        actual_size = os.path.getsize(archive_path)
        if actual_size <= 0:
            fail(f"archive is empty: {archive_path}")
        if actual_size != declared_size:
            fail(
                f"archive size mismatch for {archive_id}: manifest declares "
                f"{declared_size} bytes, on-disk is {actual_size} bytes at {archive_path}"
            )
        actual_sha = sha256_file(archive_path)
        if actual_sha != declared_sha:
            fail(
                f"archive checksum mismatch for {archive_id}: manifest declares "
                f"{declared_sha}, on-disk is {actual_sha} at {archive_path}"
            )
        resolved[archive_id] = archive_path

    symbol_owners = manifest.get("symbolOwners")
    expected_owners = {root: PLONKY3_APP_ID for root in VERIFICATION_ROOTS}
    if symbol_owners != expected_owners:
        fail("symbolOwners must contain exactly the required verifier roots owned by plonky3_app")
    ownership = manifest.get("ownership")
    if not isinstance(ownership, dict):
        fail("manifest ownership must be an object")
    exact_string_list(
        ownership.get("archiveIds"), LINK_ORDER, "ownership.archiveIds"
    )
    exact_string_list(
        ownership.get("consumerRoots"),
        VERIFICATION_ROOTS,
        "ownership.consumerRoots",
    )
    exact_string_list(ownership.get("sharedRoots"), [], "ownership.sharedRoots")
    if ownership.get("rootOwners") != expected_owners:
        fail("ownership.rootOwners mismatch with required verifier roots")
    for root, owner in expected_owners.items():
        if FORBIDDEN_ROOT_PATTERN.search(root) or FORBIDDEN_ROOT_PATTERN.search(owner):
            fail(f"forbidden prover/PK/secret-RNG symbol in ownership: {root!r}")
        if owner != PLONKY3_APP_ID:
            fail(f"required root owned by wrong archive: {root!r} -> {owner!r}")
    for required_root in require_roots:
        if required_root not in expected_owners:
            fail(f"required root missing: {required_root}")
    if not set(VERIFICATION_ROOTS) <= set(expected_owners):
        fail("required verifier roots are incomplete")

    print(" ".join(resolved[archive_id] for archive_id in LINK_ORDER))


if __name__ == "__main__":
    main()
