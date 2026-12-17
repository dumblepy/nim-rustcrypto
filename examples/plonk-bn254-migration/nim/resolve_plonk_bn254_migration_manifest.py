#!/usr/bin/env python3
"""Fail-closed consumer-manifest resolver for the PLONK/BN254 migration example.

This is example-local: it resolves the consumer-owned staticlib manifests under
`examples/plonk-bn254-migration/nim/` and never reads or edits the core
`rustcrypto-ffi` archive manifest.  The Nim link module consumes the printed
`{.passL.}` argument through this resolver so applications never pass archive
paths, `--passL`, or `--whole-archive`.

SchemaVersion 2 (generated local manifest) is required for
`wasm32-unknown-unknown`: it records measured archive size/SHA-256, target,
profile, and root ownership, all of which are verified fail-closed here.
SchemaVersion 1 manifests are retained only for the pre-existing Native/WASI
prover/verify-only workflows and are rejected for Bare Wasm.

Usage:
  python3 resolve_plonk_bn254_migration_manifest.py <manifest.json> --target TARGET
      [--profile PROFILE] [--require-root SYMBOL ...]
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from typing import NoReturn

MANIFEST_KIND = "example-local-consumer-staticlib"
PACKAGE = "plonk-bn254-migration"
TARGET_BARE = "wasm32-unknown-unknown"
PROFILE_BARE = "plonk-bn254-migration-verify-only"
ARCHIVE_PROFILE = "verify-only"
ARCHIVE_ID = "plonk_bn254_migration_verifyonly"
ARCHIVE_FILE = "libplonk_bn254_migration.a"

VERIFICATION_ROOTS = sorted(
    [
        "zakura_plonk_bn254_add_prepare",
        "zakura_plonk_bn254_add_verify",
        "zakura_plonk_bn254_add_verify_pinned",
        "zakura_plonk_bn254_add_instances",
        "zakura_plonk_bn254_mul_add_prepare",
        "zakura_plonk_bn254_mul_add_verify",
        "zakura_plonk_bn254_mul_add_verify_pinned",
        "zakura_plonk_bn254_mul_add_instances",
        "zakura_plonk_bn254_u128_prepare",
        "zakura_plonk_bn254_u128_verify",
        "zakura_plonk_bn254_u128_verify_pinned",
        "zakura_plonk_bn254_u128_instances",
    ]
)
PROVE_STUB_ROOTS = sorted(
    [
        "zakura_plonk_bn254_add_prove",
        "zakura_plonk_bn254_mul_add_prove",
        "zakura_plonk_bn254_u128_prove",
    ]
)
CONSUMER_ROOTS = sorted(VERIFICATION_ROOTS + PROVE_STUB_ROOTS)
SHARED_ROOTS = ["rustcrypto_zakura_release"]
EXPECTED_ROOT_OWNERS = sorted(CONSUMER_ROOTS + SHARED_ROOTS)

FORBIDDEN_ARCHIVE_PATTERN = re.compile(
    r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|Prover|random_cb)"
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
    print(f"plonk-bn254-migration manifest error: {message}", file=sys.stderr)
    raise SystemExit(1)


def parse_args(argv: list[str]) -> tuple[str, str, str | None, list[str]]:
    if not argv:
        fail(
            "usage: resolve_plonk_bn254_migration_manifest.py <manifest.json> "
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


def validate_flags(flags: object) -> list[str]:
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
    return result


def exact_sorted_string_list(value: object, expected: list[str], what: str) -> None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        fail(f"{what} must be a string list")
    if value != expected:
        missing = sorted(set(expected) - set(value))
        extra = sorted(set(value) - set(expected))
        fail(f"{what} mismatch: missing={missing} extra={extra}")


def resolve_v2(
    manifest_path: str,
    manifest: dict,
    requested_target: str,
    requested_profile: str | None,
    require_roots: list[str],
) -> tuple[str, list[str]]:
    if manifest.get("manifestKind") != MANIFEST_KIND:
        fail(f"schemaVersion 2 manifestKind must be {MANIFEST_KIND!r}")
    if manifest.get("package") != PACKAGE:
        fail(f"schemaVersion 2 package must be {PACKAGE!r}")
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
    if requested_profile is not None and requested_profile not in (
        PROFILE_BARE,
        ARCHIVE_PROFILE,
    ):
        fail(
            f"profile mismatch: requested {requested_profile!r}, manifest declares "
            f"{PROFILE_BARE!r} ({ARCHIVE_PROFILE})"
        )
    if manifest.get("consumerFeatures") != [ARCHIVE_PROFILE]:
        fail(
            f"generated manifest consumerFeatures must be [{ARCHIVE_PROFILE!r}], "
            f"found {manifest.get('consumerFeatures')!r}"
        )

    archive = manifest.get("archive")
    if not isinstance(archive, dict):
        fail("generated manifest archive must be an object")
    archive_id = archive.get("id")
    if archive_id != ARCHIVE_ID:
        if isinstance(archive_id, str) and "prover" in archive_id.lower():
            fail(f"wrong prover archive id selected: {archive_id!r}")
        fail(f"archive id mismatch: expected {ARCHIVE_ID!r}, found {archive_id!r}")
    archive_file = archive.get("file")
    if not isinstance(archive_file, str) or not archive_file:
        fail("archive.file must be a non-empty string")
    if LEGACY_AGGREGATE_PATTERN.match(os.path.basename(archive_file)):
        fail(f"legacy aggregate archive is forbidden: {archive_file}")
    if (
        archive_file != ARCHIVE_FILE
        or "/" in archive_file
        or "\\" in archive_file
        or ".." in archive_file
        or any(c in archive_file for c in "\r\n\0")
    ):
        fail(
            f"archive file selection mismatch: expected {ARCHIVE_FILE!r}, "
            f"found {archive_file!r}"
        )
    if archive.get("profile") != ARCHIVE_PROFILE:
        fail(
            f"archive profile mismatch: expected {ARCHIVE_PROFILE!r}, found "
            f"{archive.get('profile')!r}"
        )
    if archive.get("features") != [ARCHIVE_PROFILE]:
        fail(
            f"archive features mismatch: expected [{ARCHIVE_PROFILE!r}], found "
            f"{archive.get('features')!r}"
        )

    declared_size = archive.get("size")
    if not isinstance(declared_size, int) or isinstance(declared_size, bool):
        fail("archive.size must be an integer")
    if declared_size <= 0:
        fail(f"archive.size must be positive, found {declared_size}")
    declared_sha = archive.get("sha256")
    if not isinstance(declared_sha, str) or not HEX64_PATTERN.match(declared_sha):
        fail("archive.sha256 must be 64 lowercase hex characters")

    ownership = archive.get("ownership")
    if not isinstance(ownership, dict):
        fail("archive.ownership must be an object")
    if ownership.get("archiveId") != ARCHIVE_ID:
        fail(
            f"ownership.archiveId mismatch: expected {ARCHIVE_ID!r}, found "
            f"{ownership.get('archiveId')!r}"
        )
    if ownership.get("profile") != ARCHIVE_PROFILE:
        fail(
            f"ownership.profile mismatch: expected {ARCHIVE_PROFILE!r}, found "
            f"{ownership.get('profile')!r}"
        )
    exact_sorted_string_list(
        ownership.get("verificationRoots"),
        VERIFICATION_ROOTS,
        "ownership.verificationRoots",
    )
    exact_sorted_string_list(
        ownership.get("proveStubRoots"),
        PROVE_STUB_ROOTS,
        "ownership.proveStubRoots",
    )
    exact_sorted_string_list(
        ownership.get("consumerRoots"),
        CONSUMER_ROOTS,
        "ownership.consumerRoots",
    )
    exact_sorted_string_list(
        ownership.get("sharedRoots"),
        SHARED_ROOTS,
        "ownership.sharedRoots",
    )
    root_owners = ownership.get("rootOwners")
    if not isinstance(root_owners, dict) or set(root_owners) != set(EXPECTED_ROOT_OWNERS):
        fail(
            "ownership.rootOwners must contain exactly the required roots "
            f"{EXPECTED_ROOT_OWNERS}, found "
            f"{sorted(root_owners) if isinstance(root_owners, dict) else root_owners!r}"
        )
    for symbol, owner in root_owners.items():
        if owner != ARCHIVE_ID:
            fail(
                f"ownership.rootOwners[{symbol!r}] has wrong archive {owner!r}; "
                f"expected {ARCHIVE_ID!r}"
            )
        if FORBIDDEN_ARCHIVE_PATTERN.search(symbol):
            fail(f"forbidden prover/PK/secret-RNG symbol in ownership: {symbol!r}")
        if symbol.endswith("_prove") and symbol not in PROVE_STUB_ROOTS:
            fail(f"unexpected additional prove root in ownership: {symbol!r}")
    for required_root in require_roots:
        if required_root not in root_owners or root_owners[required_root] != ARCHIVE_ID:
            fail(f"required root missing or owned by wrong archive: {required_root}")

    flags = validate_flags(manifest.get("systemLinkFlags", []))
    resolved = os.path.normpath(os.path.join(os.path.dirname(manifest_path), archive_file))
    if not os.path.isfile(resolved):
        fail(f"archive missing: {resolved} (generate the local manifest from a built archive)")
    actual_size = os.path.getsize(resolved)
    if actual_size <= 0:
        fail(f"archive is empty: {resolved}")
    if actual_size != declared_size:
        fail(
            f"archive size mismatch: manifest declares {declared_size} bytes, "
            f"on-disk is {actual_size} bytes at {resolved}"
        )
    actual_sha = sha256_file(resolved)
    if actual_sha != declared_sha:
        fail(
            f"archive checksum mismatch: manifest declares {declared_sha}, "
            f"on-disk is {actual_sha} at {resolved}"
        )
    return resolved, flags


def resolve_v1(
    manifest_path: str,
    manifest: dict,
    requested_target: str,
    requested_profile: str | None,
    require_roots: list[str],
) -> tuple[str, list[str]]:
    if requested_target == TARGET_BARE:
        fail(
            "schemaVersion 1 manifest has no measured sha256/size/ownership for "
            "wasm32-unknown-unknown; generate a schemaVersion 2 local manifest"
        )
    manifest_profile = manifest.get("profile")
    if requested_profile is not None:
        if not isinstance(manifest_profile, str) or not manifest_profile:
            fail("schemaVersion 1 manifest has no profile selection")
        if manifest_profile != requested_profile:
            fail(
                f"profile mismatch: requested {requested_profile!r}, manifest declares "
                f"{manifest_profile!r}"
            )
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
    if LEGACY_AGGREGATE_PATTERN.match(os.path.basename(archive)):
        fail(f"legacy aggregate archive is forbidden: {archive}")
    flags = validate_flags(entry.get("systemLinkFlags", []))
    if not isinstance(manifest.get("systemLinkFlags", []), list):
        fail("systemLinkFlags must be a string list")

    resolved = os.path.normpath(os.path.join(os.path.dirname(manifest_path), archive))
    if not os.path.isfile(resolved):
        hint = "cargo build --locked --release --lib"
        if requested_target == "wasm32-wasip1":
            hint = "cargo build --locked --release --target wasm32-wasip1 --lib"
        fail(f"archive missing: {resolved} (build with {hint})")
    if os.path.getsize(resolved) <= 0:
        fail(f"archive is empty: {resolved}")
    if not resolved.endswith(".a"):
        fail(f"archive must be a static archive (.a): {resolved}")
    if require_roots:
        fail("--require-root is only supported with schemaVersion 2 generated manifests")
    # Optional integrity fields are enforced when a v1 template provides them.
    declared_size = entry.get("size")
    if declared_size is not None:
        if not isinstance(declared_size, int) or declared_size <= 0:
            fail("entry.size must be a positive integer")
        if os.path.getsize(resolved) != declared_size:
            fail(f"archive size mismatch for {resolved}")
    declared_sha = entry.get("sha256")
    if declared_sha is not None:
        if not isinstance(declared_sha, str) or not HEX64_PATTERN.match(declared_sha):
            fail("entry.sha256 must be 64 lowercase hex characters")
        if sha256_file(resolved) != declared_sha:
            fail(f"archive checksum mismatch for {resolved}")
    return resolved, flags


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
    schema = manifest.get("schemaVersion")
    if schema == 2:
        resolved, flags = resolve_v2(
            manifest_path, manifest, requested_target, requested_profile, require_roots
        )
    elif schema == 1:
        resolved, flags = resolve_v1(
            manifest_path, manifest, requested_target, requested_profile, require_roots
        )
    else:
        fail(f"unsupported schemaVersion (expected 2 for generated local manifest): {schema!r}")

    print(" ".join([resolved, *flags]))


if __name__ == "__main__":
    main()
