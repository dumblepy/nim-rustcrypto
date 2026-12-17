#!/usr/bin/env python3
"""Generate the example-local manifest for the FRI migration Bare bundle.

The generated schemaVersion 2 manifest is intentionally example-local: it is
never installed into `src/rustcrypto`, never replaces the core rustcrypto-ffi
manifest, and never registers the consumer-owned `plonky3_app` roots into the
standard archive bundle. It records measured archive size/SHA-256, target,
profile, root ownership and link order for the two official
`plonky3-app-verify-only` archives copied into the local bundle directory.

Usage:
  python3 generate_halo2_kzg_migration_fri_manifest.py \
      --plonky3-app-archive PATH --common-archive PATH \
      --nm LLVM_NM --output DIR/manifest.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from typing import NoReturn

MANIFEST_KIND = "example-local-plonky3-bundle"
PACKAGE = "plonky3-external-air"
PACKAGE_VERSION = "0.1.0"
TARGET = "wasm32-unknown-unknown"
PROFILE = "plonky3-app-verify-only"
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

FORBIDDEN_ARCHIVE_PATTERN = re.compile(
    r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|"
    r"random_cb|prove_entry|rustcrypto_plonky3_app_prove|"
    r"rustcrypto_plonky3_prove|rustcrypto_fresh_air_prove)"
)
LEGACY_AGGREGATE_PATTERN = re.compile(r"^librust_crypto_ffi(?:\.a|-.+\.a)$")


def fail(message: str) -> NoReturn:
    print(f"fri-bare-manifest generator error: {message}", file=sys.stderr)
    raise SystemExit(1)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plonky3-app-archive", required=True, type=pathlib.Path)
    parser.add_argument("--common-archive", required=True, type=pathlib.Path)
    parser.add_argument("--nm", required=True, type=pathlib.Path)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    parser.add_argument("--target", default=TARGET)
    parser.add_argument("--profile", default=PROFILE)
    return parser.parse_args(argv)


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def scan_archive(nm: pathlib.Path, archive: pathlib.Path, label: str) -> set[str]:
    if not nm.is_file():
        fail(f"llvm-nm tool is missing: {nm}")
    result = subprocess.run(
        [str(nm), "--defined-only", str(archive)],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        fail(f"llvm-nm failed for {label} (exit {result.returncode}): {result.stderr.strip()}")
    roots: set[str] = set()
    forbidden: list[str] = []
    for raw in result.stdout.splitlines():
        line = raw.strip()
        if not line or line.endswith(":"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        symbol = parts[-1].removeprefix("_")
        if FORBIDDEN_ARCHIVE_PATTERN.search(line):
            forbidden.append(symbol)
        if symbol.startswith("rustcrypto_"):
            roots.add(symbol)
    if forbidden:
        fail(
            f"{label} contains forbidden prover/PK/secret-RNG roots: "
            f"{sorted(set(forbidden))[:8]}"
        )
    return roots


def main() -> None:
    args = parse_args(sys.argv[1:])
    if args.target != TARGET:
        fail(f"unsupported target {args.target!r}; expected {TARGET!r}")
    if args.profile != PROFILE:
        fail(f"unsupported manifest profile {args.profile!r}; expected {PROFILE!r}")

    input_paths = {
        PLONKY3_APP_ID: args.plonky3_app_archive.resolve(),
        COMMON_ID: args.common_archive.resolve(),
    }
    expected_files = {PLONKY3_APP_ID: PLONKY3_APP_FILE, COMMON_ID: COMMON_FILE}
    for archive_id, path in input_paths.items():
        if not path.is_file():
            fail(f"{archive_id} archive source is missing: {path}")
        if path.stat().st_size <= 0:
            fail(f"{archive_id} archive source is empty: {path}")
        if LEGACY_AGGREGATE_PATTERN.match(path.name):
            fail(f"legacy aggregate archive is forbidden: {path}")
        if path.name != expected_files[archive_id]:
            fail(
                f"{archive_id} archive file name {path.name!r} does not match "
                f"expected {expected_files[archive_id]!r}"
            )

    nm = args.nm.resolve()
    roots_by_id = {
        aid: scan_archive(nm, input_paths[aid], aid) for aid in LINK_ORDER
    }
    app_roots = roots_by_id[PLONKY3_APP_ID]
    if app_roots != set(VERIFICATION_ROOTS):
        missing = sorted(set(VERIFICATION_ROOTS) - app_roots)
        extra = sorted(app_roots - set(VERIFICATION_ROOTS))
        fail(f"plonky3_app verify-only roots mismatch: missing={missing} extra={extra}")
    if roots_by_id[COMMON_ID]:
        fail(
            "common archive unexpectedly defines rustcrypto_* ABI roots: "
            f"{sorted(roots_by_id[COMMON_ID])[:8]}"
        )
    if not set(VERIFICATION_ROOTS) <= app_roots:
        fail("missing required verify-only roots")

    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    copies: dict[str, tuple[pathlib.Path, int, str]] = {}
    for archive_id in LINK_ORDER:
        source = input_paths[archive_id]
        destination = output.parent / expected_files[archive_id]
        if destination != source:
            if destination.is_symlink() or destination.exists():
                destination.unlink()
            shutil.copyfile(source, destination)
        if not destination.is_file() or destination.stat().st_size <= 0:
            fail(f"generated archive copy missing or empty: {destination}")
        source_size = source.stat().st_size
        source_sha = sha256_file(source)
        size = destination.stat().st_size
        digest = sha256_file(destination)
        if size != source_size or digest != source_sha:
            fail(f"copied {archive_id} archive bytes differ from measured source")
        copies[archive_id] = (destination, size, digest)

    root_owners = {root: PLONKY3_APP_ID for root in VERIFICATION_ROOTS}
    ownership = {
        "archiveIds": list(LINK_ORDER),
        "consumerRoots": list(VERIFICATION_ROOTS),
        "sharedRoots": [],
        "rootOwners": root_owners,
    }
    archives = {}
    for archive_id in LINK_ORDER:
        destination, size, digest = copies[archive_id]
        archives[archive_id] = {
            "id": archive_id,
            "file": expected_files[archive_id],
            "size": size,
            "sha256": digest,
            "profile": PROFILE,
            "features": [USER_FEATURE],
            "dependencies": ["common"] if archive_id == PLONKY3_APP_ID else [],
            "symbols": sorted(roots_by_id[archive_id]),
        }
    manifest = {
        "schemaVersion": 2,
        "manifestKind": MANIFEST_KIND,
        "package": PACKAGE,
        "packageVersion": PACKAGE_VERSION,
        "description": (
            "Generated example-local manifest for the consumer-owned Plonky3 FRI "
            "migration verify-only Bare link bundle. Records measured archive "
            "size, SHA-256, target, profile, root ownership and link order. Not "
            "the core rustcrypto-ffi manifest and never installed into src/rustcrypto."
        ),
        "generator": (
            "examples/plonky3-external-air/nim/"
            "generate_halo2_kzg_migration_fri_manifest.py"
        ),
        "target": TARGET,
        "profile": PROFILE,
        "consumerFeatures": [USER_FEATURE],
        "linkOrder": list(LINK_ORDER),
        "archives": archives,
        "symbolOwners": root_owners,
        "ownership": ownership,
        "systemLinkFlags": [],
    }
    temp_output = output.with_name(output.name + ".tmp")
    temp_output.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    os.replace(temp_output, output)
    print(
        f"generated FRI local manifest: {output} "
        f"plonky3_app={copies[PLONKY3_APP_ID][1]}B/{copies[PLONKY3_APP_ID][2]} "
        f"common={copies[COMMON_ID][1]}B/{copies[COMMON_ID][2]} "
        f"profile={PROFILE} target={TARGET} roots={len(root_owners)} "
        f"linkOrder={','.join(LINK_ORDER)}"
    )


if __name__ == "__main__":
    main()
