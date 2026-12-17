#!/usr/bin/env python3
"""Generate the example-local manifest for a PLONK/BN254 migration staticlib.

The generated schemaVersion 2 manifest records the measured archive size and
SHA-256, the selected target/profile, and the measured consumer/shared root
ownership.  It is intentionally example-local: it is never installed into
`src/rustcrypto`, never written as the core `rustcrypto-ffi` manifest, and it
does not register consumer-owned roots into the standard archive bundle.

Usage:
  python3 generate_plonk_bn254_migration_manifest.py \
      --archive PATH --nm LLVM_NM --output DIR/manifest.json \
      [--target wasm32-unknown-unknown] \
      [--profile plonk-bn254-migration-verify-only] \
      [--archive-profile verify-only] \
      [--archive-id plonk_bn254_migration_verifyonly]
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

MANIFEST_KIND = "example-local-consumer-staticlib"
PACKAGE = "plonk-bn254-migration"
PACKAGE_VERSION = "0.1.0"
TARGET = "wasm32-unknown-unknown"
PROFILE = "plonk-bn254-migration-verify-only"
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

# High-confidence prover/PK/secret-RNG internals must never appear in a
# generated verify-only manifest archive.
FORBIDDEN_ARCHIVE_PATTERN = re.compile(
    r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|Prover|random_cb)"
)

LEGACY_AGGREGATE_PATTERN = re.compile(r"^librust_crypto_ffi(?:\.a|-.+\.a)$")


def fail(message: str) -> NoReturn:
    print(f"plonk-bn254-migration manifest generator error: {message}", file=sys.stderr)
    raise SystemExit(1)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=pathlib.Path)
    parser.add_argument("--nm", required=True, type=pathlib.Path)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    parser.add_argument("--target", default=TARGET)
    parser.add_argument("--profile", default=PROFILE)
    parser.add_argument("--archive-profile", default=ARCHIVE_PROFILE)
    parser.add_argument("--archive-id", default=ARCHIVE_ID)
    return parser.parse_args(argv)


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def scan_archive_symbols(nm: pathlib.Path, archive: pathlib.Path) -> tuple[set[str], set[str]]:
    if not nm.is_file():
        fail(f"llvm-nm tool is missing: {nm}")
    result = subprocess.run(
        [str(nm), "--defined-only", str(archive)],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        fail(f"llvm-nm failed (exit {result.returncode}): {result.stderr.strip()}")
    defined: set[str] = set()
    forbidden_head: list[str] = []
    for raw in result.stdout.splitlines():
        line = raw.strip()
        if not line or line.endswith(":"):
            continue
        if FORBIDDEN_ARCHIVE_PATTERN.search(line):
            forbidden_head.append(line.split()[-1])
        parts = line.split()
        if len(parts) < 2:
            continue
        symbol_type = parts[-2]
        symbol_name = parts[-1]
        if symbol_type in {"U", "w", "v"}:
            continue
        defined.add(symbol_name.removeprefix("_"))
    if forbidden_head:
        preview = sorted(set(forbidden_head))[:8]
        fail(f"wrong/prover archive contains forbidden prover/PK/secret-RNG symbols: {preview}")
    return defined, set(forbidden_head)


def main() -> None:
    args = parse_args(sys.argv[1:])
    if args.target != TARGET:
        fail(f"unsupported target {args.target!r}; expected {TARGET!r}")
    if args.profile != PROFILE:
        fail(f"unsupported manifest profile {args.profile!r}; expected {PROFILE!r}")
    if args.archive_profile != ARCHIVE_PROFILE:
        fail(
            f"unsupported archive profile {args.archive_profile!r}; expected {ARCHIVE_PROFILE!r}"
        )
    if args.archive_id != ARCHIVE_ID:
        fail(f"unsupported archive id {args.archive_id!r}; expected {ARCHIVE_ID!r}")

    archive_source = args.archive.resolve()
    if not archive_source.is_file():
        fail(f"archive source is missing: {archive_source}")
    if archive_source.stat().st_size <= 0:
        fail(f"archive source is empty: {archive_source}")
    if LEGACY_AGGREGATE_PATTERN.match(archive_source.name):
        fail(f"legacy aggregate archive is forbidden: {archive_source}")

    nm = args.nm.resolve()
    defined, _ = scan_archive_symbols(nm, archive_source)
    consumer_actual = {symbol for symbol in defined if symbol.startswith("zakura_plonk_bn254_")}
    if consumer_actual != set(CONSUMER_ROOTS):
        missing = sorted(set(CONSUMER_ROOTS) - consumer_actual)
        extra = sorted(consumer_actual - set(CONSUMER_ROOTS))
        fail(
            f"archive consumer roots mismatch: missing={missing} extra={extra}"
        )
    for required in VERIFICATION_ROOTS + PROVE_STUB_ROOTS + SHARED_ROOTS:
        if required not in defined:
            fail(f"archive is missing required root: {required}")

    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    destination = output.parent / ARCHIVE_FILE
    if destination != archive_source:
        if destination.is_symlink() or destination.exists():
            destination.unlink()
        shutil.copyfile(archive_source, destination)
    if not destination.is_file() or destination.stat().st_size <= 0:
        fail(f"generated archive copy missing or empty: {destination}")
    source_size = archive_source.stat().st_size
    source_sha = sha256_file(archive_source)
    size = destination.stat().st_size
    digest = sha256_file(destination)
    if size != source_size or digest != source_sha:
        fail("copied archive bytes differ from measured source archive")

    root_owners = {
        symbol: ARCHIVE_ID
        for symbol in sorted(CONSUMER_ROOTS + SHARED_ROOTS)
    }
    manifest = {
        "schemaVersion": 2,
        "manifestKind": MANIFEST_KIND,
        "package": PACKAGE,
        "packageVersion": PACKAGE_VERSION,
        "description": (
            "Generated example-local manifest for the consumer-owned Halo2 KZG "
            "migration verify-only staticlib. Records measured archive size, "
            "SHA-256, target/profile, and root ownership. Not the core "
            "rustcrypto-ffi manifest and never installed into src/rustcrypto."
        ),
        "generator": "examples/plonk-bn254-migration/nim/generate_plonk_bn254_migration_manifest.py",
        "target": TARGET,
        "profile": PROFILE,
        "consumerFeatures": [ARCHIVE_PROFILE],
        "archive": {
            "id": ARCHIVE_ID,
            "file": ARCHIVE_FILE,
            "size": size,
            "sha256": digest,
            "profile": ARCHIVE_PROFILE,
            "features": [ARCHIVE_PROFILE],
            "ownership": {
                "archiveId": ARCHIVE_ID,
                "profile": ARCHIVE_PROFILE,
                "rootOwners": root_owners,
                "consumerRoots": list(CONSUMER_ROOTS),
                "verificationRoots": list(VERIFICATION_ROOTS),
                "proveStubRoots": list(PROVE_STUB_ROOTS),
                "sharedRoots": list(SHARED_ROOTS),
            },
        },
        "systemLinkFlags": [],
    }
    temp_output = output.with_name(output.name + ".tmp")
    temp_output.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    os.replace(temp_output, output)
    print(
        f"generated local manifest: {output} archive={destination} "
        f"bytes={size} sha256={digest} profile={PROFILE} target={TARGET} "
        f"consumer_roots={len(CONSUMER_ROOTS)} shared_roots={len(SHARED_ROOTS)}"
    )


if __name__ == "__main__":
    main()
