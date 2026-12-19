#!/usr/bin/env python3
"""Fail-closed validation and aggregation of target build artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile


TARGET_PRODUCTS = {
    "linux-x86_64": ("standard", "lean", "zakura", "bn254"),
    "wasm32-unknown-unknown": ("standard", "zakura", "bn254"),
    "wasm32-wasip1": ("standard", "zakura", "bn254"),
    "macos-arm64": ("standard", "bn254"),
}
POLICY = {
    "standard": ("release", "standard", [], False),
    "lean": ("release", "lean", ["full", "lean-sphincs", "lean-vm", "lean-xmss"], False),
    "zakura": ("release", "zakura", ["full", "zakura"], False),
    "bn254": ("bn254", "bn254", ["bn254", "minimal"], True),
}
ARCHIVE_CONFIG = Path(__file__).resolve().parents[1] / "rustcrypto-ffi/tools/archives.json"
REPO_ROOT = ARCHIVE_CONFIG.parents[2]


class ContractError(RuntimeError):
    pass


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def expected_name(product: str, version: str, target: str) -> str:
    if product == "standard":
        return f"rustcrypto-ffi-v{version}-{target}.tar.gz"
    return f"rustcrypto-ffi-{product}-v{version}-{target}.tar.gz"


def canonical_archive_ids(product: str) -> set[str]:
    config = load_json(ARCHIVE_CONFIG)
    algorithms = config.get("algorithms")
    if not isinstance(algorithms, list):
        raise ContractError("archives.json has no algorithm inventory")
    ids = {
        entry.get("id")
        for entry in algorithms
        if isinstance(entry, dict) and not entry.get("optional", False)
    }
    ids.add(config.get("commonArchive", "common"))
    if product == "lean":
        ids.update({"lean_sphincs", "lean_xmss", "lean_vm"})
    elif product == "zakura":
        ids.add("zakura")
    elif product == "bn254":
        ids = {"bn254", "bn254_field", "field_profile", "common"}
    return ids


def validate_tar(path: Path, target: str, product: str, version: str, identity: dict) -> None:
    profile = POLICY[product][0]
    prefix = f"{target}/{profile}/"
    expected_files = {item["file"]: item for item in identity["files"]}
    seen: set[str] = set()
    try:
        with tarfile.open(path, "r:gz") as archive:
            for member in archive.getmembers():
                raw = member.name
                pure = PurePosixPath(raw)
                if pure.is_absolute() or ".." in pure.parts or "\\" in raw:
                    raise ContractError(f"unsafe tar entry {raw!r} in {path.name}")
                if member.isdir():
                    if raw.rstrip("/") != f"{target}/{profile}" or raw.rstrip("/") in seen:
                        raise ContractError(f"unexpected/duplicate directory {raw!r} in {path.name}")
                    seen.add(raw.rstrip("/"))
                    continue
                if not member.isfile() or not raw.startswith(prefix):
                    raise ContractError(f"unexpected tar entry {raw!r} in {path.name}")
                relative = raw[len(prefix):]
                if relative not in expected_files or relative in seen:
                    raise ContractError(f"unexpected/duplicate tar file {raw!r} in {path.name}")
                content = archive.extractfile(member)
                if content is None:
                    raise ContractError(f"unreadable tar member {raw!r}")
                digest = hashlib.sha256(content.read()).hexdigest()
                if digest != expected_files[relative]["sha256"]:
                    raise ContractError(f"bundle file digest mismatch for {raw!r}")
                seen.add(relative)
            missing = set(expected_files) - seen
            if missing:
                raise ContractError(f"tar {path.name} is missing files: {sorted(missing)}")
    except (OSError, tarfile.TarError) as error:
        raise ContractError(f"cannot inspect tarball {path}: {error}") from error
    if not seen.intersection(expected_files):
        raise ContractError(f"tarball has no bundle files: {path.name}")
    manifests = [item for item in identity["files"] if item["file"] == "manifest.json"]
    if len(manifests) != 1:
        raise ContractError(f"identity must contain exactly one manifest: {path.name}")
    with tarfile.open(path, "r:gz") as archive:
        manifest_stream = archive.extractfile(f"{target}/{profile}/manifest.json")
        if manifest_stream is None:
            raise ContractError(f"manifest missing from {path.name}")
        manifest = json.load(manifest_stream)
    if (manifest.get("target"), manifest.get("profile"), str(manifest.get("packageVersion"))) != (
        target, profile, version
    ):
        raise ContractError(f"manifest identity mismatch in {path.name}")
    if set(manifest.get("archives", {})) != canonical_archive_ids(product):
        raise ContractError(f"manifest archive inventory mismatch in {path.name}")


def load_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ContractError(f"invalid JSON {path}: {error}") from error
    if not isinstance(value, dict):
        raise ContractError(f"expected JSON object: {path}")
    return value


def validate_target(root: Path, target: str, version: str, commit: str) -> list[Path]:
    target_root = root / target
    provenance_path = target_root / "provenance.json"
    provenance = load_json(provenance_path)
    if (provenance.get("schemaVersion"), provenance.get("commit"), provenance.get("version"), provenance.get("target")) != (
        1, commit, version, target
    ):
        raise ContractError(f"provenance source/version/target mismatch: {provenance_path}")
    products = provenance.get("products")
    if not isinstance(products, list):
        raise ContractError(f"provenance products must be an array: {provenance_path}")
    by_product = {}
    for entry in products:
        if not isinstance(entry, dict) or entry.get("product") in by_product:
            raise ContractError(f"invalid/duplicate product identity: {provenance_path}")
        by_product[entry.get("product")] = entry
    expected_products = TARGET_PRODUCTS[target]
    if set(by_product) != set(expected_products):
        raise ContractError(f"wrong product inventory for {target}: {sorted(by_product)}")

    expected_assets: dict[str, str] = {}
    for product in expected_products:
        profile, policy, features, no_defaults = POLICY[product]
        entry = by_product[product]
        if entry.get("profile") != profile:
            raise ContractError(f"wrong profile for {target}/{product}")
        identity_relative = entry.get("identityPath")
        pure_identity = PurePosixPath(identity_relative or "")
        if (pure_identity.is_absolute() or ".." in pure_identity.parts
                or "\\" in identity_relative or not identity_relative):
            raise ContractError(f"unsafe identity path for {target}/{product}")
        identity_path = target_root.joinpath(*pure_identity.parts)
        if identity_path.is_symlink() or not identity_path.is_file() or sha256(identity_path) != entry.get("identitySha256"):
            raise ContractError(f"missing or modified identity for {target}/{product}")
        identity = load_json(identity_path)
        expected_identity = {
            "target": target, "profile": "release", "profileLabel": profile,
            "policy": policy, "features": features, "noDefaultFeatures": no_defaults,
            "packageVersion": version, "sourceRevision": commit, "sourceTreeDirty": False,
        }
        for key, value in expected_identity.items():
            if identity.get(key) != value:
                raise ContractError(f"identity {key} mismatch for {target}/{product}")
        if identity.get("schemaVersion") != 1 or identity.get("schema") != "rustcrypto-ffi-prepared-bundle-identity":
            raise ContractError(f"unsupported prepared identity schema for {target}/{product}")
        if identity.get("cargoLockSha256") != sha256(REPO_ROOT / "rustcrypto-ffi/Cargo.lock"):
            raise ContractError(f"Cargo.lock identity mismatch for {target}/{product}")
        toolchain = identity.get("toolchain")
        toolchain_file = REPO_ROOT / "ci/toolchain.env"
        if not isinstance(toolchain, dict) or toolchain.get("envSha256") != sha256(toolchain_file):
            raise ContractError(f"toolchain identity mismatch for {target}/{product}")
        identity_archives = identity.get("archives")
        if not isinstance(identity_archives, list) or {
            item.get("id") for item in identity_archives if isinstance(item, dict)
        } != canonical_archive_ids(product):
            raise ContractError(f"wrong archive inventory for {target}/{product}")
        name = expected_name(product, version, target)
        digest = provenance.get("assets", {}).get(name)
        asset_path = target_root / name
        checksum_path = target_root / f"{name}.sha256"
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ContractError(f"missing asset digest for {name}")
        if asset_path.is_symlink() or not asset_path.is_file() or sha256(asset_path) != digest:
            raise ContractError(f"missing or modified release asset {name}")
        if checksum_path.is_symlink() or not checksum_path.is_file():
            raise ContractError(f"missing checksum sidecar for {name}")
        lines = checksum_path.read_text(encoding="utf-8").split()
        if len(lines) != 2 or lines != [digest, name]:
            raise ContractError(f"invalid checksum sidecar for {name}")
        validate_tar(asset_path, target, product, version, identity)
        expected_assets[name] = digest
        expected_assets[f"{name}.sha256"] = sha256(checksum_path)

    if set(provenance.get("assets", {})) != {name for name in expected_assets if name.endswith(".tar.gz")}:
        raise ContractError(f"asset provenance inventory mismatch for {target}")
    actual_paths = set()
    for path in target_root.rglob("*"):
        if path.is_symlink():
            raise ContractError(f"symlink in target artifact: {path}")
        if path.is_file():
            actual_paths.add(path.relative_to(target_root).as_posix())
    expected_paths = set(expected_assets) | {"assets.txt", "provenance.json"}
    expected_paths.update(entry["identityPath"] for entry in by_product.values())
    if actual_paths != expected_paths:
        raise ContractError(f"unexpected/missing artifact files for {target}: {sorted(actual_paths ^ expected_paths)}")
    listed = (target_root / "assets.txt").read_text(encoding="utf-8").splitlines()
    if set(listed) != {name for name in expected_assets if name.endswith(".tar.gz")} | {
        f"{name}.sha256" for name in expected_assets if name.endswith(".tar.gz")
    } or len(listed) != len(set(listed)):
        raise ContractError(f"asset list mismatch for {target}")
    return [target_root / name for name in sorted(expected_assets)]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--tag", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        raise ContractError("commit must be a full lowercase SHA-1")
    if args.tag != f"v{args.version}":
        raise ContractError("tag/version mismatch")
    if not args.input.is_dir() or args.output.exists():
        raise ContractError("input must exist and output must not exist")
    top_entries = list(args.input.iterdir())
    if {path.name for path in top_entries} != set(TARGET_PRODUCTS) or any(
        path.is_symlink() or not path.is_dir() for path in top_entries
    ):
        raise ContractError("input must contain exactly the four target directories")
    collected = []
    for target in TARGET_PRODUCTS:
        collected.extend(validate_target(args.input, target, args.version, args.commit))
    if len([path for path in collected if path.name.endswith(".tar.gz")]) != 12:
        raise ContractError("expected exactly 12 release tarballs")
    args.output.mkdir(parents=True)
    for source in collected:
        shutil.copyfile(source, args.output / source.name)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ContractError as error:
        raise SystemExit(f"collect_release_assets: ERROR: {error}")
