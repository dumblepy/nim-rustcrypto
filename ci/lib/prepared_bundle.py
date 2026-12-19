#!/usr/bin/env python3
"""Prepared-bundle build identity contract for rustcrypto-ffi test bundles.

A build identity sidecar lives OUTSIDE the distributed bundle directory, under
``rustcrypto-ffi/dist/.build-identity/<target>/<profile_label>.json`` by
default.  It records the bundle's build inputs (target, profile label, cargo
profile, canonical feature identity, source revision, dirty-tree indication,
Cargo.lock hash, toolchain pins, package version) and the exact bytes of the
validated bundle (manifest + every top-level regular file).

Commands:
  record        write an identity sidecar after a bundle has been validated
  verify        fail closed unless an existing sidecar matches current inputs
                and the on-disk bundle bytes
  identity-path print the default sidecar path for a target/profile label
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "rustcrypto-ffi-prepared-bundle-identity"
SCHEMA_VERSION = 1
FEATURE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+/-]*$")
TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ContractError(RuntimeError):
    pass


def fail(message: str) -> "NoReturn":  # type: ignore[name-defined]
    raise ContractError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def parse_nimble_version(repo_root: Path) -> str:
    path = repo_root / "rustcrypto.nimble"
    if not path.is_file():
        fail(f"rustcrypto.nimble is missing: {path}")
    match = re.search(r'^version\s*=\s*"([^"]+)"', path.read_text(encoding="utf-8"), re.MULTILINE)
    if not match:
        fail(f"failed to read package version from {path}")
    return match.group(1)


def parse_toolchain_env(path: Path) -> dict[str, str]:
    if not path.is_file():
        fail(f"toolchain env file is missing: {path}")
    pins: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if key:
            pins[key] = value
    if not pins:
        fail(f"toolchain env file has no pins: {path}")
    return pins


def canonical_features(raw: str) -> list[str]:
    if raw is None:
        raw = ""
    items: list[str] = []
    for piece in raw.split(","):
        token = piece.strip()
        if not token:
            continue
        if not FEATURE_TOKEN_RE.match(token):
            fail(f"invalid feature token in --features: {token!r}")
        items.append(token)
    return sorted(set(items))


def feature_identity(features: list[str], no_default: bool) -> str:
    default_state = "off" if no_default else "on"
    return f"default={default_state};features={','.join(features)}"


def git_info(repo_root: Path) -> tuple[str, bool]:
    try:
        rev = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            check=True,
            text=True,
            capture_output=True,
        ).stdout.strip()
        status = subprocess.run(
            ["git", "-C", str(repo_root), "status", "--porcelain=v1"],
            check=True,
            text=True,
            capture_output=True,
        ).stdout
    except Exception as error:  # noqa: BLE001 - fail closed with diagnostic
        fail(f"unable to determine git source revision for {repo_root}: {error}")
    if not re.fullmatch(r"[0-9a-f]{40,64}", rev):
        fail(f"unexpected git revision for {repo_root}: {rev!r}")
    return rev, bool(status.strip())


def resolve_identity_root(repo_root: Path, override: str | None) -> Path:
    if override:
        return Path(override)
    env_root = os.environ.get("RUSTCRYPTO_PREPARED_IDENTITY_ROOT", "")
    if env_root:
        return Path(env_root)
    return repo_root / "rustcrypto-ffi" / "dist" / ".build-identity"


def validate_target_label(value: str, kind: str) -> None:
    pattern = TARGET_RE if kind == "target" else LABEL_RE
    if not pattern.match(value):
        fail(f"invalid {kind}: {value}")


def identity_path_for(
    repo_root: Path,
    target: str,
    profile_label: str,
    identity_root: str | None = None,
) -> Path:
    validate_target_label(target, "target")
    validate_target_label(profile_label, "profile-label")
    return resolve_identity_root(repo_root, identity_root) / target / f"{profile_label}.json"


def ensure_identity_outside_bundle(identity_path: Path, bundle: Path) -> None:
    identity_resolved = identity_path.resolve()
    bundle_resolved = bundle.resolve()
    try:
        identity_resolved.relative_to(bundle_resolved)
    except ValueError:
        return
    fail(
        "prepared bundle identity sidecar must be outside the distributed bundle: "
        f"{identity_path} is inside {bundle}"
    )


def read_manifest(bundle: Path) -> dict:
    manifest_path = bundle / "manifest.json"
    if not manifest_path.is_file():
        fail(f"bundle manifest is missing: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as error:  # noqa: BLE001
        fail(f"failed to parse bundle manifest {manifest_path}: {error}")
    if not isinstance(manifest, dict):
        fail(f"bundle manifest must be a JSON object: {manifest_path}")
    archives = manifest.get("archives")
    if not isinstance(archives, dict) or not archives:
        fail(f"bundle manifest has no archives map: {manifest_path}")
    return manifest


def collect_bundle_files(bundle: Path) -> list[dict]:
    if not bundle.is_dir():
        fail(f"bundle directory is missing: {bundle}")
    entries: list[dict] = []
    for name in sorted(os.listdir(bundle)):
        path = bundle / name
        if path.is_symlink() or not path.is_file():
            fail(f"bundle contains a non-regular top-level entry: {path}")
        if "/" in name or "\\" in name or name in {".", ".."}:
            fail(f"bundle contains an invalid file name: {name!r}")
        entries.append(
            {
                "file": name,
                "size": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    return entries


def manifest_archive_entries(manifest: dict, files: list[dict]) -> list[dict]:
    files_by_name = {entry["file"]: entry for entry in files}
    archives = manifest.get("archives")
    if not isinstance(archives, dict) or not archives:
        fail("manifest archives must be a non-empty object")
    result: list[dict] = []
    for archive_id, entry in sorted(archives.items()):
        if not isinstance(entry, dict):
            fail(f"manifest archives[{archive_id!r}] must be an object")
        file_name = entry.get("file")
        if not isinstance(file_name, str) or not file_name:
            fail(f"manifest archives[{archive_id!r}].file must be a non-empty string")
        if "/" in file_name or "\\" in file_name or file_name in {".", ".."}:
            fail(f"manifest archives[{archive_id!r}].file must be a basename: {file_name!r}")
        if file_name not in files_by_name:
            fail(f"manifest archive file is missing on disk: {file_name}")
        actual = files_by_name[file_name]
        declared_size = entry.get("size")
        if declared_size is not None and declared_size != actual["size"]:
            fail(
                f"manifest archive size mismatch for {file_name}: "
                f"declared {declared_size!r}, on-disk {actual['size']}"
            )
        declared_sha = entry.get("sha256")
        if declared_sha is not None and declared_sha != actual["sha256"]:
            fail(
                f"manifest archive sha256 mismatch for {file_name}: "
                f"declared {declared_sha!r}, on-disk {actual['sha256']}"
            )
        result.append(
            {
                "id": archive_id,
                "file": file_name,
                "size": actual["size"],
                "sha256": actual["sha256"],
            }
        )
    return result


def closure_sha256(manifest_sha: str, files: list[dict]) -> str:
    payload = {
        "manifestSha256": manifest_sha,
        "files": [
            {"file": item["file"], "size": item["size"], "sha256": item["sha256"]}
            for item in sorted(files, key=lambda value: value["file"])
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_identity_document(
    *,
    repo_root: Path,
    bundle: Path,
    target: str,
    profile: str,
    profile_label: str,
    features_raw: str,
    no_default_features: bool,
    policy: str,
    package_version: str | None,
) -> dict:
    validate_target_label(target, "target")
    validate_target_label(profile_label, "profile-label")
    if profile not in {"release", "debug"}:
        fail(f"unsupported cargo profile: {profile}")
    if policy not in {"any", "standard", "bn254", "lean", "zakura"}:
        fail(f"invalid policy: {policy}")

    features = canonical_features(features_raw)
    feature_id = feature_identity(features, no_default_features)
    version = package_version or parse_nimble_version(repo_root)

    manifest_path = bundle / "manifest.json"
    if not manifest_path.is_file():
        fail(f"bundle manifest is missing: {manifest_path}")
    manifest = read_manifest(bundle)
    if manifest.get("target") != target:
        fail(
            f"bundle manifest target mismatch: expected {target!r}, "
            f"found {manifest.get('target')!r}"
        )
    if manifest.get("profile") != profile_label:
        fail(
            f"bundle manifest profile mismatch: expected {profile_label!r}, "
            f"found {manifest.get('profile')!r}"
        )
    if str(manifest.get("packageVersion")) != version:
        fail(
            f"bundle manifest packageVersion mismatch: expected {version!r}, "
            f"found {manifest.get('packageVersion')!r}"
        )

    files = collect_bundle_files(bundle)
    manifest_sha = sha256_file(manifest_path)
    archives = manifest_archive_entries(manifest, files)
    lock_path = repo_root / "rustcrypto-ffi" / "Cargo.lock"
    if not lock_path.is_file():
        fail(f"Cargo.lock is missing: {lock_path}")
    toolchain_path = repo_root / "ci" / "toolchain.env"
    toolchain_pins = parse_toolchain_env(toolchain_path)
    source_revision, source_dirty = git_info(repo_root)

    return {
        "schema": SCHEMA,
        "schemaVersion": SCHEMA_VERSION,
        "target": target,
        "profile": profile,
        "profileLabel": profile_label,
        "features": features,
        "noDefaultFeatures": bool(no_default_features),
        "featureIdentity": feature_id,
        "policy": policy,
        "packageVersion": version,
        "sourceRevision": source_revision,
        "sourceTreeDirty": source_dirty,
        "cargoLockSha256": sha256_file(lock_path),
        "toolchain": {
            "envPath": "ci/toolchain.env",
            "envSha256": sha256_file(toolchain_path),
            "pins": toolchain_pins,
        },
        "manifestSha256": manifest_sha,
        "files": files,
        "archives": archives,
        "bundleClosureSha256": closure_sha256(manifest_sha, files),
    }


def write_identity_atomic(path: Path, document: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(document, sort_keys=True, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def resolve_bundle_dir(repo_root: Path, target: str, profile_label: str) -> Path:
    version = parse_nimble_version(repo_root)
    cache_base = Path(os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache")))
    candidates = [
        repo_root / "src" / "rustcrypto" / "vendor" / "rustcrypto-ffi" / target / profile_label,
        cache_base / "rustcrypto" / "ffi" / f"v{version}" / target / profile_label,
        repo_root / "rustcrypto-ffi" / "dist" / target / profile_label,
    ]
    for candidate in candidates:
        if (candidate / "manifest.json").is_file():
            return candidate
    fail(
        "prepared bundle not found for "
        f"target={target} profile-label={profile_label}; checked: "
        + ", ".join(str(candidate) for candidate in candidates)
    )


def cmd_record(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    bundle = Path(args.bundle).resolve()
    identity_path = (
        Path(args.identity).resolve()
        if args.identity
        else identity_path_for(repo_root, args.target, args.profile_label, args.identity_root)
    )
    ensure_identity_outside_bundle(identity_path, bundle)
    document = build_identity_document(
        repo_root=repo_root,
        bundle=bundle,
        target=args.target,
        profile=args.profile,
        profile_label=args.profile_label,
        features_raw=args.features,
        no_default_features=args.no_default_features,
        policy=args.policy,
        package_version=args.package_version,
    )
    write_identity_atomic(identity_path, document)
    print(
        "prepared-bundle identity recorded: "
        f"target={document['target']} profile-label={document['profileLabel']} "
        f"features={document['featureIdentity']} revision={document['sourceRevision']} "
        f"identity={identity_path}"
    )
    return 0


def expected_identity_fields(args: argparse.Namespace, repo_root: Path) -> dict:
    features = canonical_features(args.features)
    expected_product = {
        "standard": ("release", [], False),
        "lean": ("release", ["full", "lean-sphincs", "lean-vm", "lean-xmss"], False),
        "zakura": ("release", ["full", "zakura"], False),
        "bn254": ("bn254", ["bn254", "minimal"], True),
    }.get(args.policy)
    if expected_product and (args.profile_label, features, bool(args.no_default_features)) != expected_product:
        fail(
            f"{args.policy} policy requires profile/features/defaults "
            f"{expected_product!r}; got {(args.profile_label, features, bool(args.no_default_features))!r}"
        )
    return {
        "target": args.target,
        "profile": args.profile,
        "profileLabel": args.profile_label,
        "policy": args.policy,
        "featureIdentity": feature_identity(features, args.no_default_features),
        "features": features,
        "noDefaultFeatures": bool(args.no_default_features),
        "packageVersion": args.package_version or parse_nimble_version(repo_root),
    }


def validate_identity_schema(identity: dict, identity_path: Path) -> None:
    if not isinstance(identity, dict):
        fail(f"prepared bundle identity must be a JSON object: {identity_path}")
    if identity.get("schema") != SCHEMA:
        fail(
            f"prepared bundle identity schema mismatch in {identity_path}: "
            f"expected {SCHEMA!r}, found {identity.get('schema')!r}"
        )
    if identity.get("schemaVersion") != SCHEMA_VERSION:
        fail(
            f"prepared bundle identity schemaVersion mismatch in {identity_path}: "
            f"expected {SCHEMA_VERSION}, found {identity.get('schemaVersion')!r}"
        )
    required = (
        "target",
        "profile",
        "profileLabel",
        "features",
        "noDefaultFeatures",
        "featureIdentity",
        "policy",
        "packageVersion",
        "sourceRevision",
        "sourceTreeDirty",
        "cargoLockSha256",
        "toolchain",
        "manifestSha256",
        "files",
        "archives",
        "bundleClosureSha256",
    )
    for key in required:
        if key not in identity:
            fail(f"prepared bundle identity is missing {key!r}: {identity_path}")
    if not isinstance(identity["files"], list) or not identity["files"]:
        fail(f"prepared bundle identity files must be a non-empty array: {identity_path}")
    if not isinstance(identity["archives"], list) or not identity["archives"]:
        fail(f"prepared bundle identity archives must be a non-empty array: {identity_path}")
    for key in ("cargoLockSha256", "manifestSha256", "bundleClosureSha256"):
        value = identity.get(key)
        if not isinstance(value, str) or not SHA256_RE.match(value):
            fail(f"prepared bundle identity {key} is not a sha256 digest: {identity_path}")
    toolchain = identity.get("toolchain")
    if not isinstance(toolchain, dict):
        fail(f"prepared bundle identity toolchain must be an object: {identity_path}")
    for key in ("envSha256", "pins"):
        if key not in toolchain:
            fail(f"prepared bundle identity toolchain is missing {key!r}: {identity_path}")
    if not isinstance(toolchain.get("pins"), dict) or not toolchain["pins"]:
        fail(f"prepared bundle identity toolchain pins must be a non-empty object: {identity_path}")


def cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    bundle = (
        resolve_bundle_dir(repo_root, args.target, args.profile_label)
        if args.resolve_bundle
        else Path(args.bundle).resolve()
    )
    identity_path = (
        Path(args.identity).resolve()
        if args.identity
        else identity_path_for(repo_root, args.target, args.profile_label, args.identity_root)
    )
    ensure_identity_outside_bundle(identity_path, bundle)
    if not identity_path.is_file():
        fail(f"prepared bundle identity is missing: {identity_path}")
    try:
        identity = json.loads(identity_path.read_text(encoding="utf-8"))
    except Exception as error:  # noqa: BLE001
        fail(f"failed to parse prepared bundle identity {identity_path}: {error}")
    validate_identity_schema(identity, identity_path)

    expected = expected_identity_fields(args, repo_root)
    for key in (
        "target",
        "profile",
        "profileLabel",
        "policy",
        "featureIdentity",
        "features",
        "noDefaultFeatures",
        "packageVersion",
    ):
        if identity.get(key) != expected[key]:
            fail(
                f"prepared bundle identity {key} mismatch: expected {expected[key]!r}, "
                f"found {identity.get(key)!r} ({identity_path})"
            )

    # Source / lockfile / toolchain freshness against the current checkout.
    source_revision, _ = git_info(repo_root)
    if identity.get("sourceRevision") != source_revision:
        fail(
            "prepared bundle identity is stale: source revision mismatch "
            f"(identity {identity.get('sourceRevision')!r}, checkout {source_revision!r}; "
            f"{identity_path})"
        )
    lock_path = repo_root / "rustcrypto-ffi" / "Cargo.lock"
    if not lock_path.is_file():
        fail(f"Cargo.lock is missing: {lock_path}")
    lock_sha = sha256_file(lock_path)
    if identity.get("cargoLockSha256") != lock_sha:
        fail(
            "prepared bundle identity is stale: Cargo.lock hash mismatch "
            f"(identity {identity.get('cargoLockSha256')!r}, current {lock_sha!r}; "
            f"{identity_path})"
        )
    toolchain_path = repo_root / "ci" / "toolchain.env"
    current_pins = parse_toolchain_env(toolchain_path)
    toolchain = identity.get("toolchain", {})
    if toolchain.get("envSha256") != sha256_file(toolchain_path):
        fail(
            "prepared bundle identity is stale: ci/toolchain.env hash mismatch "
            f"({identity_path})"
        )
    if toolchain.get("pins") != current_pins:
        fail(
            "prepared bundle identity is stale: toolchain pins mismatch "
            f"({identity_path})"
        )

    # Bundle manifest + archive bytes must match both the identity and manifest.
    if not bundle.is_dir():
        fail(f"prepared bundle directory is missing: {bundle}")
    manifest_path = bundle / "manifest.json"
    manifest = read_manifest(bundle)
    if manifest.get("target") != expected["target"]:
        fail(
            f"bundle manifest target mismatch: expected {expected['target']!r}, "
            f"found {manifest.get('target')!r}"
        )
    if manifest.get("profile") != expected["profileLabel"]:
        fail(
            f"bundle manifest profile mismatch: expected {expected['profileLabel']!r}, "
            f"found {manifest.get('profile')!r}"
        )
    if str(manifest.get("packageVersion")) != expected["packageVersion"]:
        fail(
            f"bundle manifest packageVersion mismatch: expected "
            f"{expected['packageVersion']!r}, found {manifest.get('packageVersion')!r}"
        )

    actual_files = collect_bundle_files(bundle)
    identity_files = identity.get("files", [])
    normalized_identity_files: list[dict] = []
    for entry in identity_files:
        if not isinstance(entry, dict):
            fail(f"prepared bundle identity files entry must be an object: {identity_path}")
        name = entry.get("file")
        if not isinstance(name, str) or not name or "/" in name or "\\" in name:
            fail(f"prepared bundle identity has invalid file name {name!r}: {identity_path}")
        size = entry.get("size")
        digest = entry.get("sha256")
        if not isinstance(size, int) or size < 0:
            fail(f"prepared bundle identity has invalid size for {name!r}: {identity_path}")
        if not isinstance(digest, str) or not SHA256_RE.match(digest):
            fail(f"prepared bundle identity has invalid sha256 for {name!r}: {identity_path}")
        normalized_identity_files.append({"file": name, "size": size, "sha256": digest})
    normalized_identity_files.sort(key=lambda value: value["file"])
    actual_by_name = {entry["file"]: entry for entry in actual_files}
    identity_by_name = {entry["file"]: entry for entry in normalized_identity_files}
    if len(identity_by_name) != len(normalized_identity_files):
        fail(f"prepared bundle identity contains duplicate files: {identity_path}")
    missing = sorted(set(identity_by_name) - set(actual_by_name))
    extra = sorted(set(actual_by_name) - set(identity_by_name))
    if missing:
        fail(f"prepared bundle is missing files recorded by identity: {missing}")
    if extra:
        fail(f"prepared bundle contains extra files not in identity: {extra}")
    for name in sorted(actual_by_name):
        actual = actual_by_name[name]
        expected_file = identity_by_name[name]
        if actual["size"] != expected_file["size"]:
            fail(
                f"prepared bundle file size mismatch for {name}: "
                f"identity {expected_file['size']}, on-disk {actual['size']}"
            )
        if actual["sha256"] != expected_file["sha256"]:
            fail(
                f"prepared bundle file checksum mismatch for {name}: "
                f"identity {expected_file['sha256']}, on-disk {actual['sha256']}"
            )
    if "manifest.json" not in identity_by_name:
        fail(f"prepared bundle identity does not record manifest.json: {identity_path}")
    manifest_sha = identity_by_name["manifest.json"]["sha256"]
    if identity.get("manifestSha256") != manifest_sha:
        fail(
            f"prepared bundle identity manifestSha256 mismatch: "
            f"identity {identity.get('manifestSha256')}, file {manifest_sha}"
        )
    actual_archives = manifest_archive_entries(manifest, actual_files)
    identity_archives = identity.get("archives", [])
    if not isinstance(identity_archives, list):
        fail(f"prepared bundle identity archives must be an array: {identity_path}")
    if sorted(actual_archives, key=lambda value: value["id"]) != sorted(
        identity_archives, key=lambda value: value.get("id") if isinstance(value, dict) else ""
    ):
        fail(
            f"prepared bundle archive identity mismatch between manifest and sidecar: "
            f"{identity_path}"
        )
    if identity.get("bundleClosureSha256") != closure_sha256(manifest_sha, actual_files):
        fail(f"prepared bundle closure hash mismatch: {identity_path}")

    print(
        "prepared-bundle identity OK: "
        f"target={expected['target']} profile-label={expected['profileLabel']} "
        f"features={expected['featureIdentity']} revision={source_revision} "
        f"bundle={bundle} identity={identity_path}"
    )
    return 0


def cmd_identity_path(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    path = identity_path_for(repo_root, args.target, args.profile_label, args.identity_root)
    print(path)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version="prepared_bundle 1")
    subparsers = parser.add_subparsers(dest="command", required=True)

    record = subparsers.add_parser("record", help="write a prepared-bundle identity sidecar")
    record.add_argument("--repo-root", default=str(default_repo_root()))
    record.add_argument("--bundle", required=True)
    record.add_argument("--target", required=True)
    record.add_argument("--profile", default="release")
    record.add_argument("--profile-label", required=True)
    record.add_argument("--features", default="")
    record.add_argument("--no-default-features", action="store_true")
    record.add_argument("--policy", default="any")
    record.add_argument("--package-version")
    record.add_argument("--identity")
    record.add_argument("--identity-root")
    record.set_defaults(func=cmd_record)

    verify = subparsers.add_parser("verify", help="validate a prepared-bundle identity sidecar")
    verify.add_argument("--repo-root", default=str(default_repo_root()))
    verify.add_argument("--bundle")
    verify.add_argument("--resolve-bundle", action="store_true")
    verify.add_argument("--target", required=True)
    verify.add_argument("--profile", default="release")
    verify.add_argument("--profile-label", required=True)
    verify.add_argument("--features", default="")
    verify.add_argument("--no-default-features", action="store_true")
    verify.add_argument("--policy", default="any")
    verify.add_argument("--package-version")
    verify.add_argument("--identity")
    verify.add_argument("--identity-root")
    verify.set_defaults(func=cmd_verify)

    identity_path = subparsers.add_parser("identity-path", help="print sidecar path")
    identity_path.add_argument("--repo-root", default=str(default_repo_root()))
    identity_path.add_argument("--target", required=True)
    identity_path.add_argument("--profile-label", required=True)
    identity_path.add_argument("--identity-root")
    identity_path.set_defaults(func=cmd_identity_path)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "verify" and not args.bundle and not args.resolve_bundle:
        parser.error("verify requires --bundle DIR or --resolve-bundle")
    if args.command == "verify" and args.bundle and args.resolve_bundle:
        parser.error("verify accepts only one of --bundle or --resolve-bundle")
    try:
        return args.func(args)
    except ContractError as error:
        print(f"prepared_bundle: ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
