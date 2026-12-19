#!/usr/bin/env python3
"""Attach a verified release asset set to an existing GitHub Release.

The release flow of this repository starts when a maintainer publishes a new
Release in the GitHub UI. The release workflow therefore never creates,
edits, publishes or deletes the Release itself: it only attaches the assets
prepared by ``ci/collect_release_assets.py``.

Overwrite protection is enforced per asset:

* the Release must already exist;
* an existing asset whose name is not part of the verified set fails closed;
* an existing asset with the same name and the same SHA-256 is kept (this makes
  a re-run of the same workflow run idempotent);
* an existing asset with the same name but a different SHA-256 fails closed
  (``--clobber`` is never used);
* after upload, the Release must contain exactly the verified set with
  matching digests.

``gh`` is the only external dependency. Set ``GH_BIN`` to use a different
executable (the unit test uses a stub).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


class PublishError(Exception):
    pass


def gh_bin() -> str:
    return os.environ.get("GH_BIN", "gh")


def run_gh(args: list[str]) -> str:
    try:
        result = subprocess.run(
            [gh_bin(), *args], check=False, capture_output=True, text=True
        )
    except OSError as error:
        raise PublishError(f"cannot run gh: {error}") from error
    if result.returncode != 0:
        raise PublishError(
            f"gh {' '.join(args[:3])} failed ({result.returncode}): {result.stderr.strip()}"
        )
    return result.stdout


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def local_assets(directory: Path) -> dict[str, str]:
    if not directory.is_dir():
        raise PublishError(f"asset directory does not exist: {directory}")
    assets: dict[str, str] = {}
    for path in sorted(directory.iterdir()):
        if path.is_symlink() or not path.is_file():
            raise PublishError(f"unexpected entry in asset directory: {path.name}")
        assets[path.name] = sha256_file(path)
    if not assets:
        raise PublishError(f"asset directory is empty: {directory}")
    return assets


def release_assets(repo: str, tag: str) -> list[dict]:
    raw = run_gh(["api", f"repos/{repo}/releases/tags/{tag}"])
    try:
        release = json.loads(raw)
    except json.JSONDecodeError as error:
        raise PublishError(f"invalid release JSON for {tag}: {error}") from error
    if not isinstance(release, dict) or release.get("tag_name") != tag:
        raise PublishError(f"release {tag} not found")
    assets = release.get("assets")
    if not isinstance(assets, list):
        raise PublishError(f"release {tag} has no asset list")
    return assets


def remote_digest(repo: str, tag: str, asset: dict) -> str:
    """Return the asset SHA-256, downloading it only when the API omits it."""
    value = asset.get("digest")
    if isinstance(value, str) and value.startswith("sha256:"):
        return value[len("sha256:"):]
    name = asset["name"]
    with tempfile.TemporaryDirectory() as tmp:
        run_gh(["release", "download", tag, "--repo", repo, "--pattern", name, "--dir", tmp])
        path = Path(tmp) / name
        if not path.is_file():
            raise PublishError(f"could not download existing asset {name}")
        return sha256_file(path)


def remote_inventory(repo: str, tag: str) -> dict[str, str]:
    inventory: dict[str, str] = {}
    for asset in release_assets(repo, tag):
        name = asset.get("name") if isinstance(asset, dict) else None
        if not isinstance(name, str) or not name:
            raise PublishError(f"release {tag} has an unnamed asset")
        if name in inventory:
            raise PublishError(f"release {tag} has duplicate asset {name}")
        inventory[name] = remote_digest(repo, tag, asset)
    return inventory


def plan_upload(expected: dict[str, str], existing: dict[str, str]) -> list[str]:
    unexpected = sorted(set(existing) - set(expected))
    if unexpected:
        raise PublishError(f"release already has assets outside the verified set: {unexpected}")
    conflicts = sorted(
        name for name, digest in existing.items() if expected[name] != digest
    )
    if conflicts:
        raise PublishError(f"release already has different content for: {conflicts}")
    return sorted(set(expected) - set(existing))


def publish(repo: str, tag: str, directory: Path) -> None:
    expected = local_assets(directory)
    existing = remote_inventory(repo, tag)
    pending = plan_upload(expected, existing)
    for name in sorted(set(expected) & set(existing)):
        print(f"keep existing asset (same sha256): {name}")
    if pending:
        print(f"uploading {len(pending)} asset(s) to {tag}")
        run_gh(["release", "upload", tag, "--repo", repo, *[str(directory / name) for name in pending]])
    else:
        print(f"all {len(expected)} assets already attached to {tag}")
    final = remote_inventory(repo, tag)
    if final != expected:
        missing = sorted(set(expected) - set(final))
        extra = sorted(set(final) - set(expected))
        changed = sorted(n for n in set(final) & set(expected) if final[n] != expected[n])
        raise PublishError(
            f"release {tag} inventory mismatch after upload: missing={missing} extra={extra} changed={changed}"
        )
    print(f"release {tag} has exactly the {len(expected)} verified assets")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True, help="owner/name")
    parser.add_argument("--tag", required=True)
    parser.add_argument("--assets", required=True, type=Path)
    args = parser.parse_args(argv)
    publish(args.repo, args.tag, args.assets)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except PublishError as error:
        raise SystemExit(f"publish_release_assets: ERROR: {error}")
