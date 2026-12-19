#!/usr/bin/env python3
"""Synthetic regression coverage for the fail-closed release collector."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import tarfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("collect_release_assets", ROOT / "ci/collect_release_assets.py")
COLLECTOR = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(COLLECTOR)


VERSION = "9.9.9"
COMMIT = "a" * 40
TARGETS = COLLECTOR.TARGET_PRODUCTS


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ReleaseAssetCollection(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "inputs"
        self.root.mkdir()
        for target, products in TARGETS.items():
            self.make_target(target, products)
        self.output = Path(self.temp.name) / "output"

    def tearDown(self):
        self.temp.cleanup()

    def make_target(self, target: str, products: tuple[str, ...]) -> None:
        directory = self.root / target
        identity_dir = directory / "identities"
        identity_dir.mkdir(parents=True)
        assets = {}
        product_records = []
        inventory = []
        for product in products:
            profile, policy, features, no_defaults = COLLECTOR.POLICY[product]
            archive_ids = sorted(COLLECTOR.canonical_archive_ids(product))
            files = {"manifest.json": json.dumps({
                "target": target,
                "profile": profile,
                "packageVersion": VERSION,
                "algorithms": [item for item in archive_ids if item != "common"],
                "archives": {item: {} for item in archive_ids},
            }, sort_keys=True).encode() + b"\n"}
            for archive_id in archive_ids:
                files[f"librust_crypto_ffi_{archive_id}.a"] = f"{target}:{product}:{archive_id}".encode()
            identity = {
                "schema": "rustcrypto-ffi-prepared-bundle-identity",
                "schemaVersion": 1,
                "target": target,
                "profile": "release",
                "profileLabel": profile,
                "policy": policy,
                "features": features,
                "noDefaultFeatures": no_defaults,
                "packageVersion": VERSION,
                "sourceRevision": COMMIT,
                "sourceTreeDirty": False,
                "cargoLockSha256": COLLECTOR.sha256(ROOT / "rustcrypto-ffi/Cargo.lock"),
                "toolchain": {
                    "envSha256": COLLECTOR.sha256(ROOT / "ci/toolchain.env"),
                },
                "manifestSha256": digest(files["manifest.json"]),
                "archives": [{"id": item} for item in archive_ids],
                "files": [{"file": name, "sha256": digest(content)} for name, content in files.items()],
            }
            identity_rel = f"identities/{product}.json"
            identity_bytes = json.dumps(identity, sort_keys=True).encode() + b"\n"
            (directory / identity_rel).write_bytes(identity_bytes)
            name = COLLECTOR.expected_name(product, VERSION, target)
            tar_path = directory / name
            with tarfile.open(tar_path, "w:gz") as bundle:
                info = tarfile.TarInfo(f"{target}/{profile}/")
                info.type = tarfile.DIRTYPE
                bundle.addfile(info)
                for relative, content in files.items():
                    info = tarfile.TarInfo(f"{target}/{profile}/{relative}")
                    info.size = len(content)
                    import io
                    bundle.addfile(info, io.BytesIO(content))
            tar_digest = digest(tar_path.read_bytes())
            sidecar_name = f"{name}.sha256"
            sidecar_bytes = f"{tar_digest}  {name}\n".encode()
            (directory / sidecar_name).write_bytes(sidecar_bytes)
            assets[name] = tar_digest
            # build_release_assets.sh inventories every line of assets.txt,
            # including the checksum sidecar, in provenance.json.
            assets[sidecar_name] = digest(sidecar_bytes)
            inventory.extend([name, sidecar_name])
            product_records.append({
                "product": product,
                "profile": profile,
                "identityPath": identity_rel,
                "identitySha256": digest(identity_bytes),
            })
        (directory / "assets.txt").write_text("\n".join(inventory) + "\n", encoding="utf-8")
        (directory / "provenance.json").write_text(json.dumps({
            "schemaVersion": 1,
            "commit": COMMIT,
            "version": VERSION,
            "target": target,
            "products": product_records,
            "assets": assets,
        }, sort_keys=True) + "\n", encoding="utf-8")

    def collect(self) -> bool:
        try:
            COLLECTOR.main_args = None
            import sys
            previous = sys.argv
            sys.argv = [
                "collect_release_assets.py", "--input", str(self.root),
                "--output", str(self.output), "--version", VERSION,
                "--commit", COMMIT, "--tag", f"v{VERSION}",
            ]
            try:
                COLLECTOR.main()
            finally:
                sys.argv = previous
            return True
        except COLLECTOR.ContractError:
            return False
        except SystemExit as error:
            if error.code not in (None, 0):
                return False
            return True

    def test_complete_verified_inventory_collects_exact_24_assets(self):
        self.assertTrue(self.collect())
        self.assertEqual(len(list(self.output.glob("*.tar.gz"))), 12)
        self.assertEqual(len(list(self.output.glob("*.tar.gz.sha256"))), 12)

    def test_missing_asset_is_rejected(self):
        (self.root / "linux-x86_64" / COLLECTOR.expected_name("standard", VERSION, "linux-x86_64")).unlink()
        self.assertFalse(self.collect())
        self.assertFalse(self.output.exists())

    def test_modified_checksum_sidecar_is_rejected(self):
        sidecar = next((self.root / "linux-x86_64").glob("*.tar.gz.sha256"))
        sidecar.write_text("0" * 64 + "  " + sidecar.name.removesuffix(".sha256") + "\n", encoding="utf-8")
        self.assertFalse(self.collect())
        self.assertFalse(self.output.exists())

    def edit_provenance_assets(self, mutate) -> None:
        path = self.root / "linux-x86_64" / "provenance.json"
        provenance = json.loads(path.read_text(encoding="utf-8"))
        mutate(provenance["assets"])
        path.write_text(json.dumps(provenance, sort_keys=True) + "\n", encoding="utf-8")

    def test_legacy_provenance_without_sidecar_is_rejected(self):
        self.edit_provenance_assets(
            lambda assets: [assets.pop(name) for name in list(assets) if name.endswith(".tar.gz.sha256")]
        )
        self.assertFalse(self.collect())
        self.assertFalse(self.output.exists())

    def test_wrong_sidecar_digest_in_provenance_is_rejected(self):
        def corrupt(assets):
            name = next(name for name in assets if name.endswith(".tar.gz.sha256"))
            assets[name] = "0" * 64

        self.edit_provenance_assets(corrupt)
        self.assertFalse(self.collect())
        self.assertFalse(self.output.exists())

    def test_extra_provenance_asset_is_rejected(self):
        self.edit_provenance_assets(lambda assets: assets.update({"unexpected.bin": "0" * 64}))
        self.assertFalse(self.collect())
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
