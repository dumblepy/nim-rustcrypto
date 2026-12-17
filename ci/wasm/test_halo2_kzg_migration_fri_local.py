#!/usr/bin/env python3
"""Unit contracts for the example-local FRI migration Bare bundle policy."""
from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import stat
import sys
import tempfile
import unittest

from verify_only_policy import (
    PLONKY3_APP_VERIFY_ROOTS,
    check_bundle,
    check_wasm,
    fingerprint,
    policy,
    validate_manifest,
)

APP_FILE = "librust_crypto_ffi_plonky3_app.a"
COMMON_FILE = "librust_crypto_ffi_common.a"
FAKE_NM = """#!/usr/bin/env python3
import json
import pathlib
import sys

args = sys.argv[1:]
mode = "undefined" if "--undefined-only" in args else "defined"
target = pathlib.Path(args[-1]).name
data = json.loads((pathlib.Path(__file__).resolve().parent / "nm_map.json").read_text())
entry = data.get(target, {})
if mode == "undefined":
    for symbol in entry.get("undefined", []):
        print(f"{'':16} U {symbol}")
else:
    for symbol in entry.get("defined", []):
        print(f"00000000 T {symbol}")
"""


class LocalFriBundle:
    def __init__(self, root: pathlib.Path):
        root.mkdir(parents=True, exist_ok=True)
        self.root = root
        self.nm = root / "fake-nm"
        self.nm.write_text(FAKE_NM, encoding="utf-8")
        self.nm.chmod(self.nm.stat().st_mode | stat.S_IEXEC)
        self.app = root / APP_FILE
        self.common = root / COMMON_FILE
        self.app.write_bytes(b"fake fri verify-only app archive\n")
        self.common.write_bytes(b"fake fri common archive\n")
        roots = sorted(PLONKY3_APP_VERIFY_ROOTS)
        owners = {root: "plonky3_app" for root in roots}
        self.manifest = {
            "schemaVersion": 2,
            "manifestKind": "example-local-plonky3-bundle",
            "package": "plonky3-external-air",
            "packageVersion": "0.1.0",
            "description": "unit test local FRI bundle",
            "target": "wasm32-unknown-unknown",
            "profile": "plonky3-app-verify-only",
            "consumerFeatures": ["verify-only"],
            "linkOrder": ["plonky3_app", "common"],
            "archives": {
                "plonky3_app": {
                    "id": "plonky3_app",
                    "file": APP_FILE,
                    "size": self.app.stat().st_size,
                    "sha256": hashlib.sha256(self.app.read_bytes()).hexdigest(),
                    "profile": "plonky3-app-verify-only",
                    "features": ["verify-only"],
                    "dependencies": ["common"],
                    "symbols": roots,
                },
                "common": {
                    "id": "common",
                    "file": COMMON_FILE,
                    "size": self.common.stat().st_size,
                    "sha256": hashlib.sha256(self.common.read_bytes()).hexdigest(),
                    "profile": "plonky3-app-verify-only",
                    "features": ["verify-only"],
                    "dependencies": [],
                    "symbols": [],
                },
            },
            "symbolOwners": owners,
            "ownership": {
                "archiveIds": ["plonky3_app", "common"],
                "consumerRoots": roots,
                "sharedRoots": [],
                "rootOwners": owners,
            },
            "systemLinkFlags": [],
        }
        self.manifest_path = root / "manifest.json"
        self.write()
        self.set_nm(
            {
                APP_FILE: {"defined": roots, "undefined": []},
                COMMON_FILE: {"defined": [], "undefined": []},
            }
        )

    def write(self) -> None:
        self.manifest_path.write_text(
            json.dumps(self.manifest, indent=2) + "\n", encoding="utf-8"
        )

    def set_nm(self, mapping: dict) -> None:
        (self.root / "nm_map.json").write_text(json.dumps(mapping), encoding="utf-8")


class LocalFriPolicyContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.bundle = LocalFriBundle(self.root)
        self.spec = policy("plonky3-app-verify-only")

    def test_valid_local_bundle_passes_manifest_bundle_and_wasm(self):
        validate_manifest(self.spec, self.bundle.manifest)
        self.assertEqual(
            check_bundle(self.spec, self.bundle.manifest_path, self.bundle.nm),
            fingerprint(self.spec),
        )
        wasm = self.root / "probe.wasm"
        wasm.write_bytes(b"\0asm\1\0\0\0")
        nm_map = json.loads((self.root / "nm_map.json").read_text())
        nm_map["probe.wasm"] = {
            "defined": self.spec["required_final_roots"],
            "undefined": [],
        }
        self.bundle.set_nm(nm_map)
        self.assertEqual(check_wasm(self.spec, wasm, self.bundle.nm), fingerprint(self.spec))

    def test_local_manifest_profile_and_kind_negatives(self):
        bad = copy.deepcopy(self.bundle.manifest)
        bad["profile"] = "plonky3-app"
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, bad)
        bad = copy.deepcopy(self.bundle.manifest)
        bad["manifestKind"] = "example-local-consumer-staticlib"
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, bad)
        bad = copy.deepcopy(self.bundle.manifest)
        bad["systemLinkFlags"] = ["--whole-archive"]
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, bad)
        bad = copy.deepcopy(self.bundle.manifest)
        bad["linkOrder"] = ["common", "plonky3_app"]
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, bad)
        bad = copy.deepcopy(self.bundle.manifest)
        del bad["ownership"]["rootOwners"]["rustcrypto_plonky3_app_verify"]
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, bad)

    def test_actual_local_archive_tamper_and_forbidden_symbol_fail(self):
        self.bundle.manifest["archives"]["plonky3_app"]["size"] += 1
        self.bundle.write()
        with self.assertRaisesRegex(ValueError, "size mismatch"):
            check_bundle(self.spec, self.bundle.manifest_path, self.bundle.nm)

    def test_local_bundle_archive_hash_and_symbol_contamination(self):
        bundle = LocalFriBundle(self.root / "nested")
        raw = bytearray(bundle.app.read_bytes())
        raw[-1] ^= 0xFF
        bundle.app.write_bytes(bytes(raw))
        with self.assertRaisesRegex(ValueError, "sha256 mismatch"):
            check_bundle(self.spec, bundle.manifest_path, bundle.nm)
        fresh = self.root / "contam"
        bundle = LocalFriBundle(fresh)
        nm_map = json.loads((fresh / "nm_map.json").read_text())
        nm_map[APP_FILE]["defined"].append("rustcrypto_plonky3_app_prove")
        bundle.set_nm(nm_map)
        with self.assertRaises(ValueError):
            check_bundle(self.spec, bundle.manifest_path, bundle.nm)


if __name__ == "__main__":
    unittest.main()
