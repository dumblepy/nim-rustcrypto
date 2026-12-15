#!/usr/bin/env python3
"""Contract and negative tests for Bare Wasm archive coverage."""

from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest

import run_archive_coverage as coverage
import validate_wasm

ROOT = Path(__file__).resolve().parents[2]
TARGET = "wasm32-unknown-unknown"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def minimal_inventory(archive: str = "a", entry: dict | None = None) -> dict:
    archive_entry = {
        "probe": "ci/wasm/archive_probes.nim",
        "public_api": "rustcrypto/algorithm/sha256",
        "define": "coverage_a",
        "export": "probe_a",
        "root": "root",
        "dependencies": ["common"],
        "icf_aliases": [],
    }
    if entry:
        archive_entry.update(entry)
    return {
        "schema_version": 1,
        "target": TARGET,
        "probe_source": "ci/wasm/archive_probes.nim",
        "common_archive": "common",
        "profiles": {
            "release": {
                "status": "applicable",
                "manifest_profile": "release",
                "defines": [],
                "archives": [archive, "common"],
                "exempt": [],
            }
        },
        "archives": {archive: archive_entry},
    }


def minimal_manifest(profile: str = "release", archive: str = "a") -> dict:
    return {
        "schemaVersion": 1,
        "package": "rustcrypto-ffi",
        "target": TARGET,
        "profile": profile,
        "archives": {
            "common": {
                "file": "librust_crypto_ffi_common.a",
                "dependencies": [],
                "symbols": [],
            },
            archive: {
                "file": f"librust_crypto_ffi_{archive}.a",
                "dependencies": ["common"],
                "symbols": ["root"],
            },
        },
        "algorithms": [archive],
        "symbolOwners": {"root": archive},
    }


class ArchiveCoverageContract(unittest.TestCase):
    def test_complete_plan(self):
        manifest = minimal_manifest()
        inventory = minimal_inventory()
        rows = coverage.plan(manifest, inventory, "release")
        self.assertEqual(rows, [("a", inventory["archives"]["a"])])

    def test_real_inventory_is_complete_and_fail_closed(self):
        inventory = json.loads((ROOT / "ci/wasm/archive_probe_inventory.json").read_text())
        coverage.validate_inventory(inventory)
        self.assertEqual(len(inventory["archives"]), 37)
        for profile in (
            "release",
            "legacy",
            "field-only",
            "bls-verifier",
            "bulletproofs_r1cs",
            "plonky3-app",
            "plonky3-app-verify-only",
            "zakura",
        ):
            cfg = coverage.profile_config(inventory, profile)
            self.assertEqual(cfg["exempt"], [])
            self.assertIn("common", cfg["archives"])
        self.assertIn("groth16_bls12381_prover", inventory["not_distributed_bare"])
        for profile in ("bls-prover", "lean-pq", "plonky3"):
            with self.assertRaises(ValueError):
                coverage.profile_config(inventory, profile)

    def test_probe_source_contains_every_inventory_define_and_export(self):
        inventory = json.loads((ROOT / "ci/wasm/archive_probe_inventory.json").read_text())
        source_text = (ROOT / inventory["probe_source"]).read_text()
        for archive_id, entry in inventory["archives"].items():
            self.assertIn(f"defined({entry['define']})", source_text, archive_id)
            self.assertIn(f"proc {entry['export']}*", source_text, archive_id)
            self.assertEqual(entry["probe"], inventory["probe_source"], archive_id)

    def test_new_archive_without_probe(self):
        manifest = minimal_manifest()
        manifest["archives"]["new"] = {
            "file": "librust_crypto_ffi_new.a",
            "dependencies": ["common"],
            "symbols": [],
        }
        manifest["algorithms"].append("new")
        with self.assertRaises(ValueError):
            coverage.plan(manifest, minimal_inventory(), "release")

        inventory = minimal_inventory()
        inventory["profiles"]["release"]["archives"].append("new")
        with self.assertRaises(ValueError):
            coverage.plan(manifest, inventory, "release")

    def test_wrong_profile_and_unsupported_profile(self):
        manifest = minimal_manifest()
        with self.assertRaises(ValueError):
            coverage.validate_manifest(manifest, TARGET, "legacy")
        with self.assertRaises(ValueError):
            coverage.validate_manifest(manifest, "wasm32-wasip1", "release")
        real = json.loads((ROOT / "ci/wasm/archive_probe_inventory.json").read_text())
        with self.assertRaisesRegex(ValueError, "Unsupported|not an applicable"):
            coverage.profile_config(real, "bls-prover")
        with self.assertRaises(ValueError):
            coverage.plan(manifest, real, "release")

    def test_missing_renamed_root_or_wrong_owner(self):
        manifest = minimal_manifest()
        inventory = minimal_inventory()
        manifest["archives"]["a"]["symbols"] = ["renamed_root"]
        with self.assertRaises(ValueError):
            coverage.plan(manifest, inventory, "release")

        manifest = minimal_manifest()
        manifest["symbolOwners"]["root"] = "common"
        with self.assertRaises(ValueError):
            coverage.plan(manifest, inventory, "release")

        manifest = minimal_manifest()
        del manifest["symbolOwners"]["root"]
        with self.assertRaises(ValueError):
            coverage.plan(manifest, inventory, "release")

    def test_missing_common_fails(self):
        manifest = minimal_manifest()
        del manifest["archives"]["common"]
        with self.assertRaises(ValueError):
            coverage.plan(manifest, minimal_inventory(), "release")
        with self.assertRaises(ValueError):
            coverage.validate_manifest(manifest, TARGET, "release")

    def _write_valid_probe(
        self,
        temp: Path,
        profile: str = "release",
        *,
        root: str = "root",
        required_symbol: str | None = None,
        export: str = "probe_a",
        archive: str = "a",
        mutate=None,
    ):
        manifest = minimal_manifest(profile=profile, archive=archive)
        manifest_path = temp / "manifest.json"
        manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode()
        manifest_path.write_bytes(manifest_bytes)
        digest = sha256_bytes(manifest_bytes)
        probe_dir = temp / archive
        probe_dir.mkdir(parents=True, exist_ok=True)
        wasm_bytes = b"\x00asm\x01\x00\x00\x00" + b"fake-static-wasm"
        wasm_path = probe_dir / "probe.wasm"
        wasm_path.write_bytes(wasm_bytes)
        wasm_sha = sha256_bytes(wasm_bytes)
        symbol = required_symbol or root
        report = {
            "status": "ok",
            "target": TARGET,
            "profile": profile,
            "manifest": str(manifest_path),
            "manifest_sha256": digest,
            "manifest_summary": {"target": TARGET, "profile": profile},
            "link": {
                "linked_archives": [
                    f"librust_crypto_ffi_{archive}.a",
                    "librust_crypto_ffi_common.a",
                ],
                "required_archive_ids": [archive, "common"],
                "exports": [export],
                "object_count": 1,
            },
            "wasm": str(wasm_path),
            "wasm_size": len(wasm_bytes),
            "wasm_sha256": wasm_sha,
            "wasm_validation": {
                "ok": True,
                "architecture": "wasm32",
                "imports": [],
                "import_allowlist": [],
                "unused_allowlist": [],
                "code_bodies": 1,
                "functions": 1,
                "exports": [
                    {"name": "memory", "kind": "memory"},
                    {"name": export, "kind": "func"},
                ],
                "required_symbols": {symbol: "t"},
                "forbidden_symbol_hits": [],
                "sha256": wasm_sha,
            },
        }
        if mutate:
            mutate(report, wasm_path, manifest_path)
        report_path = probe_dir / "report.json"
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        # If mutate changed wasm bytes, keep report hashes untouched so the
        # mismatch is detected rather than accidentally synchronized.
        entry = minimal_inventory(archive=archive)["archives"][archive]
        entry["root"] = root
        entry["export"] = export
        return manifest, manifest_path, digest, report_path, entry

    def _validate_probe(self, temp: Path, profile: str = "release", **kwargs):
        manifest, manifest_path, digest, report_path, entry = self._write_valid_probe(
            temp, profile, **kwargs
        )
        return coverage.validate_probe_result(
            report_path=report_path,
            manifest=manifest,
            manifest_path=manifest_path,
            manifest_sha256=digest,
            archive=kwargs.get("archive", "a"),
            entry=entry,
            profile=profile,
        )

    def test_valid_probe_result(self):
        with tempfile.TemporaryDirectory() as raw:
            result = self._validate_probe(Path(raw))
            self.assertEqual(result["status"], "covered")
            self.assertEqual(result["root"], "root")
            self.assertEqual(result["exports"], ["memory", "probe_a"])
            self.assertEqual(result["imports"], [])
            self.assertTrue(result["wasm_sha256"])

    def test_removed_probe_root_reference_and_dce_empty_module(self):
        with tempfile.TemporaryDirectory() as raw:
            def remove_symbol(report, _wasm, _manifest):
                report["wasm_validation"]["required_symbols"] = {}

            with self.assertRaisesRegex(ValueError, "missing required symbol"):
                self._validate_probe(Path(raw), mutate=remove_symbol)

        with tempfile.TemporaryDirectory() as raw:
            def empty_module(report, _wasm, _manifest):
                report["wasm_validation"]["code_bodies"] = 0
                report["wasm_validation"]["functions"] = 0

            with self.assertRaisesRegex(ValueError, "empty module"):
                self._validate_probe(Path(raw), mutate=empty_module)

        with self.assertRaises(validate_wasm.ValidationError):
            validate_wasm.parse_wasm(b"\x00asm\x01\x00\x00\x00")

    def test_unexpected_import_fails(self):
        with tempfile.TemporaryDirectory() as raw:
            def add_import(report, _wasm, _manifest):
                report["wasm_validation"]["imports"] = [
                    {"module": "env", "name": "abort", "kind": "func"}
                ]

            with self.assertRaisesRegex(ValueError, "unexpected imports"):
                self._validate_probe(Path(raw), mutate=add_import)

    def test_missing_export_and_symbol_fail(self):
        with tempfile.TemporaryDirectory() as raw:
            def remove_export(report, _wasm, _manifest):
                report["wasm_validation"]["exports"] = [
                    {"name": "memory", "kind": "memory"}
                ]
                report["link"]["exports"] = []

            with self.assertRaisesRegex(ValueError, "missing export"):
                self._validate_probe(Path(raw), mutate=remove_export)

        with tempfile.TemporaryDirectory() as raw:
            def wrong_export_kind(report, _wasm, _manifest):
                report["wasm_validation"]["exports"][1]["kind"] = "global"

            with self.assertRaisesRegex(ValueError, "has kind"):
                self._validate_probe(Path(raw), mutate=wrong_export_kind)

        with tempfile.TemporaryDirectory() as raw:
            def missing_symbol(report, _wasm, _manifest):
                report["wasm_validation"]["required_symbols"] = {"root": None}

            with self.assertRaisesRegex(ValueError, "missing required symbol"):
                self._validate_probe(Path(raw), mutate=missing_symbol)

    def test_report_wasm_hash_and_manifest_mismatch(self):
        with tempfile.TemporaryDirectory() as raw:
            def tamper_wasm(report, wasm_path, _manifest):
                wasm_path.write_bytes(wasm_path.read_bytes() + b"x")

            with self.assertRaisesRegex(ValueError, "wasm sha256 mismatch"):
                self._validate_probe(Path(raw), mutate=tamper_wasm)

        for field, label in (
            ("wasm_sha256", "wasm sha256 mismatch"),
            ("manifest_sha256", "manifest sha256 mismatch"),
        ):
            with tempfile.TemporaryDirectory() as raw:
                def tamper_report(report, _wasm, _manifest, field=field):
                    report[field] = "0" * 64

                with self.assertRaisesRegex(ValueError, label):
                    self._validate_probe(Path(raw), mutate=tamper_report)

        with tempfile.TemporaryDirectory() as raw:
            def wrong_manifest_path(report, _wasm, _manifest):
                report["manifest"] = "/nonexistent/manifest.json"

            with self.assertRaisesRegex(ValueError, "manifest path mismatch"):
                self._validate_probe(Path(raw), mutate=wrong_manifest_path)

        with tempfile.TemporaryDirectory() as raw:
            manifest, manifest_path, digest, _report_path, _entry = self._write_valid_probe(
                Path(raw)
            )
            manifest_path.write_text(manifest_path.read_text() + " ")
            with self.assertRaisesRegex(ValueError, "manifest changed"):
                coverage.check_manifest_unchanged(manifest_path, digest)

    def test_legacy_aggregate_in_closure_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            def add_legacy(report, _wasm, _manifest):
                report["link"]["linked_archives"].append("librust_crypto_ffi.a")

            with self.assertRaisesRegex(ValueError, "legacy aggregate archive"):
                self._validate_probe(Path(raw), mutate=add_legacy)

    def test_icf_alias_requires_justification_and_accepts_canonical(self):
        inventory = minimal_inventory(
            entry={
                "icf_aliases": [
                    {
                        "root": "root",
                        "canonical": "canonical",
                        "justification": "identical code folded by the linker",
                    }
                ]
            }
        )
        manifest = minimal_manifest()
        manifest["archives"]["a"]["symbols"].append("canonical")
        manifest["symbolOwners"]["canonical"] = "a"
        rows = coverage.plan(manifest, inventory, "release")
        self.assertEqual(rows[0][1]["root"], "root")
        inventory["archives"]["a"]["icf_aliases"][0]["justification"] = ""
        with self.assertRaisesRegex(ValueError, "justification"):
            coverage.validate_inventory(inventory)

        with tempfile.TemporaryDirectory() as raw:
            temp = Path(raw)
            manifest = minimal_manifest()
            manifest["archives"]["a"]["symbols"].append("canonical")
            manifest["symbolOwners"]["canonical"] = "a"
            manifest_path = temp / "manifest.json"
            manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode()
            manifest_path.write_bytes(manifest_bytes)
            digest = sha256_bytes(manifest_bytes)
            probe_dir = temp / "a"
            probe_dir.mkdir()
            wasm_bytes = b"\x00asm\x01\x00\x00\x00canonical"
            wasm_path = probe_dir / "probe.wasm"
            wasm_path.write_bytes(wasm_bytes)
            wasm_sha = sha256_bytes(wasm_bytes)
            report = {
                "status": "ok",
                "target": TARGET,
                "profile": "release",
                "manifest": str(manifest_path),
                "manifest_sha256": digest,
                "link": {
                    "linked_archives": [
                        "librust_crypto_ffi_a.a",
                        "librust_crypto_ffi_common.a",
                    ],
                    "required_archive_ids": ["a", "common"],
                    "exports": ["probe_a"],
                },
                "wasm": str(wasm_path),
                "wasm_size": len(wasm_bytes),
                "wasm_sha256": wasm_sha,
                "wasm_validation": {
                    "ok": True,
                    "architecture": "wasm32",
                    "imports": [],
                    "unused_allowlist": [],
                    "code_bodies": 1,
                    "functions": 1,
                    "exports": [
                        {"name": "memory", "kind": "memory"},
                        {"name": "probe_a", "kind": "func"},
                    ],
                    "required_symbols": {"canonical": "t"},
                    "forbidden_symbol_hits": [],
                    "sha256": wasm_sha,
                },
            }
            report_path = probe_dir / "report.json"
            report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            entry = minimal_inventory(
                entry={
                    "icf_aliases": [
                        {
                            "root": "root",
                            "canonical": "canonical",
                            "justification": "identical code folded by the linker",
                        }
                    ]
                }
            )["archives"]["a"]
            result = coverage.validate_probe_result(
                report_path=report_path,
                manifest=manifest,
                manifest_path=manifest_path,
                manifest_sha256=digest,
                archive="a",
                entry=entry,
                profile="release",
            )
            self.assertEqual(result["required_symbol"], "canonical")

    def test_local_duplicate_allowed_global_duplicate_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            temp = Path(raw)
            dummy_wasm = temp / "probe.wasm"
            dummy_wasm.write_bytes(b"")

            def write_nm(name: str, lines: list[str]) -> Path:
                script = temp / name
                body = (
                    "#!" + sys.executable + "\n"
                    "import sys\n"
                    "if '--undefined-only' in sys.argv:\n"
                    "    print()\n"
                    "else:\n"
                    + "".join(f"    print({line!r})\n" for line in lines)
                )
                script.write_text(body, encoding="utf-8")
                script.chmod(script.stat().st_mode | stat.S_IXUSR)
                return script

            local_nm = write_nm(
                "nm_local.sh",
                ["00000000 t duplicate_local", "00000010 t duplicate_local"],
            )
            defined, undefined = validate_wasm.collect_symbols(local_nm, dummy_wasm)
            self.assertIn("duplicate_local", defined)
            self.assertEqual(undefined, [])

            global_nm = write_nm(
                "nm_global.sh",
                ["00000000 T duplicate_global", "00000010 T duplicate_global"],
            )
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    validate_wasm.collect_symbols(global_nm, dummy_wasm)

            mixed_nm = write_nm(
                "nm_mixed.sh",
                ["00000000 t duplicate_mixed", "00000010 T duplicate_mixed"],
            )
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    validate_wasm.collect_symbols(mixed_nm, dummy_wasm)

    def _temp_inventory_and_manifest(self, temp: Path, profile: str = "coverage-test"):
        manifest = minimal_manifest(profile=profile)
        manifest_path = temp / "manifest.json"
        manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode()
        manifest_path.write_bytes(manifest_bytes)
        inventory = minimal_inventory()
        inventory["profiles"] = {
            profile: {
                "status": "applicable",
                "manifest_profile": profile,
                "defines": [],
                "archives": ["a", "common"],
                "exempt": [],
            }
        }
        inventory_path = temp / "inventory.json"
        inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
        return manifest, manifest_path, sha256_bytes(manifest_bytes), inventory_path

    def test_manifest_changed_during_run_fails_closed(self):
        with tempfile.TemporaryDirectory() as raw:
            temp = Path(raw)
            _manifest, manifest_path, _digest, inventory_path = self._temp_inventory_and_manifest(temp)
            out_dir = temp / "out"

            def resolver(_repo_root, _profile, _env):
                return manifest_path

            def mutating_probe(**_kwargs):
                manifest_path.write_text(
                    manifest_path.read_text() + " ",
                    encoding="utf-8",
                )
                return {}

            with self.assertRaisesRegex(ValueError, "manifest changed during archive coverage"):
                coverage.run_coverage(
                    "coverage-test",
                    out_dir,
                    repo_root=ROOT,
                    inventory_path=inventory_path,
                    resolver=resolver,
                    probe_runner=mutating_probe,
                )
            self.assertFalse((out_dir / "coverage.json").exists())

    def test_run_coverage_summary_contains_all_required_fields(self):
        with tempfile.TemporaryDirectory() as raw:
            temp = Path(raw)
            _manifest, manifest_path, digest, inventory_path = self._temp_inventory_and_manifest(
                temp, "release"
            )
            out_dir = temp / "out"

            def resolver(_repo_root, _profile, _env):
                return manifest_path

            def successful_probe(
                *,
                repo_root,
                profile,
                archive,
                entry,
                out_dir,
                env,
                manifest,
                manifest_path,
                manifest_sha256,
                profile_defines,
            ):
                probe_dir = out_dir / archive
                probe_dir.mkdir(parents=True, exist_ok=True)
                wasm_path = probe_dir / "probe.wasm"
                wasm_bytes = b"\x00asm\x01\x00\x00\x00summary"
                wasm_path.write_bytes(wasm_bytes)
                wasm_sha = sha256_bytes(wasm_bytes)
                report = {
                    "status": "ok",
                    "target": TARGET,
                    "profile": profile,
                    "manifest": str(manifest_path),
                    "manifest_sha256": manifest_sha256,
                    "manifest_summary": {"target": TARGET, "profile": profile},
                    "link": {
                        "linked_archives": [
                            "librust_crypto_ffi_a.a",
                            "librust_crypto_ffi_common.a",
                        ],
                        "required_archive_ids": ["a", "common"],
                        "exports": [entry["export"]],
                    },
                    "wasm": str(wasm_path),
                    "wasm_size": len(wasm_bytes),
                    "wasm_sha256": wasm_sha,
                    "wasm_validation": {
                        "ok": True,
                        "architecture": "wasm32",
                        "imports": [],
                        "unused_allowlist": [],
                        "code_bodies": 1,
                        "functions": 1,
                        "exports": [
                            {"name": "memory", "kind": "memory"},
                            {"name": entry["export"], "kind": "func"},
                        ],
                        "required_symbols": {entry["root"]: "t"},
                        "forbidden_symbol_hits": [],
                        "sha256": wasm_sha,
                    },
                }
                report_path = probe_dir / "report.json"
                report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
                return coverage.validate_probe_result(
                    report_path=report_path,
                    manifest=manifest,
                    manifest_path=manifest_path,
                    manifest_sha256=manifest_sha256,
                    archive=archive,
                    entry=entry,
                    profile=profile,
                )

            summary = coverage.run_coverage(
                "release",
                out_dir,
                repo_root=ROOT,
                inventory_path=inventory_path,
                resolver=resolver,
                probe_runner=successful_probe,
            )
            self.assertEqual(summary["status"], "ok")
            self.assertTrue(summary["profile_pass"])
            self.assertEqual(summary["manifest_sha256"], digest)
            self.assertEqual(summary["expected_ids"], ["a", "common"])
            self.assertEqual(summary["covered_ids"], ["a", "common"])
            self.assertEqual(summary["missing_ids"], [])
            self.assertEqual(summary["exempt_ids"], [])
            self.assertEqual(
                summary["archive_coverage"],
                {"expected": 2, "covered": 2, "missing": 0, "exempt": 0},
            )
            self.assertEqual(summary["archives"]["a"]["status"], "covered")
            self.assertEqual(summary["archives"]["a"]["imports"], [])
            self.assertEqual(
                summary["archives"]["a"]["linked_archives"],
                ["librust_crypto_ffi_a.a", "librust_crypto_ffi_common.a"],
            )
            self.assertTrue(summary["archives"]["common"]["linked_in_all_probes"])
            on_disk = json.loads((out_dir / "coverage.json").read_text())
            self.assertEqual(on_disk, summary)


if __name__ == "__main__":
    unittest.main()
