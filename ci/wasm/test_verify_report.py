#!/usr/bin/env python3
import copy
import hashlib
import json
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

from verify_only_policy import fingerprint, policy
from verify_report import verify_report

SCRIPT = pathlib.Path(__file__).resolve().parent / "verify_report.py"

FAKE_NM = """#!/usr/bin/env python3
import json
import pathlib
import sys

args = sys.argv[1:]
mode = "undefined" if ("--undefined-only" in args or "-u" in args) else "defined"
global_only = "-g" in args
target = pathlib.Path(args[-1]).name
data = json.loads((pathlib.Path(__file__).resolve().parent / "nm_map.json").read_text())
entry = data.get(target, {})
if mode == "undefined":
    for symbol in entry.get("undefined", []):
        print(f"{'':16} U {symbol}")
else:
    for symbol in entry.get("defined", []):
        print(f"00000000 T {symbol}")
    if not global_only:
        for symbol in entry.get("local", []):
            print(f"00000000 t {symbol}")
"""

BLS_ROOTS = [
    "rustcrypto_groth16_bls12381_verify",
    "rustcrypto_groth16_bls12381_vk_validate",
    "rustcrypto_groth16_bls12381_proof_validate",
    "rustcrypto_groth16_bls12381_vk_digest",
    "rustcrypto_groth16_bls12381_profile_id",
    "rustcrypto_groth16_bls12381_codec_version",
]


def u32(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def wasm_name(text: str) -> bytes:
    raw = text.encode("utf-8")
    return u32(len(raw)) + raw


def wasm_section(section_id: int, payload: bytes) -> bytes:
    return bytes([section_id]) + u32(len(payload)) + payload


def build_wasm(exports=("probe",), with_import=False) -> bytes:
    out = bytearray(b"\0asm\1\0\0\0")
    # type: one () -> i32 function type
    out += wasm_section(1, u32(1) + b"\x60" + u32(0) + u32(1) + b"\x7f")
    if with_import:
        payload = u32(1) + wasm_name("wasi_snapshot_preview1") + wasm_name("fd_write")
        payload += b"\x00" + u32(0)
        out += wasm_section(2, payload)
    # function: one defined function of type 0
    out += wasm_section(3, u32(1) + u32(0))
    # memory: one memory with min 1 page
    out += wasm_section(5, u32(1) + b"\x00" + u32(1))
    func_index = 1 if with_import else 0
    export_count = 1 + len(exports)
    export_payload = bytearray(u32(export_count))
    export_payload += wasm_name("memory") + b"\x02" + u32(0)
    for name in exports:
        export_payload += wasm_name(name) + b"\x00" + u32(func_index)
    out += wasm_section(7, bytes(export_payload))
    # code: one body with no locals and end opcode
    body = b"\x00\x0b"
    out += wasm_section(10, u32(1) + u32(len(body)) + body)
    return bytes(out)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ReportFixture:
    def __init__(
        self,
        root: pathlib.Path,
        profile: str,
        archives: dict[str, list[str]],
        *,
        dependencies: dict[str, list[str]] | None = None,
        wasm_symbols: list[str] | None = None,
        exports: tuple[str, ...] = ("probe",),
        with_import: bool = False,
        spec: dict | None = None,
        include_policy: bool = True,
        modifying_manifest=None,
    ):
        self.root = root
        self.tool = root / "fake-nm"
        self.tool.write_text(FAKE_NM, encoding="utf-8")
        self.tool.chmod(self.tool.stat().st_mode | stat.S_IEXEC)
        self.profile = profile
        self.target = "wasm32-unknown-unknown"
        self.spec = spec if spec is not None else policy(profile)
        archives = copy.deepcopy(archives)
        deps = copy.deepcopy(dependencies or {})

        manifest = {
            "schemaVersion": 1,
            "package": "rustcrypto-ffi",
            "packageVersion": "0.4.0",
            "target": self.target,
            "cargoTarget": self.target,
            "profile": profile,
            "algorithms": [name for name in archives if name != "common"],
            "commonArchive": "common",
            "archives": {},
            "symbolOwners": {},
        }
        nm_map: dict[str, dict[str, list[str]]] = {}
        for aid, symbols in archives.items():
            data = f"fake archive {aid}\n".encode()
            file_name = f"librust_crypto_ffi_{aid}.a"
            (root / file_name).write_bytes(data)
            if aid == "common":
                archive_deps: list[str] = []
                link_order: list[str] = []
            else:
                archive_deps = list(deps.get(aid, ["common"] if "common" in archives else []))
                link_order = [aid] + (["common"] if "common" in archives else [])
            manifest["archives"][aid] = {
                "file": file_name,
                "sha256": sha256(data),
                "size": len(data),
                "symbols": list(symbols),
                "dependencies": archive_deps,
                "linkOrder": link_order,
            }
            for symbol in symbols:
                manifest["symbolOwners"][symbol] = aid
            nm_map[file_name] = {"defined": list(symbols), "local": [], "undefined": []}
        if modifying_manifest is not None:
            modifying_manifest(manifest)
        self.manifest = manifest
        self.manifest_path = root / "manifest.json"
        self.manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        self.wasm_bytes = build_wasm(exports=exports, with_import=with_import)
        self.wasm_path = root / "probe.wasm"
        self.wasm_path.write_bytes(self.wasm_bytes)
        wasm_symbols = list(wasm_symbols or [])
        nm_map["probe.wasm"] = {"defined": wasm_symbols, "local": [], "undefined": []}
        (root / "nm_map.json").write_text(json.dumps(nm_map), encoding="utf-8")
        self.nm_map_path = root / "nm_map.json"

        actual_exports = [{"name": "memory", "kind": "memory", "index": 0}]
        func_index = 1 if with_import else 0
        for name in exports:
            actual_exports.append({"name": name, "kind": "func", "index": func_index})
        imports = []
        if with_import:
            imports = [{
                "module": "wasi_snapshot_preview1",
                "name": "fd_write",
                "kind": "func",
                "type_index": 0,
            }]
        validation = {
            "ok": True,
            "wasm": str(self.wasm_path),
            "size": len(self.wasm_bytes),
            "sha256": sha256(self.wasm_bytes),
            "magic": "00 61 73 6d",
            "version": 1,
            "architecture": "wasm32",
            "target_features": [],
            "sections": [],
            "custom_sections": [],
            "types": 1,
            "functions": 1,
            "code_bodies": 1,
            "locals": 0,
            "imports": imports,
            "import_allowlist": [],
            "unused_allowlist": [],
            "exports": actual_exports,
            "required_exports": ["memory"],
            "required_function_exports": list(exports),
            "required_symbols": {symbol: "t" for symbol in wasm_symbols},
            "defined_symbol_count": len(wasm_symbols),
            "undefined_symbols": [],
            "forbidden_symbol_hits": [],
            "manifest_checked": True,
            "verify_only_policy_sha256": fingerprint(self.spec)
            if self.spec is not None and include_policy else None,
            "verify_only_policy_id": self.spec["id"]
            if self.spec is not None and include_policy else None,
        }
        self.report_path = root / "report.json"
        self.report = {
            "status": "ok",
            "s3_scope": "bare wasm build/link validation only",
            "target": self.target,
            "profile": profile,
            "manifest": str(self.manifest_path),
            "manifest_sha256": sha256(self.manifest_path.read_bytes()),
            "manifest_summary": {
                "path": str(self.manifest_path),
                "target": self.target,
                "profile": profile,
                "cargoTarget": self.target,
                "package": "rustcrypto-ffi",
                "packageVersion": "0.4.0",
                "schemaVersion": 1,
                "archives": len(manifest["archives"]),
                "roots": len(manifest["symbolOwners"]),
                "algorithms": len(manifest["algorithms"]),
            },
            "bundle_validated_by": "ci/validate_rustcrypto_ffi_bundle.sh",
            "link": {
                "linker": "/tmp/fake-rust-lld",
                "required_archive_ids": list(manifest["archives"].keys()),
                "linked_archives": [
                    entry["file"] for entry in manifest["archives"].values()
                ],
                "exports": list(exports),
                "object_count": 1,
                "linker_flags": ["--no-entry", "--gc-sections"],
            },
            "wasm": str(self.wasm_path),
            "wasm_size": len(self.wasm_bytes),
            "wasm_sha256": sha256(self.wasm_bytes),
            "wasm_validation": validation,
            "tools": {
                "nim": "Nim 2.2.12",
                "rustc": "rustc 1.99.1",
                "clang": "clang 18",
                "linker": "rust-lld",
                "llvm_nm": f"{self.tool}: fake llvm-nm",
                "python": "Python 3.14.4",
            },
            "report_path": str(self.report_path),
        }
        self.save()

    def save(self) -> None:
        self.report_path.write_text(json.dumps(self.report, indent=2) + "\n", encoding="utf-8")

    def nm_map(self) -> dict:
        return json.loads(self.nm_map_path.read_text(encoding="utf-8"))

    def set_nm(self, mapping: dict) -> None:
        self.nm_map_path.write_text(json.dumps(mapping), encoding="utf-8")


class VerifyReportContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)

    def bls_fixture(self, **kwargs) -> ReportFixture:
        return ReportFixture(
            self.root,
            "bls-verifier",
            {"groth16_bls12381": list(BLS_ROOTS), "common": []},
            wasm_symbols=["rustcrypto_groth16_bls12381_verify"],
            **kwargs,
        )

    def run_cli(self, fixture: ReportFixture, *extra: str) -> subprocess.CompletedProcess:
        command = [
            sys.executable,
            str(SCRIPT),
            str(fixture.report_path),
            "--target",
            "wasm32-unknown-unknown",
            "--profile",
            fixture.profile,
            "--export",
            "probe",
            "--require-symbol",
            "rustcrypto_groth16_bls12381_verify" if fixture.profile == "bls-verifier" else "rustcrypto_sha256",
            *extra,
        ]
        return subprocess.run(command, capture_output=True, text=True)

    def assert_fails(self, fixture: ReportFixture, needle: str | None = None, *extra: str):
        errors, _ = verify_report(
            fixture.report_path,
            fixture.target,
            fixture.profile,
            ["probe"],
            ["rustcrypto_groth16_bls12381_verify"]
            if fixture.profile == "bls-verifier"
            else ["rustcrypto_sha256"],
            **{},
        )
        if extra:
            result = self.run_cli(fixture, *extra)
            self.assertNotEqual(result.returncode, 0)
            if needle:
                self.assertIn(needle, result.stderr)
        else:
            self.assertTrue(errors)
            if needle:
                self.assertIn(needle, "\n".join(errors))

    def test_valid_bls_report_and_cli_compatible(self):
        fixture = self.bls_fixture()
        errors, summary = verify_report(
            fixture.report_path,
            fixture.target,
            fixture.profile,
            ["probe"],
            ["rustcrypto_groth16_bls12381_verify"],
        )
        self.assertEqual(errors, [])
        self.assertEqual(summary["policy_id"], "bls-verifier")
        result = self.run_cli(fixture)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("verify_report: OK", result.stdout)
        self.assertIn("policy=bls-verifier", result.stdout)

    def test_valid_non_policy_release_report(self):
        fixture = ReportFixture(
            self.root,
            "release",
            {"sha256": ["rustcrypto_sha256"], "common": []},
            wasm_symbols=["rustcrypto_sha256"],
            spec=None,
            include_policy=False,
        )
        errors, summary = verify_report(
            fixture.report_path,
            fixture.target,
            fixture.profile,
            ["probe"],
            ["rustcrypto_sha256"],
        )
        self.assertEqual(errors, [])
        self.assertIsNone(summary["policy_id"])
        result = self.run_cli(fixture)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_policy_not_applied_and_wrong_policy_fail(self):
        fixture = self.bls_fixture()
        original = copy.deepcopy(fixture.report)
        fixture.report["wasm_validation"].pop("verify_only_policy_sha256")
        fixture.save()
        self.assert_fails(fixture, "not applied")
        fixture.report = copy.deepcopy(original)
        fixture.report["wasm_validation"]["verify_only_policy_sha256"] = fingerprint(
            policy("plonky3-app-verify-only")
        )
        fixture.report["wasm_validation"]["verify_only_policy_id"] = "plonky3-app-verify-only"
        fixture.save()
        self.assert_fails(fixture, "fingerprint mismatch")
        fixture.report = copy.deepcopy(original)
        fixture.report["wasm_validation"].pop("verify_only_policy_id")
        fixture.save()
        self.assert_fails(fixture, "missing policy id")

    def test_unregistered_verify_like_profile_fails(self):
        fixture = self.bls_fixture()
        fixture.report["profile"] = "mystery-verify-only"
        fixture.report["wasm_validation"]["verify_only_policy_sha256"] = None
        fixture.report["wasm_validation"]["verify_only_policy_id"] = None
        fixture.report["manifest_summary"]["profile"] = "mystery-verify-only"
        fixture.save()
        errors, _ = verify_report(
            fixture.report_path,
            fixture.target,
            "mystery-verify-only",
            ["probe"],
            ["rustcrypto_groth16_bls12381_verify"],
        )
        self.assertTrue(any("unregistered verify-only" in e for e in errors))

    def test_manifest_and_wasm_hash_and_size_mismatch(self):
        cases = [
            ("wasm_sha256", "1" * 64, "wasm sha256 mismatch"),
            ("wasm_size", 123, "wasm size mismatch"),
            ("manifest_sha256", "2" * 64, "manifest sha256 mismatch"),
        ]
        for field, value, needle in cases:
            with self.subTest(field=field):
                root = pathlib.Path(tempfile.mkdtemp(dir=self.root))
                fixture = ReportFixture(
                    root,
                    "bls-verifier",
                    {"groth16_bls12381": list(BLS_ROOTS), "common": []},
                    wasm_symbols=["rustcrypto_groth16_bls12381_verify"],
                )
                fixture.report[field] = value
                fixture.save()
                self.assert_fails(fixture, needle)
        # validation self-reported hashes
        root = pathlib.Path(tempfile.mkdtemp(dir=self.root))
        fixture = ReportFixture(
            root,
            "bls-verifier",
            {"groth16_bls12381": list(BLS_ROOTS), "common": []},
            wasm_symbols=["rustcrypto_groth16_bls12381_verify"],
        )
        fixture.report["wasm_validation"]["sha256"] = "3" * 64
        fixture.save()
        self.assert_fails(fixture, "wasm_validation.sha256 mismatch")
        # actual wasm bytes changed
        root = pathlib.Path(tempfile.mkdtemp(dir=self.root))
        fixture = ReportFixture(
            root,
            "bls-verifier",
            {"groth16_bls12381": list(BLS_ROOTS), "common": []},
            wasm_symbols=["rustcrypto_groth16_bls12381_verify"],
        )
        fixture.wasm_path.write_bytes(build_wasm(exports=("other",)))
        self.assert_fails(fixture, "wasm sha256 mismatch")
        # actual manifest changed after report
        root = pathlib.Path(tempfile.mkdtemp(dir=self.root))
        fixture = ReportFixture(
            root,
            "bls-verifier",
            {"groth16_bls12381": list(BLS_ROOTS), "common": []},
            wasm_symbols=["rustcrypto_groth16_bls12381_verify"],
        )
        fixture.manifest_path.write_text(
            fixture.manifest_path.read_text(encoding="utf-8") + "\n",
            encoding="utf-8",
        )
        self.assert_fails(fixture, "manifest sha256 mismatch")

    def test_manifest_summary_and_profile_mismatch(self):
        fixture = self.bls_fixture()
        fixture.report["manifest_summary"]["archives"] = 999
        fixture.save()
        self.assert_fails(fixture, "manifest summary mismatch")
        fixture = self.bls_fixture()
        fixture.report["manifest_summary"]["profile"] = "other"
        fixture.save()
        self.assert_fails(fixture, "manifest summary mismatch")

    def test_fake_or_tampered_report_fields(self):
        fixture = self.bls_fixture()
        fixture.report["status"] = "failed"
        fixture.report["target"] = "wrong-target"
        fixture.report["profile"] = "other-profile"
        fixture.report.pop("wasm_validation")
        fixture.save()
        errors, _ = verify_report(
            fixture.report_path,
            fixture.target,
            fixture.profile,
            ["probe"],
            ["rustcrypto_groth16_bls12381_verify"],
        )
        joined = "\n".join(errors)
        for needle in ("status is not ok", "target mismatch", "profile mismatch", "wasm_validation is missing"):
            self.assertIn(needle, joined)

    def test_required_exports_symbols_and_imports(self):
        fixture = self.bls_fixture()
        result = self.run_cli(fixture, "--export", "missing_export")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing actual export", result.stderr)
        result = self.run_cli(fixture)
        self.assertEqual(result.returncode, 0)
        errors, _ = verify_report(
            fixture.report_path,
            fixture.target,
            fixture.profile,
            ["probe"],
            ["rustcrypto_missing_symbol"],
        )
        self.assertTrue(any("missing required symbol" in e for e in errors))

        # report claims required symbol exists but actual nm symbols lack it
        root = pathlib.Path(tempfile.mkdtemp(dir=self.root))
        fixture2 = ReportFixture(
            root,
            "bls-verifier",
            {"groth16_bls12381": list(BLS_ROOTS), "common": []},
            wasm_symbols=["rustcrypto_groth16_bls12381_verify"],
        )
        nm = fixture2.nm_map()
        nm["probe.wasm"]["defined"] = []
        fixture2.report["wasm_validation"]["required_symbols"] = {
            "rustcrypto_groth16_bls12381_verify": "t"
        }
        fixture2.set_nm(nm)
        fixture2.save()
        errors, _ = verify_report(
            fixture2.report_path,
            fixture2.target,
            fixture2.profile,
            ["probe"],
            ["rustcrypto_groth16_bls12381_verify"],
        )
        joined = "\n".join(errors)
        self.assertIn("missing required symbol in actual wasm", joined)
        self.assertIn("report required symbol absent from actual wasm", joined)

        # actual wasm imports are rejected
        root = pathlib.Path(tempfile.mkdtemp(dir=self.root))
        fixture3 = ReportFixture(
            root,
            "bls-verifier",
            {"groth16_bls12381": list(BLS_ROOTS), "common": []},
            wasm_symbols=["rustcrypto_groth16_bls12381_verify"],
            with_import=True,
        )
        errors, _ = verify_report(
            fixture3.report_path,
            fixture3.target,
            fixture3.profile,
            ["probe"],
            ["rustcrypto_groth16_bls12381_verify"],
        )
        self.assertTrue(any("unexpected imports" in e for e in errors))

        # report imports mismatch actual
        root = pathlib.Path(tempfile.mkdtemp(dir=self.root))
        fixture4 = ReportFixture(
            root,
            "bls-verifier",
            {"groth16_bls12381": list(BLS_ROOTS), "common": []},
            wasm_symbols=["rustcrypto_groth16_bls12381_verify"],
        )
        fixture4.report["wasm_validation"]["imports"] = [{
            "module": "env", "name": "bad", "kind": "func", "type_index": 0
        }]
        fixture4.save()
        errors, _ = verify_report(
            fixture4.report_path,
            fixture4.target,
            fixture4.profile,
            ["probe"],
            ["rustcrypto_groth16_bls12381_verify"],
        )
        self.assertTrue(any("report imports do not match actual wasm" in e for e in errors))

    def test_forbidden_self_report_and_actual_symbol_contamination(self):
        fixture = self.bls_fixture()
        fixture.report["wasm_validation"]["forbidden_symbol_hits"] = ["fake-hit"]
        fixture.save()
        self.assert_fails(fixture, "forbidden symbol hits")

        # self-reported zero hits but actual wasm contains a prover symbol
        root = pathlib.Path(tempfile.mkdtemp(dir=self.root))
        fixture2 = ReportFixture(
            root,
            "bls-verifier",
            {"groth16_bls12381": list(BLS_ROOTS), "common": []},
            wasm_symbols=[
                "rustcrypto_groth16_bls12381_verify",
                "rustcrypto_groth16_bls12381_setup",
            ],
        )
        # validation required_symbols only references verify; forbidden hits is []
        errors, _ = verify_report(
            fixture2.report_path,
            fixture2.target,
            fixture2.profile,
            ["probe"],
            ["rustcrypto_groth16_bls12381_verify"],
        )
        self.assertTrue(any("forbidden" in e for e in errors))

        # manifest contamination (archive symbol + owner) even with self-reported []
        root = pathlib.Path(tempfile.mkdtemp(dir=self.root))
        fixture3 = ReportFixture(
            root,
            "bls-verifier",
            {
                "groth16_bls12381": list(BLS_ROOTS),
                "common": ["rustcrypto_groth16_bls12381_v2_prove"],
            },
            wasm_symbols=["rustcrypto_groth16_bls12381_verify"],
        )
        errors, _ = verify_report(
            fixture3.report_path,
            fixture3.target,
            fixture3.profile,
            ["probe"],
            ["rustcrypto_groth16_bls12381_verify"],
        )
        self.assertTrue(any("forbidden" in e for e in errors))

        # prover archive present in manifest/actual files
        root = pathlib.Path(tempfile.mkdtemp(dir=self.root))
        fixture4 = ReportFixture(
            root,
            "bls-verifier",
            {
                "groth16_bls12381": list(BLS_ROOTS),
                "groth16_bls12381_prover": [
                    "rustcrypto_groth16_bls12381_setup",
                    "rustcrypto_groth16_bls12381_prove",
                ],
                "common": [],
            },
            wasm_symbols=["rustcrypto_groth16_bls12381_verify"],
        )
        errors, _ = verify_report(
            fixture4.report_path,
            fixture4.target,
            fixture4.profile,
            ["probe"],
            ["rustcrypto_groth16_bls12381_verify"],
        )
        self.assertTrue(any("prover archives present" in e or "forbidden" in e for e in errors))

    def test_actual_archive_contamination_and_tamper(self):
        fixture = self.bls_fixture()
        nm = fixture.nm_map()
        nm[fixture.manifest["archives"]["groth16_bls12381"]["file"]]["defined"].append(
            "rustcrypto_groth16_bls12381_prepared_prove"
        )
        fixture.set_nm(nm)
        errors, _ = verify_report(
            fixture.report_path,
            fixture.target,
            fixture.profile,
            ["probe"],
            ["rustcrypto_groth16_bls12381_verify"],
        )
        self.assertTrue(any("forbidden symbols in actual archive" in e for e in errors))

        root = pathlib.Path(tempfile.mkdtemp(dir=self.root))
        fixture2 = ReportFixture(
            root,
            "bls-verifier",
            {"groth16_bls12381": list(BLS_ROOTS), "common": []},
            wasm_symbols=["rustcrypto_groth16_bls12381_verify"],
        )
        archive = root / fixture2.manifest["archives"]["groth16_bls12381"]["file"]
        archive.write_bytes(archive.read_bytes() + b"tampered")
        errors, _ = verify_report(
            fixture2.report_path,
            fixture2.target,
            fixture2.profile,
            ["probe"],
            ["rustcrypto_groth16_bls12381_verify"],
        )
        self.assertTrue(any("verify-only bundle rejected" in e for e in errors))

    def test_unrelated_legal_prover_in_full_bundle_not_flagged(self):
        app = policy("plonky3-app-verify-only")
        needed = [
            "rustcrypto_plonky3_app_verify",
            "rustcrypto_plonky3_app_profile_id",
            "rustcrypto_plonky3_app_profile_revision",
            "rustcrypto_plonky3_app_header_len",
            "rustcrypto_plonky3_app_digest_len",
            "rustcrypto_plonky3_app_max_proof_len",
        ]
        fixture = ReportFixture(
            self.root,
            "plonky3-app-verify-only",
            {
                "plonky3_app": needed,
                "halo2_ipa": [
                    "rustcrypto_halo2_ipa_bn254_verify",
                    "rustcrypto_halo2_ipa_bn254_prepare",
                    "rustcrypto_halo2_ipa_bn254_prove",
                ],
                "groth16_prover": [
                    "rustcrypto_groth16_bn254_setup",
                    "rustcrypto_groth16_bn254_prove",
                ],
                "common": [],
            },
            wasm_symbols=needed[1:],
            spec=app,
        )
        errors, summary = verify_report(
            fixture.report_path,
            fixture.target,
            fixture.profile,
            ["probe"],
            ["rustcrypto_plonky3_app_profile_id"],
        )
        self.assertEqual(errors, [])
        self.assertEqual(summary["policy_id"], "plonky3-app-verify-only")

    def test_optional_manifest_wasm_report_dir_flags(self):
        fixture = self.bls_fixture()
        other = pathlib.Path(tempfile.mkdtemp(dir=self.root))
        relocated = other / "copied-report.json"
        relocated.write_text(fixture.report_path.read_text(encoding="utf-8"), encoding="utf-8")
        # report["manifest"] points to the old location; explicit flags work for
        # a relocated report directory as well.
        moved_wasm = other / "probe.wasm"
        moved_wasm.write_bytes(fixture.wasm_path.read_bytes())
        errors, _ = verify_report(
            relocated,
            fixture.target,
            fixture.profile,
            ["probe"],
            ["rustcrypto_groth16_bls12381_verify"],
            manifest=fixture.manifest_path,
            wasm=moved_wasm,
            report_dir=other,
            nm=fixture.tool,
        )
        self.assertEqual(errors, [])
        result = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                str(relocated),
                "--target",
                fixture.target,
                "--profile",
                fixture.profile,
                "--export",
                "probe",
                "--require-symbol",
                "rustcrypto_groth16_bls12381_verify",
                "--manifest",
                str(fixture.manifest_path),
                "--wasm",
                str(moved_wasm),
                "--report-dir",
                str(other),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
