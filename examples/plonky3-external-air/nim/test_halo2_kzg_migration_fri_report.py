#!/usr/bin/env python3
"""Fail-closed report/manifest negative tests for the FRI Bare final link.

Runs `ci/wasm/verify_report.py` on mutated copies of a real generated report,
manifest, archive files and wasm. Every case must exit non-zero with the
expected diagnostic.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import pathlib
import stat
import subprocess
import sys
import tempfile

APP_FILE = "librust_crypto_ffi_plonky3_app.a"
COMMON_FILE = "librust_crypto_ffi_common.a"
REQUIRED_SYMBOLS = [
    "rustcrypto_plonky3_app_profile_id",
    "rustcrypto_plonky3_app_profile_revision",
    "rustcrypto_plonky3_app_header_len",
    "rustcrypto_plonky3_app_digest_len",
    "rustcrypto_plonky3_app_max_proof_len",
    "rustcrypto_plonky3_app_inspect",
    "rustcrypto_plonky3_app_public_values_validate",
    "rustcrypto_plonky3_app_proof_validate",
    "rustcrypto_plonky3_app_verify",
]


class Harness:
    def __init__(self, args: argparse.Namespace, root: pathlib.Path):
        self.verify_report = args.verify_report.resolve()
        self.report = args.report.resolve()
        self.manifest = args.manifest.resolve()
        self.wasm = args.wasm.resolve()
        self.nm = args.nm.resolve()
        self.profile = args.profile
        self.target = args.target
        self.export = args.export
        self.required_symbols = list(args.require_symbol or REQUIRED_SYMBOLS)
        self.root = root
        self.passed = 0
        self.report_data = json.loads(self.report.read_text(encoding="utf-8"))
        self.manifest_data = json.loads(self.manifest.read_text(encoding="utf-8"))
        self.base_dir = self.manifest.parent
        self.app_bytes = (self.base_dir / APP_FILE).read_bytes()
        self.common_bytes = (self.base_dir / COMMON_FILE).read_bytes()

    def run(self, command: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(command, capture_output=True, text=True)

    def expect_fail(self, label: str, result: subprocess.CompletedProcess, needle: str) -> None:
        if result.returncode == 0:
            raise AssertionError(
                f"{label}: expected nonzero exit, got 0\n"
                f"stdout={result.stdout}\nstderr={result.stderr}"
            )
        if needle not in (result.stdout + result.stderr):
            raise AssertionError(
                f"{label}: output missing {needle!r}: "
                f"stdout={result.stdout!r} stderr={result.stderr!r}"
            )
        self.passed += 1
        print(f"FRI_REPORT_TEST PASS: {label} (exit={result.returncode})")

    def clone_case(self, name: str) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path]:
        case_dir = self.root / name
        case_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = case_dir / "manifest.json"
        report_path = case_dir / "report.json"
        wasm_path = case_dir / "probe.wasm"
        manifest = copy.deepcopy(self.manifest_data)
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        (case_dir / APP_FILE).write_bytes(self.app_bytes)
        (case_dir / COMMON_FILE).write_bytes(self.common_bytes)
        report = copy.deepcopy(self.report_data)
        report["manifest"] = str(manifest_path)
        report["wasm"] = str(wasm_path)
        report["manifest_sha256"] = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        if isinstance(report.get("manifest_summary"), dict):
            report["manifest_summary"]["path"] = str(manifest_path)
        wasm_path.write_bytes(self.wasm.read_bytes())
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return case_dir, manifest_path, report_path, wasm_path

    def run_report(
        self,
        report_path: pathlib.Path,
        manifest_path: pathlib.Path,
        wasm_path: pathlib.Path,
        nm: pathlib.Path | None = None,
    ) -> subprocess.CompletedProcess:
        command = [
            sys.executable,
            str(self.verify_report),
            str(report_path),
            "--target",
            self.target,
            "--profile",
            self.profile,
            "--export",
            self.export,
            "--manifest",
            str(manifest_path),
            "--wasm",
            str(wasm_path),
            "--nm",
            str(nm if nm is not None else self.nm),
        ]
        for symbol in self.required_symbols:
            command += ["--require-symbol", symbol]
        return self.run(command)

    def update_manifest(
        self,
        manifest_path: pathlib.Path,
        report_path: pathlib.Path,
        callback,
        *,
        update_summary: bool = False,
    ) -> None:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        callback(manifest)
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        report = json.loads(report_path.read_text(encoding="utf-8"))
        report["manifest_sha256"] = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        if update_summary:
            report["manifest_summary"] = self.report_data["manifest_summary"]
            report["manifest_summary"]["path"] = str(manifest_path)
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    def run_all(self) -> None:
        positive = self.run_report(self.report, self.manifest, self.wasm)
        if positive.returncode != 0:
            raise AssertionError(f"positive report failed: {positive.stderr}\n{positive.stdout}")
        self.passed += 1
        print("FRI_REPORT_TEST PASS: positive real report (exit=0)")

        # Report-level profile/target mixing.
        _, manifest_path, report_path, wasm_path = self.clone_case("profile-mixing")
        report = json.loads(report_path.read_text(encoding="utf-8"))
        report["profile"] = "plonky3-app"
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report profile mixing rejected", result, "profile mismatch")

        _, manifest_path, report_path, wasm_path = self.clone_case("wrong-target")
        report = json.loads(report_path.read_text(encoding="utf-8"))
        report["target"] = "wasm32-wasip1"
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report wrong target rejected", result, "target mismatch")

        case_dir, manifest_path, report_path, wasm_path = self.clone_case("missing-archive")
        (case_dir / APP_FILE).unlink()
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report missing archive rejected", result, "archive missing")

        case_dir, manifest_path, report_path, wasm_path = self.clone_case("empty-archive")
        (case_dir / APP_FILE).write_bytes(b"")
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report empty archive rejected", result, "archive size mismatch")

        case_dir, manifest_path, report_path, wasm_path = self.clone_case("archive-size-mismatch")
        self.update_manifest(
            manifest_path,
            report_path,
            lambda data: data["archives"]["plonky3_app"].__setitem__(
                "size", data["archives"]["plonky3_app"]["size"] + 1
            ),
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report archive size mismatch rejected", result, "archive size mismatch")

        case_dir, manifest_path, report_path, wasm_path = self.clone_case("archive-checksum-mismatch")
        raw = bytearray((case_dir / APP_FILE).read_bytes())
        raw[-1] ^= 0xFF
        (case_dir / APP_FILE).write_bytes(bytes(raw))
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report archive checksum mismatch rejected", result, "archive sha256 mismatch")

        case_dir, manifest_path, report_path, wasm_path = self.clone_case("forbidden-flag")
        self.update_manifest(
            manifest_path,
            report_path,
            lambda data: data.__setitem__("systemLinkFlags", ["--whole-archive"]),
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report forbidden link flag rejected", result, "systemLinkFlags")

        case_dir, manifest_path, report_path, wasm_path = self.clone_case("legacy-aggregate")
        self.update_manifest(
            manifest_path,
            report_path,
            lambda data: data["archives"]["plonky3_app"].__setitem__("file", "librust_crypto_ffi.a"),
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report legacy aggregate archive rejected", result, "archive file mismatch")

        case_dir, manifest_path, report_path, wasm_path = self.clone_case("prover-profile-manifest")
        self.update_manifest(
            manifest_path,
            report_path,
            lambda data: data.__setitem__("profile", "plonky3-app"),
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report prover profile manifest rejected", result, "profile mismatch")

        case_dir, manifest_path, report_path, wasm_path = self.clone_case("prover-archive-symbol")
        def inject_prover(data):
            data["archives"]["plonky3_app"]["symbols"] = sorted(
                data["archives"]["plonky3_app"]["symbols"]
                + ["rustcrypto_plonky3_app_prove"]
            )
            data["symbolOwners"]["rustcrypto_plonky3_app_prove"] = "plonky3_app"
            data["ownership"]["rootOwners"]["rustcrypto_plonky3_app_prove"] = "plonky3_app"
        self.update_manifest(manifest_path, report_path, inject_prover)
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report prover root in manifest rejected", result, "forbidden")

        case_dir, manifest_path, report_path, wasm_path = self.clone_case("missing-required-root")
        def drop_root(data):
            del data["symbolOwners"]["rustcrypto_plonky3_app_verify"]
            del data["ownership"]["rootOwners"]["rustcrypto_plonky3_app_verify"]
            data["archives"]["plonky3_app"]["symbols"].remove("rustcrypto_plonky3_app_verify")
        self.update_manifest(manifest_path, report_path, drop_root)
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report missing required root rejected", result, "symbolOwners")

        case_dir, manifest_path, report_path, wasm_path = self.clone_case("link-order-mismatch")
        report = json.loads(report_path.read_text(encoding="utf-8"))
        report["link"]["linked_archives"] = [APP_FILE]
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report linked archives mismatch rejected", result, "linked_archives mismatch")

        case_dir, manifest_path, report_path, wasm_path = self.clone_case("missing-export")
        report = json.loads(report_path.read_text(encoding="utf-8"))
        report["wasm_validation"]["exports"] = [
            item for item in report["wasm_validation"]["exports"]
            if item.get("name") != self.export
        ]
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report missing export rejected", result, "missing reported export")

        # Fake nm injecting a forbidden prover symbol into the final wasm only.
        case_dir, manifest_path, report_path, wasm_path = self.clone_case("wasm-forbidden-symbol")
        fake_nm = self.root / "fake-nm-forbidden"
        fake_nm.write_text(
            "#!/usr/bin/env python3\n"
            "import pathlib, subprocess, sys\n"
            f"real = {str(self.nm)!r}\n"
            "args = sys.argv[1:]\n"
            "target = pathlib.Path(args[-1]).name if args else ''\n"
            "proc = subprocess.run([real, *args], capture_output=True, text=True)\n"
            "sys.stdout.write(proc.stdout)\n"
            "sys.stderr.write(proc.stderr)\n"
            "if target == 'probe.wasm' and '--defined-only' in args:\n"
            "    print('00000000 T rustcrypto_plonky3_app_prove')\n"
            "raise SystemExit(proc.returncode)\n",
            encoding="utf-8",
        )
        fake_nm.chmod(fake_nm.stat().st_mode | stat.S_IEXEC)
        result = self.run_report(report_path, manifest_path, wasm_path, nm=fake_nm)
        self.expect_fail("final wasm forbidden prover symbol rejected", result, "forbidden")

        print(f"FRI_REPORT_TESTS PASS: {self.passed} cases")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-report", required=True, type=pathlib.Path)
    parser.add_argument("--report", required=True, type=pathlib.Path)
    parser.add_argument("--manifest", required=True, type=pathlib.Path)
    parser.add_argument("--wasm", required=True, type=pathlib.Path)
    parser.add_argument("--nm", required=True, type=pathlib.Path)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--export", required=True)
    parser.add_argument("--require-symbol", action="append", default=[])
    return parser.parse_args(argv)


def main() -> None:
    args = parse_args(sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="fri-report-tests.") as raw:
        Harness(args, pathlib.Path(raw)).run_all()


if __name__ == "__main__":
    main()
