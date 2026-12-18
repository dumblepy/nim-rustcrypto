#!/usr/bin/env python3
"""Fail-closed #120 Bare manifest/report negative tests.

Runs the reused #121 local resolver and `ci/wasm/verify_report.py` against
mutated copies of the actual generated PLONK/BN254 migration FRI Bare bundle
and report. Every negative case must exit non-zero with the expected
diagnostic. This complements the shared #121 contract matrices
(`test_halo2_kzg_migration_fri_manifest_resolver.py` and
`test_halo2_kzg_migration_fri_report.py`) and binds the #120 artifacts.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

APP_FILE = "librust_crypto_ffi_plonky3_app.a"
COMMON_FILE = "librust_crypto_ffi_common.a"


class Harness:
    def __init__(self, args: argparse.Namespace, root: pathlib.Path):
        self.resolver = args.resolver.resolve()
        self.verify_report = args.verify_report.resolve()
        self.manifest = args.manifest.resolve()
        self.report = args.report.resolve()
        self.wasm = args.wasm.resolve()
        self.nm = args.nm.resolve()
        self.profile = args.profile
        self.target = args.target
        self.export = args.export
        self.required_symbols = list(args.require_symbol or [])
        self.root = root
        self.passed = 0
        self.manifest_data = json.loads(self.manifest.read_text(encoding="utf-8"))
        self.report_data = json.loads(self.report.read_text(encoding="utf-8"))
        self.base_dir = self.manifest.parent

    def run(self, command: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(command, capture_output=True, text=True)

    def expect_ok(self, label: str, result: subprocess.CompletedProcess, needle: str) -> None:
        if result.returncode != 0:
            raise AssertionError(
                f"{label}: expected exit 0, got {result.returncode}\n"
                f"stdout={result.stdout}\nstderr={result.stderr}"
            )
        if needle not in (result.stdout + result.stderr):
            raise AssertionError(
                f"{label}: output missing {needle!r}: "
                f"stdout={result.stdout!r} stderr={result.stderr!r}"
            )
        print(f"FRI_BARE_NEGATIVE_TEST BASELINE PASS: {label} (exit=0)")

    def expect_fail(
        self, label: str, result: subprocess.CompletedProcess, needle: str
    ) -> None:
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
        print(f"FRI_BARE_NEGATIVE_TEST PASS: {label} (exit={result.returncode})")

    def run_resolver(
        self,
        manifest: pathlib.Path,
        *,
        target: str | None = None,
        profile: str | None = None,
        extra: tuple[str, ...] = (),
    ) -> subprocess.CompletedProcess:
        command = [sys.executable, str(self.resolver), str(manifest)]
        if target is not None:
            command += ["--target", target]
        if profile is not None:
            command += ["--profile", profile]
        command += list(extra)
        return self.run(command)

    def run_report(
        self,
        report: pathlib.Path,
        manifest: pathlib.Path,
        wasm: pathlib.Path,
    ) -> subprocess.CompletedProcess:
        command = [
            sys.executable,
            str(self.verify_report),
            str(report),
            "--target",
            self.target,
            "--profile",
            self.profile,
            "--export",
            self.export,
            "--manifest",
            str(manifest),
            "--wasm",
            str(wasm),
            "--nm",
            str(self.nm),
        ]
        for symbol in self.required_symbols:
            command += ["--require-symbol", symbol]
        return self.run(command)

    def link_archives(
        self,
        case_dir: pathlib.Path,
        *,
        omit_archive: str | None = None,
        tamper_archive: str | None = None,
    ) -> None:
        for filename in (APP_FILE, COMMON_FILE):
            destination = case_dir / filename
            if filename == omit_archive:
                continue
            if filename == tamper_archive:
                raw = bytearray((self.base_dir / filename).read_bytes())
                raw[-1] ^= 0xFF
                destination.write_bytes(bytes(raw))
            else:
                destination.symlink_to(self.base_dir / filename)

    def make_manifest_case(
        self,
        name: str,
        mutate=None,
        *,
        omit_archive: str | None = None,
        tamper_archive: str | None = None,
    ) -> pathlib.Path:
        case_dir = self.root / name
        case_dir.mkdir(parents=True, exist_ok=True)
        manifest = copy.deepcopy(self.manifest_data)
        if mutate is not None:
            mutate(manifest)
        manifest_path = case_dir / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
        self.link_archives(
            case_dir,
            omit_archive=omit_archive,
            tamper_archive=tamper_archive,
        )
        return manifest_path

    def make_report_case(
        self,
        name: str,
        *,
        manifest_mutate=None,
        report_mutate=None,
        omit_archive: str | None = None,
        tamper_archive: str | None = None,
        tamper_wasm: bool = False,
    ) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
        case_dir = self.root / name
        case_dir.mkdir(parents=True, exist_ok=True)
        manifest = copy.deepcopy(self.manifest_data)
        if manifest_mutate is not None:
            manifest_mutate(manifest)
        manifest_path = case_dir / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
        self.link_archives(
            case_dir,
            omit_archive=omit_archive,
            tamper_archive=tamper_archive,
        )
        wasm_path = case_dir / "probe.wasm"
        if tamper_wasm:
            raw = bytearray(self.wasm.read_bytes())
            raw[-1] ^= 0xFF
            wasm_path.write_bytes(bytes(raw))
        else:
            wasm_path.symlink_to(self.wasm)
        report = copy.deepcopy(self.report_data)
        report["manifest"] = str(manifest_path)
        report["wasm"] = str(wasm_path)
        report["manifest_sha256"] = hashlib.sha256(
            manifest_path.read_bytes()
        ).hexdigest()
        if isinstance(report.get("manifest_summary"), dict):
            report["manifest_summary"]["path"] = str(manifest_path)
        if report_mutate is not None:
            report_mutate(report)
        report_path = case_dir / "report.json"
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return manifest_path, report_path, wasm_path

    def run_all(self) -> None:
        base_target = self.target
        base_profile = self.profile

        positive_resolver = self.run_resolver(
            self.manifest,
            target=base_target,
            profile=base_profile,
            extra=("--require-root", "rustcrypto_plonky3_app_verify"),
        )
        self.expect_ok(
            "positive #120 local manifest resolution",
            positive_resolver,
            APP_FILE,
        )
        positive_report = self.run_report(self.report, self.manifest, self.wasm)
        self.expect_ok(
            "positive #120 Bare report verification",
            positive_report,
            "verify_report: OK",
        )

        # Resolver request/manifest negatives on the actual #120 manifest.
        result = self.run_resolver(
            self.manifest, target="wasm32-wasip1", profile=base_profile
        )
        self.expect_fail("resolver rejects wrong target request", result, "target mismatch")
        result = self.run_resolver(
            self.manifest, target=base_target, profile="plonky3-app"
        )
        self.expect_fail("resolver rejects wrong profile request", result, "profile mismatch")
        result = self.run_resolver(
            self.manifest,
            target=base_target,
            profile=base_profile,
            extra=("--require-root", "rustcrypto_plonky3_app_missing"),
        )
        self.expect_fail("resolver rejects unknown required root", result, "required root missing")

        manifest = self.make_manifest_case(
            "manifest-wrong-target",
            lambda data: data.__setitem__("target", "wasm32-wasip1"),
        )
        result = self.run_resolver(
            manifest, target="wasm32-wasip1", profile=base_profile
        )
        self.expect_fail(
            "resolver rejects manifest wrong target", result, "not the required Bare target"
        )

        manifest = self.make_manifest_case(
            "manifest-wrong-profile",
            lambda data: data.__setitem__("profile", "plonky3-app"),
        )
        result = self.run_resolver(
            manifest, target=base_target, profile="plonky3-app"
        )
        self.expect_fail(
            "resolver rejects manifest wrong profile", result, "generated manifest profile"
        )

        manifest = self.make_manifest_case(
            "manifest-schema-v1",
            lambda data: data.__setitem__("schemaVersion", 1),
        )
        result = self.run_resolver(manifest, target=base_target, profile=base_profile)
        self.expect_fail(
            "resolver rejects manifest schemaVersion 1", result, "unsupported schemaVersion"
        )

        manifest = self.make_manifest_case(
            "manifest-wrong-kind",
            lambda data: data.__setitem__(
                "manifestKind", "example-local-consumer-staticlib"
            ),
        )
        result = self.run_resolver(manifest, target=base_target, profile=base_profile)
        self.expect_fail("resolver rejects manifest kind mismatch", result, "manifestKind")

        manifest = self.make_manifest_case(
            "manifest-link-order",
            lambda data: data.__setitem__("linkOrder", ["common", "plonky3_app"]),
        )
        result = self.run_resolver(manifest, target=base_target, profile=base_profile)
        self.expect_fail("resolver rejects linkOrder reorder", result, "linkOrder mismatch")

        manifest = self.make_manifest_case(
            "manifest-missing-archive-id",
            lambda data: data["archives"].pop("common"),
        )
        result = self.run_resolver(manifest, target=base_target, profile=base_profile)
        self.expect_fail("resolver rejects missing archive id", result, "archive id set mismatch")

        manifest = self.make_manifest_case(
            "manifest-archive-profile",
            lambda data: data["archives"]["plonky3_app"].__setitem__(
                "profile", "plonky3-app"
            ),
        )
        result = self.run_resolver(manifest, target=base_target, profile=base_profile)
        self.expect_fail(
            "resolver rejects archive profile mixing", result, "profile mismatch"
        )

        manifest = self.make_manifest_case(
            "manifest-archive-size",
            lambda data: data["archives"]["plonky3_app"].__setitem__(
                "size", data["archives"]["plonky3_app"]["size"] + 1
            ),
        )
        result = self.run_resolver(manifest, target=base_target, profile=base_profile)
        self.expect_fail("resolver rejects archive size mismatch", result, "size mismatch")

        manifest = self.make_manifest_case(
            "manifest-archive-sha",
            lambda data: data["archives"]["plonky3_app"].__setitem__(
                "sha256", "0" * 64
            ),
        )
        result = self.run_resolver(manifest, target=base_target, profile=base_profile)
        self.expect_fail("resolver rejects archive checksum mismatch", result, "checksum mismatch")

        manifest = self.make_manifest_case(
            "manifest-archive-bytes", tamper_archive=APP_FILE
        )
        result = self.run_resolver(manifest, target=base_target, profile=base_profile)
        self.expect_fail(
            "resolver rejects tampered archive bytes", result, "checksum mismatch"
        )

        manifest = self.make_manifest_case(
            "manifest-missing-archive", omit_archive=COMMON_FILE
        )
        result = self.run_resolver(manifest, target=base_target, profile=base_profile)
        self.expect_fail("resolver rejects missing archive", result, "archive missing")

        result = self.run_resolver(
            self.root / "missing-manifest" / "manifest.json",
            target=base_target,
            profile=base_profile,
        )
        self.expect_fail("resolver rejects missing manifest", result, "cannot read")

        manifest = self.make_manifest_case(
            "manifest-forbidden-flag",
            lambda data: data.__setitem__("systemLinkFlags", ["--whole-archive"]),
        )
        result = self.run_resolver(manifest, target=base_target, profile=base_profile)
        self.expect_fail("resolver rejects forbidden link flag", result, "forbidden")

        manifest = self.make_manifest_case(
            "manifest-missing-root-owner",
            lambda data: data["symbolOwners"].pop("rustcrypto_plonky3_app_verify"),
        )
        result = self.run_resolver(manifest, target=base_target, profile=base_profile)
        self.expect_fail(
            "resolver rejects missing required root owner", result, "symbolOwners"
        )

        manifest = self.make_manifest_case(
            "manifest-wrong-archive-file",
            lambda data: data["archives"]["plonky3_app"].__setitem__(
                "file", COMMON_FILE
            ),
        )
        result = self.run_resolver(manifest, target=base_target, profile=base_profile)
        self.expect_fail(
            "resolver rejects wrong archive file", result, "file selection mismatch"
        )

        # verify_report negatives binding the actual #120 manifest/report/wasm.
        manifest_path, report_path, wasm_path = self.make_report_case(
            "report-manifest-wrong-target",
            manifest_mutate=lambda data: data.__setitem__("target", "wasm32-wasip1"),
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail(
            "report rejects manifest wrong target",
            result,
            "local bundle manifest target mismatch",
        )

        manifest_path, report_path, wasm_path = self.make_report_case(
            "report-manifest-wrong-profile",
            manifest_mutate=lambda data: data.__setitem__("profile", "plonky3-app"),
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail(
            "report rejects manifest wrong profile",
            result,
            "local bundle manifest profile mismatch",
        )

        manifest_path, report_path, wasm_path = self.make_report_case(
            "report-manifest-schema-v1",
            manifest_mutate=lambda data: data.__setitem__("schemaVersion", 1),
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail(
            "report rejects manifest schemaVersion 1",
            result,
            "local bundle manifest schemaVersion is not 2",
        )

        manifest_path, report_path, wasm_path = self.make_report_case(
            "report-manifest-archive-size",
            manifest_mutate=lambda data: data["archives"]["plonky3_app"].__setitem__(
                "size", data["archives"]["plonky3_app"]["size"] + 1
            ),
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail(
            "report rejects manifest archive size mismatch",
            result,
            "local archive size mismatch",
        )

        manifest_path, report_path, wasm_path = self.make_report_case(
            "report-manifest-archive-sha",
            manifest_mutate=lambda data: data["archives"]["plonky3_app"].__setitem__(
                "sha256", "0" * 64
            ),
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail(
            "report rejects manifest archive checksum mismatch",
            result,
            "local archive sha256 mismatch",
        )

        manifest_path, report_path, wasm_path = self.make_report_case(
            "report-missing-archive", omit_archive=COMMON_FILE
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail(
            "report rejects missing archive",
            result,
            "local archive missing",
        )

        manifest_path, report_path, wasm_path = self.make_report_case(
            "report-profile-mixing",
            report_mutate=lambda data: data.__setitem__("profile", "plonky3-app"),
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report rejects profile mixing", result, "profile mismatch")

        manifest_path, report_path, wasm_path = self.make_report_case(
            "report-wrong-target",
            report_mutate=lambda data: data.__setitem__("target", "wasm32-wasip1"),
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report rejects wrong target", result, "target mismatch")

        manifest_path, report_path, wasm_path = self.make_report_case(
            "report-manifest-sha",
            report_mutate=lambda data: data.__setitem__("manifest_sha256", "0" * 64),
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail(
            "report rejects manifest sha256 tamper", result, "manifest sha256 mismatch"
        )

        manifest_path, report_path, wasm_path = self.make_report_case(
            "report-status",
            report_mutate=lambda data: data.__setitem__("status", "failed"),
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail("report rejects non-ok status", result, "status is not ok")

        manifest_path, report_path, wasm_path = self.make_report_case(
            "report-wasm-sha",
            report_mutate=lambda data: data.__setitem__("wasm_sha256", "0" * 64),
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail(
            "report rejects wasm sha256 tamper", result, "wasm sha256 mismatch"
        )

        manifest_path, report_path, wasm_path = self.make_report_case(
            "report-wasm-bytes", tamper_wasm=True
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail(
            "report rejects tampered wasm bytes", result, "wasm sha256 mismatch"
        )

        def drop_export(report: dict) -> None:
            validation = report.get("wasm_validation")
            if isinstance(validation, dict):
                validation["exports"] = [
                    item
                    for item in validation.get("exports", [])
                    if item.get("name") != self.export
                ]

        manifest_path, report_path, wasm_path = self.make_report_case(
            "report-missing-export", report_mutate=drop_export
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail(
            "report rejects missing export", result, "missing reported export"
        )

        def tamper_linked(report: dict) -> None:
            link = report.get("link")
            if isinstance(link, dict):
                link["linked_archives"] = [APP_FILE]

        manifest_path, report_path, wasm_path = self.make_report_case(
            "report-link-metadata", report_mutate=tamper_linked
        )
        result = self.run_report(report_path, manifest_path, wasm_path)
        self.expect_fail(
            "report rejects link metadata tamper",
            result,
            "linked_archives mismatch",
        )

        print(f"FRI_BARE_NEGATIVE_TESTS PASS: {self.passed} cases")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resolver", required=True, type=pathlib.Path)
    parser.add_argument("--verify-report", required=True, type=pathlib.Path)
    parser.add_argument("--manifest", required=True, type=pathlib.Path)
    parser.add_argument("--report", required=True, type=pathlib.Path)
    parser.add_argument("--wasm", required=True, type=pathlib.Path)
    parser.add_argument("--nm", required=True, type=pathlib.Path)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--export", required=True)
    parser.add_argument("--require-symbol", action="append", default=[])
    return parser.parse_args(argv)


def main() -> None:
    args = parse_args(sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="fri-bare-negatives.") as raw:
        Harness(args, pathlib.Path(raw)).run_all()


if __name__ == "__main__":
    main()
