#!/usr/bin/env python3
"""Negative/positive contract tests for the example-local manifest tooling.

Exercises the generated schemaVersion 2 manifest, the fail-closed resolver and
the generator.  Every negative case must exit non-zero; the positive case must
resolve exactly the generated same-directory archive with no link flags.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile


class Harness:
    def __init__(self, args: argparse.Namespace, root: pathlib.Path):
        self.resolver = args.resolver.resolve()
        self.generator = args.generator.resolve()
        self.verify_archive = args.verifyonly_archive.resolve()
        self.prover_archive = args.prover_archive.resolve()
        self.nm = args.nm.resolve()
        self.root = root
        self.passed = 0
        self.good_dir = root / "good"
        self.good_manifest = self.good_dir / "manifest.json"

    def run(self, command: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(command, capture_output=True, text=True)

    def run_generator(self, archive: pathlib.Path, output: pathlib.Path, *extra: str):
        return self.run(
            [
                sys.executable,
                str(self.generator),
                "--archive",
                str(archive),
                "--nm",
                str(self.nm),
                "--output",
                str(output),
                *extra,
            ]
        )

    def run_resolver(self, manifest: pathlib.Path, *extra: str):
        return self.run(
            [
                sys.executable,
                str(self.resolver),
                str(manifest),
                *extra,
            ]
        )

    def expect_ok(self, label: str, result: subprocess.CompletedProcess, needle: str | None = None):
        if result.returncode != 0:
            raise AssertionError(
                f"{label}: expected exit 0, got {result.returncode}\n"
                f"stdout={result.stdout}\nstderr={result.stderr}"
            )
        if needle is not None and needle not in result.stdout:
            raise AssertionError(
                f"{label}: stdout missing {needle!r}: {result.stdout!r}"
            )
        self.passed += 1
        print(f"NEGATIVE_MANIFEST_TEST PASS: {label} (exit=0)")

    def expect_fail(self, label: str, result: subprocess.CompletedProcess, needle: str | None = None):
        if result.returncode == 0:
            raise AssertionError(
                f"{label}: expected nonzero exit, got 0\nstdout={result.stdout}\nstderr={result.stderr}"
            )
        if needle is not None and needle not in result.stderr:
            raise AssertionError(
                f"{label}: stderr missing {needle!r}: {result.stderr!r}"
            )
        self.passed += 1
        print(f"NEGATIVE_MANIFEST_TEST PASS: {label} (exit={result.returncode})")

    def clone_case(self, name: str) -> tuple[pathlib.Path, pathlib.Path]:
        case_dir = self.root / name
        case_dir.mkdir(parents=True, exist_ok=True)
        manifest = case_dir / "manifest.json"
        shutil.copyfile(self.good_manifest, manifest)
        shutil.copyfile(self.good_dir / "libhalo2_kzg_migration.a", case_dir / "libhalo2_kzg_migration.a")
        return case_dir, manifest

    def mutate(self, manifest_path: pathlib.Path, callback) -> None:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        callback(data)
        manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    def run_all(self) -> None:
        self.good_dir.mkdir(parents=True, exist_ok=True)
        gen = self.run_generator(self.verify_archive, self.good_manifest)
        self.expect_ok("generate verify-only local manifest", gen, "consumer_roots=10")
        manifest_data = json.loads(self.good_manifest.read_text(encoding="utf-8"))
        archive_copy = self.good_dir / "libhalo2_kzg_migration.a"
        digest = hashlib.sha256(archive_copy.read_bytes()).hexdigest()
        if manifest_data["archive"]["sha256"] != digest:
            raise AssertionError("generated manifest sha256 does not match copied archive")
        if manifest_data["archive"]["size"] != archive_copy.stat().st_size:
            raise AssertionError("generated manifest size does not match copied archive")

        positive = self.run_resolver(
            self.good_manifest,
            "--target",
            "wasm32-unknown-unknown",
            "--profile",
            "halo2-kzg-migration-verify-only",
            "--require-root",
            "zakura_halo2_kzg_single_verify_pinned",
            "--require-root",
            "rustcrypto_zakura_release",
        )
        self.expect_ok("positive generated manifest resolution", positive, str(archive_copy))
        if positive.stdout.strip() != str(archive_copy):
            raise AssertionError(
                f"resolver emitted unexpected link args: {positive.stdout!r}"
            )

        # 1. Wrong target (CLI request vs manifest).
        result = self.run_resolver(
            self.good_manifest,
            "--target",
            "wasm32-wasip1",
            "--profile",
            "halo2-kzg-migration-verify-only",
        )
        self.expect_fail("wrong target (wasm32-wasip1 request)", result, "target mismatch")

        # 2. Wrong target baked into generated manifest.
        _, manifest = self.clone_case("wrong-target-manifest")
        self.mutate(manifest, lambda data: data.__setitem__("target", "wasm32-wasip1"))
        result = self.run_resolver(
            manifest,
            "--target",
            "wasm32-wasip1",
            "--profile",
            "halo2-kzg-migration-verify-only",
        )
        self.expect_fail("wrong target in manifest", result, "not the required Bare target")

        # 3. Wrong profile request.
        result = self.run_resolver(
            self.good_manifest,
            "--target",
            "wasm32-unknown-unknown",
            "--profile",
            "prover",
        )
        self.expect_fail("wrong profile (prover request)", result, "profile mismatch")

        # 4. Wrong profile rewritten in manifest.
        _, manifest = self.clone_case("wrong-profile-manifest")
        self.mutate(manifest, lambda data: data.__setitem__("profile", "prover"))
        result = self.run_resolver(
            manifest,
            "--target",
            "wasm32-unknown-unknown",
            "--profile",
            "prover",
        )
        self.expect_fail("wrong profile in manifest", result, "generated manifest profile")

        # 5. Missing archive.
        case_dir, manifest = self.clone_case("missing-archive")
        (case_dir / "libhalo2_kzg_migration.a").unlink()
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("missing archive", result, "archive missing")

        # 6. Empty archive.
        case_dir, manifest = self.clone_case("empty-archive")
        (case_dir / "libhalo2_kzg_migration.a").write_bytes(b"")
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("empty archive", result, "archive is empty")

        # 7. Size mismatch.
        _, manifest = self.clone_case("size-mismatch")
        self.mutate(
            manifest,
            lambda data: data["archive"].__setitem__("size", data["archive"]["size"] + 1),
        )
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("archive size mismatch", result, "archive size mismatch")

        # 8. Checksum mismatch (same size, one byte changed).
        case_dir, manifest = self.clone_case("checksum-mismatch")
        archive = case_dir / "libhalo2_kzg_migration.a"
        raw = bytearray(archive.read_bytes())
        raw[-1] ^= 0xFF
        archive.write_bytes(bytes(raw))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("archive checksum mismatch", result, "archive checksum mismatch")

        # 9. Forbidden link flags.
        for flag in ("--whole-archive", "--allow-undefined", "-Wl,--no-gc-sections"):
            _, manifest = self.clone_case(
                "forbidden-flag-" + flag.replace("-", "_").replace(",", "_")
            )
            self.mutate(
                manifest,
                lambda data, flag=flag: data.__setitem__("systemLinkFlags", [flag]),
            )
            result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
            self.expect_fail(f"forbidden flag {flag}", result, "forbidden")

        # 10. Old aggregate archive.
        _, manifest = self.clone_case("legacy-aggregate")
        self.mutate(
            manifest,
            lambda data: data["archive"].__setitem__("file", "librust_crypto_ffi.a"),
        )
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("old aggregate archive", result, "legacy aggregate archive")

        # 11. Wrong prover archive id / generator rejects prover archive.
        _, manifest = self.clone_case("prover-archive-id")
        self.mutate(
            manifest,
            lambda data: data["archive"].__setitem__("id", "halo2_kzg_migration_prover"),
        )
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("wrong prover archive id", result, "wrong prover archive")

        _, manifest = self.clone_case("prover-features")
        self.mutate(
            manifest,
            lambda data: data["archive"].__setitem__("features", ["prover"]),
        )
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("wrong prover archive features", result, "archive features mismatch")

        prover_output = self.root / "prover-generated" / "manifest.json"
        result = self.run_generator(self.prover_archive, prover_output)
        self.expect_fail(
            "generator rejects prover archive",
            result,
            "forbidden prover/PK/secret-RNG symbols",
        )
        if prover_output.exists() or (prover_output.parent / "libhalo2_kzg_migration.a").exists():
            raise AssertionError("generator wrote artifacts for rejected prover archive")

        # 12. Missing required root in ownership and explicit --require-root.
        _, manifest = self.clone_case("missing-required-root")
        def drop_root(data):
            del data["archive"]["ownership"]["rootOwners"]["zakura_halo2_kzg_single_verify"]
        self.mutate(manifest, drop_root)
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("missing required root in ownership", result, "rootOwners")

        result = self.run_resolver(
            self.good_manifest,
            "--target",
            "wasm32-unknown-unknown",
            "--require-root",
            "zakura_halo2_kzg_missing_verify",
        )
        self.expect_fail("--require-root missing root", result, "required root missing")

        # 13. SchemaVersion 1 Bare manifest is rejected.
        _, manifest = self.clone_case("legacy-schema-bare")
        self.mutate(manifest, lambda data: data.__setitem__("schemaVersion", 1))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("schemaVersion 1 Bare manifest rejected", result, "schemaVersion 1")

        print(f"MANIFEST_RESOLVER_TESTS PASS: {self.passed} cases")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resolver", required=True, type=pathlib.Path)
    parser.add_argument("--generator", required=True, type=pathlib.Path)
    parser.add_argument("--verifyonly-archive", required=True, type=pathlib.Path)
    parser.add_argument("--prover-archive", required=True, type=pathlib.Path)
    parser.add_argument("--nm", required=True, type=pathlib.Path)
    return parser.parse_args(argv)


def main() -> None:
    args = parse_args(sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="halo2-kzg-manifest-tests.") as raw:
        Harness(args, pathlib.Path(raw)).run_all()


if __name__ == "__main__":
    main()
