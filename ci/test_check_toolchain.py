#!/usr/bin/env python3
"""Positive/negative contract tests for ci/check_toolchain.py."""
from __future__ import annotations

from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_toolchain as checker  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    "rust-toolchain.toml",
    "ci/toolchain.env",
    "docker/app/develop.Dockerfile",
    "ci/lib/test_toolchain.sh",
    "ci/lib/wasi_toolchain.sh",
    "ci/lib/wasi_artifacts.sh",
    "test.sh",
    ".github/workflows/test.yml",
    ".github/workflows/release.yml",
)


class ToolchainContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="toolchain-contract-")
        self.root = Path(self._tmp.name)
        for rel in FILES:
            src = ROOT / rel
            if not src.is_file():
                continue
            dest = self.root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
        self.assertEqual(checker.check(self.root), [])

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def mutate(self, rel: str, old: str, new: str, *, count: int = 1) -> None:
        path = self.root / rel
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text, f"fixture text not found in {rel}: {old!r}")
        path.write_text(text.replace(old, new, count), encoding="utf-8")

    def assert_error(self, needle: str) -> None:
        errors = checker.check(self.root)
        self.assertTrue(errors, "expected checker failure but it passed")
        self.assertTrue(
            any(needle in error for error in errors),
            f"expected error containing {needle!r}, got {errors}",
        )

    def test_positive(self) -> None:
        self.assertEqual(checker.check(self.root), [])

    def test_rust_toolchain_mismatch(self) -> None:
        self.mutate("rust-toolchain.toml", 'channel = "1.99.1"', 'channel = "1.98.0"')
        self.assert_error("rust-toolchain.toml: channel")

    def test_workflow_toolchain_and_nim_mismatch(self) -> None:
        self.mutate(".github/workflows/test.yml", 'toolchain: "1.99.1"', 'toolchain: "1.98.0"')
        self.assert_error("Rust toolchain")
        self.mutate(".github/workflows/release.yml", 'nim-version: "2.2.12"', 'nim-version: "2.2.10"')
        self.assert_error("Nim version")

    def test_workflow_floating_pin(self) -> None:
        self.mutate(".github/workflows/test.yml", 'toolchain: "1.99.1"', "toolchain: stable")
        self.assert_error("floating toolchain pin")

    def test_missing_workflow_target(self) -> None:
        self.mutate(
            ".github/workflows/test.yml",
            "targets: wasm32-wasip1, wasm32-unknown-unknown",
            "targets: wasm32-unknown-unknown",
        )
        self.assert_error("needs Rust target wasm32-wasip1")

    def test_missing_docker_target(self) -> None:
        self.mutate(
            "docker/app/develop.Dockerfile",
            " && \\\n    rustup target add wasm32-wasip1 wasm32-unknown-unknown",
            "",
        )
        self.assert_error("must install Rust targets")

    def test_missing_env_checksum(self) -> None:
        path = self.root / "ci/toolchain.env"
        lines = [line for line in path.read_text().splitlines() if not line.startswith("WASI_SDK_TEST_SHA256=")]
        path.write_text("\n".join(lines) + "\n")
        self.assert_error("missing required key WASI_SDK_TEST_SHA256")

    def test_missing_workflow_checksum(self) -> None:
        path = self.root / ".github/workflows/test.yml"
        text = path.read_text()
        old = (
            '          echo "92848e3c1e3ba924d88489232ab916af7e7ff143ae9dd5f0e437ee0ba4e88d72  $RUNNER_TEMP/wasi-sdk.tar.gz" \\\n'
            "            | sha256sum -c -\n"
        )
        self.assertIn(old, text)
        path.write_text(text.replace(old, "", 1))
        self.assert_error("WASI SDK step")

    def test_docker_checksum_mismatch(self) -> None:
        self.mutate(
            "docker/app/develop.Dockerfile",
            "ARG WASMER_SHA256=82f7efcd2af16a79498d2edde4ea1b6588440c88e7ec82560feea92f6fd5c417",
            "ARG WASMER_SHA256=" + "0" * 64,
        )
        self.assert_error("ARG WASMER_SHA256")

    def test_invalid_cache_key(self) -> None:
        path = self.root / ".github/workflows/test.yml"
        text = path.read_text()
        lines = []
        replaced_key = False
        replaced_restore = False
        for line in text.splitlines():
            if "job-s1-native-linux" in line and line.lstrip().startswith("key:"):
                lines.append("          key: cargo-registry-${{ runner.os }}-${{ hashFiles('rustcrypto-ffi/Cargo.lock') }}")
                replaced_key = True
            elif "job-s1-native-linux" in line and line.startswith("            cargo-registry-"):
                lines.append("            cargo-registry-${{ runner.os }}-")
                replaced_restore = True
            else:
                lines.append(line)
        self.assertTrue(replaced_key and replaced_restore)
        path.write_text("\n".join(lines) + "\n")
        self.assert_error("target/profile/features/lock")
        self.assert_error("must include rust-")

    def test_cache_key_missing_target_token(self) -> None:
        self.mutate(
            ".github/workflows/test.yml",
            "job-s1-native-linux-target-linux-x86_64-profile-",
            "job-s1-native-linux-target-not-a-target-profile-",
        )
        self.assert_error("no known target")

    def test_lib_script_reference_missing(self) -> None:
        self.mutate("ci/lib/wasi_toolchain.sh", "host_toolchain_validate || wasi_fail", "true #")
        self.assert_error("wasi_toolchain.sh: missing required reference/validation 'host_toolchain_validate'")

    def test_host_policy_range_invalid(self) -> None:
        self.mutate("ci/toolchain.env", "HOST_CLANG_MIN_MAJOR=17", "HOST_CLANG_MIN_MAJOR=24")
        self.assert_error("HOST_CLANG_MIN_MAJOR=24 exceeds HOST_CLANG_MAX_MAJOR=23")

    def test_missing_sdk_install_step(self) -> None:
        path = self.root / ".github/workflows/test.yml"
        text = path.read_text()
        self.assertIn("Install pinned WASI SDK", text)
        path.write_text(text.replace("github.com/WebAssembly/wasi-sdk/releases/download/", "example.invalid/wasi/"))
        self.assert_error("missing pinned WASI SDK install step")


if __name__ == "__main__":
    unittest.main()
