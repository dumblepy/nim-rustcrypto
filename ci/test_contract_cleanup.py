#!/usr/bin/env python3
"""Static and fast unit contracts for the R10.1/R10.7 contract cleanup.

This test deliberately avoids Nim/Rust/Cargo builds. It verifies the contract
job wiring, fail-closed patterns, preserved assertions, and staging environment
validation. Synthetic staging itself is exercised separately with
`bash ci/test_release_archive_staging.sh`.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CONTRACT_SCRIPTS = (
    "ci/test_archive_split.sh",
    "ci/test_field_profiles.sh",
    "ci/test_field_profiles_c_header.sh",
    "ci/test_feature_contract.sh",
    "ci/test_bn254_standalone.sh",
    "ci/test_retired_bn254_rejection.sh",
    "ci/test_release_archive_staging.sh",
)


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


class ContractCleanupTests(unittest.TestCase):
    def test_contract_script_strict_and_deterministic(self):
        text = read("ci/test_contract.sh")
        self.assertIn("#!/usr/bin/env bash", text)
        self.assertIn("set -euo pipefail", text)
        self.assertNotRegex(text, r"\|\|\s*true")
        self.assertNotRegex(text, r"set\s+\+e")
        for forbidden in (
            "node ", "npm ", "npx ", "playwright", "chromium", "pocketic",
            "wasm-bindgen", "ci/bench", "_fuzz.sh",
        ):
            self.assertNotIn(forbidden.lower(), text.lower())

        # Contract artifact and shared target directories.
        self.assertIn("CONTRACT_ARTIFACT_DIR", text)
        self.assertIn("build/ci-contract", text)
        self.assertIn("export CONTRACT_ARTIFACT_DIR", text)
        self.assertIn("CARGO_TARGET_DIR", text)
        self.assertIn("rustcrypto-ffi/target", text)
        self.assertIn("export CARGO_TARGET_DIR", text)

        # Strict env reuse branch: default source build, explicit reuse only.
        self.assertIn("RUSTCRYPTO_CONTRACT_REUSE_STANDARD", text)
        self.assertRegex(text, r'case\s+"\$reuse_standard"\s+in')
        self.assertIn('if [[ "$reuse_standard" == "1" ]]; then', text)
        self.assertIn(
            'bash "$repo_root/ci/test_release_consumer.sh" --no-prepare-archives',
            text,
        )
        self.assertIn('bash "$repo_root/ci/test_release_consumer.sh"', text)
        self.assertIn("0|1", text)

        # Deterministic phase order and required commands.
        expected_phases = [
            ("archive split", "ci/test_archive_split.sh"),
            ("field profiles", "ci/test_field_profiles.sh"),
            ("field profiles C header", "ci/test_field_profiles_c_header.sh"),
            ("feature contract", "ci/test_feature_contract.sh"),
            ("standalone BN254 positive (contract-only)", "ci/test_bn254_standalone.sh"),
            ("retired BN254 feature/define/module/archive rejection", "ci/test_retired_bn254_rejection.sh"),
            ("Plonky3 framework boundary compatibility",
             "ci/test_plonky3_framework_boundary_compat.sh"),
            ("release consumer", "ci/test_release_consumer.sh"),
            ("release archive staging", "ci/test_release_archive_staging.sh"),
            ("release asset collection provenance contract",
             "ci/test_release_asset_collection.py"),
        ]
        matches = list(re.finditer(r'^phase "([^"]+)"\s*$', text, re.MULTILINE))
        self.assertEqual(len(matches), len(expected_phases))
        for index, ((phase_label, command), match) in enumerate(
            zip(expected_phases, matches), start=1
        ):
            self.assertIn(f"{index}/{len(expected_phases)} {phase_label}", match.group(1))
            block_start = match.end()
            block_end = (
                matches[index].start() if index < len(matches) else len(text)
            )
            block = text[block_start:block_end]
            self.assertIn(command, block, f"phase {index} lacks {command}")
        self.assertIn("$artifact_dir/plonky3-boundary-compat", text)
        self.assertIn("PLONKY3_BOUNDARY_BASH", text)
        self.assertIn("BASH_VERSION", text)

        # Real staging is required for all three Linux distribution targets.
        for target in ("linux-x86_64", "wasm32-unknown-unknown", "wasm32-wasip1"):
            self.assertIn(target, text)
        staging_block = text[matches[-2].end():matches[-1].start()]
        self.assertIn("RUSTCRYPTO_STAGE_REQUIRE_REAL=1", staging_block)
        self.assertIn("RUSTCRYPTO_STAGE_POLICY=standard", staging_block)
        self.assertIn("RUSTCRYPTO_STAGE_REAL_TARGETS", staging_block)

    def test_contract_scripts_fail_closed_without_swallow_patterns(self):
        for rel in CONTRACT_SCRIPTS:
            with self.subTest(script=rel):
                text = read(rel)
                self.assertIn("set -euo pipefail", text)
                self.assertNotRegex(text, r"\|\|\s*true")
                self.assertNotRegex(text, r"set\s+\+e")
                self.assertNotIn("skipping (requires", text)
                self.assertNotIn("SKIP:", text)

    def test_important_contract_assertions_remain(self):
        archive = read("ci/test_archive_split.sh")
        for marker in (
            "standard manifest/archive inventory has no BN254 entries",
            "rustcrypto_sha256",
            "multi_algorithm",
            "umbrella",
            "assert_forbidden_absent",
            "assert_has_symbol",
            "archive split gate passed",
        ):
            self.assertIn(marker, archive)

        field = read("ci/test_field_profiles.sh")
        for marker in (
            "field_profile manifest boundary OK",
            "test_field_profile",
            "standard release profile",
            "assert_no_prefix",
            "field profile gate passed",
        ):
            self.assertIn(marker, field)

        header = read("ci/test_field_profiles_c_header.sh")
        for marker in (
            "-std=c++17",
            "-std=c11",
            "--gc-sections",
            "rustcrypto_field_profile_validate",
            "rustcrypto_field_profile_canonical_len",
            "field profiles C header gate passed",
        ):
            self.assertIn(marker, header)

        feature = read("ci/test_feature_contract.sh")
        for marker in (
            "EXPECTED_EXAMPLE_FEATURES",
            "REJECT_CHECKS",
            "groth16_bls12381_hash_bench",
            "feature contract: PASS",
            "for tool in cargo rustc; do",
        ):
            self.assertIn(marker, feature)
        for marker in (
            "BN254_FEATURE_DEPS",
            "RETIRED_FEATURES",
            "minimal,bn254",
            "run_retired_feature_checks",
        ):
            self.assertIn(marker, feature)

        bn254 = read("ci/test_bn254_standalone.sh")
        for marker in (
            "rustcrypto-ffi-bn254-v${version}-linux-x86_64.tar.gz",
            "tests/wasi/bn254_suite.nim",
            "rustcryptoBn254",
            "build_wasm.sh",
            "validate_test_cases.py",
            "BN254 standalone gate passed",
        ):
            self.assertIn(marker, bn254)

        self.assertIn('test_bn254_standalone.sh" --contract-only', read("ci/test_contract.sh"))
        self.assertIn('if [[ "$scope" == "full" ]]; then', bn254)
        self.assertNotIn('export WASI_SDK_PATH=/tmp/opencode', bn254)
        self.assertIn('RUSTCRYPTO_BN254_SKIP_WASI is no longer supported', bn254)
        self.assertIn('--require-archive-id bn254', bn254)
        self.assertIn('--require-symbol rustcrypto_bn254_g1_validate', bn254)

        wasi = read("ci/test_wasi_profiles.sh")
        bare = read("ci/build_bare_wasm_profiles.sh")
        for marker in ("tests/wasi/bn254_suite.nim", "--features minimal,bn254", "--policy bn254", "--nim-define rustcryptoBn254", "--require-symbol rustcrypto_bn254_g1_validate", "--no-prepare-archives"):
            self.assertIn(marker, wasi)
        for marker in ("ci/wasm/bn254_probe.nim", "--export nim_probe_bn254", "--require-archive-id bn254_field", "--require-archive-id field_profile", "--require-archive-id common", "ci/wasm/verify_report.py", "--require-symbol rustcrypto_bn254_g1_validate"):
            self.assertIn(marker, bare)
        self.assertLess(bn254.index('if [[ "$scope" == "full" ]]; then'), bn254.index('ci/build_wasm.sh'))
        self.assertLess(bn254.index('if [[ "$scope" == "full" ]]; then'), bn254.index('ci/test_wasi.sh" \\'))

        retired = read("ci/test_retired_bn254_rejection.sh")
        for marker in (
            "bn254-legacy",
            "bn254-field-only",
            "rustcryptoBn254Legacy",
            "rustcryptoBn254FieldOnly",
            "validator synthetic",
            "retired BN254 rejection gate passed",
        ):
            self.assertIn(marker, retired)

        compat = read("ci/test_plonky3_framework_boundary_compat.sh")
        for marker in (
            "PLONKY3_BOUNDARY_BASH",
            "compat-report.txt",
            "selected_bash_version=",
            "summary: pass=",
        ):
            self.assertIn(marker, compat)

        consumer = read("ci/test_release_consumer.sh")
        for marker in (
            "--no-prepare-archives",
            "validate_rustcrypto_ffi_bundle.sh",
            "Release consumer check passed",
        ):
            self.assertIn(marker, consumer)

    def test_staging_synthetic_cases_and_skip_contract_remain(self):
        text = read("ci/test_release_archive_staging.sh")
        for marker in (
            "RUSTCRYPTO_STAGE_SKIP_SYNTHETIC=1 requires RUSTCRYPTO_STAGE_REQUIRE_REAL=1 and non-empty RUSTCRYPTO_STAGE_REAL_TARGETS",
            "RUSTCRYPTO_STAGE_SYNTHETIC_TARGET",
            "RUSTCRYPTO_STAGE_REAL_DIST_ROOT",
            "synthetic=skipped",
            "synthetic=executed",
            "staging real: target=",
            "staging summary:",
            "case_manifest_first_many_entries",
            "case_manifest_last",
            "case_missing_manifest",
            "case_old_aggregate_archive",
            "case_lookalike_manifest_name",
            "case_truncated_tarball",
            "case_grep_inspection_failure",
            "case_manifest_grep_failure",
            "case_target_named_legacy_archive",
            "case_symlink_member_rejected",
            "case_missing_declared_archive",
            "case_checksum_mismatch",
            "case_extra_entry",
            "case_duplicate_entry",
            "case_checksum_generation_failure",
            "case_stale_outputs_removed",
            "case_successful_staging",
            "case_policy_staging",
            "case_real_bundle_smoke",
            "case_invalid_arguments",
            "standard policy",
            "bn254 policy requires",
            "bn254 policy forbids",
            "retired-policy-legacy",
        ):
            self.assertIn(marker, text)

    def _run_staging(self, overrides: dict[str, str]):
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("RUSTCRYPTO_STAGE_")
        }
        env.update(overrides)
        return subprocess.run(
            ["bash", str(ROOT / "ci/test_release_archive_staging.sh")],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_staging_skip_synthetic_rejects_invalid_env(self):
        cases = (
            {"RUSTCRYPTO_STAGE_SKIP_SYNTHETIC": "1"},
            {
                "RUSTCRYPTO_STAGE_SKIP_SYNTHETIC": "1",
                "RUSTCRYPTO_STAGE_REQUIRE_REAL": "0",
                "RUSTCRYPTO_STAGE_REAL_TARGETS": "linux-x86_64",
            },
            {
                "RUSTCRYPTO_STAGE_SKIP_SYNTHETIC": "1",
                "RUSTCRYPTO_STAGE_REQUIRE_REAL": "1",
                "RUSTCRYPTO_STAGE_REAL_TARGETS": "",
            },
            {"RUSTCRYPTO_STAGE_SKIP_SYNTHETIC": "maybe"},
            {"RUSTCRYPTO_STAGE_SYNTHETIC_TARGET": "not-a-target"},
            {
                "RUSTCRYPTO_STAGE_REAL_TARGETS": "not-a-target",
                "RUSTCRYPTO_STAGE_REQUIRE_REAL": "1",
            },
        )
        for overrides in cases:
            with self.subTest(overrides=overrides):
                result = self._run_staging(overrides)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("release archive staging tests:", result.stderr)

    def test_staging_skip_synthetic_accepts_valid_env_and_fails_missing_bundle(self):
        with tempfile.TemporaryDirectory(prefix="staging-empty-dist-") as empty_dist:
            result = self._run_staging(
                {
                    "RUSTCRYPTO_STAGE_SKIP_SYNTHETIC": "1",
                    "RUSTCRYPTO_STAGE_REQUIRE_REAL": "1",
                    "RUSTCRYPTO_STAGE_REAL_TARGETS": "macos-arm64",
                    "RUSTCRYPTO_STAGE_REAL_DIST_ROOT": empty_dist,
                }
            )
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("synthetic=skipped", result.stdout)
        self.assertIn("required real bundle is missing: macos-arm64", result.stderr)
        self.assertNotIn("PASS: successful-staging", result.stdout)
        self.assertNotIn("PASS: manifest-last", result.stdout)

    def test_changed_shell_scripts_parse(self):
        result = subprocess.run(
            ["bash", "-n", *[str(ROOT / rel) for rel in ("ci/test_contract.sh", *CONTRACT_SCRIPTS)]],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
