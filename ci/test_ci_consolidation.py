#!/usr/bin/env python3
"""Static CI consolidation contracts (no Nim, Rust, Docker or network)."""

from pathlib import Path
import unittest

from check_toolchain import parse_workflow

ROOT = Path(__file__).resolve().parents[1]


def runs(job):
    return [step["run"] for step in job["steps"] if step["run"]]


class ConsolidationContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pr = parse_workflow(ROOT / ".github/workflows/test.yml")
        cls.release = parse_workflow(ROOT / ".github/workflows/release.yml")

    def test_shared_scenario_drivers(self):
        pr_wasi = runs(self.pr["s2-wasi"])
        pr_bare = runs(self.pr["s3-bare-wasm"])
        release = runs(self.release["build-release-asset-linux"])
        for command, pr in (
            ("bash ci/test_wasi_profiles.sh", pr_wasi),
            ("bash ci/build_bare_wasm_profiles.sh", pr_bare),
        ):
            self.assertEqual(pr.count(command), 1)
            self.assertEqual(release.count(command), 1)
        self.assertLess(release.index("bash ci/test_wasi_profiles.sh"),
                        release.index("bash ci/build_bare_wasm_profiles.sh"))

    def test_wasi_driver_keeps_formal_suites_and_interop(self):
        source = (ROOT / "ci/test_wasi_profiles.sh").read_text()
        for marker in (
            "--suite algorithm", "--suite roots --no-prepare-archives",
            "bn254_field_suite.nim", "bn254_legacy_suite.nim",
            "groth16_bls12381_suite.nim", "groth16_bls12381_prover_suite.nim",
            "zakura_suite.nim", "ci/test_plonky3_app_wasi.sh",
            "ci/test_bulletproofs_wasi.sh", "ci/test_proof_interop.sh --profile all",
        ):
            self.assertIn(marker, source)
        self.assertNotIn("--contract-only", source)
        self.assertIn("set -euo pipefail", source)

    def test_bare_driver_keeps_all_reports_and_coverage(self):
        source = (ROOT / "ci/build_bare_wasm_profiles.sh").read_text()
        for profile in ("release", "plonky3-app", "plonky3-app-verify-only",
                        "bulletproofs_r1cs", "legacy", "field-only",
                        "bls-verifier", "zakura"):
            self.assertIn("--profile " + profile, source)
        self.assertEqual(source.count("python3 ci/wasm/verify_report.py"), 8)
        self.assertIn("bash ci/test_bare_archive_coverage.sh", source)
        self.assertIn("set -euo pipefail", source)

    def test_docker_is_smoke_only(self):
        commands = "\n".join(runs(self.pr["linux-x86_64-docker-compose"]))
        for expected in ("docker compose build app", "docker compose up -d app",
                         "ci/rustcrypto_exec_smoke.nim", "--suite smoke",
                         "docker compose down --remove-orphans"):
            self.assertIn(expected, commands)
        for full_gate in ("./test.sh", "nimble testWasi", "nimble buildWasm",
                          "test_fail_closed_contract.sh", "test_release_archive_staging.sh"):
            self.assertNotIn(full_gate, commands)

    def test_distribution_contract_still_requires_real_bundles(self):
        consumer = self.pr["release-consumer"]
        self.assertIn("bash ci/test_release_consumer.sh", runs(consumer))
        self.assertIn("bash ci/test_release_archive_staging.sh", runs(consumer))
        self.assertIn("RUSTCRYPTO_STAGE_REAL_TARGETS: linux-x86_64 wasm32-unknown-unknown wasm32-wasip1", consumer["text"])
        self.assertIn('RUSTCRYPTO_STAGE_REQUIRE_REAL: "1"', consumer["text"])
        release = runs(self.release["build-release-asset-linux"])
        self.assertIn("bash ci/test_release_consumer.sh --no-prepare-archives", release)
        self.assertIn("bash ci/test_release_archive_staging.sh", release)
        self.assertIn("bash ci/test_fail_closed_contract.sh", runs(self.pr["s2-wasi"]))
        self.assertIn("bash ci/test_fail_closed_contract.sh", release)


if __name__ == "__main__":
    unittest.main()
