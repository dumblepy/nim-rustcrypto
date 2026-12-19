#!/usr/bin/env python3
"""Static CI consolidation contracts (no Nim, Rust, Docker or network)."""

import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

from check_toolchain import parse_workflow

ROOT = Path(__file__).resolve().parents[1]

NORMAL_PR_JOBS = {
    "s1-native-linux",
    "macos-arm64-smoke",
    "s2-wasi",
    "s3-bare-wasm",
    "contract",
    "linux-x86_64-docker-compose",
    "plonky3-published-git-consumer",
}
REMOVED_JOB_IDS = {
    "archive-split-native",
    "release-consumer",
    "lean-pq",
    "zakura",
    "zkp-halo2",
    "zkp-poseidon2",
    "zkp-plonky3",
    "zkp-plonky3-application",
    "zkp-bulletproofs",
    "zkp-groth16-bls12381",
    "zkp-halo2-axiom-lint",
    "zkp-benchmarks",
}
# Old standalone gate scripts that must be reached only through the
# consolidated S1 profile runner / contract helper (or an explicit retained
# macOS/release-inventory exception).
RETIRED_DIRECT_SCRIPTS = (
    "ci/test_archive_split.sh",
    "ci/test_field_profiles.sh",
    "ci/test_field_profiles_c_header.sh",
    "ci/test_feature_contract.sh",
    "ci/test_bn254_standalone.sh",
    "ci/test_retired_bn254_rejection.sh",
    "ci/test_release_consumer.sh",
    "ci/test_lean.sh",
    "ci/test_zakura.sh",
    "ci/test_zakura_isolation.sh",
    "ci/test_zakura_verifyonly.sh",
    "ci/test_zakura_c_header.sh",
    "ci/test_zakura_consumer.sh",
    "ci/test_zakura_release_tarball.sh",
    "ci/test_zakura_wasm_archive.sh",
    "ci/test_plonky3.sh",
    "ci/test_plonky3_application.sh",
    "ci/test_plonky3_framework_boundary.sh",
    "ci/test_plonky3_framework_boundary_compat.sh",
    "ci/test_plonky3_removed_nim_api.sh",
    "ci/test_plonky3_external_git_consumer.sh",
    "ci/test_bulletproofs_r1cs.sh",
    "ci/test_groth16_bls12381.sh",
    "ci/test_migration_priority.sh",
)


def runs(job):
    return [step["run"].strip() for step in job["steps"] if step["run"]]


def joined_runs(job):
    return "\n".join(runs(job))


def upload_steps(job):
    return [
        step
        for step in job["steps"]
        if step.get("uses", "").startswith("actions/upload-artifact@")
    ]


def upload_paths(step):
    return [
        line.strip()
        for line in step.get("with", {}).get("path", "").splitlines()
        if line.strip()
    ]


class ConsolidationContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pr = parse_workflow(ROOT / ".github/workflows/test.yml")
        cls.release = parse_workflow(ROOT / ".github/workflows/release.yml")
        cls.pr_text = (ROOT / ".github/workflows/test.yml").read_text(encoding="utf-8")
        cls.release_text = (ROOT / ".github/workflows/release.yml").read_text(
            encoding="utf-8"
        )

    def read_text(self, relative):
        return (ROOT / relative).read_text(encoding="utf-8")

    def test_pr_normal_job_set_includes_published_git_consumer_gate(self):
        keys = set(self.pr)
        self.assertEqual(keys, NORMAL_PR_JOBS)
        # The legacy backends (and their benchmark-only job) were removed in
        # 0.4.0 Stage D; retained benchmarks are explicit opt-in Nimble tasks.
        for removed in REMOVED_JOB_IDS:
            self.assertNotIn(removed, keys)
            self.assertNotIn(f"\n  {removed}:\n", self.pr_text)

    def test_s1_native_uses_profile_matrix_and_shared_build_dir(self):
        job = self.pr["s1-native-linux"]
        text = job["text"]
        for group in ("core", "zkp-a", "zkp-b"):
            self.assertIn(f"          - {group}\n", text)
        configure = "\n".join(runs(job)[:1])
        self.assertIn("S1_PROFILE_ARTIFACT_DIR=", configure)
        self.assertIn("$RUNNER_TEMP/ci-profile-artifacts-${{ matrix.group }}", configure)
        self.assertIn("CARGO_TARGET_DIR=", configure)
        self.assertIn("$GITHUB_ENV", configure)
        header = text.split("    steps:", 1)[0]
        self.assertNotIn("runner.temp", header)
        self.assertNotIn("RUNNER_TEMP", header)
        commands = joined_runs(job)
        self.assertEqual(
            commands.count("bash ci/test_native_profiles.sh ${{ matrix.group }}"), 1
        )
        self.assertNotIn("PLONKY3_EXTERNAL_GIT_SHA", text)
        self.assertIn("if: matrix.group == 'core'", text)
        self.assertIn("cargo test --locked", commands)
        rust_steps = [
            step
            for step in job["steps"]
            if step.get("uses", "").startswith("dtolnay/rust-toolchain@")
        ]
        self.assertEqual(len(rust_steps), 1)
        targets = {
            item.strip()
            for item in rust_steps[0]["with"].get("targets", "").split(",")
            if item.strip()
        }
        self.assertTrue({"wasm32-wasip1", "wasm32-unknown-unknown"} <= targets)
        self.assertIn("rustup component add llvm-tools-preview", commands)
        self.assertTrue(
            any(
                step.get("uses", "").startswith("jiro4989/setup-nim-action@")
                for step in job["steps"]
            )
        )
        uploads = upload_steps(job)
        self.assertEqual(len(uploads), 1)
        self.assertIn("if: always()", uploads[0]["raw"])
        self.assertIn(
            "${{ runner.temp }}/ci-profile-artifacts-${{ matrix.group }}/**",
            upload_paths(uploads[0]),
        )

    def test_native_profile_runner_covers_old_s1_gates(self):
        source = self.read_text("ci/test_native_profiles.sh")
        for marker in (
            "set -euo pipefail",
            "RUSTCRYPTO_TEST_PROFILE=release",
            "RUSTCRYPTO_TEST_PROFILE=bn254",
            "bash ci/test_native.sh",
            "core) run_core",
            "zkp-a) run_zkp_a",
            "zkp-b) run_zkp_b",
            "ci/test_lean.sh",
            "ci/test_zakura.sh",
            "ci/test_zakura_isolation.sh",
            "ci/test_zakura_verifyonly.sh",
            "ci/test_zakura_c_header.sh",
            "ci/test_zakura_consumer.sh",
            "ci/test_zakura_release_tarball.sh",
            "PLONKY3_RUN_BENCHMARKS=0",
            "ci/test_plonky3.sh",
            "PLONKY3_EXTERNAL_GIT_SHA",
            "ci/test_plonky3_external_git_consumer.sh",
            "ci/test_plonky3_application.sh",
            "ci/test_bulletproofs_r1cs.sh",
            "RUN_PROFILE_TESTS=1",
            "ci/test_migration_priority.sh",
            "examples/bls12381-hash-poc",
            "examples/hmac-sha256-poc",
            "ci/test_groth16_bls12381.sh",
            "GROTH16_BLS12381_REPORT_DIR",
            "test result: ok",
            "-lt 3",
            "S1_PROFILE_ARTIFACT_DIR",
        ):
            self.assertIn(marker, source, f"missing marker in native profile runner: {marker}")
        self.assertNotIn("examples/zakura-external-circuit", source)
        self.assertNotIn("--contract-only", source)
        # Retired BN254/Halo2/Poseidon native scripts must not return.
        for retired in (
            "ci/test_halo2_wasm.sh",
            "ci/test_halo2_ipa_wasm.sh",
            "ci/test_poseidon1_wasm.sh",
            "ci/test_poseidon2_wasm.sh",
            "ci/test_poseidon2_halo2_wasm.sh",
        ):
            self.assertFalse((ROOT / retired).exists(), f"retired script still present: {retired}")
        zakura = self.read_text("ci/test_zakura.sh")
        self.assertIn("examples/zakura-external-circuit/Cargo.toml", zakura)
        app = self.read_text("ci/test_plonky3_application.sh")
        for marker in (
            "test_plonky3_framework_boundary.sh",
            "test_plonky3_removed_nim_api.sh",
            "test_plonky3_fresh_consumer.sh",
            "test_plonky3_fresh_air_consumer.sh",
            "test_plonky3_bundle_tamper.sh",
            "test_plonky3_minimal_deps.sh",
        ):
            self.assertIn(marker, app)

    def test_published_plonky3_git_consumer_is_required_pr_gate(self):
        job = self.pr["plonky3-published-git-consumer"]
        commands = joined_runs(job)
        self.assertIn("ci/test_plonky3_external_git_consumer.sh", commands)
        self.assertIn("github.event.pull_request.head.sha", job["text"])
        self.assertIn("github.event.inputs.git_consumer_sha", job["text"])
        self.assertNotIn("continue-on-error", job["text"])
        self.assertIn("contents: read", self.pr_text)
        self.assertIn("git_consumer_sha:", self.pr_text)
        self.assertIn("required: true", self.pr_text)

    def test_zakura_core_targets_and_parser_regression_are_wired(self):
        script = self.read_text("ci/test_zakura.sh")
        for marker in (
            "set -euo pipefail",
            "run_checked_cargo_test_log core-prover core-prover",
            "run_checked_cargo_test_log core-verify-only core-verify-only",
            "run_checked_cargo_test_log external external",
            "cargo test --locked --release --no-default-features --features zakura --lib",
            "cargo test --locked --release --no-default-features --features zakura-verify-only --lib zakura::",
            "--test zakura_application",
            "--test zakura_codec_props",
            "--test zakura_ffi_hardening",
            "--test zakura_poseidon_kat",
            "--test zakura_range_lookup",
            '--suite "$parser_suite" "$active_test_log"',
            'if ! "$@" 2>&1 | tee "$active_test_log"; then',
            "examples/zakura-external-circuit/Cargo.toml",
        ):
            self.assertIn(marker, script, f"missing marker in ci/test_zakura.sh: {marker}")
        verify_only_block = script.split("core_verify_only_targets=(", 1)[1].split(
            ")", 1
        )[0]
        self.assertIn("--test zakura_codec_props", verify_only_block)
        self.assertIn("--test zakura_ffi_hardening", verify_only_block)
        for excluded in (
            "--test zakura_application",
            "--test zakura_poseidon_kat",
            "--test zakura_range_lookup",
        ):
            self.assertNotIn(excluded, verify_only_block)

        parser_source = self.read_text("ci/parse_zakura_external_log.py")
        for marker in (
            '"descriptor_binding"',
            '"core-prover"',
            '"core-verify-only"',
            '"zakura_codec_props"',
            '"zakura_ffi_hardening"',
            '"zakura_poseidon_kat"',
            '"zakura_range_lookup"',
            '"benchmark_range_lookup_vs_boolean"',
            '"dump_native_kat"',
        ):
            self.assertIn(marker, parser_source, f"missing marker in Zakura parser: {marker}")

        result = subprocess.run(
            [sys.executable, str(ROOT / "ci/test_parse_zakura_external_log.py")],
            capture_output=True,
            text=True,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stderr, r"Ran [1-9][0-9]* tests")

    def test_zakura_external_budget_and_profile_bundle_contract(self):
        native = self.read_text("ci/test_zakura.sh")
        external_runner = native.split("run_external_zakura_tests() {", 1)[1].split("}", 1)[0]
        self.assertIn("-- --test-threads=1", external_runner)
        self.assertIn("run_checked_cargo_test_log external external", external_runner)
        self.assertIn(
            "cargo test --locked -- --test-threads=1",
            self.read_text("rustcrypto.nimble"),
        )

        external = self.read_text("ci/test_zakura_external_nim.sh")
        for marker in (
            'local target="$1" dir="$core_vendor/$1/zakura"',
            '--profile release --profile-label zakura --features full,zakura --policy any',
            'verify --repo-root "$repo_root" --bundle "$dir"',
            'prepare_core_bundle linux-x86_64',
            'prepare_core_bundle wasm32-wasip1',
            'core_isolation_check "$core_vendor/linux-x86_64/zakura" nm native',
            'core_isolation_check "$core_vendor/wasm32-wasip1/zakura"',
        ):
            self.assertIn(marker, external)
        self.assertNotIn('linux-x86_64/release" nm native', external)
        self.assertLess(external.index("prepare_core_bundle wasm32-wasip1"),
                        external.index("unset CARGO_TARGET_DIR"))
        self.assertLess(external.index("prepare_core_bundle wasm32-wasip1"),
                        external.index('core_isolation_check "$core_vendor/linux-x86_64/zakura"'))

        wasi = self.read_text("ci/test_wasi_profiles.sh")
        self.assertIn("ci/test_zakura_external_nim.sh --reuse-prepared", wasi)
        self.assertLess(wasi.index('build_wasm_bundle zakura "full,zakura" any'),
                        wasi.index("ci/test_zakura_external_nim.sh --reuse-prepared"))
        self.assertLess(wasi.index("ci/test_proof_interop.sh --profile all"),
                        wasi.index("ci/test_zakura_external_nim.sh --reuse-prepared"))

    def test_zakura_runtime_gates_are_delegated_to_the_correct_stage(self):
        native = self.read_text("ci/test_native_profiles.sh")
        self.assertIn("run_step zakura bash ci/test_zakura.sh --native-only", native)
        self.assertIn("run_step zakura-verifyonly bash ci/test_zakura_verifyonly.sh --native-only", native)
        for path, helper in (
            ("ci/test_zakura.sh", "test_zakura_entropy_fault.sh"),
            ("ci/test_zakura_verifyonly.sh", "test_zakura_external_verifyonly.sh"),
        ):
            source = self.read_text(path)
            self.assertIn("native_only=0", source)
            self.assertIn('"--native-only"', source)
            full_gate = source.split('if [[ "$native_only" == 0 ]]; then', 1)[1].split("else", 1)[0]
            self.assertIn('bash "$repo_root/ci/' + helper + '"', full_gate)
        wasi = self.read_text("ci/test_wasi_profiles.sh")
        self.assertLess(wasi.index("bash ci/test_zakura_external_nim.sh --reuse-prepared"),
                        wasi.index("bash ci/test_zakura_external_verifyonly.sh"))
        self.assertIn("bash ci/test_zakura_entropy_fault.sh", wasi)
        self.assertIn("bash ci/test_zakura_verifyonly_wasm.sh",
                      self.read_text("ci/build_bare_wasm_profiles.sh"))
        entropy = self.read_text("ci/test_zakura_entropy_fault.sh")
        self.assertNotIn("/tmp/opencode/wasi-sdk", entropy)
        self.assertNotIn("/tmp/opencode/wasmer-extract", entropy)
        self.assertIn("wasi_validate_toolchain", entropy)

    def test_contract_job_and_helper(self):
        source = self.read_text("ci/test_contract.sh")
        for marker in (
            "set -euo pipefail",
            "CONTRACT_ARTIFACT_DIR",
            "RUSTCRYPTO_CONTRACT_REUSE_STANDARD",
            "--no-prepare-archives",
            "test_archive_split.sh",
            "test_field_profiles.sh",
            "test_field_profiles_c_header.sh",
            "test_feature_contract.sh",
            "test_bn254_standalone.sh",
            "test_retired_bn254_rejection.sh",
            "test_plonky3_framework_boundary_compat.sh",
            "test_release_consumer.sh",
            "test_release_archive_staging.sh",
            "linux-x86_64 wasm32-unknown-unknown wasm32-wasip1",
            "RUSTCRYPTO_STAGE_REQUIRE_REAL",
            "RUSTCRYPTO_STAGE_POLICY",
        ):
            self.assertIn(marker, source, f"missing marker in test_contract.sh: {marker}")
        self.assertIn('test_bn254_standalone.sh" --contract-only', source)

        job = self.pr["contract"]
        commands = joined_runs(job)
        self.assertEqual(commands.count("bash ci/test_contract.sh"), 1)
        configure = "\n".join(runs(job)[:1])
        self.assertIn("CONTRACT_ARTIFACT_DIR=", configure)
        self.assertIn("$RUNNER_TEMP/ci-contract", configure)
        self.assertIn("CARGO_TARGET_DIR=", configure)
        self.assertIn("$GITHUB_ENV", configure)
        header = job["text"].split("    steps:", 1)[0]
        self.assertNotIn("runner.temp", header)
        self.assertNotIn("RUNNER_TEMP", header)
        text = job["text"]
        self.assertIn(
            "RUSTCRYPTO_STAGE_REAL_TARGETS: linux-x86_64 wasm32-unknown-unknown wasm32-wasip1",
            text,
        )
        self.assertIn('RUSTCRYPTO_STAGE_REQUIRE_REAL: "1"', text)
        self.assertIn("RUSTCRYPTO_STAGE_POLICY: standard", text)
        rust_steps = [
            step
            for step in job["steps"]
            if step.get("uses", "").startswith("dtolnay/rust-toolchain@")
        ]
        self.assertEqual(len(rust_steps), 1)
        targets = {
            item.strip()
            for item in rust_steps[0]["with"].get("targets", "").split(",")
            if item.strip()
        }
        self.assertTrue({"wasm32-wasip1", "wasm32-unknown-unknown"} <= targets)
        self.assertIn("rustup component add llvm-tools-preview", commands)
        uploads = upload_steps(job)
        self.assertEqual(len(uploads), 1)
        self.assertIn("if: always()", uploads[0]["raw"])
        paths = upload_paths(uploads[0])
        self.assertIn("${{ runner.temp }}/ci-contract/**", paths)
        self.assertIn("build/ci-contract/**", paths)

    def test_shared_scenario_drivers_and_release_ordering(self):
        self.assertIn("bash ci/test_wasi_profiles.sh", joined_runs(self.pr["s2-wasi"]))
        self.assertIn("bash ci/build_bare_wasm_profiles.sh", joined_runs(self.pr["s3-bare-wasm"]))
        self.assertIn("bash ci/test_proof_interop_contract.sh", joined_runs(self.pr["s2-wasi"]))
        self.assertIn("bash ci/test_fail_closed_contract.sh", joined_runs(self.pr["s2-wasi"]))
        release_runs = "\n".join(
            joined_runs(job) for job in self.release.values()
        )
        for forbidden in (
            "cargo test", "nimble test", "nim c", "ci/test_", "ci/build_bare_wasm_profiles.sh",
            "Wasmer", "Nim toolchain", "PLONKY3_EXTERNAL_GIT_SHA",
        ):
            self.assertNotIn(forbidden.lower(), release_runs.lower())
        self.assertIn("ci/build_release_assets.sh", release_runs)

    def test_release_is_four_target_build_only_matrix(self):
        self.assertEqual(set(self.release), {"resolve-release", "build", "publish"})
        build = self.release["build"]
        targets = dict(
            re.findall(r"^          - target: ([^\n]+)\n            runner: ([^\n]+)", build["text"], re.M)
        )
        self.assertEqual(
            targets,
            {
                "linux-x86_64": "ubuntu-latest",
                "wasm32-unknown-unknown": "ubuntu-latest",
                "wasm32-wasip1": "ubuntu-latest",
                "macos-arm64": "macos-15",
            },
        )
        self.assertIn("needs: resolve-release", build["text"])
        self.assertIn("needs: [resolve-release, build]", self.release["publish"]["text"])
        self.assertIn("contents: read", self.release_text)
        self.assertIn("contents: write", self.release["publish"]["text"])
        self.assertNotIn("contents: write", self.release["build"]["text"])
        self.assertTrue(
            any(
                step.get("uses", "").startswith("actions/download-artifact@v4")
                for step in self.release["publish"]["steps"]
            )
        )
        self.assertIn("collect_release_assets.py", joined_runs(self.release["publish"]))

    def test_release_identity_cli_and_asset_publication(self):
        expected_targets = {
            "linux-x86_64", "wasm32-unknown-unknown", "wasm32-wasip1", "macos-arm64"
        }
        driver = self.read_text("ci/build_release_assets.sh")
        self.assertIn("--locked", self.read_text("ci/build_test_archives.sh"))
        self.assertIn("--no-sync", driver)
        self.assertIn("standard", driver)
        self.assertIn("lean", driver)
        self.assertIn("zakura", driver)
        self.assertIn("bn254", driver)
        raw = self.release_text
        self.assertIn("--target \"${{ matrix.target }}\"", raw)
        for target in expected_targets:
            self.assertIn(target, raw)
        self.assertIn('name="rustcrypto-ffi-${kind:+$kind-}v${version}-${target}.tar.gz"', driver)
        self.assertIn('linux-x86_64) products=(standard lean zakura bn254)', driver)
        self.assertIn('macos-arm64) products=(standard bn254)', driver)
        self.assertIn("git merge-base --is-ancestor", joined_runs(self.release["resolve-release"]))
        self.assertIn("RELEASE_COMMIT", self.release_text)

    def test_release_attaches_to_existing_github_release(self):
        # The Release is published in the GitHub UI; the workflow is triggered
        # by that event and only attaches assets to the existing Release.
        on_block = self.release_text.split("\npermissions:", 1)[0]
        self.assertRegex(on_block, r"\n  release:\n    types: \[published\]\n")
        self.assertIn("workflow_dispatch:", on_block)
        self.assertNotRegex(on_block, r"\n  push:")
        resolve = joined_runs(self.release["resolve-release"])
        self.assertIn("github.event.release.tag_name", self.release_text)
        self.assertIn('gh release view "$tag"', resolve)
        self.assertIn('refs/tags/$tag^{commit}', resolve)
        self.assertLess(resolve.index("git checkout --detach"), resolve.index("rustcrypto-ffi/Cargo.toml"))
        publish = joined_runs(self.release["publish"])
        self.assertIn("ci/publish_release_assets.py", publish)
        self.assertLess(
            publish.index("ci/collect_release_assets.py"),
            publish.index("ci/publish_release_assets.py"),
        )
        all_runs = "\n".join(joined_runs(job) for job in self.release.values())
        for forbidden in ("gh release create", "gh release edit", "gh release delete", "--clobber"):
            self.assertNotIn(forbidden, all_runs)
        script = self.read_text("ci/publish_release_assets.py")
        self.assertIn('"release", "upload"', script)
        for forbidden in ('"create"', '"edit"', '"delete"', "--clobber\","):
            self.assertNotIn(forbidden, script)
        self.assertIn(
            'python3 "$repo_root/ci/test_publish_release_assets.py"',
            self.read_text("ci/test_contract.sh"),
        )

    def test_wasi_driver_keeps_formal_suites_and_interop(self):
        source = self.read_text("ci/test_wasi_profiles.sh")
        for marker in (
            "--suite algorithm",
            "--suite roots --no-prepare-archives",
            "bn254_suite.nim",
            "groth16_bls12381_suite.nim",
            "groth16_bls12381_prover_suite.nim",
            "zakura_suite.nim",
            "ci/test_plonky3_app_wasi.sh",
            "ci/test_bulletproofs_wasi.sh",
            "ci/test_proof_interop.sh --profile all",
        ):
            self.assertIn(marker, source)
        self.assertNotIn("--contract-only", source)
        self.assertIn("set -euo pipefail", source)

    def test_bare_driver_keeps_all_reports_and_coverage(self):
        source = self.read_text("ci/build_bare_wasm_profiles.sh")
        for profile in (
            "release",
            "plonky3-app",
            "plonky3-app-verify-only",
            "bulletproofs_r1cs",
            "bn254",
            "bls-verifier",
            "zakura",
        ):
            self.assertIn("--profile " + profile, source)
        self.assertEqual(source.count("python3 ci/wasm/verify_report.py"), 7)
        self.assertIn("bash ci/test_bare_archive_coverage.sh", source)
        self.assertIn("set -euo pipefail", source)

    def test_docker_is_smoke_only(self):
        commands = "\n".join(runs(self.pr["linux-x86_64-docker-compose"]))
        for expected in (
            "docker compose build app",
            "docker compose up -d app",
            "ci/rustcrypto_exec_smoke.nim",
            "--suite smoke",
            "docker compose down --remove-orphans",
        ):
            self.assertIn(expected, commands)
        self.assertIn("for attempt in 1 2 3 4 5", commands)
        self.assertIn("429 Too Many Requests", commands)
        self.assertIn('if docker compose build app 2>&1 | tee "$log"; then', commands)
        self.assertIn('[[ "$attempt" == 5 ]]', commands)
        self.assertIn("exit 1", commands)
        for full_gate in (
            "./test.sh",
            "nimble testWasi",
            "nimble buildWasm",
            "test_fail_closed_contract.sh",
            "test_release_archive_staging.sh",
        ):
            self.assertNotIn(full_gate, commands)

    def test_removed_full_gates_are_not_invoked_directly(self):
        # PR: only the consolidated helpers are wired. The retained macOS job
        # is the documented exception for ./test.sh, Bash 3.2 compat and
        # staging; the manual benchmark job is workflow_dispatch-only.
        pr_exceptions = {
            "macos-arm64-smoke": {
                "./test.sh",
                "ci/test_plonky3_framework_boundary_compat.sh",
                "ci/test_plonky3_removed_nim_api.sh",
                "ci/test_release_archive_staging.sh",
            },
            "plonky3-published-git-consumer": {"ci/test_plonky3_external_git_consumer.sh"},
        }
        for job_id, job in self.pr.items():
            text = joined_runs(job)
            for script in RETIRED_DIRECT_SCRIPTS:
                if script in pr_exceptions.get(job_id, set()):
                    continue
                self.assertNotIn(
                    script,
                    text,
                    f"PR job {job_id} directly invokes retired gate {script}",
                )
        release_commands = "\n".join(joined_runs(job) for job in self.release.values())
        for script in RETIRED_DIRECT_SCRIPTS:
            self.assertNotIn(script, release_commands, f"release invokes test gate {script}")
        for marker in ("cargo test", "nimble test", "ci/test_", "build_bare_wasm_profiles.sh"):
            self.assertNotIn(marker, release_commands)

    def test_no_contract_only_bypass_or_js_runtime(self):
        formal_drivers = (
            "ci/test_wasi_profiles.sh",
            "ci/build_bare_wasm_profiles.sh",
            "ci/test_native_profiles.sh",
            "ci/test_contract.sh",
        )
        for driver in formal_drivers:
            if driver != "ci/test_contract.sh":
                self.assertNotIn("--contract-only", self.read_text(driver))
        for workflow in (self.pr_text, self.release_text):
            self.assertNotIn("--contract-only", workflow)
        js_runtime = re.compile(
            r"\b(node|npm|npx|playwright|chromium|wasm-bindgen|pocketic)\b",
            re.IGNORECASE,
        )
        scan = [self.pr_text, self.release_text]
        for driver in formal_drivers:
            scan.append(self.read_text(driver))
        for text in scan:
            match = js_runtime.search(text)
            self.assertIsNone(match, f"forbidden JS/Node runtime path: {match.group(0) if match else ''}")

    def test_only_allowed_artifacts_and_uploads(self):
        allowed_prefixes = ("${{ runner.temp }}/", "build/")
        all_jobs = {}
        all_jobs.update({f"pr:{k}": v for k, v in self.pr.items()})
        all_jobs.update({f"release:{k}": v for k, v in self.release.items()})
        names = set()
        for key, job in all_jobs.items():
            for step in upload_steps(job):
                self.assertTrue(step.get("uses", "").startswith("actions/upload-artifact@v4"))
                paths = upload_paths(step)
                self.assertTrue(paths, f"{key} has an upload without paths")
                for path in paths:
                    self.assertTrue(
                        path.startswith(allowed_prefixes),
                        f"{key} uploads disallowed path: {path}",
                    )
                name = step.get("with", {}).get("name", "")
                self.assertTrue(name, f"{key} upload has no artifact name")
                self.assertNotIn(name, names, f"duplicate artifact name: {name}")
                names.add(name)
        pr_normal = {k: v for k, v in self.pr.items() if k in NORMAL_PR_JOBS}
        for key, job in pr_normal.items():
            for step in upload_steps(job):
                self.assertIn("if: always()", step["raw"], f"{key} upload is not always()")
        self.assertEqual(len(upload_steps(self.release["build"])), 1)
        self.assertEqual(len(upload_steps(self.release["publish"])), 0)
        self.assertGreaterEqual(len(upload_steps(self.pr["s2-wasi"])), 2)
        self.assertGreaterEqual(len(upload_steps(self.pr["s3-bare-wasm"])), 2)
        self.assertEqual(len(upload_steps(self.pr["contract"])), 1)


if __name__ == "__main__":
    unittest.main()
