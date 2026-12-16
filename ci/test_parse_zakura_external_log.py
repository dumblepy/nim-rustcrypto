#!/usr/bin/env python3
"""Positive/negative regression tests for ci/parse_zakura_external_log.py (T13c).

Coverage includes the external crate's new required descriptor_binding target,
the core prover / verify-only integration suites, ANSI/OSC+CRLF normalization,
and fail-closed rejection of missing targets, zero-test runs, failures,
filtering, summary mismatches, duplicate target runs, extra targets colliding
with required names, and unexpected ignored tests.
"""

from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import parse_zakura_external_log as parser  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PARSER = ROOT / "ci" / "parse_zakura_external_log.py"

# Representative counts shaped like the checked-in integration test files so
# the regression fixtures exercise realistic multi-test blocks rather than
# dummy 1-test logs.  The parser itself derives all counts from each log.
EXTERNAL_COUNTS = {
    "external_circuit": (2, ()),
    "ffi": (5, ()),
    "prf": (8, ("dump_native_kat",)),
    "prf_independent_kat": (6, ()),
    "prf_real": (6, ()),
    "two_path_u128": (10, ()),
    "two_path_u128_prf": (14, ()),
    "two_path_u128_prf_matrix": (10, ()),
    "descriptor_binding": (3, ()),
}
CORE_PROVER_COUNTS = {
    "zakura_application": (1, ()),
    "zakura_codec_props": (7, ()),
    "zakura_ffi_hardening": (6, ()),
    "zakura_poseidon_kat": (6, ()),
    "zakura_range_lookup": (12, ("benchmark_range_lookup_vs_boolean",)),
}
CORE_VERIFY_ONLY_COUNTS = {
    "zakura_codec_props": (7, ()),
    "zakura_ffi_hardening": (6, ()),
}


def cargo_block(
    name: str,
    *,
    passed: int = 1,
    ignored: tuple[str, ...] = (),
    failed: int = 0,
    filtered: int = 0,
    measured: int = 0,
    declared: int | None = None,
    status: str | None = None,
    kind: str | None = None,
    path: str | None = None,
    running_line: bool = True,
    result_line: bool = True,
) -> str:
    if path is None:
        path = f"tests/{name}.rs"
    prefix = f"{kind} " if kind else ""
    lines = [
        f"Running {prefix}{path} (target/debug/deps/{name}-0123456789abcdef)"
    ]
    if running_line:
        lines.append("")
        total = passed + failed + len(ignored)
        if declared is None:
            declared = total
        lines.append(f"running {declared} tests")
        for index in range(passed):
            lines.append(f"test {name}_case_{index} ... ok")
        for test_name in ignored:
            lines.append(
                f"test {test_name} ... ignored, documented manual helper"
            )
        for index in range(failed):
            lines.append(f"test {name}_failure_{index} ... FAILED")
    if result_line:
        if status is None:
            status = "ok" if failed == 0 and declared in (None, passed + failed + len(ignored)) else "FAILED"
        lines.append(
            f"test result: {status}. {passed} passed; {failed} failed; "
            f"{len(ignored)} ignored; {measured} measured; {filtered} filtered out; "
            "finished in 0.01s"
        )
    return "\n".join(lines)


def render_suite(counts: dict[str, tuple[int, tuple[str, ...]]]) -> str:
    return "\n\n".join(
        cargo_block(name, passed=passed, ignored=ignored)
        for name, (passed, ignored) in counts.items()
    )


def ansi_crlf(text: str) -> str:
    colored = []
    for line in text.splitlines():
        if line.startswith("Running "):
            line = "\x1b[1m\x1b[92mRunning\x1b[0m " + line[len("Running "):]
        elif line.startswith("test result: ok."):
            line = "\x1b[1m\x1b[92m" + line + "\x1b[0m"
        colored.append(line)
    body = "\x1b]0;cargo test\x07" + "\n".join(colored) + "\n"
    return "\ufeff" + body.replace("\n", "\r\n")


class ParserRegressionTests(unittest.TestCase):
    def run_parser(self, text: str, suite: str | None = None) -> tuple[int, str, str]:
        fd, name = tempfile.mkstemp(suffix=".log")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
                handle.write(text)
            argv = ["parse_zakura_external_log.py"]
            if suite is not None:
                argv.extend(["--suite", suite])
            argv.append(name)
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = parser.main(argv)
            return code, stdout.getvalue(), stderr.getvalue()
        finally:
            os.unlink(name)

    def assert_accepted(self, text: str, suite: str | None = None) -> str:
        code, stdout, stderr = self.run_parser(text, suite)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stderr, "")
        return stdout

    def assert_rejected(
        self, text: str, fragment: str, suite: str | None = None
    ) -> str:
        code, stdout, stderr = self.run_parser(text, suite)
        self.assertEqual(code, 1, f"expected rejection; stdout={stdout!r}")
        self.assertEqual(stdout, "")
        self.assertIn(fragment, stderr)
        return stderr

    def test_external_all_required_targets_including_descriptor_binding(self):
        output = self.assert_accepted(render_suite(EXTERNAL_COUNTS))
        self.assertIn("external zakura test targets: 9/9 required executed", output)
        self.assertIn("descriptor_binding: 3 passed", output)
        self.assertIn(
            "external zakura test totals: 64 passed, 0 failed, 1 ignored", output
        )
        # The former extra target is validated as required, not listed as other.
        self.assertIn("other test binaries executed: 0", output)

    def test_external_ansi_osc_and_crlf_are_equivalent(self):
        plain = render_suite(EXTERNAL_COUNTS)
        self.assertEqual(
            self.assert_accepted(plain),
            self.assert_accepted(ansi_crlf(plain)),
        )

    def test_external_missing_descriptor_binding_is_rejected(self):
        counts = dict(EXTERNAL_COUNTS)
        del counts["descriptor_binding"]
        self.assert_rejected(
            render_suite(counts),
            "required target tests/descriptor_binding.rs was not executed",
        )

    def test_external_zero_passing_tests_is_rejected(self):
        counts = dict(EXTERNAL_COUNTS)
        counts["descriptor_binding"] = (0, ())
        self.assert_rejected(
            render_suite(counts),
            "tests/descriptor_binding.rs: executed 0 passing tests",
        )

    def test_external_unexpected_ignored_test_is_rejected(self):
        counts = dict(EXTERNAL_COUNTS)
        del counts["descriptor_binding"]
        text = render_suite(counts) + "\n\n" + cargo_block(
            "descriptor_binding", passed=0, ignored=("manual_extra",)
        )
        self.assert_rejected(text, "unexpected ignored test(s) ['manual_extra']")

    def test_external_allowed_ignore_is_exact_per_target_and_name(self):
        counts = dict(EXTERNAL_COUNTS)
        counts["prf"] = (8, ())
        counts["ffi"] = (4, ("dump_native_kat",))
        self.assert_rejected(
            render_suite(counts),
            "tests/ffi.rs: unexpected ignored test(s) ['dump_native_kat']",
        )

    def test_external_wrong_declared_summary_is_rejected(self):
        counts = dict(EXTERNAL_COUNTS)
        blocks = []
        for name, (passed, ignored) in counts.items():
            declared = passed + len(ignored) + 1 if name == "descriptor_binding" else None
            blocks.append(
                cargo_block(name, passed=passed, ignored=ignored, declared=declared)
            )
        self.assert_rejected("\n\n".join(blocks), "declared 4 tests but result reports")

    def test_external_result_and_test_line_count_mismatch_is_rejected(self):
        counts = dict(EXTERNAL_COUNTS)
        blocks = []
        for name, (passed, ignored) in counts.items():
            block = cargo_block(name, passed=passed, ignored=ignored)
            if name == "descriptor_binding":
                block = block.replace("test descriptor_binding_case_1 ... ok\n", "")
            blocks.append(block)
        self.assert_rejected(
            "\n\n".join(blocks), "`test ...` lines do not match the result total 3"
        )

    def test_external_failed_test_is_rejected(self):
        counts = dict(EXTERNAL_COUNTS)
        blocks = []
        for name, (passed, ignored) in counts.items():
            if name == "ffi":
                blocks.append(cargo_block(name, passed=4, failed=1, status="FAILED"))
            else:
                blocks.append(cargo_block(name, passed=passed, ignored=ignored))
        stderr = self.assert_rejected("\n\n".join(blocks), "1 test(s) failed")
        self.assertIn("result status is FAILED", stderr)

    def test_external_filtered_tests_are_rejected(self):
        counts = dict(EXTERNAL_COUNTS)
        blocks = []
        for name, (passed, ignored) in counts.items():
            if name == "ffi":
                blocks.append(cargo_block(name, passed=5, filtered=2))
            else:
                blocks.append(cargo_block(name, passed=passed, ignored=ignored))
        self.assert_rejected("\n\n".join(blocks), "2 test(s) were filtered out")

    def test_external_duplicate_required_target_is_rejected(self):
        text = render_suite(EXTERNAL_COUNTS) + "\n\n" + cargo_block(
            "descriptor_binding", passed=2
        )
        self.assert_rejected(text, "was executed 2 times (ambiguous result)")

    def test_external_extra_target_is_allowed_and_reported(self):
        text = render_suite(EXTERNAL_COUNTS) + "\n\n" + cargo_block(
            "future_regression", passed=1
        )
        output = self.assert_accepted(text)
        self.assertIn("other test binaries executed: 1", output)
        self.assertIn("tests/future_regression.rs: 1 passed", output)

    def test_external_required_name_reused_by_non_integration_or_other_path(self):
        text = render_suite(EXTERNAL_COUNTS) + "\n\n" + cargo_block(
            "external_circuit",
            passed=1,
            kind="examples",
            path="examples/external_circuit.rs",
        )
        self.assert_rejected(text, "required target name 'external_circuit'")

        counts = dict(EXTERNAL_COUNTS)
        blocks = []
        for name, (passed, ignored) in counts.items():
            path = "tests/nested/descriptor_binding.rs" if name == "descriptor_binding" else None
            blocks.append(cargo_block(name, passed=passed, ignored=ignored, path=path))
        self.assert_rejected(
            "\n\n".join(blocks),
            "required target 'descriptor_binding' is executed as 'tests/nested/descriptor_binding.rs'",
        )

    def test_external_missing_result_line_is_rejected(self):
        counts = dict(EXTERNAL_COUNTS)
        blocks = []
        for name, (passed, ignored) in counts.items():
            blocks.append(
                cargo_block(
                    name,
                    passed=passed,
                    ignored=ignored,
                    result_line=name != "descriptor_binding",
                )
            )
        self.assert_rejected(
            "\n\n".join(blocks),
            "tests/descriptor_binding.rs has no libtest `test result:` line",
        )

    def test_core_prover_success_includes_range_lookup_allowed_ignore(self):
        output = self.assert_accepted(
            render_suite(CORE_PROVER_COUNTS), "core-prover"
        )
        self.assertIn(
            "core prover zakura integration targets: 5/5 required executed", output
        )
        self.assertIn(
            "zakura_range_lookup: 12 passed, 0 failed, 1 ignored "
            "(benchmark_range_lookup_vs_boolean), 0 filtered out "
            "(allowed ignore: benchmark_range_lookup_vs_boolean)",
            output,
        )
        self.assertIn(
            "core prover zakura integration totals: 32 passed, 0 failed, 1 ignored",
            output,
        )

    def test_core_verify_only_success(self):
        output = self.assert_accepted(
            render_suite(CORE_VERIFY_ONLY_COUNTS), "core-verify-only"
        )
        self.assertIn(
            "core verify-only zakura integration targets: 2/2 required executed",
            output,
        )
        self.assertIn(
            "core verify-only zakura integration totals: 13 passed, 0 failed, 0 ignored",
            output,
        )

    def test_should_panic_test_line_is_counted_and_validated(self):
        counts = dict(CORE_PROVER_COUNTS)
        counts["zakura_range_lookup"] = (12, ("benchmark_range_lookup_vs_boolean",))
        blocks = []
        for name, (passed, ignored) in counts.items():
            block = cargo_block(name, passed=passed, ignored=ignored)
            if name == "zakura_range_lookup":
                block = block.replace(
                    "test zakura_range_lookup_case_0 ... ok",
                    "test unsupported_width - should panic ... ok",
                )
            blocks.append(block)
        output = self.assert_accepted("\n\n".join(blocks), "core-prover")
        self.assertIn(
            "core prover zakura integration totals: 32 passed, 0 failed, 1 ignored",
            output,
        )

        blocks[-1] = blocks[-1].replace(
            "test unsupported_width - should panic ... ok\n",
            "",
        )
        self.assert_rejected(
            "\n\n".join(blocks),
            "`test ...` lines do not match the result total 13",
            "core-prover",
        )

    def test_core_missing_and_zero_and_filtered_targets_are_rejected(self):
        counts = dict(CORE_PROVER_COUNTS)
        del counts["zakura_range_lookup"]
        self.assert_rejected(
            render_suite(counts),
            "required target tests/zakura_range_lookup.rs was not executed",
            "core-prover",
        )

        counts = dict(CORE_VERIFY_ONLY_COUNTS)
        counts["zakura_ffi_hardening"] = (0, ())
        self.assert_rejected(
            render_suite(counts),
            "tests/zakura_ffi_hardening.rs: executed 0 passing tests",
            "core-verify-only",
        )

        blocks = []
        for name, (passed, ignored) in CORE_VERIFY_ONLY_COUNTS.items():
            filtered = 3 if name == "zakura_codec_props" else 0
            blocks.append(cargo_block(name, passed=passed, ignored=ignored, filtered=filtered))
        self.assert_rejected(
            "\n\n".join(blocks),
            "3 test(s) were filtered out",
            "core-verify-only",
        )

    def test_core_failed_duplicate_and_unexpected_ignore_are_rejected(self):
        blocks = []
        for name, (passed, ignored) in CORE_PROVER_COUNTS.items():
            if name == "zakura_poseidon_kat":
                blocks.append(cargo_block(name, passed=5, failed=1, status="FAILED"))
            else:
                blocks.append(cargo_block(name, passed=passed, ignored=ignored))
        self.assert_rejected(
            "\n\n".join(blocks), "1 test(s) failed", "core-prover"
        )

        text = render_suite(CORE_VERIFY_ONLY_COUNTS) + "\n\n" + cargo_block(
            "zakura_ffi_hardening", passed=6
        )
        self.assert_rejected(
            text, "was executed 2 times (ambiguous result)", "core-verify-only"
        )

        counts = dict(CORE_PROVER_COUNTS)
        counts["zakura_range_lookup"] = (
            11,
            ("benchmark_range_lookup_vs_boolean", "unexpected_extra"),
        )
        self.assert_rejected(
            render_suite(counts),
            "unexpected ignored test(s) ['unexpected_extra']",
            "core-prover",
        )

    def test_core_suite_rejects_external_only_ignore_and_wrong_summary(self):
        counts = dict(CORE_VERIFY_ONLY_COUNTS)
        counts["zakura_ffi_hardening"] = (5, ("dump_native_kat",))
        self.assert_rejected(
            render_suite(counts),
            "tests/zakura_ffi_hardening.rs: unexpected ignored test(s) ['dump_native_kat']",
            "core-verify-only",
        )

        blocks = []
        for name, (passed, ignored) in CORE_PROVER_COUNTS.items():
            declared = passed + len(ignored) + 2 if name == "zakura_codec_props" else None
            blocks.append(
                cargo_block(name, passed=passed, ignored=ignored, declared=declared)
            )
        self.assert_rejected(
            "\n\n".join(blocks), "declared 9 tests but result reports", "core-prover"
        )

    def test_cli_exit_codes_and_default_suite(self):
        valid_fd, valid_name = tempfile.mkstemp(suffix=".log")
        invalid_fd, invalid_name = tempfile.mkstemp(suffix=".log")
        try:
            with os.fdopen(valid_fd, "w", encoding="utf-8") as valid_path:
                valid_path.write(render_suite(EXTERNAL_COUNTS))
            with os.fdopen(invalid_fd, "w", encoding="utf-8") as invalid_path:
                invalid_path.write("not a cargo test log\n")
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
            ok = subprocess.run(
                [sys.executable, str(PARSER), valid_name],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("9/9 required executed", ok.stdout)
            rejected = subprocess.run(
                [sys.executable, str(PARSER), invalid_name],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(rejected.returncode, 1)
            self.assertIn("log rejected", rejected.stderr)
            missing = subprocess.run(
                [sys.executable, str(PARSER), valid_name + ".missing"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(missing.returncode, 2)
            bad_suite = subprocess.run(
                [
                    sys.executable,
                    str(PARSER),
                    "--suite",
                    "unknown",
                    valid_name,
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(bad_suite.returncode, 2)
        finally:
            for path in (valid_name, invalid_name):
                if os.path.exists(path):
                    os.unlink(path)


if __name__ == "__main__":
    unittest.main()
