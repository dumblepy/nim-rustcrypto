#!/usr/bin/env python3
import unittest
from validate_test_cases import groups_for, read_expected, validate


class ContractTests(unittest.TestCase):
    expected = {("demo", "one"): "demo.001", ("demo", "two"): "demo.002"}
    ok = "[Suite] demo\n  [OK] one\n  [OK] two\n"

    def test_success_and_ansi(self):
        self.assertEqual(validate(self.ok, self.expected), ["demo.001", "demo.002"])
        self.assertEqual(validate(self.ok.replace("[OK]", "\x1b[32m[OK]\x1b[0m"), self.expected),
                         ["demo.001", "demo.002"])

    def test_missing_duplicate_skip_failed_renamed(self):
        for bad in (self.ok.replace("  [OK] two\n", ""),
                    self.ok + "  [OK] two\n",
                    self.ok.replace("[OK] two", "[SKIPPED] two"),
                    self.ok.replace("[OK] two", "[FAILED] two"),
                    self.ok.replace("[OK] two", "[OK] renamed"),
                    ""):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate(bad, self.expected)

    def test_summary(self):
        summary = "WASI_TESTS_EXECUTED 2\nWASI_TESTS_FAILED 0\n"
        validate(self.ok + summary, self.expected, summary=True)
        for bad in ("", summary + summary, summary.replace("2", "1"),
                    summary.replace("FAILED 0", "FAILED 1")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate(self.ok + bad, self.expected, summary=True)

    def test_baseline_sets(self):
        for target, profile, entry, count in (
            ("native", "release", "native-root", 240),
            ("native", "field-only", "native-root", 262),
            ("native", "legacy", "native-root", 336),
            ("wasi", "release", "shared_suite", 220),
            ("wasi", "release", "root_suite", 20),
            ("wasi", "field-only", "bn254_field_suite", 242),
            ("wasi", "legacy", "bn254_legacy_suite", 312),
            ("wasi", "bls-verifier", "groth16_bls12381_suite", 15),
            ("wasi", "bls-prover", "groth16_bls12381_prover_suite", 21),
            ("wasi", "bls-prover", "groth16_bls12381_interop", 4),
            ("wasi", "bls-verifier", "groth16_bls12381_interop", 4),
            ("native", "bls-prover", "groth16_bls12381_interop", 4),
            ("native", "bls-verifier", "groth16_bls12381_interop", 4),
            ("wasi", "zakura", "zakura_suite", 11),
            ("wasi", "bulletproofs_r1cs", "bulletproofs_suite", 12),
            ("wasi", "plonky3-app", "plonky3_app_suite", 26),
            ("wasi", "plonky3-app", "plonky3_app_typed_suite", 13),
            ("wasi", "plonky3-app", "plonky3_app_provider_suite", 9),
            ("wasi", "plonky3-app", "plonky3_app_coexistence_suite", 3),
            ("wasi", "plonky3-app-verify-only", "plonky3_app_verify_only_suite", 2),
        ):
            with self.subTest(target=target, profile=profile, entry=entry):
                self.assertEqual(len(read_expected(groups_for(target, profile, entry))), count)
        with self.assertRaises(ValueError):
            groups_for("wasi", "release", "groth16_bls12381_prover_suite")


if __name__ == "__main__":
    unittest.main()
