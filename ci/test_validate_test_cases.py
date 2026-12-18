#!/usr/bin/env python3
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from validate_test_cases import (
    groups_for,
    load_inventory_modules,
    read_expected,
    read_expected_records,
    validate,
    validate_console,
    validate_structured,
)

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "RUSTCRYPTO_TEST_EVENT "


def make_event(record, target="native", profile="release", entry="native-root",
               status="PASS", **overrides):
    event = {
        "schema_version": 1,
        "suite_id": record["suite_id"],
        "case_id": record["case_id"],
        "suite": record["suite"],
        "test": record["test"],
        "status": status,
        "target": target,
        "profile": profile,
        "entrypoint": entry,
    }
    event.update(overrides)
    return PREFIX + json.dumps(event, separators=(",", ":"))


def summary(executed, failed=0):
    return f"WASI_TESTS_EXECUTED {executed}\nWASI_TESTS_FAILED {failed}\n"


MINI = {
    "demo.001": {
        "case_id": "demo.001",
        "suite_id": "tests.demo",
        "suite": "demo",
        "test": "one",
    },
    "demo.002": {
        "case_id": "demo.002",
        "suite_id": "tests.demo",
        "suite": "demo",
        "test": "two",
    },
}


def mini_log(records=MINI, **kwargs):
    lines = ["[Suite] demo"]
    for record in records.values():
        fields = dict(kwargs)
        overrides = fields.pop("overrides", {})
        lines.append(make_event(record, **fields, **overrides))
        lines.append("  [OK] " + record["test"])
    return "\n".join(lines) + "\n" + summary(len(records))


class ValidatorTests(unittest.TestCase):
    def assertValid(self, text, records=MINI, target="native", profile="release",
                    entry="native-root"):
        self.assertEqual(
            validate_structured(text, records, target, profile, entry),
            sorted(records),
        )

    def assertInvalid(self, text, records=MINI, target="native", profile="release",
                      entry="native-root"):
        with self.assertRaises(ValueError):
            validate_structured(text, records, target, profile, entry)

    def test_success_human_output_and_ansi(self):
        log = mini_log()
        self.assertValid(log)
        ansi = "\x1b[32m[OK]\x1b[0m demo.001\n" + log
        self.assertValid(ansi)

    def test_multi_process_native_summary_blocks(self):
        log = (
            make_event(MINI["demo.001"]) + "\n" + summary(1) +
            make_event(MINI["demo.002"]) + "\n" + summary(1)
        )
        self.assertValid(log)

    def test_deleted_renamed_skipped_duplicate_unknown(self):
        good = mini_log()
        second_line = make_event(MINI["demo.002"]) + "\n"
        cases = [
            good.replace(second_line, ""),  # deleted
            good.replace(MINI["demo.002"]["test"], "renamed"),  # renamed
            good.replace('"status":"PASS"', '"status":"SKIP"', 1),  # skipped
            good.replace('"status":"PASS"', '"status":"FAIL"', 1),  # failed
            good.replace(second_line, second_line + second_line),  # duplicate
            good.replace("demo.002", "demo.999"),  # unknown case id
            good.replace('"suite_id":"tests.demo"', '"suite_id":"tests.other"'),  # wrong suite_id
            good.replace('"suite":"demo"', '"suite":"other"'),  # display mismatch
        ]
        for bad in cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_structured(bad, MINI, "native", "release", "native-root")

    def test_summary_negative_cases(self):
        base = "\n".join([
            make_event(MINI["demo.001"]),
            make_event(MINI["demo.002"]),
        ]) + "\n"
        cases = [
            base,  # missing summary
            base + "WASI_TESTS_EXECUTED 1\nWASI_TESTS_FAILED 0\n",  # forged count
            base + "WASI_TESTS_EXECUTED 2\nWASI_TESTS_FAILED 1\n",  # forged failed
            base + summary(2) + summary(2),  # duplicate summary
            base + summary(0),  # zero executed
            base + "WASI_TESTS_EXECUTED nope\nWASI_TESTS_FAILED 0\n",  # malformed
            base + "WASI_TESTS_EXECUTED 2\n",  # incomplete summary
            base + "WASI_TESTS_FAILED 0\n",  # failed without executed
            "\n".join(["[Suite] demo", "  [OK] one", "  [OK] two"]) + "\n" + summary(2),
            # missing structured events (console-only log)
        ]
        for bad in cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_structured(bad, MINI, "native", "release", "native-root")

    def test_malformed_json_and_meta_mismatches(self):
        good = mini_log()
        event_line = make_event(MINI["demo.001"])
        cases = [
            good.replace(event_line, PREFIX + "{not-json"),  # malformed JSON
            good.replace(event_line, "RUSTCRYPTO_TEST_EVENT"),  # empty payload
            good.replace(event_line, "RUSTCRYPTO_TEST_EVENT {bad prefix}"),
            good.replace('"schema_version":1', '"schema_version":2'),
            good.replace('"target":"native"', '"target":"wasi"'),
            good.replace('"profile":"release"', '"profile":"debug"'),
            good.replace('"entrypoint":"native-root"', '"entrypoint":"root_suite"'),
            good.replace('"status":"PASS"', '"status":"UNKNOWN"'),
        ]
        for bad in cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_structured(bad, MINI, "native", "release", "native-root")
        # Explicit wrong CLI metadata must fail even if event schema is valid.
        with self.assertRaises(ValueError):
            validate_structured(good, MINI, "wasi", "release", "native-root")
        with self.assertRaises(ValueError):
            validate_structured(good, MINI, "native", "debug", "native-root")
        with self.assertRaises(ValueError):
            validate_structured(good, MINI, "native", "release", "root_suite")

    def test_inventory_backed_air_smoke_and_compat_helpers(self):
        records = read_expected_records("wasi", "plonky3-app", "air_prf_smoke")
        self.assertEqual(len(records), 3)
        lines = [make_event(records[cid], target="wasi", profile="plonky3-app",
                            entry="air_prf_smoke") for cid in sorted(records)]
        log = "\n".join(lines) + "\n" + summary(3)
        self.assertEqual(
            validate_structured(log, records, "wasi", "plonky3-app", "air_prf_smoke"),
            sorted(records),
        )
        # Compatibility wrapper accepts the records mapping.
        self.assertEqual(
            validate(log, records, target="wasi", profile="plonky3-app",
                     entry="air_prf_smoke"),
            sorted(records),
        )
        legacy = "[Suite] demo\n  [OK] one\n  [OK] two\n"
        expected = {("demo", "one"): "demo.001", ("demo", "two"): "demo.002"}
        self.assertEqual(validate_console(legacy, expected), ["demo.001", "demo.002"])

    def test_baseline_sets_and_explicit_scope(self):
        counts = (
            ("native", "release", "native-root", 240),
            ("native", "field-only", "bn254_field_suite", 40),
            ("native", "legacy", "bn254_legacy_suite", 114),
            ("wasi", "release", "shared_suite", 220),
            ("wasi", "release", "root_suite", 20),
            ("wasi", "field-only", "bn254_field_suite", 40),
            ("wasi", "legacy", "bn254_legacy_suite", 110),
            ("wasi", "bls-verifier", "groth16_bls12381_suite", 15),
            ("wasi", "bls-prover", "groth16_bls12381_prover_suite", 21),
            ("wasi", "bls-prover", "groth16_bls12381_interop", 4),
            ("wasi", "bls-verifier", "groth16_bls12381_interop", 4),
            ("native", "bls-prover", "groth16_bls12381_interop", 4),
            ("native", "bls-verifier", "groth16_bls12381_interop", 4),
            ("native", "zakura", "zakura_interop", 12),
            ("wasi", "zakura", "zakura_interop", 12),
            ("native", "plonky3-app", "plonky3_app_interop", 3),
            ("wasi", "plonky3-app", "plonky3_app_interop", 3),
            ("native", "plonky3-app-verify-only", "plonky3_app_interop", 3),
            ("wasi", "plonky3-app-verify-only", "plonky3_app_interop", 3),
            ("native", "bulletproofs_r1cs", "bulletproofs_r1cs_interop", 2),
            ("wasi", "bulletproofs_r1cs", "bulletproofs_r1cs_interop", 2),
            ("native", "legacy", "groth16_bn254_interop", 2),
            ("wasi", "legacy", "groth16_bn254_interop", 2),
            ("native", "legacy", "halo2_ipa_interop", 2),
            ("wasi", "legacy", "halo2_ipa_interop", 2),
            ("wasi", "zakura", "zakura_suite", 13),
            ("native", "zakura-verify-only", "zakura_verifyonly_suite", 9),
            ("wasi", "zakura-verify-only", "zakura_verifyonly_suite", 9),
            ("wasi", "bulletproofs_r1cs", "bulletproofs_suite", 12),
            ("wasi", "plonky3-app", "plonky3_app_suite", 26),
            ("wasi", "plonky3-app", "plonky3_app_typed_suite", 13),
            ("wasi", "plonky3-app", "plonky3_app_provider_suite", 17),
            ("wasi", "plonky3-app", "plonky3_app_coexistence_suite", 3),
            ("wasi", "plonky3-app-verify-only", "plonky3_app_verify_only_suite", 2),
            ("native", "lean", "test_lean_sphincs", 11),
            ("native", "lean", "test_lean_xmss", 13),
            ("native", "lean", "test_lean_vm", 3),
            ("native", "plonky3-app", "air_prf_smoke", 3),
            ("wasi", "plonky3-app", "air_prf_smoke", 3),
            ("native", "plonky3-app", "halo2_kzg_migration_fri_suite", 11),
            ("wasi", "plonky3-app", "halo2_kzg_migration_fri_suite", 11),
            ("native", "plonky3-app-verify-only",
             "halo2_kzg_migration_fri_verify_only_suite", 9),
            ("wasi", "plonky3-app-verify-only",
             "halo2_kzg_migration_fri_verify_only_suite", 9),
            ("native", "plonky3-app", "halo2_kzg_migration_fri_interop", 3),
            ("wasi", "plonky3-app", "halo2_kzg_migration_fri_interop", 3),
            ("native", "plonky3-app", "plonk_bn254_migration_fri_suite", 4),
            ("wasi", "plonky3-app", "plonk_bn254_migration_fri_suite", 4),
            ("native", "plonky3-app-verify-only",
             "plonk_bn254_migration_fri_verify_only_suite", 9),
            ("wasi", "plonky3-app-verify-only",
             "plonk_bn254_migration_fri_verify_only_suite", 9),
            ("native", "plonky3-app", "plonk_bn254_migration_fri_interop", 9),
            ("wasi", "plonky3-app", "plonk_bn254_migration_fri_interop", 9),
            ("native", "plonky3-app-verify-only",
             "plonk_bn254_migration_fri_interop", 9),
            ("wasi", "plonky3-app-verify-only",
             "plonk_bn254_migration_fri_interop", 9),
        )
        for target, profile, entry, count in counts:
            with self.subTest(target=target, profile=profile, entry=entry):
                self.assertEqual(
                    len(read_expected(groups_for(target, profile, entry), target=target,
                                      profile=profile)),
                    count,
                )
        modules = load_inventory_modules()
        self.assertEqual(sum(len(m["cases"]) for m in modules), 567)
        for module in modules:
            self.assertTrue(module["suite_id"])
            self.assertTrue(module["targets"])
            self.assertTrue(module["profiles"])
            for case in module["cases"]:
                self.assertIs(case["required"], True)
        for target, profile, entry in (
            ("native", "release", "shared_suite"),  # wrong target
            ("wasi", "release", "native-root"),  # wrong target
            ("native", "field-only", "native-root"),  # opt-in uses delta wrapper
            ("native", "legacy", "native-root"),  # opt-in uses delta wrapper
            ("wasi", "legacy", "native-root"),  # wrong target and profile
            ("native", "field-only", "shared_suite"),  # wrong target
            ("native", "release", "bn254_field_suite"),  # wrong profile
            ("wasi", "release", "bn254_field_suite"),  # wrong profile
            ("native", "field-only", "bn254_legacy_suite"),  # wrong profile
            ("wasi", "field-only", "bn254_legacy_suite"),  # wrong profile
            ("native", "release", "bn254_legacy_suite"),  # wrong profile
            ("wasi", "release", "bn254_legacy_suite"),  # wrong profile
            ("wasi", "release", "groth16_bls12381_prover_suite"),  # wrong profile
            ("native", "release", "test_lean_sphincs"),  # lean is Native-only
            ("wasi", "release", "air_prf_smoke"),  # wrong profile
            ("wasi", "release", "not_registered"),  # unknown entry
        ):
            with self.subTest(target=target, profile=profile, entry=entry):
                with self.assertRaises(ValueError):
                    groups_for(target, profile, entry)

    def test_inventory_groups_keep_shared_sources_and_case_total(self):
        modules = load_inventory_modules()
        self.assertEqual(len(modules), 72)
        sources = [module["source"] for module in modules]
        self.assertEqual(len(sources), len(set(sources)))
        self.assertEqual(sum(len(module["cases"]) for module in modules), 567)
        group_cases = {}
        for module in modules:
            group_cases[module["group"]] = (
                group_cases.get(module["group"], 0) + len(module["cases"])
            )
        self.assertEqual(group_cases["algorithm"], 202)
        self.assertEqual(group_cases["field-profile"], 12)
        self.assertEqual(group_cases["inventory"], 6)
        self.assertEqual(group_cases["field"], 22)
        self.assertEqual(group_cases["legacy"], 70)
        self.assertEqual(group_cases["legacy-native"], 4)
        self.assertEqual(group_cases["roots"], 20)

        by_source = {module["source"]: module for module in modules}
        cross_profile = {
            "tests/algorithm/test_field_profile.nim",
            "tests/wasi/test_inventory.nim",
        }
        for source in cross_profile:
            self.assertEqual(
                set(by_source[source]["profiles"]),
                {"release", "debug", "field-only", "legacy"},
            )
        for source, module in by_source.items():
            if source in cross_profile:
                continue
            if module["group"] in ("algorithm", "roots"):
                self.assertEqual(set(module["profiles"]), {"release", "debug"})

        # The delta wrappers must import the shared sources directly and must
        # not fall back to re-running the aggregate test_algorithm module.
        wrappers = {
            "tests/wasi/bn254_field_suite.nim": (
                "../algorithm/test_bn254_field", "../algorithm/test_poseidon",
                "../algorithm/test_poseidon2", "../algorithm/test_poseidon2_umbrella",
                "../algorithm/test_field_profile", "../wasi/test_inventory",
            ),
            "tests/wasi/bn254_legacy_suite.nim": (
                "../algorithm/test_bn254_field", "../algorithm/test_poseidon",
                "../algorithm/test_poseidon2", "../algorithm/test_poseidon2_umbrella",
                "../algorithm/test_bn254", "../algorithm/test_groth16",
                "../algorithm/test_plonk", "../algorithm/test_halo2",
                "../algorithm/test_halo2_multi", "../algorithm/test_halo2_umbrella",
                "../algorithm/test_halo2_ipa", "../algorithm/test_halo2_ipa_umbrella",
                "../algorithm/test_zkp_scheme_separation",
                "../algorithm/test_field_profile", "../wasi/test_inventory",
                "../algorithm/test_groth16_prover",
            ),
        }
        for wrapper, imports in wrappers.items():
            text = (ROOT / wrapper).read_text(encoding="utf-8")
            self.assertNotIn("import ../test_algorithm", text)
            if wrapper.endswith("bn254_legacy_suite.nim"):
                self.assertIn("when not defined(wasm32):", text)
            for import_path in imports:
                self.assertIn(f"import {import_path}", text)

    def test_delta_records_and_native_only_contract(self):
        native = read_expected_records("native", "field-only", "bn254_field_suite")
        wasi = read_expected_records("wasi", "field-only", "bn254_field_suite")
        self.assertEqual(len(native), 40)
        self.assertEqual(set(native), set(wasi))
        for records in (native, wasi):
            suite_ids = {record["suite_id"] for record in records.values()}
            self.assertIn("tests.algorithm.test_bn254_field", suite_ids)
            self.assertIn("tests.algorithm.test_poseidon2", suite_ids)
            self.assertIn("tests.algorithm.test_field_profile", suite_ids)
            self.assertIn("tests.wasi.test_inventory", suite_ids)
            self.assertNotIn("tests.algorithm.test_bn254", suite_ids)

        legacy_native = read_expected_records("native", "legacy", "bn254_legacy_suite")
        legacy_wasi = read_expected_records("wasi", "legacy", "bn254_legacy_suite")
        self.assertEqual(len(legacy_native), 114)
        self.assertEqual(len(legacy_wasi), 110)
        self.assertEqual(
            set(legacy_native) - set(legacy_wasi),
            {f"groth16_prover.{index:03d}" for index in range(1, 5)},
        )
        for records in (legacy_native, legacy_wasi):
            suite_ids = {record["suite_id"] for record in records.values()}
            self.assertIn("tests.algorithm.test_bn254", suite_ids)
            self.assertIn("tests.algorithm.test_groth16", suite_ids)
            self.assertIn("tests.algorithm.test_plonk", suite_ids)
            self.assertIn("tests.algorithm.test_halo2_ipa", suite_ids)
            self.assertIn("tests.algorithm.test_zkp_scheme_separation", suite_ids)
            self.assertIn("tests.algorithm.test_field_profile", suite_ids)
            self.assertIn("tests.wasi.test_inventory", suite_ids)

    def test_inventory_schema_requires_new_fields(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            inv = root / "tests/inventory"
            inv.mkdir(parents=True)
            src = root / "tests/test_demo.nim"
            src.parent.mkdir(parents=True, exist_ok=True)
            src.write_text('suite "demo":\n  test "one":\n    check true\n', encoding="utf-8")
            base = {
                "schema_version": 1,
                "baseline": "fixture",
                "modules": [{
                    "suite_id": "tests.test_demo",
                    "source": "tests/test_demo.nim",
                    "group": "roots",
                    "targets": ["native", "wasi"],
                    "profiles": ["release"],
                    "cases": [{
                        "case_id": "demo.001",
                        "suite": "demo",
                        "test": "one",
                        "required": True,
                    }],
                }],
            }
            for name in ("algorithm-a.json", "algorithm-b.json", "bn254.json"):
                (inv / name).write_text(json.dumps({"schema_version": 1, "modules": [{
                    "suite_id": f"tests.{name}",
                    "source": "tests/test_demo.nim",
                    "group": "empty",
                    "targets": ["native"],
                    "profiles": ["release"],
                    "cases": [{
                        "case_id": f"{name}.001",
                        "suite": "unused-" + name,
                        "test": "unused",
                        "required": True,
                    }],
                }]}), encoding="utf-8")
            (inv / "optin-roots.json").write_text(json.dumps(base), encoding="utf-8")
            # Missing required fields fail schema validation.
            broken = json.loads(json.dumps(base))
            del broken["modules"][0]["suite_id"]
            (inv / "optin-roots.json").write_text(json.dumps(broken), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_inventory_modules(root)
            broken = json.loads(json.dumps(base))
            del broken["modules"][0]["cases"][0]["required"]
            (inv / "optin-roots.json").write_text(json.dumps(broken), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_inventory_modules(root)


if __name__ == "__main__":
    unittest.main()
