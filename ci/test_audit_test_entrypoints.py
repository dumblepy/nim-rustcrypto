#!/usr/bin/env python3
import shutil
import tempfile
import unittest
from pathlib import Path

from audit_test_entrypoints import FORMAL_RUNNERS, audit

ROOT = Path(__file__).resolve().parents[1]


def make_repo():
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    for rel_dir in ("tests",):
        for path in (ROOT / rel_dir).rglob("*"):
            if path.is_file() and path.suffix in {".nim", ".txt", ".json"}:
                dest = root / path.relative_to(ROOT)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, dest)
    air = ROOT / "examples/plonky3-external-air/nim/air_prf_smoke.nim"
    dest = root / air.relative_to(ROOT)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(air, dest)
    for script in FORMAL_RUNNERS:
        src = ROOT / script
        dest = root / script
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)
    return tmp, root


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp, self.root = make_repo()

    def tearDown(self):
        self.tmp.cleanup()

    def assertError(self, errors, fragment):
        self.assertTrue(any(fragment in error for error in errors),
                        f"expected {fragment!r} in {errors!r}")

    def test_repository_audit_passes(self):
        self.assertEqual(audit(self.root), [])

    def test_unregistered_test_file_and_root_module(self):
        new_test = self.root / "tests/algorithm/test_unregistered.nim"
        new_test.write_text('import unittest\nsuite "new":\n  test "case":\n    check true\n',
                            encoding="utf-8")
        self.assertError(audit(self.root), "unregistered test/helper file: tests/algorithm/test_unregistered.nim")

        root_test = self.root / "tests/test_new_root.nim"
        root_test.write_text('import unittest\nsuite "root":\n  test "one":\n    check true\n',
                             encoding="utf-8")
        errors = audit(self.root)
        self.assertError(errors, "unregistered root test module (not in root_tests.txt): tests/test_new_root.nim")

    def test_unregistered_wrapper_and_missing_formatter(self):
        wrapper = self.root / "tests/wasi/new_suite.nim"
        wrapper.write_text("import ./summary_formatter\nimport ../test_algorithm\n", encoding="utf-8")
        errors = audit(self.root)
        self.assertError(errors, "unregistered formal wrapper entrypoint: tests/wasi/new_suite.nim")
        self.assertError(errors, "formal wrapper not registered in ci/test_wasi.sh: tests/wasi/new_suite.nim")

        zakura = self.root / "tests/wasi/zakura_suite.nim"
        text = zakura.read_text(encoding="utf-8").replace("import ./summary_formatter\n", "")
        zakura.write_text(text, encoding="utf-8")
        self.assertError(audit(self.root), "formal wrapper lacks shared structured formatter import")

    def test_unregistered_runner_entry_source_and_contract_only(self):
        zakura = self.root / "ci/test_zakura.sh"
        with zakura.open("a", encoding="utf-8") as handle:
            handle.write('\npython3 "$repo_root/ci/validate_test_cases.py" --entry unknown_suite --log /tmp/x\n')
        self.assertError(audit(self.root), "calls validator with unregistered entrypoint: unknown_suite")

        bullet = self.root / "ci/test_bulletproofs_wasi.sh"
        text = bullet.read_text(encoding="utf-8").replace(
            "--source tests/wasi/bulletproofs_suite.nim",
            "--source tests/algorithm/test_zakura.nim")
        bullet.write_text(text, encoding="utf-8")
        self.assertError(audit(self.root), "uses unregistered --source: tests/algorithm/test_zakura.nim")

        app = self.root / "ci/test_plonky3_app_wasi.sh"
        with app.open("a", encoding="utf-8") as handle:
            handle.write("\n--contract-only\n")
        self.assertError(audit(self.root), "formal runner must not use --contract-only")

    def test_missing_dynamic_entry_registration_and_deleted_inventory_source(self):
        lean = self.root / "ci/test_lean.sh"
        text = lean.read_text(encoding="utf-8")
        text = text.replace(
            "  tests/algorithm/test_lean_xmss.nim \\\n"
            "  tests/algorithm/test_lean_vm.nim; do\n",
            "  tests/algorithm/test_lean_xmss.nim; do\n")
        lean.write_text(text, encoding="utf-8")
        self.assertError(audit(self.root), "registered entrypoints missing from formal runners: ['test_lean_vm']")

        (self.root / "tests/algorithm/test_aesgcm.nim").unlink()
        errors = audit(self.root)
        self.assertError(errors, "inventory schema error: missing source: tests/algorithm/test_aesgcm.nim")


if __name__ == "__main__":
    unittest.main()
