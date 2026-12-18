#!/usr/bin/env python3
"""Audit test files, formal WASI wrappers and runner entrypoint registration.

Every Nim test module containing suites/tests must be registered in the
checked-in case inventory (or be a documented helper/exemption). Every formal
WASI wrapper must map to a registered validator entrypoint and be referenced
from ci/test_wasi.sh. Runner scripts may only call the strict validator with
registered entrypoint names; arbitrary --source/--contract-only paths are not
allowed in formal runner scripts.
"""
import argparse
from pathlib import Path
import re
import sys

import validate_test_cases as validator

ROOT = Path(__file__).resolve().parents[1]

# Only these non-inventory files are allowed. New helpers must be added here
# with a reason or registered as a real inventory module/wrapper.
EXEMPT_HELPERS = {
    "tests/utils.nim": "shared Nim test helper",
    "tests/algorithm/utils.nim": "shared algorithm test helper",
    "tests/hpke_interop.nim": "legacy HPKE fixture CLI helper, not a unittest entrypoint",
    "tests/wasi/inventory.nim": "shared capability/inventory data module",
    "tests/wasi/summary_formatter.nim": "compatibility shim to tests/support/test_event_formatter.nim",
    "tests/wasi/zakura_bench.nim": "Native/WASI benchmark measurement source, not a unittest entrypoint",
    "tests/test_algorithm.nim": "aggregate root module importing shared algorithm suites",
    "tests/algorithm/test_halo2_kzg_migration_fri_support.nim": "shared fixture/helper constants for FRI migration prover and verify-only suites",
    "tests/algorithm/test_halo2_kzg_migration_fri_verification_body.nim": "shared verification test body included by registered FRI migration prover and verify-only suites",
}
HELPER_PREFIXES = ("tests/support/",)
FORMAL_RUNNERS = (
    "ci/test_native.sh",
    "ci/test_wasi.sh",
    "ci/test_zakura.sh",
    "ci/test_lean.sh",
    "ci/test_plonky3_application.sh",
    "ci/test_groth16_bls12381.sh",
    "ci/test_groth16_bls12381_interop.sh",
    "ci/test_proof_interop.sh",
    "ci/test_bulletproofs_r1cs.sh",
    "ci/test_bulletproofs_wasi.sh",
    "ci/test_plonky3_app_wasi.sh",
    "ci/test_bn254_standalone.sh",
)
TEST_WASI_FORMAL_SOURCE_RE = re.compile(
    r"(?:tests/wasi/[A-Za-z0-9_]+_suite\.nim|"
    r"examples/plonky3-external-air/nim/air_prf_smoke\.nim|"
    r"tests/interop/groth16_bls12381_interop\.nim)"
)
LEAN_SOURCE_RE = re.compile(r"tests/algorithm/test_lean_[A-Za-z0-9_]+\.nim")
NATIVE_ENTRY_RE = re.compile(r'profile_entry="([A-Za-z0-9_.-]+)"')
LITERAL_ENTRY_RE = re.compile(r"--entry[ \t]+[\"']?([A-Za-z0-9_.-]+)")
SOURCE_OPTION_RE = re.compile(r"--source[ \t]+[\"']?([^\"'\s\\]+)")
SUITE_TEST_RE = re.compile(r'\b(?:suite|test)[ \t]+"')


def _read(path):
    return path.read_text(encoding="utf-8", errors="replace")


def _stems(paths):
    return {Path(p).stem for p in paths}


def audit(root=ROOT):
    root = Path(root)
    errors = []
    try:
        modules = validator.load_inventory_modules(root)
    except (OSError, ValueError, KeyError, TypeError) as error:
        return [f"inventory schema error: {error}"]

    inventory_sources = {m["source"] for m in modules}
    registered = validator.registered_entries()

    # 1. Every Nim file under tests/ (plus the example AIR smoke) must be a
    # registered test module, a formal wrapper, or a documented helper.
    test_nim_files = sorted((root / "tests").rglob("*.nim"))
    air_smoke = root / "examples/plonky3-external-air/nim/air_prf_smoke.nim"
    if air_smoke.is_file():
        test_nim_files.append(air_smoke)
    elif "examples/plonky3-external-air/nim/air_prf_smoke.nim" in inventory_sources:
        errors.append("inventory source missing: examples/plonky3-external-air/nim/air_prf_smoke.nim")

    wrappers = sorted((root / "tests/wasi").glob("*_suite.nim"))
    wrapper_sources = {p.relative_to(root).as_posix() for p in wrappers}

    for path in test_nim_files:
        rel = path.relative_to(root).as_posix()
        if rel in inventory_sources or rel in wrapper_sources:
            continue
        if rel in EXEMPT_HELPERS:
            continue
        if any(rel.startswith(prefix) for prefix in HELPER_PREFIXES):
            continue
        errors.append(
            f"unregistered test/helper file: {rel} "
            f"(register in tests/inventory/*.json, add a formal wrapper, or document an exemption)"
        )

    # 2. Formal wrappers must be registered validator entries, use the shared
    # formatter, and be referenced from ci/test_wasi.sh.
    test_wasi_path = root / "ci/test_wasi.sh"
    test_wasi_text = _read(test_wasi_path) if test_wasi_path.is_file() else ""
    if not test_wasi_path.is_file():
        errors.append("missing formal runner: ci/test_wasi.sh")
    for wrapper in wrappers:
        rel = wrapper.relative_to(root).as_posix()
        stem = wrapper.stem
        if stem not in registered:
            errors.append(f"unregistered formal wrapper entrypoint: {rel} (entry {stem})")
        text = _read(wrapper)
        if "summary_formatter" not in text and "test_event_formatter" not in text:
            errors.append(f"formal wrapper lacks shared structured formatter import: {rel}")
        if f"tests/wasi/{wrapper.name}" not in test_wasi_text:
            errors.append(f"formal wrapper not registered in ci/test_wasi.sh: {rel}")

    # 3. Root test discovery list must match tests/test_*.nim and inventory.
    root_tests_path = root / "tests/wasi/root_tests.txt"
    root_entries = []
    if not root_tests_path.is_file():
        errors.append("missing root test inventory: tests/wasi/root_tests.txt")
    else:
        for raw in _read(root_tests_path).splitlines():
            line = raw.strip()
            if line and not line.startswith("#"):
                root_entries.append(line)
        if not root_entries:
            errors.append("root test inventory is empty: tests/wasi/root_tests.txt")
        if len(set(root_entries)) != len(root_entries):
            errors.append("duplicate entry in tests/wasi/root_tests.txt")
        for entry in root_entries:
            if not (root / entry).is_file():
                errors.append(f"root test inventory entry missing on disk: {entry}")
            if entry not in inventory_sources and entry not in EXEMPT_HELPERS:
                errors.append(f"root test module has no inventory module registration: {entry}")
        root_entries_set = set(root_entries)
        for path in sorted((root / "tests").glob("test_*.nim")):
            rel = path.relative_to(root).as_posix()
            if rel not in root_entries_set:
                errors.append(f"unregistered root test module (not in root_tests.txt): {rel}")

    # 3b. Default suite list must be non-empty/unique and covered by inventory.
    default_suites_path = root / "tests/wasi/default_suites.txt"
    inventory_suite_names = {
        case["suite"] for module in modules for case in module["cases"]
    }
    if not default_suites_path.is_file():
        errors.append("missing default suite inventory: tests/wasi/default_suites.txt")
    else:
        default_suites = []
        for raw in _read(default_suites_path).splitlines():
            line = raw.strip()
            if line and not line.startswith("#"):
                default_suites.append(line)
        if not default_suites:
            errors.append("default suite inventory is empty: tests/wasi/default_suites.txt")
        if len(set(default_suites)) != len(default_suites):
            errors.append("duplicate entry in tests/wasi/default_suites.txt")
        for suite_name in default_suites:
            if suite_name not in inventory_suite_names:
                errors.append(
                    f"default suite has no case inventory mapping: {suite_name}")

    # 4. Scan formal runner scripts for validator entry call sites.
    used_entries = set()
    formal_sources = set(wrapper_sources) | {
        "examples/plonky3-external-air/nim/air_prf_smoke.nim",
        "tests/interop/groth16_bls12381_interop.nim",
    }
    for script_rel in FORMAL_RUNNERS:
        script_path = root / script_rel
        if not script_path.is_file():
            errors.append(f"missing formal runner script: {script_rel}")
            continue
        text = _read(script_path)
        if ("validate_test_cases.py" not in text and
                "test_wasi.sh" not in text and script_rel != "ci/test_native.sh"):
            errors.append(f"formal runner does not invoke strict validator or WASI runner: {script_rel}")
        if script_rel not in {"ci/test_wasi.sh", "ci/test_bn254_standalone.sh"} and "--contract-only" in text:
            errors.append(f"formal runner must not use --contract-only: {script_rel}")

        literal_entries = set(LITERAL_ENTRY_RE.findall(text))
        for entry in sorted(literal_entries):
            if entry not in registered:
                errors.append(
                    f"runner {script_rel} calls validator with unregistered entrypoint: {entry}")
            used_entries.add(entry)

        dynamic_entry = (
            "--entry \"$(basename" in text or
            "--entry \"$test_entry\"" in text or
            "--entry \"$formal_entry\"" in text or
            "--entry \"$profile_entry\"" in text
        )
        if dynamic_entry:
            dynamic_sources = set()
            if script_rel == "ci/test_wasi.sh":
                dynamic_sources = set(TEST_WASI_FORMAL_SOURCE_RE.findall(text))
            elif script_rel == "ci/test_lean.sh":
                dynamic_sources = set(LEAN_SOURCE_RE.findall(text))
            elif script_rel == "ci/test_native.sh":
                dynamic_sources = set(NATIVE_ENTRY_RE.findall(text))
            else:
                errors.append(f"unexpected dynamic --entry in runner: {script_rel}")
            if not dynamic_sources:
                errors.append(f"dynamic --entry registration has no source list: {script_rel}")
            for source_rel in sorted(dynamic_sources):
                stem = Path(source_rel).stem
                if stem not in registered:
                    errors.append(
                        f"runner {script_rel} references unregistered dynamic entrypoint: "
                        f"{stem} ({source_rel})")
                used_entries.add(stem)

        for source_opt in set(SOURCE_OPTION_RE.findall(text)):
            if source_opt.startswith("$") or source_opt.startswith("-"):
                continue
            if script_rel == "ci/test_wasi.sh" and source_opt not in formal_sources:
                # The parser/help text documents --source; only reject concrete
                # unregistered source paths used by formal runners.
                if source_opt.endswith(".nim") and (root / source_opt).is_file():
                    errors.append(
                        f"formal runner {script_rel} uses unregistered --source: {source_opt}")
            elif script_rel != "ci/test_wasi.sh" and source_opt.endswith(".nim"):
                if source_opt not in formal_sources:
                    errors.append(
                        f"formal runner {script_rel} uses unregistered --source: {source_opt}")

    # Every registered entrypoint must be exercised by at least one formal runner.
    missing_entries = sorted(registered - used_entries)
    if missing_entries:
        errors.append(f"registered entrypoints missing from formal runners: {missing_entries}")

    # 5. Every inventory group must be reachable from a registered entry spec.
    reachable_groups = set()
    for entry, (targets, profiles) in validator.ENTRY_SPECS.items():
        for target in targets:
            for profile in profiles:
                try:
                    reachable_groups |= validator.groups_for(target, profile, entry)
                except ValueError as error:
                    errors.append(f"entrypoint scope invalid: {entry}: {error}")
    inventory_groups = {m["group"] for m in modules}
    unreachable = sorted(inventory_groups - reachable_groups)
    if unreachable:
        errors.append(f"inventory groups not reachable from any entrypoint: {unreachable}")

    # 6. Ensure every inventory module source contains suite/test or is the
    # explicit wrapperless helper-style inventory module (none currently).
    for module in modules:
        source_rel = module["source"]
        path = root / source_rel
        if not path.is_file():
            continue  # already reported by load_inventory_modules
        text = _read(path)
        if not SUITE_TEST_RE.search(text):
            errors.append(
                f"inventory source has no suite/test declarations: {source_rel} "
                f"(suite_id={module['suite_id']})")

    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT,
                        help="repository root to audit (default: repository root)")
    args = parser.parse_args()
    errors = audit(args.root)
    if errors:
        for error in errors:
            print(f"test entrypoint audit: FAIL: {error}", file=sys.stderr)
        return 1
    modules = validator.load_inventory_modules(args.root)
    cases = sum(len(m["cases"]) for m in modules)
    entries = len(validator.ENTRY_SPECS)
    print(f"test entrypoint audit: PASS modules={len(modules)} cases={cases} entries={entries}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
