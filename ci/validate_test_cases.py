#!/usr/bin/env python3
"""Validate the checked-in Nim unittest case inventory against actual output.

Native and WASI currently share the unittest console format. Stable IDs in the
inventory are independent of display names; changing a name requires reviewing
its mapping, never regenerating expectations from the execution log.
"""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
INVENTORIES = ("algorithm-a.json", "algorithm-b.json", "bn254.json", "optin-roots.json")
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
SUITE = re.compile(r"^\s*\[Suite\]\s+(.+?)\s*$")
CASE = re.compile(r"^\s*\[(OK|FAILED|SKIPPED|SKIP)\]\s+(.+?)\s*$")
OPTIN = {
    "groth16_bls12381_suite": ("bls-verifier", "groth16_bls12381"),
    "groth16_bls12381_prover_suite": ("bls-prover", "groth16_bls12381_prover"),
    "zakura_suite": ("zakura", "zakura"),
    "bulletproofs_suite": ("bulletproofs_r1cs", "bulletproofs"),
    "plonky3_app_suite": ("plonky3-app", "plonky3_app"),
    "plonky3_app_typed_suite": ("plonky3-app", "plonky3_app_typed"),
    "plonky3_app_provider_suite": ("plonky3-app", "plonky3_app_provider"),
    "plonky3_app_coexistence_suite": ("plonky3-app", "plonky3_app_coexistence"),
    "plonky3_app_verify_only_suite": ("plonky3-app-verify-only", "plonky3_app_verify_only"),
    "air_prf_smoke": ("plonky3-app", "air_prf_smoke"),
}


def groups_for(target, profile, entry):
    if entry in ("native-root", "shared_suite", "bn254_field_suite", "bn254_legacy_suite"):
        if entry == "native-root" and target != "native":
            raise ValueError("native-root requires native target")
        if entry == "bn254_field_suite" and profile != "field-only":
            raise ValueError("wrong field-only profile")
        if entry == "bn254_legacy_suite" and profile != "legacy":
            raise ValueError("wrong legacy profile")
        if entry == "shared_suite" and profile not in ("release", "debug"):
            raise ValueError("wrong default profile")
        if profile not in ("release", "debug", "field-only", "legacy"):
            raise ValueError("unknown shared profile")
        groups = {"algorithm"}
        if entry == "native-root":
            groups.add("roots")
        if profile in ("field-only", "legacy"):
            groups.add("field")
        if profile == "legacy":
            groups.add("legacy")
            if target == "native":
                groups.add("legacy-native")
        return groups
    if entry == "root_suite":
        if profile not in ("release", "debug"):
            raise ValueError("wrong roots profile")
        return {"roots"}
    if entry == "groth16_bls12381_interop":
        if profile not in ("bls-verifier", "bls-prover"):
            raise ValueError("wrong BLS interop profile")
        return {"groth16_bls12381_interop"}
    if entry in ("test_lean_sphincs", "test_lean_xmss", "test_lean_vm"):
        if target != "native" or profile != "lean":
            raise ValueError("lean suites are Native-only")
        return {entry.removeprefix("test_")}
    if entry in OPTIN:
        expected_profile, group = OPTIN[entry]
        if profile != expected_profile:
            raise ValueError(f"{entry}: expected {expected_profile}, got {profile}")
        return {group}
    raise ValueError(f"no registered inventory for {entry}")


def read_expected(groups, root=ROOT):
    expected, ids = {}, set()
    for name in INVENTORIES:
        data = json.loads((root / "tests/inventory" / name).read_text(encoding="utf-8"))
        if data.get("schema_version") != 1:
            raise ValueError(f"invalid inventory schema: {name}")
        for module in data["modules"]:
            if module["group"] not in groups:
                continue
            if not module["cases"] or not (root / module["source"]).is_file():
                raise ValueError(f"missing source or cases: {module['source']}")
            for case in module["cases"]:
                key = (case["suite"], case["test"])
                cid = case["case_id"]
                if key in expected or cid in ids or not all((*key, cid)):
                    raise ValueError(f"empty or duplicate case: {key}, {cid}")
                expected[key] = cid
                ids.add(cid)
    if not expected:
        raise ValueError("empty expected inventory")
    return expected


def validate(text, expected, summary=False):
    suite = None
    seen = {}
    for line in ANSI.sub("", text).splitlines():
        match = SUITE.fullmatch(line)
        if match:
            suite = match[1]
            continue
        match = CASE.fullmatch(line)
        if not match:
            continue
        key = (suite, match[2])
        if key not in expected:
            raise ValueError(f"unexpected case: {key}")
        if key in seen:
            raise ValueError(f"duplicate case: {expected[key]}")
        seen[key] = match[1]
        if match[1] != "OK":
            raise ValueError(f"required case {expected[key]}: {match[1]}")
    missing = sorted(expected[key] for key in expected.keys() - seen.keys())
    if missing:
        raise ValueError(f"missing required cases: {missing}")
    if summary:
        for label, wanted in (("WASI_TESTS_EXECUTED", len(seen)), ("WASI_TESTS_FAILED", 0)):
            values = re.findall(rf"^{label}[ \t]+(\d+)[ \t]*$", text, re.MULTILINE)
            if values != [str(wanted)]:
                raise ValueError(f"{label}: expected one {wanted}, got {values}")
    return sorted(expected.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=["native", "wasi"], required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--entry", required=True)
    parser.add_argument("--log", type=Path, required=True)
    args = parser.parse_args()
    try:
        expected = read_expected(groups_for(args.target, args.profile, args.entry))
        ids = validate(args.log.read_text(encoding="utf-8", errors="replace"),
                       expected, summary=args.target == "wasi")
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"test inventory: FAIL: {error}", file=sys.stderr)
        return 1
    print(f"test inventory: PASS target={args.target} profile={args.profile} entry={args.entry} cases={len(ids)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
