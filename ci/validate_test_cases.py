#!/usr/bin/env python3
"""Strict structured result validator for the checked-in Nim test inventory.

Stable IDs live in tests/inventory/*.json (schema_version=1) and are never
regenerated from execution logs. Native and WASI test binaries emit strict
JSON Lines events through tests/support/test_event_formatter.nim:

  RUSTCRYPTO_TEST_EVENT {"schema_version":1,"suite_id":...,"case_id":...,
    "suite":...,"test":...,"status":"PASS","target":...,"profile":...,
    "entrypoint":...}

Official gates use the structured validator. Legacy console parsing is kept
only under `validate_console` for isolated contract fixtures; it can never be
used by the official CLI/runner path.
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
EVENT_PREFIX = "RUSTCRYPTO_TEST_EVENT "
EVENT_PREFIX_RAW = "RUSTCRYPTO_TEST_EVENT"
EVENT_KEYS = {
    "schema_version", "suite_id", "case_id", "suite", "test", "status",
    "target", "profile", "entrypoint",
}
EVENT_STATUSES = {"PASS", "FAIL", "SKIP"}
TARGETS = {"native", "wasi"}
SUMMARY_EXECUTED = "WASI_TESTS_EXECUTED"
SUMMARY_FAILED = "WASI_TESTS_FAILED"
SUMMARY_RE = re.compile(r"^(WASI_TESTS_EXECUTED|WASI_TESTS_FAILED)[ \t]+(\d+)[ \t]*$")

# entrypoint -> (allowed targets, allowed profiles, inventory group mapping)
# The explicit scope below mirrors the target/profile fields encoded in every
# inventory module. A module is also checked against those fields in
# read_expected()/read_expected_records() so scope drift fails closed.
OPTIN = {
    "groth16_bls12381_suite": (
        {"native", "wasi"}, {"bls-verifier"}, "groth16_bls12381"),
    "groth16_bls12381_prover_suite": (
        {"native", "wasi"}, {"bls-prover"}, "groth16_bls12381_prover"),
    "groth16_bls12381_interop": (
        {"native", "wasi"}, {"bls-verifier", "bls-prover"},
        "groth16_bls12381_interop"),
    "zakura_interop": (
        {"native", "wasi"}, {"zakura"}, "zakura_interop"),
    "plonky3_app_interop": (
        {"native", "wasi"}, {"plonky3-app", "plonky3-app-verify-only"},
        "plonky3_app_interop"),
    "bulletproofs_r1cs_interop": (
        {"native", "wasi"}, {"bulletproofs_r1cs"},
        "bulletproofs_r1cs_interop"),
    "groth16_bn254_interop": (
        {"native", "wasi"}, {"legacy"}, "groth16_bn254_interop"),
    "halo2_ipa_interop": (
        {"native", "wasi"}, {"legacy"}, "halo2_ipa_interop"),
    "zakura_suite": ({"native", "wasi"}, {"zakura"}, "zakura"),
    "zakura_verifyonly_suite": (
        {"native", "wasi"}, {"zakura-verify-only"}, "zakura_verifyonly"),
    "bulletproofs_suite": (
        {"native", "wasi"}, {"bulletproofs_r1cs"}, "bulletproofs"),
    "plonky3_app_suite": ({"native", "wasi"}, {"plonky3-app"}, "plonky3_app"),
    "plonky3_app_typed_suite": (
        {"native", "wasi"}, {"plonky3-app"}, "plonky3_app_typed"),
    "plonky3_app_provider_suite": (
        {"native", "wasi"}, {"plonky3-app"}, "plonky3_app_provider"),
    "plonky3_app_coexistence_suite": (
        {"native", "wasi"}, {"plonky3-app"}, "plonky3_app_coexistence"),
    "plonky3_app_verify_only_suite": (
        {"native", "wasi"}, {"plonky3-app-verify-only"},
        "plonky3_app_verify_only"),
    "air_prf_smoke": (
        {"native", "wasi"}, {"plonky3-app"}, "air_prf_smoke"),
    "halo2_kzg_migration_fri_suite": (
        {"native", "wasi"}, {"plonky3-app"}, "halo2_kzg_migration_fri"),
    "halo2_kzg_migration_fri_verify_only_suite": (
        {"native", "wasi"}, {"plonky3-app-verify-only"},
        "halo2_kzg_migration_fri_verify_only"),
    "halo2_kzg_migration_fri_interop": (
        {"native", "wasi"}, {"plonky3-app"},
        "halo2_kzg_migration_fri_interop"),
    "plonk_bn254_migration_fri_suite": (
        {"native", "wasi"}, {"plonky3-app"}, "plonk_bn254_migration_fri"),
    "plonk_bn254_migration_fri_verify_only_suite": (
        {"native", "wasi"}, {"plonky3-app-verify-only"},
        "plonk_bn254_migration_fri_verify_only"),
    "plonk_bn254_migration_fri_interop": (
        {"native", "wasi"}, {"plonky3-app", "plonky3-app-verify-only"},
        "plonk_bn254_migration_fri_interop"),
}
ENTRY_SPECS = {
    "native-root": ({"native"}, {"release", "debug"}),
    "shared_suite": ({"wasi"}, {"release", "debug"}),
    "root_suite": ({"wasi"}, {"release", "debug"}),
    "bn254_field_suite": ({"native", "wasi"}, {"field-only"}),
    "bn254_legacy_suite": ({"native", "wasi"}, {"legacy"}),
    "test_lean_sphincs": ({"native"}, {"lean"}),
    "test_lean_xmss": ({"native"}, {"lean"}),
    "test_lean_vm": ({"native"}, {"lean"}),
}
for _entry, (_targets, _profiles, _group) in OPTIN.items():
    ENTRY_SPECS[_entry] = (_targets, _profiles)


def registered_entries():
    return set(ENTRY_SPECS)


def groups_for(target, profile, entry):
    if target not in TARGETS:
        raise ValueError(f"invalid target: {target}")
    if entry not in ENTRY_SPECS:
        raise ValueError(f"no registered inventory for {entry}")
    targets, profiles = ENTRY_SPECS[entry]
    if target not in targets:
        raise ValueError(f"{entry}: target {target!r} is out of scope (allowed: {sorted(targets)})")
    if profile not in profiles:
        raise ValueError(f"{entry}: wrong profile {profile!r} (allowed: {sorted(profiles)})")
    if entry == "native-root":
        # Release/debug standard run: unchanged common algorithm modules plus
        # the root modules and cross-profile contracts. Opt-in BN254 profiles
        # use the delta wrappers instead of re-running this common set.
        return {"algorithm", "field-profile", "inventory", "roots"}
    if entry == "shared_suite":
        return {"algorithm", "field-profile", "inventory"}
    if entry == "root_suite":
        return {"roots"}
    if entry == "bn254_field_suite":
        return {"field", "field-profile", "inventory"}
    if entry == "bn254_legacy_suite":
        groups = {"field", "legacy", "field-profile", "inventory"}
        if target == "native":
            groups.add("legacy-native")
        return groups
    if entry in ("test_lean_sphincs", "test_lean_xmss", "test_lean_vm"):
        return {entry.removeprefix("test_")}
    if entry in OPTIN:
        return {OPTIN[entry][2]}
    raise ValueError(f"no registered inventory for {entry}")


def load_inventory_modules(root=ROOT):
    root = Path(root)
    modules = []
    suite_ids = set()
    case_ids = set()
    display_keys = set()
    for name in INVENTORIES:
        path = root / "tests/inventory" / name
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema_version") != 1:
            raise ValueError(f"invalid inventory schema: {name}")
        raw_modules = data.get("modules")
        if not isinstance(raw_modules, list) or not raw_modules:
            raise ValueError(f"empty inventory modules: {name}")
        for module in raw_modules:
            if not isinstance(module, dict):
                raise ValueError(f"invalid module entry in {name}")
            for field in ("suite_id", "source", "group"):
                if not isinstance(module.get(field), str) or not module[field]:
                    raise ValueError(f"missing/empty module {field} in {name}")
            targets = module.get("targets")
            profiles = module.get("profiles")
            if (not isinstance(targets, list) or not targets or
                    any(not isinstance(t, str) for t in targets) or
                    len(set(targets)) != len(targets) or not set(targets) <= TARGETS):
                raise ValueError(f"invalid targets for module {module['suite_id']}")
            if (not isinstance(profiles, list) or not profiles or
                    any(not isinstance(p, str) or not p for p in profiles) or
                    len(set(profiles)) != len(profiles)):
                raise ValueError(f"invalid profiles for module {module['suite_id']}")
            if module["suite_id"] in suite_ids:
                raise ValueError(f"duplicate suite_id: {module['suite_id']}")
            suite_ids.add(module["suite_id"])
            source_path = root / module["source"]
            if not source_path.is_file():
                raise ValueError(f"missing source: {module['source']}")
            cases = module.get("cases")
            if not isinstance(cases, list) or not cases:
                raise ValueError(f"missing cases: {module['source']}")
            normalized_cases = []
            for case in cases:
                if not isinstance(case, dict):
                    raise ValueError(f"invalid case entry in {module['suite_id']}")
                cid = case.get("case_id")
                suite = case.get("suite")
                test = case.get("test")
                required = case.get("required")
                if (not isinstance(cid, str) or not cid or
                        not isinstance(suite, str) or not suite or
                        not isinstance(test, str) or not test or
                        required is not True):
                    raise ValueError(f"invalid/empty case in {module['suite_id']}")
                if cid in case_ids:
                    raise ValueError(f"duplicate case_id: {cid}")
                key = (suite, test)
                if key in display_keys:
                    raise ValueError(f"duplicate suite/test display name: {key}")
                case_ids.add(cid)
                display_keys.add(key)
                normalized_cases.append({
                    "case_id": cid,
                    "suite": suite,
                    "test": test,
                    "required": True,
                    "suite_id": module["suite_id"],
                    "source": module["source"],
                    "group": module["group"],
                    "targets": tuple(targets),
                    "profiles": tuple(profiles),
                })
            modules.append({
                "suite_id": module["suite_id"],
                "source": module["source"],
                "group": module["group"],
                "targets": tuple(targets),
                "profiles": tuple(profiles),
                "cases": normalized_cases,
            })
    if not modules:
        raise ValueError("empty expected inventory")
    return modules


def read_expected(groups, root=ROOT, target=None, profile=None):
    """Backward-compatible API: return {(suite, test): case_id} for groups."""
    expected = {}
    for module in load_inventory_modules(root):
        if module["group"] not in groups:
            continue
        if target is not None and target not in module["targets"]:
            raise ValueError(
                f"module {module['suite_id']} is not applicable to target {target}")
        if profile is not None and profile not in module["profiles"]:
            raise ValueError(
                f"module {module['suite_id']} is not applicable to profile {profile}")
        for case in module["cases"]:
            key = (case["suite"], case["test"])
            expected[key] = case["case_id"]
    if not expected:
        raise ValueError("empty expected inventory")
    return expected


def read_expected_records(target, profile, entry, root=ROOT):
    groups = groups_for(target, profile, entry)
    records = {}
    for module in load_inventory_modules(root):
        if module["group"] not in groups:
            continue
        if target not in module["targets"] or profile not in module["profiles"]:
            raise ValueError(
                f"module {module['suite_id']} is out of scope for "
                f"target={target} profile={profile}")
        for case in module["cases"]:
            cid = case["case_id"]
            if cid in records:
                raise ValueError(f"duplicate expected case_id: {cid}")
            records[cid] = case
    if not records:
        raise ValueError("empty expected inventory")
    return records


def _parse_event(line):
    if not line.startswith(EVENT_PREFIX):
        raise ValueError(f"malformed structured event prefix: {line!r}")
    payload = line[len(EVENT_PREFIX):]
    if not payload.strip():
        raise ValueError("empty structured event payload")
    try:
        event = json.loads(payload)
    except json.JSONDecodeError as error:
        raise ValueError(f"malformed structured event JSON: {error}") from error
    if not isinstance(event, dict):
        raise ValueError("structured event must be a JSON object")
    if set(event.keys()) != EVENT_KEYS:
        missing = sorted(EVENT_KEYS - set(event.keys()))
        extra = sorted(set(event.keys()) - EVENT_KEYS)
        raise ValueError(f"structured event keys invalid: missing={missing} extra={extra}")
    if type(event["schema_version"]) is not int or event["schema_version"] != 1:
        raise ValueError(f"invalid event schema_version: {event['schema_version']!r}")
    for field in ("suite_id", "case_id", "suite", "test", "profile", "entrypoint"):
        if not isinstance(event[field], str) or not event[field]:
            raise ValueError(f"invalid/empty event {field}: {event[field]!r}")
    if event["status"] not in EVENT_STATUSES:
        raise ValueError(f"invalid event status: {event['status']!r}")
    if event["target"] not in TARGETS:
        raise ValueError(f"invalid event target: {event['target']!r}")
    return event


def validate_structured(text, expected_records, target, profile, entry):
    if target not in TARGETS:
        raise ValueError(f"invalid target: {target}")
    if not isinstance(expected_records, dict) or not expected_records:
        raise ValueError("empty expected inventory")
    if entry not in ENTRY_SPECS:
        raise ValueError(f"no registered inventory for {entry}")

    seen = {}
    events_since_summary = 0
    failed_since_summary = 0
    pending_executed = None
    summary_count = 0
    total_events = 0

    for raw_line in text.splitlines():
        line = ANSI.sub("", raw_line.rstrip("\r"))
        # `nimble test -y` indents captured test output as `        ... <line>`.
        nimble_match = re.match(r"^\s*\.\.\. ?(.*)$", line)
        if nimble_match:
            line = nimble_match.group(1)
        if line.startswith(EVENT_PREFIX_RAW):
            if pending_executed is not None:
                raise ValueError(
                    f"structured event occurred before {SUMMARY_FAILED} "
                    f"completed the summary block")
            event = _parse_event(line)
            if event["target"] != target:
                raise ValueError(
                    f"wrong target in event: expected {target}, got {event['target']}")
            if event["profile"] != profile:
                raise ValueError(
                    f"wrong profile in event: expected {profile}, got {event['profile']}")
            if event["entrypoint"] != entry:
                raise ValueError(
                    f"wrong entrypoint in event: expected {entry}, got {event['entrypoint']}")
            cid = event["case_id"]
            if cid not in expected_records:
                raise ValueError(
                    f"unknown/unexpected case_id for target={target} profile={profile} "
                    f"entry={entry}: {cid}")
            record = expected_records[cid]
            if event["suite_id"] != record["suite_id"]:
                raise ValueError(
                    f"case {cid}: wrong suite_id {event['suite_id']!r} "
                    f"(expected {record['suite_id']!r})")
            if event["suite"] != record["suite"] or event["test"] != record["test"]:
                raise ValueError(
                    f"case {cid}: display name mismatch "
                    f"{(event['suite'], event['test'])!r} != "
                    f"{(record['suite'], record['test'])!r}")
            if event["status"] != "PASS":
                raise ValueError(f"required case {cid}: {event['status']}")
            if cid in seen:
                raise ValueError(f"duplicate case: {cid}")
            seen[cid] = event
            events_since_summary += 1
            total_events += 1
            if event["status"] not in ("PASS", "SKIP"):
                failed_since_summary += 1
            continue

        clean = line
        stripped = clean.strip()
        label_token = stripped.split(None, 1)[0] if stripped else ""
        if label_token.startswith("WASI_TESTS_"):
            match = SUMMARY_RE.fullmatch(stripped)
            if not match:
                raise ValueError(f"malformed summary line: {line!r}")
            label, raw_value = match.group(1), match.group(2)
            value = int(raw_value)
            if label == SUMMARY_EXECUTED:
                if pending_executed is not None:
                    raise ValueError(f"duplicate/nested {SUMMARY_EXECUTED}")
                if value == 0:
                    raise ValueError(f"{SUMMARY_EXECUTED}: zero executed tests")
                pending_executed = value
            else:
                if pending_executed is None:
                    raise ValueError(f"{SUMMARY_FAILED} without preceding {SUMMARY_EXECUTED}")
                if events_since_summary == 0:
                    raise ValueError("duplicate/missing-event summary block")
                if pending_executed != events_since_summary:
                    raise ValueError(
                        f"{SUMMARY_EXECUTED}: expected {events_since_summary}, "
                        f"got {pending_executed}")
                if value != failed_since_summary:
                    raise ValueError(
                        f"{SUMMARY_FAILED}: expected {failed_since_summary}, got {value}")
                summary_count += 1
                events_since_summary = 0
                failed_since_summary = 0
                pending_executed = None
            continue

    if pending_executed is not None:
        raise ValueError(f"incomplete summary block: missing {SUMMARY_FAILED}")
    if summary_count == 0:
        raise ValueError("missing test summary")
    if events_since_summary != 0:
        raise ValueError("missing test summary after structured events")
    if total_events == 0:
        raise ValueError("structured log contains 0 events")
    missing = sorted(cid for cid in expected_records if cid not in seen)
    if missing:
        raise ValueError(f"missing required cases: {missing}")
    if set(seen) != set(expected_records):
        raise ValueError("observed case set does not match expected case set")
    return sorted(expected_records)


def validate(text, expected, summary=True, target=None, profile=None, entry=None):
    """Compatibility wrapper over structured validation.

    `expected` may be the case_id->record mapping returned by
    read_expected_records() or a legacy {(suite, test): case_id} mapping. When
    metadata is omitted it is taken from the first structured event, so the
    official CLI should always use validate_structured() with explicit values.
    """
    first = None
    for line in text.splitlines():
        line = ANSI.sub("", line.rstrip("\r"))
        nimble_match = re.match(r"^\s*\.\.\. ?(.*)$", line)
        if nimble_match:
            line = nimble_match.group(1)
        if line.startswith(EVENT_PREFIX_RAW):
            first = _parse_event(line)
            break
    if first is not None:
        target = target or first["target"]
        profile = profile or first["profile"]
        entry = entry or first["entrypoint"]
    if target is None or profile is None or entry is None:
        raise ValueError("missing structured event metadata")
    if expected and all(isinstance(v, dict) for v in expected.values()):
        records = expected
    else:
        # Legacy shape: synthesize records using event metadata when present.
        event_by_case = {}
        for line in text.splitlines():
            line = ANSI.sub("", line.rstrip("\r"))
            nimble_match = re.match(r"^\s*\.\.\. ?(.*)$", line)
            if nimble_match:
                line = nimble_match.group(1)
            if line.startswith(EVENT_PREFIX_RAW):
                try:
                    event = _parse_event(line)
                except ValueError:
                    continue
                event_by_case[event["case_id"]] = event
        records = {}
        for key, cid in expected.items():
            event = event_by_case.get(cid, {})
            records[cid] = {
                "case_id": cid,
                "suite": key[0],
                "test": key[1],
                "suite_id": event.get("suite_id", cid.split(".", 1)[0]),
            }
    return validate_structured(text, records, target, profile, entry)


def validate_console(text, expected, summary=False):
    """Legacy console parser retained for isolated contract fixtures only."""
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
        for label, wanted in ((SUMMARY_EXECUTED, len(seen)), (SUMMARY_FAILED, 0)):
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
        expected = read_expected_records(args.target, args.profile, args.entry)
        ids = validate_structured(
            args.log.read_text(encoding="utf-8", errors="replace"),
            expected, args.target, args.profile, args.entry)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"test inventory: FAIL: {error}", file=sys.stderr)
        return 1
    print(f"test inventory: PASS target={args.target} profile={args.profile} "
          f"entry={args.entry} cases={len(ids)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
