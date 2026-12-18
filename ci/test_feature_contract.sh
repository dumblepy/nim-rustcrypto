#!/usr/bin/env bash
# Cargo feature / example `required-features` / retired-feature contract (0.4.0).
#
# This gate pins the 0.4.0 BN254 boundary:
#   * Cargo feature `bn254` exists with only ark-bn254/ark-ff/ark-ec and is the
#     standalone opt-in (default/full exclude it);
#   * retired features `bn254-legacy`, `bn254-field-only`, and `halo2-ipa-*`
#     do not exist and must fail as Cargo unknown features;
#   * retired backend dependencies genshi-core/genshi-math/halo2-axiom/
#     light-poseidon/snark-verifier are absent from manifest and Cargo.lock;
#   * retained Groth16/BLS12-381 examples keep their required-features intact
#     and no retired BN254 example is registered;
#   * real `cargo check` invocations cover default/full, minimal,bn254, BLS
#     verify-only and BLS prover, and the expected rejections.
#
# Usage:
#   bash ci/test_feature_contract.sh               # manifest + metadata + cargo check
#   bash ci/test_feature_contract.sh --static-only # manifest + fixture self-test (no cargo)
#   bash ci/test_feature_contract.sh --self-test   # fixture self-test only
#   bash ci/test_feature_contract.sh --manifest PATH [--static-only]
set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
usage: bash ci/test_feature_contract.sh [--static-only | --self-test] [--manifest PATH]
USAGE
}

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
manifest="$crate_dir/Cargo.toml"
mode="full"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --static-only)
      mode="static"
      shift
      ;;
    --self-test)
      mode="self-test"
      shift
      ;;
    --manifest)
      if [[ $# -lt 2 ]]; then
        echo "FAIL: --manifest needs a path" >&2
        usage
        exit 2
      fi
      manifest="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "FAIL: unknown argument: $1" >&2
      usage
      exit 2
      ;;
  esac
done

if [[ ! -f "$manifest" ]]; then
  echo "FAIL: manifest not found: $manifest" >&2
  exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "FAIL: python3 is required (tomllib / cargo metadata JSON)" >&2
  exit 2
fi
if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "FAIL: python3 >= 3.11 is required for tomllib" >&2
  exit 2
fi
if [[ "$mode" == "full" ]]; then
  for tool in cargo rustc; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      echo "FAIL: $tool is required for the full feature contract" >&2
      exit 2
    fi
  done
  cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
  mkdir -p "$cargo_target_dir"
  cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
  export CARGO_TARGET_DIR="$cargo_target_dir"
fi

python3 - "$mode" "$manifest" "$crate_dir" <<'PY'
"""Fail-closed 0.4.0 Cargo feature contract."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import tomllib
from collections import Counter
from pathlib import Path

mode, manifest_arg, crate_arg = sys.argv[1], sys.argv[2], sys.argv[3]
manifest_path = Path(manifest_arg).resolve()
crate_dir = Path(crate_arg).resolve()

checks = 0
failures = 0


def ok(label: str) -> None:
    global checks
    checks += 1
    print(f"PASS {label}", flush=True)


def bad(label: str, detail: str) -> None:
    global checks, failures
    checks += 1
    failures += 1
    print(f"FAIL {label}: {detail}", file=sys.stderr, flush=True)


def check(label: str, passed: bool, detail: str = "") -> None:
    if passed:
        ok(label)
    else:
        bad(label, detail)


RETIRED_FEATURES = {
    "bn254-legacy",
    "bn254-field-only",
    "halo2-ipa-verify-only",
    "halo2-ipa-params-cache",
    "halo2-ipa-params-artifact",
    "halo2-ipa-params-artifact-multi",
    "halo2-ipa-params-artifact-required",
    "halo2-ipa-params-artifact-multi-verifier-only",
}
RETIRED_BACKEND_DEPENDENCIES = {
    "genshi-core",
    "genshi-math",
    "halo2-axiom",
    "light-poseidon",
    "snark-verifier",
}
BN254_FEATURE_DEPS = {"dep:ark-bn254", "dep:ark-ff", "dep:ark-ec"}

EXPECTED_EXAMPLE_FEATURES = {
    "groth16_bls12381_fixture": ["groth16-bls12381-prover"],
    "groth16_bls12381_bench": ["groth16-bls12381-prover"],
    "groth16_bls12381_prf_fixture": ["groth16-bls12381-prover"],
    "groth16_bls12381_h3_bench": ["groth16-bls12381-prover"],
    "groth16_bls12381_hash_bench": ["groth16-bls12381-prover"],
    "groth16_bls12381_opt_bench": ["groth16-bls12381-prover"],
    "groth16_bls12381_pk_decode_bench": ["groth16-bls12381-prover"],
    "groth16_bls12381_external_vector": ["groth16-bls12381"],
}
# Stage D: default/full must not include bn254, retired features/deps, or the
# opt-in BLS profile.
FULL_FORBIDDEN_FEATURES = {
    "bn254",
    "bn254-legacy",
    "bn254-field-only",
    "dep:ark-bn254",
    "dep:ark-ec",
    "dep:ark-ff",
    "dep:ark-groth16",
    "dep:ark-r1cs-std",
    "dep:ark-relations",
    "dep:ark-serialize",
    "dep:genshi-core",
    "dep:genshi-math",
    "dep:halo2-axiom",
    "dep:light-poseidon",
    "dep:snark-verifier",
    "dep:chacha20",
    "groth16-bls12381",
    "groth16-bls12381-prover",
}
# groth16-bls12381 is the verify-only closure: no prover frontend, entropy,
# R1CS, or Neptune/blstrs hash backend may be reachable.
VERIFIER_FORBIDDEN = {
    "groth16-bls12381-prover",
    "dep:ark-r1cs-std",
    "dep:ark-relations",
    "dep:chacha20",
    "dep:rand_core",
    "dep:neptune",
    "dep:blstrs",
    "dep:generic-array",
    "dep:getrandom",
}
RETIRED_EXAMPLE_RE = re.compile(
    r"(?:^poseidon|^groth16_fixture$|^groth16_prover$|^plonk_fixture$|^plonk_bn254$|^halo2_)",
    re.IGNORECASE,
)


def is_retired_feature(name: str) -> bool:
    return name in RETIRED_FEATURES or name.startswith("halo2-ipa-")


def load_manifest(path: Path) -> dict:
    with open(path, "rb") as handle:
        return tomllib.load(handle)


def dependency_tables(doc: dict):
    """Yield (section-name, table) for every Cargo dependency table."""
    for name in ("dependencies", "dev-dependencies", "build-dependencies"):
        table = doc.get(name)
        if isinstance(table, dict):
            yield name, table
    for target_name, target in (doc.get("target") or {}).items():
        if not isinstance(target, dict):
            continue
        for name in ("dependencies", "dev-dependencies", "build-dependencies"):
            table = target.get(name)
            if isinstance(table, dict):
                yield f"target.{target_name}.{name}", table


def validate_manifest(doc: dict) -> list[str]:
    """Return every manifest contract violation (empty list = accepted)."""

    errors: list[str] = []
    features = doc.get("features")
    if not isinstance(features, dict):
        return ["manifest has no [features] table"]

    for name in sorted(features):
        if is_retired_feature(name):
            errors.append(f"retired feature definition must be removed: {name}")

    bn254 = set(features.get("bn254", []))
    if "bn254" not in features:
        errors.append("missing standalone bn254 feature definition")
    else:
        missing = sorted(BN254_FEATURE_DEPS - bn254)
        extra = sorted(bn254 - BN254_FEATURE_DEPS)
        if missing:
            errors.append(f"bn254: missing required deps {missing}")
        if extra:
            errors.append(f"bn254: must contain only ark-bn254/ark-ff/ark-ec deps; extra {extra}")

    for feature_name, entries in features.items():
        if not isinstance(entries, list):
            errors.append(f"feature {feature_name}: entries must be a list")
            continue
        for entry in entries:
            if not isinstance(entry, str):
                errors.append(f"feature {feature_name}: non-string entry {entry!r}")
                continue
            if is_retired_feature(entry):
                errors.append(f"feature {feature_name}: references retired feature {entry}")
            normalized = entry.removeprefix("dep:")
            if normalized in RETIRED_BACKEND_DEPENDENCIES:
                errors.append(f"feature {feature_name}: references retired dependency {entry}")

    default = list(features.get("default", []))
    if default != ["full"]:
        errors.append(f"default feature is {default}, expected ['full']")
    bad_default = sorted(
        entry
        for entry in default
        if entry in FULL_FORBIDDEN_FEATURES or is_retired_feature(entry)
    )
    if bad_default:
        errors.append(f"default feature includes forbidden entries {bad_default}")

    full = set(features.get("full", []))
    in_full = sorted(entry for entry in FULL_FORBIDDEN_FEATURES & full)
    if in_full:
        errors.append(f"full: includes forbidden opt-in/retired entries {in_full}")
    retired_in_full = sorted(entry for entry in full if is_retired_feature(entry))
    if retired_in_full:
        errors.append(f"full: includes retired features {retired_in_full}")

    verifier = set(features.get("groth16-bls12381", []))
    if "dep:ark-bls12-381" not in verifier:
        errors.append("groth16-bls12381: missing dep:ark-bls12-381")
    leaked = sorted(VERIFIER_FORBIDDEN & verifier)
    if leaked:
        errors.append(f"groth16-bls12381 (verify-only): includes prover roots {leaked}")

    prover = set(features.get("groth16-bls12381-prover", []))
    if "groth16-bls12381" not in prover:
        errors.append("groth16-bls12381-prover: does not imply groth16-bls12381")

    for section, table in dependency_tables(doc):
        for dep_name, spec in table.items():
            candidates = {dep_name}
            if isinstance(spec, dict) and isinstance(spec.get("package"), str):
                candidates.add(spec["package"])
            retired_hit = sorted(candidates & RETIRED_BACKEND_DEPENDENCIES)
            if retired_hit:
                errors.append(f"{section}: retired backend dependencies present: {retired_hit}")

    patch = doc.get("patch")
    if isinstance(patch, dict):
        for registry, table in patch.items():
            if isinstance(table, dict):
                retired_hit = sorted(set(table) & RETIRED_BACKEND_DEPENDENCIES)
                if retired_hit:
                    errors.append(f"patch.{registry}: retired patch entries present: {retired_hit}")

    examples = doc.get("example", [])
    if not isinstance(examples, list):
        return errors + ["manifest [[example]] entries are not a list"]

    names = [entry.get("name") for entry in examples if isinstance(entry, dict)]
    duplicates = sorted(name for name, count in Counter(names).items() if count > 1)
    if duplicates:
        errors.append(f"duplicate [[example]] registrations: {duplicates}")

    by_name: dict[str, dict] = {}
    for entry in examples:
        if isinstance(entry, dict):
            by_name.setdefault(entry.get("name"), entry)

    for name in sorted(by_name):
        if RETIRED_EXAMPLE_RE.search(str(name)):
            errors.append(f"retired BN254 example must be removed: {name}")

    for name, expected in EXPECTED_EXAMPLE_FEATURES.items():
        entry = by_name.get(name)
        if entry is None:
            errors.append(f"missing [[example]] {name}")
            continue
        declared = list(entry.get("required-features", []))
        if declared != expected:
            errors.append(
                f"{name}: required-features is {declared}, expected {expected} "
                f"(Cargo ANDs every entry; `full` is not an OR alternative)"
            )
        wrong = sorted(
            feature
            for feature in declared
            if feature == "bn254" or is_retired_feature(feature)
        )
        if wrong:
            errors.append(f"{name}: forbidden required-features {wrong}")
        unknown = sorted(feature for feature in declared if feature not in features)
        if unknown:
            errors.append(f"{name}: required-features not declared in [features]: {unknown}")

    for name, entry in by_name.items():
        if not isinstance(entry, dict):
            continue
        declared = list(entry.get("required-features", []))
        if not declared:
            errors.append(f"example {name}: missing required-features declaration")
        retired_declared = sorted(feature for feature in declared if is_retired_feature(feature))
        if retired_declared:
            errors.append(f"example {name}: requires retired features {retired_declared}")
        unknown = sorted(feature for feature in declared if feature not in features)
        if unknown:
            errors.append(f"example {name}: required-features not declared in [features]: {unknown}")

    return errors


def validate_lock_file(lock_path: Path) -> list[str]:
    errors: list[str] = []
    if not lock_path.is_file():
        return [f"Cargo.lock is missing: {lock_path}"]
    text = lock_path.read_text(encoding="utf-8")
    for package in sorted(RETIRED_BACKEND_DEPENDENCIES):
        if re.search(rf'^name = "{re.escape(package)}"$', text, re.MULTILINE):
            errors.append(f"Cargo.lock contains retired backend package: {package}")
    return errors


def run_static_checks() -> None:
    try:
        doc = load_manifest(manifest_path)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        bad("manifest parses as TOML", f"{manifest_path}: {exc}")
        return

    errors = validate_manifest(doc)
    if errors:
        for error in errors:
            bad("manifest contract", error)
        return

    lock_path = manifest_path.parent / "Cargo.lock"
    if lock_path.is_file():
        lock_errors = validate_lock_file(lock_path)
        if lock_errors:
            for error in lock_errors:
                bad("Cargo.lock contract", error)
        else:
            ok("manifest/Cargo.lock: retired backend dependencies absent")
    else:
        bad("Cargo.lock contract", f"missing lockfile: {lock_path}")

    ok("manifest: [[example]] names are unique and retired BN254 examples absent")
    ok("manifest: bn254 feature contains only ark-bn254/ark-ff/ark-ec")
    ok("manifest: retired bn254-legacy/bn254-field-only/halo2-ipa-* features absent")
    ok("manifest: groth16-bls12381 verify-only closure has no prover roots")
    ok("manifest: groth16-bls12381-prover implies groth16-bls12381")
    ok(
        "manifest: default/full exclude bn254, retired BN254 surfaces, legacy deps, "
        "and the opt-in BLS profile"
    )


BASE_FIXTURE = """\
[package]
name = "feature-contract-fixture"
version = "0.0.0"
edition = "2024"

[dependencies]
ark-bls12-381 = { version = "0.5.0", optional = true }
ark-ec = { version = "0.5.0", optional = true }
ark-ff = { version = "0.5.0", optional = true }
ark-groth16 = { version = "0.5.0", optional = true }
ark-r1cs-std = { version = "0.5", optional = true }
ark-relations = { version = "0.5", optional = true }
ark-serialize = { version = "0.5.0", optional = true }
ark-bn254 = { version = "0.5.0", optional = true }
neptune = { version = "13.0.0", optional = true }

[features]
default = ["full"]
full = []
minimal = []
bn254 = ["dep:ark-bn254", "dep:ark-ff", "dep:ark-ec"]
groth16-bls12381 = ["dep:ark-bls12-381", "dep:ark-ec", "dep:ark-ff", "dep:ark-groth16", "dep:ark-serialize"]
groth16-bls12381-prover = ["groth16-bls12381", "dep:ark-r1cs-std", "dep:ark-relations", "dep:neptune"]

[[example]]
name = "groth16_bls12381_fixture"
required-features = ["groth16-bls12381-prover"]

[[example]]
name = "groth16_bls12381_bench"
required-features = ["groth16-bls12381-prover"]

[[example]]
name = "groth16_bls12381_prf_fixture"
required-features = ["groth16-bls12381-prover"]

[[example]]
name = "groth16_bls12381_h3_bench"
required-features = ["groth16-bls12381-prover"]

[[example]]
name = "groth16_bls12381_hash_bench"
required-features = ["groth16-bls12381-prover"]

[[example]]
name = "groth16_bls12381_opt_bench"
required-features = ["groth16-bls12381-prover"]

[[example]]
name = "groth16_bls12381_pk_decode_bench"
required-features = ["groth16-bls12381-prover"]

[[example]]
name = "groth16_bls12381_external_vector"
required-features = ["groth16-bls12381"]
"""

HASH_BENCH_DECL = 'required-features = ["groth16-bls12381-prover"]'
PROVER_FEATURE_LINE = (
    'groth16-bls12381-prover = ["groth16-bls12381", "dep:ark-r1cs-std", "dep:ark-relations", "dep:neptune"]'
)
BN254_FEATURE_LINE = 'bn254 = ["dep:ark-bn254", "dep:ark-ff", "dep:ark-ec"]'


def fixture_cases() -> dict[str, str]:
    missing = BASE_FIXTURE.replace(HASH_BENCH_DECL + "\n", "", 1)
    wrong_feature = BASE_FIXTURE.replace(
        HASH_BENCH_DECL, 'required-features = ["full"]', 1
    )
    duplicate = BASE_FIXTURE + (
        '\n[[example]]\nname = "groth16_bls12381_hash_bench"\n'
        'required-features = ["groth16-bls12381-prover"]\n'
    )
    prover_split = BASE_FIXTURE.replace(
        PROVER_FEATURE_LINE, 'groth16-bls12381-prover = ["dep:neptune"]', 1
    )
    full_bn254 = BASE_FIXTURE.replace('full = []', 'full = ["bn254"]', 1)
    full_bn254_dep = BASE_FIXTURE.replace(
        'full = []', 'full = ["dep:ark-bn254"]', 1
    )
    retired_feature = BASE_FIXTURE.replace(
        'minimal = []',
        'minimal = []\nbn254-legacy = ["dep:ark-bn254"]',
        1,
    )
    retired_halo2_feature = BASE_FIXTURE.replace(
        'minimal = []',
        'minimal = []\nhalo2-ipa-verify-only = []',
        1,
    )
    bad_bn254 = BASE_FIXTURE.replace(
        BN254_FEATURE_LINE,
        'bn254 = ["dep:ark-bn254", "dep:ark-ff", "dep:ark-ec", "dep:ark-groth16"]',
        1,
    )
    missing_bn254 = BASE_FIXTURE.replace(BN254_FEATURE_LINE + "\n", "", 1)
    retired_example = BASE_FIXTURE + (
        '\n[[example]]\nname = "poseidon1_smoke"\n'
        'required-features = ["bn254"]\n'
    )
    retired_dep = BASE_FIXTURE.replace(
        "[dependencies]\n",
        '[dependencies]\ngenshi-core = { version = "0.3.0", optional = true }\n',
        1,
    )
    verifier_leak = BASE_FIXTURE.replace(
        'groth16-bls12381 = ["dep:ark-bls12-381", "dep:ark-ec", "dep:ark-ff", "dep:ark-groth16", "dep:ark-serialize"]',
        'groth16-bls12381 = ["dep:ark-bls12-381", "dep:ark-ec", "dep:ark-ff", "dep:ark-groth16", "dep:ark-serialize", "dep:neptune"]',
        1,
    )
    return {
        "valid fixture accepted": BASE_FIXTURE,
        "missing required-features rejected": missing,
        "wrong feature (full) rejected": wrong_feature,
        "duplicate example registration rejected": duplicate,
        "prover not implying verify-only rejected": prover_split,
        "full including bn254 rejected": full_bn254,
        "full including dep:ark-bn254 rejected": full_bn254_dep,
        "retired bn254-legacy feature rejected": retired_feature,
        "retired halo2-ipa feature rejected": retired_halo2_feature,
        "bn254 extra curve/proof dep rejected": bad_bn254,
        "missing bn254 feature rejected": missing_bn254,
        "retired BN254 example rejected": retired_example,
        "retired backend dependency rejected": retired_dep,
        "verify-only prover dep leak rejected": verifier_leak,
    }


def run_self_test() -> None:
    with tempfile.TemporaryDirectory(prefix="feature-contract-") as tmp:
        for index, (label, text) in enumerate(fixture_cases().items()):
            path = Path(tmp) / f"fixture-{index}.toml"
            path.write_text(text, encoding="utf-8")
            try:
                errors = validate_manifest(load_manifest(path))
            except tomllib.TOMLDecodeError as exc:  # defensive: fixtures are TOML
                bad(f"fixture: {label}", f"generated fixture does not parse: {exc}")
                continue
            expect_reject = "accepted" not in label
            rejected = bool(errors)
            if expect_reject:
                check(
                    f"fixture: {label}",
                    rejected,
                    "checker accepted a manifest it must reject",
                )
            else:
                check(
                    f"fixture: {label}",
                    not rejected,
                    f"checker rejected a valid manifest: {errors}",
                )


def run_metadata_check() -> None:
    proc = subprocess.run(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=crate_dir,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    if proc.returncode != 0:
        bad("cargo metadata --locked --no-deps", proc.stdout.strip()[-2000:])
        return
    try:
        metadata = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        bad("cargo metadata JSON", str(exc))
        return

    package = next(
        (pkg for pkg in metadata.get("packages", []) if pkg.get("name") == "rustcrypto-ffi"),
        None,
    )
    if package is None:
        bad("cargo metadata package", "rustcrypto-ffi package is missing")
        return

    errors: list[str] = []
    features = package.get("features", {})
    if not isinstance(features, dict):
        errors.append("cargo metadata: package features table is missing")
        features = {}
    bn254_entries = sorted(features.get("bn254", []))
    if bn254_entries != sorted(BN254_FEATURE_DEPS):
        errors.append(
            f"cargo metadata: bn254 feature is {bn254_entries}, expected {sorted(BN254_FEATURE_DEPS)}"
        )
    for name in sorted(features):
        if is_retired_feature(name):
            errors.append(f"cargo metadata: retired feature still present: {name}")
    for forbidden in sorted(FULL_FORBIDDEN_FEATURES & set(features.get("full", []))):
        errors.append(f"cargo metadata: full feature includes forbidden entry: {forbidden}")
    if "bn254" in set(features.get("full", [])):
        errors.append("cargo metadata: full feature includes bn254")

    examples = {
        target.get("name"): target
        for target in package.get("targets", [])
        if "example" in target.get("kind", [])
    }
    for name, expected in EXPECTED_EXAMPLE_FEATURES.items():
        target = examples.get(name)
        if target is None:
            errors.append(f"cargo metadata: example target {name} is missing")
            continue
        declared = list(target.get("required-features", []))
        if declared != expected:
            errors.append(
                f"cargo metadata: {name} required-features is {declared}, expected {expected}"
            )
    for name in sorted(examples):
        if RETIRED_EXAMPLE_RE.search(str(name)):
            errors.append(f"cargo metadata: retired BN254 example target present: {name}")
    undeclared = sorted(
        name for name, target in examples.items() if not target.get("required-features")
    )
    if undeclared:
        errors.append(
            f"cargo metadata: example targets without required-features: {undeclared}"
        )
    for error in errors:
        bad("cargo metadata contract", error)
    if not errors:
        ok(
            f"cargo metadata: bn254 feature and {len(examples)} example targets "
            f"declare required-features ({EXPECTED_EXAMPLE_FEATURES})"
        )


PASS_CHECKS = [
    (
        "default/full examples (BN254-free)",
        ["cargo", "check", "--locked", "--examples"],
    ),
    (
        "minimal,bn254 lib",
        [
            "cargo",
            "check",
            "--locked",
            "--no-default-features",
            "--features",
            "minimal,bn254",
            "--lib",
        ],
    ),
    (
        "BLS verify-only examples",
        [
            "cargo",
            "check",
            "--locked",
            "--no-default-features",
            "--features",
            "groth16-bls12381",
            "--examples",
        ],
    ),
    (
        "BLS prover hash bench example",
        [
            "cargo",
            "check",
            "--locked",
            "--no-default-features",
            "--features",
            "groth16-bls12381-prover",
            "--example",
            "groth16_bls12381_hash_bench",
        ],
    ),
]

REJECT_CHECKS = [
    (
        "default build rejects groth16_bls12381_hash_bench (prover feature missing)",
        [
            "cargo",
            "check",
            "--locked",
            "--example",
            "groth16_bls12381_hash_bench",
        ],
        "groth16-bls12381-prover",
    ),
    (
        "default build rejects groth16_bls12381_external_vector (BLS feature missing)",
        [
            "cargo",
            "check",
            "--locked",
            "--example",
            "groth16_bls12381_external_vector",
        ],
        "groth16-bls12381",
    ),
]


def _have(tool: str) -> bool:
    from shutil import which

    return which(tool) is not None


def run_retired_feature_checks() -> None:
    for feature in sorted(RETIRED_FEATURES):
        proc = subprocess.run(
            [
                "cargo",
                "check",
                "--locked",
                "--no-default-features",
                "--features",
                feature,
                "--lib",
            ],
            cwd=crate_dir,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        output = proc.stdout
        unknown_feature_error = (
            proc.returncode != 0
            and feature in output
            and re.search(
                r"(?:does not have (?:the |this )?feature|does not have these features|"
                r"does not contain (?:the |this )?feature|unknown feature)",
                output,
                re.IGNORECASE,
            )
        )
        if unknown_feature_error:
            ok(f"cargo check: retired feature {feature} fails as unknown feature")
        else:
            tail = "\n".join(output.strip().splitlines()[-25:])
            bad(
                f"cargo check: retired feature {feature} must fail as unknown feature",
                f"exit {proc.returncode}\n{tail}",
            )


def run_cargo_checks() -> None:
    if not _have("cargo"):
        bad(
            "cargo available",
            "the full feature contract needs cargo; use --static-only only inside "
            "the no-toolchain contract job",
        )
        return

    for label, command in PASS_CHECKS:
        proc = subprocess.run(
            command,
            cwd=crate_dir,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if proc.returncode == 0:
            ok(f"cargo check: {label}")
        else:
            tail = "\n".join(proc.stdout.strip().splitlines()[-25:])
            bad(f"cargo check: {label}", f"exit {proc.returncode}\n{tail}")

    for label, command, feature in REJECT_CHECKS:
        proc = subprocess.run(
            command,
            cwd=crate_dir,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        expected = f"requires the features: `{feature}`"
        if proc.returncode != 0 and expected in proc.stdout:
            ok(f"cargo check: {label}")
        else:
            tail = "\n".join(proc.stdout.strip().splitlines()[-25:])
            bad(
                f"cargo check: {label}",
                f"exit {proc.returncode}; expected non-zero with {expected!r}\n{tail}",
            )

    run_retired_feature_checks()


def main() -> int:
    print(f"feature contract: mode={mode} manifest={manifest_path}", flush=True)

    if mode in ("static", "full"):
        run_static_checks()
    if mode in ("static", "self-test", "full"):
        run_self_test()
    if mode == "full":
        run_metadata_check()
        run_cargo_checks()

    print(f"feature contract: {checks} checks, {failures} failure(s)", flush=True)
    if failures:
        print("feature contract: FAIL", file=sys.stderr)
        return 1
    print("feature contract: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
PY
