#!/usr/bin/env bash
# Cargo `required-features` / feature-closure contract (M04a of #124 / PR #127).
#
# M02 (F02) and M03 (F03/F04) failed because an example target's
# `required-features` did not match the feature set the scripts actually pass:
#   * `poseidon1_smoke` required `full`, so the field-only WASI build of
#     ci/test_poseidon1_wasm.sh was rejected by Cargo;
#   * `groth16_bls12381_hash_bench` was not registered at all, so the default
#     `full` example discovery tried to compile it without the prover feature
#     and failed with E0432 (`ark_bls12_381` / `groth16_bls12381_hash`).
#
# Cargo ANDs every entry of `required-features`; it is not an OR list.  This
# gate pins the two manifests facts that regressed, plus the feature closures
# they rely on, and then proves the declaration with real `cargo check`
# invocations (default/full, field-only, BLS verify-only, BLS prover) and with
# two expected-failure invocations (default build must refuse an opt-in
# example).  It is deliberately small: no hand-written manifest parser, no
# extra dependency; Python 3 `tomllib` plus `cargo metadata` are the only
# readers, and compilation is `cargo check` (no codegen/link).
#
# Usage:
#   bash ci/test_feature_contract.sh              # manifest + metadata + cargo check
#   bash ci/test_feature_contract.sh --static-only # manifest + fixture self-test (no cargo)
#   bash ci/test_feature_contract.sh --self-test   # fixture self-test only
#   bash ci/test_feature_contract.sh --manifest PATH [--static-only]
#
# `--static-only` can be used by lightweight contract jobs that only need the
# manifest check; the fixture self-test still proves the checker rejects a
# missing/wrong `required-features` declaration. The static mode never
# substitutes for the real `cargo check` matrix.
#
# Exit status: 0 = all checks passed, 1 = a check failed, 2 = usage/tooling
# error.  Output is explicit PASS/FAIL per check, and the script aborts on any
# failure (`set -euo pipefail`).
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
"""Fail-closed Cargo feature contract for the M02/M03 regressions."""

from __future__ import annotations

import json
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


# ---------------------------------------------------------------------------
# Manifest contract.
# ---------------------------------------------------------------------------
EXPECTED_EXAMPLE_FEATURES = {
    "poseidon1_smoke": ["bn254-field-only"],
    "poseidon1_web": ["bn254-field-only"],
    "poseidon2_smoke": ["bn254-field-only"],
    "poseidon2_web": ["bn254-field-only"],
    "groth16_bls12381_external_vector": ["groth16-bls12381"],
    "groth16_bls12381_hash_bench": ["groth16-bls12381-prover"],
}
FORBIDDEN_EXAMPLE_FEATURES = {
    "poseidon1_smoke": {"full", "bn254-legacy"},
    "poseidon1_web": {"full", "bn254-legacy"},
    "poseidon2_smoke": {"full", "bn254-legacy"},
    "poseidon2_web": {"full", "bn254-legacy"},
    "groth16_bls12381_external_vector": {"full", "bn254-legacy"},
    "groth16_bls12381_hash_bench": {"full", "bn254-legacy"},
}
# Stage C: default/full must not directly include either BN254 opt-in feature
# or the legacy dependency closure (ark-bn254/ark-ec/ark-ff/.../chacha20).
FULL_FORBIDDEN_FEATURES = {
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
FIELD_ONLY_REQUIRED = {"dep:ark-bn254", "dep:ark-ff", "dep:light-poseidon"}
# bn254-field-only must stay a field/hash capability: no curve, proof backend,
# transcript, or ZK engine may leak into it (M02 feature contract).
FIELD_ONLY_FORBIDDEN = {
    "bn254-legacy",
    "dep:ark-ec",
    "dep:ark-groth16",
    "dep:ark-r1cs-std",
    "dep:ark-relations",
    "dep:ark-serialize",
    "dep:snark-verifier",
    "dep:genshi-core",
    "dep:genshi-math",
    "dep:halo2-axiom",
    "dep:blst",
    "dep:bulletproofs",
    "dep:plonky2",
    "dep:neptune",
    "dep:blstrs",
}
# groth16-bls12381 is the verify-only closure (M03): no prover frontend,
# entropy, R1CS, or Neptune/blstrs hash backend may be reachable.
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


def load_manifest(path: Path) -> dict:
    with open(path, "rb") as handle:
        return tomllib.load(handle)


def validate_manifest(doc: dict) -> list[str]:
    """Return every manifest contract violation (empty list = accepted)."""

    errors: list[str] = []
    features = doc.get("features")
    if not isinstance(features, dict):
        return ["manifest has no [features] table"]

    examples = doc.get("example", [])
    if not isinstance(examples, list):
        return ["manifest [[example]] entries are not a list"]

    names = [entry.get("name") for entry in examples if isinstance(entry, dict)]
    duplicates = sorted(name for name, count in Counter(names).items() if count > 1)
    if duplicates:
        errors.append(f"duplicate [[example]] registrations: {duplicates}")

    by_name: dict[str, dict] = {}
    for entry in examples:
        if isinstance(entry, dict):
            by_name.setdefault(entry.get("name"), entry)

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
        wrong = sorted(set(declared) & FORBIDDEN_EXAMPLE_FEATURES[name])
        if wrong:
            errors.append(
                f"{name}: forbidden required-features {wrong} (the proof stack is not required)"
            )
        unknown = sorted(feature for feature in declared if feature not in features)
        if unknown:
            errors.append(f"{name}: required-features not declared in [features]: {unknown}")

    default = list(features.get("default", []))
    if default != ["full"]:
        errors.append(f"default feature is {default}, expected ['full']")

    if "bn254-legacy" not in features:
        errors.append("missing bn254-legacy opt-in feature definition")
    if "bn254-field-only" not in features:
        errors.append("missing bn254-field-only opt-in feature definition")

    field_only = set(features.get("bn254-field-only", []))
    missing = sorted(FIELD_ONLY_REQUIRED - field_only)
    if missing:
        errors.append(f"bn254-field-only: missing required deps {missing}")
    roots = sorted(FIELD_ONLY_FORBIDDEN & field_only)
    if roots:
        errors.append(f"bn254-field-only: includes curve/proof roots {roots}")

    verifier = set(features.get("groth16-bls12381", []))
    if "dep:ark-bls12-381" not in verifier:
        errors.append("groth16-bls12381: missing dep:ark-bls12-381")
    leaked = sorted(VERIFIER_FORBIDDEN & verifier)
    if leaked:
        errors.append(f"groth16-bls12381 (verify-only): includes prover roots {leaked}")

    prover = set(features.get("groth16-bls12381-prover", []))
    if "groth16-bls12381" not in prover:
        errors.append("groth16-bls12381-prover: does not imply groth16-bls12381")

    full = set(features.get("full", []))
    in_full = sorted(FULL_FORBIDDEN_FEATURES & full)
    if in_full:
        errors.append(f"full: includes Stage C-forbidden opt-in/legacy entries {in_full}")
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

    ok("manifest: [[example]] names are unique")
    for name, expected in EXPECTED_EXAMPLE_FEATURES.items():
        ok(f"manifest: {name} required-features == {expected}")
    ok("manifest: bn254-field-only keeps field/hash deps and no curve/proof roots")
    ok("manifest: groth16-bls12381 verify-only closure has no prover roots")
    ok("manifest: groth16-bls12381-prover implies groth16-bls12381")
    ok(
        "manifest: default/full exclude BN254 legacy, BN254 field-only, "
        "legacy deps, and the opt-in BLS profile"
    )


# ---------------------------------------------------------------------------
# Failure fixtures: prove the checker rejects the M02/M03 mistakes.
# ---------------------------------------------------------------------------
BASE_FIXTURE = """\
[package]
name = "feature-contract-fixture"
version = "0.0.0"
edition = "2024"

[features]
default = ["full"]
full = []
bn254-legacy = ["dep:ark-bn254", "dep:ark-ec", "dep:ark-groth16"]
bn254-field-only = ["dep:ark-bn254", "dep:ark-ff", "dep:light-poseidon"]
groth16-bls12381 = ["dep:ark-bls12-381", "dep:ark-ec", "dep:ark-ff", "dep:ark-groth16", "dep:ark-serialize"]
groth16-bls12381-prover = ["groth16-bls12381", "dep:ark-r1cs-std", "dep:neptune"]

[[example]]
name = "poseidon1_smoke"
required-features = ["bn254-field-only"]

[[example]]
name = "poseidon1_web"
required-features = ["bn254-field-only"]

[[example]]
name = "poseidon2_smoke"
required-features = ["bn254-field-only"]

[[example]]
name = "poseidon2_web"
required-features = ["bn254-field-only"]

[[example]]
name = "groth16_bls12381_external_vector"
required-features = ["groth16-bls12381"]

[[example]]
name = "groth16_bls12381_hash_bench"
required-features = ["groth16-bls12381-prover"]
"""

HASH_BENCH_DECL = 'required-features = ["groth16-bls12381-prover"]'
PROVER_FEATURE_LINE = (
    'groth16-bls12381-prover = ["groth16-bls12381", "dep:ark-r1cs-std", "dep:neptune"]'
)
FIELD_ONLY_LINE = (
    'bn254-field-only = ["dep:ark-bn254", "dep:ark-ff", "dep:light-poseidon"]'
)


def fixture_cases() -> dict[str, str]:
    missing = BASE_FIXTURE.replace(HASH_BENCH_DECL + "\n", "", 1)
    wrong_feature = BASE_FIXTURE.replace(
        HASH_BENCH_DECL, 'required-features = ["full"]', 1
    )
    duplicate = BASE_FIXTURE + (
        '\n[[example]]\nname = "groth16_bls12381_hash_bench"\n'
        'required-features = ["groth16-bls12381-prover"]\n'
    )
    field_root = BASE_FIXTURE.replace(
        FIELD_ONLY_LINE,
        'bn254-field-only = ["dep:ark-bn254", "dep:ark-ff", '
        '"dep:light-poseidon", "dep:ark-groth16"]',
        1,
    )
    prover_split = BASE_FIXTURE.replace(
        PROVER_FEATURE_LINE, 'groth16-bls12381-prover = ["dep:neptune"]', 1
    )
    full_legacy = BASE_FIXTURE.replace(
        'full = []', 'full = ["bn254-legacy"]', 1
    )
    full_field_only = BASE_FIXTURE.replace(
        'full = []', 'full = ["bn254-field-only"]', 1
    )
    return {
        "valid fixture accepted": BASE_FIXTURE,
        "missing required-features rejected": missing,
        "wrong feature (full) rejected": wrong_feature,
        "duplicate example registration rejected": duplicate,
        "field-only proof root rejected": field_root,
        "prover not implying verify-only rejected": prover_split,
        "full including bn254-legacy rejected": full_legacy,
        "full including bn254-field-only rejected": full_field_only,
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


# ---------------------------------------------------------------------------
# cargo metadata cross-check (same manifest, parsed by Cargo itself).
# ---------------------------------------------------------------------------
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

    examples = {
        target.get("name"): target
        for target in package.get("targets", [])
        if "example" in target.get("kind", [])
    }
    errors: list[str] = []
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
            f"cargo metadata: {len(examples)} example targets declare required-features "
            f"({EXPECTED_EXAMPLE_FEATURES})"
        )


# ---------------------------------------------------------------------------
# Real compilation checks (no codegen/link: `cargo check` only).
# ---------------------------------------------------------------------------
PASS_CHECKS = [
    (
        "default/full examples (BN254-free)",
        ["cargo", "check", "--locked", "--examples"],
    ),
    (
        "full+bn254-legacy lib+examples (explicit opt-in)",
        [
            "cargo",
            "check",
            "--locked",
            "--no-default-features",
            "--features",
            "full,bn254-legacy",
            "--lib",
            "--examples",
        ],
    ),
    (
        "bn254-field-only lib+examples",
        [
            "cargo",
            "check",
            "--locked",
            "--no-default-features",
            "--features",
            "bn254-field-only",
            "--lib",
            "--examples",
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
        ["cargo", "check", "--locked", "--example", "groth16_bls12381_hash_bench"],
        "groth16-bls12381-prover",
    ),
    (
        "default build rejects poseidon1_smoke without bn254-field-only",
        ["cargo", "check", "--locked", "--example", "poseidon1_smoke"],
        "bn254-field-only",
    ),
    (
        "default build rejects poseidon2_smoke without bn254-field-only",
        ["cargo", "check", "--locked", "--example", "poseidon2_smoke"],
        "bn254-field-only",
    ),
    (
        "default build rejects halo2_verify without bn254-legacy",
        ["cargo", "check", "--locked", "--example", "halo2_verify"],
        "bn254-legacy",
    ),
]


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


def _have(tool: str) -> bool:
    from shutil import which

    return which(tool) is not None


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
