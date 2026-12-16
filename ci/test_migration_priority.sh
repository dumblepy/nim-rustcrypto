#!/usr/bin/env bash
# Branch 115/124 / ADR-0114: migration priority gate (Stage C, v0.4.0).
#
# Policy:
#   1. BN254 abolition is the top priority. Standard/default/full builds and
#      the standard distribution bundle must carry no BN254 archive, feature or
#      C ABI root. New BN254 coupling is blocked.
#   2. Goldilocks (Plonky3) and Pasta (Zakura) are the preferred migration
#      targets and must not pull ark-bn254 or the legacy BN254 proof modules.
#   3. BLS12-381/Groth16 is a fallback, opt-in profile. It must not pull
#      ark-bn254 either (legitimate BLS ark-* deps are allowed). BLS hash
#      gadgets remain unsupported (ADR-0113).
#   4. BN254 legacy and field-only surfaces are explicit Cargo/Nim opt-ins:
#        Cargo: --features bn254-legacy / --features bn254-field-only
#        Nim:   -d:rustcryptoBn254Legacy / -d:rustcryptoBn254FieldOnly
#      with separate release assets (rustcrypto-ffi-bn254-legacy-... and
#      rustcrypto-ffi-bn254-field-only-...). A direct legacy import without the
#      define fails compile; with the define but a standard manifest it fails
#      link resolution.
#
# This script is fail-closed. It reads Cargo metadata with `cargo tree`, builds
# real native standard/opt-in bundles when needed, inspects actual archives and
# final consumers with nm, stages/inspects release tarballs, and checks Nim /
# manifest / CI wiring statically. Set RUN_PROFILE_TESTS=1 to also run the
# preferred-profile KAT suites (slower; workflow requires 3 non-zero suites).
#
# Verification scope recorded by this gate:
#   * Linux x86_64 native: executed in full here.
#   * macOS arm64: not executed on a Linux host; the release workflow validates
#     standard/legacy/field-only macOS assets with the same policy checks.
#   * wasm32-unknown-unknown / wasm32-wasip1: normal+build feature closure is
#     checked for each installed target (explicit SKIP recorded if absent).
#   * ICP verify-only: runtime execution is outside the Nim/WASI/Bare test
#     platform; this script statically checks that legacy ICP examples do not
#     rely on the default full bundle for BN254.
#
# Usage:
#   ci/test_migration_priority.sh
#   RUN_PROFILE_TESTS=1 ci/test_migration_priority.sh
#
# Optional:
#   MIGRATION_PRIORITY_SUMMARY=/path/to/summary.txt  append the scope summary
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
allowlist="$repo_root/ci/bn254_legacy_files.txt"

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

pass() {
  printf 'PASS: %s\n' "$*"
}

[[ -f "$allowlist" ]] || fail "missing allowlist: $allowlist"
for tool in cargo python3 nm nim; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done

cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

version="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$crate_dir/Cargo.toml" | head -n 1)"
[[ -n "$version" ]] || fail "failed to read rustcrypto-ffi version from Cargo.toml"

tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base"
tmp="$(mktemp -d "$tmp_base/migration-priority.XXXXXX")"

std_profile="stage-c-standard-$$"
std_dir="$crate_dir/dist/linux-x86_64/$std_profile"
cleanup() {
  rm -rf "$tmp"
  rm -rf "$std_dir"
}
trap cleanup EXIT

# Shared package lists for cargo tree closure checks.  BLS profiles legitimately
# depend on ark-ec/ark-ff/ark-groth16/ark-serialize (and ark-r1cs-std for the
# prover), so those packages are only forbidden for default/full/preferred
# closures, not for BLS.
BN254_LEGACY_PACKAGES="ark-bn254 genshi-core genshi-math snark-verifier halo2-axiom light-poseidon"
# NOTE: `chacha20` is not in this list because chacha20poly1305 (a standard
# AEAD in `full`) legitimately depends on the chacha20 crate. The `dep:chacha20`
# optional feature entry itself is still forbidden in `full`.
FULL_FORBIDDEN_PACKAGES="$BN254_LEGACY_PACKAGES ark-ec ark-ff ark-groth16 ark-r1cs-std ark-relations ark-serialize"
PREFERRED_FORBIDDEN_PACKAGES="$BN254_LEGACY_PACKAGES"
BLS_VERIFIER_FORBIDDEN_PACKAGES="$BN254_LEGACY_PACKAGES ark-r1cs-std"
BLS_PROVER_FORBIDDEN_PACKAGES="$BN254_LEGACY_PACKAGES"

tree_contains_pkg() {
  local file="$1"
  local pkg="$2"
  grep -Eq "(^|[^A-Za-z0-9_-])${pkg} v[0-9]" "$file"
}

assert_tree_absent() {
  local file="$1"
  local label="$2"
  local packages="$3"
  local pkg
  for pkg in $packages; do
    if tree_contains_pkg "$file" "$pkg"; then
      fail "feature closure '$label' enables forbidden package '$pkg'"
    fi
  done
}

assert_tree_present() {
  local file="$1"
  local label="$2"
  local packages="$3"
  local pkg
  for pkg in $packages; do
    if ! tree_contains_pkg "$file" "$pkg"; then
      fail "feature closure '$label' is missing required package '$pkg'"
    fi
  done
}

run_tree_closure() {
  # <label> <default|no-default> <features-or-empty> <forbidden-packages> [extra cargo tree args...]
  local label="$1"
  local mode="$2"
  local features="$3"
  local forbidden="$4"
  shift 4
  local safe_label="${label//[^A-Za-z0-9_.-]/_}"
  local tree_file="$tmp/tree-$safe_label.txt"
  local args=(tree --locked)
  if [[ "$mode" == "no-default" ]]; then
    args+=(--no-default-features --features "$features")
  fi
  args+=("$@")
  if ! (cd "$crate_dir" && cargo "${args[@]}" -e normal,build) >"$tree_file" 2>"$tmp/tree.err"; then
    cat "$tmp/tree.err" >&2 || true
    fail "cargo tree failed for closure: $label"
  fi
  assert_tree_absent "$tree_file" "$label" "$forbidden"
  pass "feature closure '$label' (normal+build) excludes forbidden BN254 packages"
  TREE_LAST_FILE="$tree_file"
}

echo "==> 1. Manifest / feature assertions (Stage C)"
python3 - "$crate_dir/Cargo.toml" "$version" <<'PY'
import sys
import tomllib

with open(sys.argv[1], "rb") as handle:
    doc = tomllib.load(handle)
features = doc.get("features", {})
package_version = doc.get("package", {}).get("version")

if package_version != sys.argv[2]:
    raise SystemExit(f"version mismatch: {package_version!r} vs {sys.argv[2]!r}")

default = list(features.get("default", []))
if default != ["full"]:
    raise SystemExit(f"FAIL: default feature is {default}, expected ['full']")
full = list(features.get("full", []))
if "bn254-legacy" not in features:
    raise SystemExit("FAIL: bn254-legacy opt-in feature definition is missing")
if "bn254-field-only" not in features:
    raise SystemExit("FAIL: bn254-field-only opt-in feature definition is missing")
if "bn254-legacy" in full:
    raise SystemExit("FAIL: Stage C requires full to exclude bn254-legacy")
if "bn254-field-only" in full:
    raise SystemExit("FAIL: Stage C requires full to exclude bn254-field-only")

full_forbidden = {
    "dep:ark-bn254", "dep:ark-ec", "dep:ark-ff", "dep:ark-groth16",
    "dep:ark-r1cs-std", "dep:ark-relations", "dep:ark-serialize",
    "dep:genshi-core", "dep:genshi-math", "dep:halo2-axiom",
    "dep:light-poseidon", "dep:snark-verifier", "dep:chacha20",
    "groth16-bls12381", "groth16-bls12381-prover",
    "bn254-legacy", "bn254-field-only",
}
bad_full = sorted(set(full) & full_forbidden)
if bad_full:
    raise SystemExit(f"FAIL: full includes forbidden entries: {bad_full}")

for opt_in in ("groth16-bls12381", "groth16-bls12381-prover"):
    if opt_in in default:
        raise SystemExit(f"FAIL: {opt_in} is in default features")
    if opt_in in full:
        raise SystemExit(f"FAIL: {opt_in} is in full features")

for name in ("plonky3", "zakura", "groth16-bls12381"):
    entries = features.get(name)
    if entries is None:
        raise SystemExit(f"FAIL: missing feature {name}")
    bad = [entry for entry in entries if "bn254" in entry.lower()]
    if bad:
        raise SystemExit(f"FAIL: feature {name} includes BN254 dependency: {bad}")

field_only = set(features.get("bn254-field-only", []))
field_required = {"dep:ark-bn254", "dep:ark-ff", "dep:light-poseidon"}
if not field_required <= field_only:
    raise SystemExit(f"FAIL: bn254-field-only missing deps: {sorted(field_required - field_only)}")
field_forbidden = {
    "bn254-legacy", "dep:ark-ec", "dep:ark-groth16", "dep:ark-r1cs-std",
    "dep:ark-relations", "dep:ark-serialize", "dep:genshi-core",
    "dep:genshi-math", "dep:halo2-axiom", "dep:snark-verifier",
}
if field_only & field_forbidden:
    raise SystemExit(f"FAIL: bn254-field-only includes proof/curve deps: {sorted(field_only & field_forbidden)}")

print(
    "manifest OK: version=" + str(package_version)
    + " default=['full'], full excludes bn254-legacy/bn254-field-only/legacy deps, "
    "BLS opt-in, preferred features BN254-free"
)
PY
pass "Cargo manifest and feature contract"

echo "==> 2. cargo tree normal+build closures (native)"
run_tree_closure "default" default "" "$FULL_FORBIDDEN_PACKAGES"
run_tree_closure "full" no-default "full" "$FULL_FORBIDDEN_PACKAGES"
run_tree_closure "minimal,plonky3" no-default "minimal,plonky3" "$PREFERRED_FORBIDDEN_PACKAGES"
run_tree_closure "minimal,zakura" no-default "minimal,zakura" "$PREFERRED_FORBIDDEN_PACKAGES"
run_tree_closure "groth16-bls12381" no-default "groth16-bls12381" "$BLS_VERIFIER_FORBIDDEN_PACKAGES"
run_tree_closure "groth16-bls12381-prover" no-default "groth16-bls12381-prover" "$BLS_PROVER_FORBIDDEN_PACKAGES"

echo "==> 2a. BN254 opt-in feature closures actually enable the legacy/field stack"
run_tree_closure "full,bn254-legacy" no-default "full,bn254-legacy" ""
assert_tree_present "$TREE_LAST_FILE" "full,bn254-legacy" \
  "ark-bn254 ark-ec ark-ff ark-groth16 ark-r1cs-std ark-relations ark-serialize genshi-core genshi-math halo2-axiom light-poseidon snark-verifier"
pass "full,bn254-legacy enables all legacy BN254/curve/proof dependencies"

run_tree_closure "minimal,bn254-field-only" no-default "minimal,bn254-field-only" ""
assert_tree_present "$TREE_LAST_FILE" "minimal,bn254-field-only" "ark-bn254 ark-ff light-poseidon"
# ark-bn254 itself has a normal transitive dependency on ark-ec/ark-serialize,
# so the closure check forbids the proof backends and the direct-dependency
# check below forbids ark-ec/ark-serialize/ark-relations from the field-only
# direct feature closure.
assert_tree_absent "$TREE_LAST_FILE" "minimal,bn254-field-only" \
  "ark-groth16 ark-r1cs-std ark-relations genshi-core genshi-math halo2-axiom snark-verifier"
field_direct_tree="$tmp/tree-field-only-direct.txt"
if ! (cd "$crate_dir" && cargo tree --locked --no-default-features \
  --features minimal,bn254-field-only -e normal,build --depth 1) \
  >"$field_direct_tree" 2>"$tmp/tree.err"; then
  cat "$tmp/tree.err" >&2 || true
  fail "cargo tree --depth 1 failed for minimal,bn254-field-only"
fi
assert_tree_absent "$field_direct_tree" "minimal,bn254-field-only direct deps" \
  "ark-ec ark-serialize ark-groth16 ark-r1cs-std ark-relations genshi-core genshi-math halo2-axiom snark-verifier"
pass "minimal,bn254-field-only keeps only field/hash direct deps and excludes proof backends"

echo "==> 2b. wasm32 target closures (recorded scope)"
scope_wasm_unknown="SKIP (target not installed)"
scope_wasm_wasi="SKIP (target not installed)"
if command -v rustup >/dev/null 2>&1; then
  installed_targets="$(rustup target list --installed 2>/dev/null || true)"
else
  installed_targets=""
fi
for target in wasm32-unknown-unknown wasm32-wasip1; do
  if grep -Fxq "$target" <<<"$installed_targets"; then
    run_tree_closure "$target-default" default "" "$FULL_FORBIDDEN_PACKAGES" --target "$target"
    run_tree_closure "$target-full" no-default "full" "$FULL_FORBIDDEN_PACKAGES" --target "$target"
    run_tree_closure "$target-minimal,plonky3" no-default "minimal,plonky3" "$PREFERRED_FORBIDDEN_PACKAGES" --target "$target"
    run_tree_closure "$target-minimal,zakura" no-default "minimal,zakura" "$PREFERRED_FORBIDDEN_PACKAGES" --target "$target"
    run_tree_closure "$target-groth16-bls12381" no-default "groth16-bls12381" "$BLS_VERIFIER_FORBIDDEN_PACKAGES" --target "$target"
    run_tree_closure "$target-groth16-bls12381-prover" no-default "groth16-bls12381-prover" "$BLS_PROVER_FORBIDDEN_PACKAGES" --target "$target"
    echo "==> cargo check default/full lib closure for $target"
    if ! (cd "$crate_dir" && cargo check --locked --target "$target" --lib) \
      >"$tmp/check-$target.log" 2>&1; then
      tail -n 40 "$tmp/check-$target.log" >&2
      fail "cargo check failed for $target default/full"
    fi
    pass "$target tree closures and cargo check (default/full) passed"
    if [[ "$target" == "wasm32-unknown-unknown" ]]; then
      scope_wasm_unknown="EXECUTED (tree normal+build sets + cargo check default/full)"
    else
      scope_wasm_wasi="EXECUTED (tree normal+build sets + cargo check default/full)"
    fi
  else
    echo "SKIP: target $target is not installed; wasm closure not executed and recorded in scope"
    if [[ "$target" == "wasm32-unknown-unknown" ]]; then
      scope_wasm_unknown="SKIP (target not installed; recorded only)"
    else
      scope_wasm_wasi="SKIP (target not installed; recorded only)"
    fi
  fi
done

echo "==> 3. Compile checks (standard and explicit opt-ins)"
run_check() {
  local label="$1"
  shift
  local log="$tmp/check-${label//[^A-Za-z0-9_.-]/_}.log"
  if ! (cd "$crate_dir" && cargo check --locked --lib "$@") >"$log" 2>&1; then
    tail -n 40 "$log" >&2
    fail "cargo check failed: $label"
  fi
  pass "cargo check: $label"
}
run_check "default/full"
run_check "full" --no-default-features --features full
run_check "minimal,bn254-legacy" --no-default-features --features minimal,bn254-legacy
run_check "full,bn254-legacy" --no-default-features --features full,bn254-legacy
run_check "minimal,bn254-field-only" --no-default-features --features minimal,bn254-field-only

echo "==> 4. BN254 legacy boundary allowlist"
referenced="$tmp/referenced.txt"
allowed="$tmp/allowed.txt"

grep -vE '^[[:space:]]*(#|$)' "$allowlist" | sed 's#^\./##' | sort -u >"$allowed"

(
  cd "$repo_root"
  {
    grep -rlE 'ark_bn254|crate::bn254|halo2curves::bn256|light_poseidon|genshi_core|snark_verifier|bn254_x5' \
      rustcrypto-ffi/src --include='*.rs' || true
    find rustcrypto-ffi/src -type f \( -name '*bn254*' -o -name '*bn256*' \)
  } | sort -u
) >"$referenced"

unexpected="$tmp/unexpected.txt"
comm -23 "$referenced" "$allowed" >"$unexpected"
if [[ -s "$unexpected" ]]; then
  cat "$unexpected" >&2
  fail "new BN254-coupled files are not in ci/bn254_legacy_files.txt"
fi

stale="$tmp/stale.txt"
comm -13 "$referenced" "$allowed" >"$stale"
if [[ -s "$stale" ]]; then
  echo "NOTE: allowlist entries with no current marker (review/cleanup):"
  sed 's/^/  /' "$stale"
fi

count="$(wc -l <"$referenced" | tr -d ' ')"
pass "all $count BN254-coupled source files are allowlisted (frozen surface)"

echo "==> 5. archives.json optional flags"
python3 - "$crate_dir/tools/archives.json" <<'PY'
import json
import pathlib
import sys

config = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
expected_ids = {
    "bn254", "bn254_field", "poseidon", "poseidon2", "groth16",
    "groth16_prover", "plonk_bn254", "halo2_kzg", "halo2_ipa",
}
entries = {entry.get("id"): entry for entry in config.get("algorithms", [])}
missing = sorted(expected_ids - set(entries))
if missing:
    raise SystemExit(f"archives.json missing BN254 entries: {missing}")
not_optional = sorted(
    archive_id for archive_id in expected_ids if entries[archive_id].get("optional") is not True
)
if not_optional:
    raise SystemExit(f"archives.json must mark these optional=true: {not_optional}")
print("archives.json marks all 9 BN254 archives optional=true")
PY
pass "archives.json opt-in flags"

echo "==> 6. Nim umbrella/FFI guards and direct-import failures"
python3 - "$repo_root" <<'PY'
import pathlib
import re
import sys

repo = pathlib.Path(sys.argv[1])
files = [
    repo / "src" / "rustcrypto.nim",
    repo / "src" / "rustcrypto" / "algorithm" / "ffi.nim",
]
legacy_tokens = [
    "groth16_prover", "groth16", "plonk_bn254", "halo2_ipa", "halo2_kzg",
    "halo2", "plonk", "bn254",
]
field_tokens = ["bn254_field", "poseidon2", "poseidon"]


def token_pattern(tokens):
    return re.compile(
        r"(?<![A-Za-z0-9_])("
        + "|".join(re.escape(token) for token in tokens)
        + r")(?![A-Za-z0-9_])"
    )


legacy_re = token_pattern(legacy_tokens)
field_re = token_pattern(field_tokens)
errors = []
for path in files:
    if not path.is_file():
        errors.append(f"missing Nim file: {path}")
        continue
    stack = []  # (indent, condition)
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if stripped.startswith("when "):
            condition = stripped[5:].rstrip()
            if condition.endswith(":"):
                condition = condition[:-1]
            stack.append((indent, condition))
            continue
        if stripped.startswith("elif "):
            condition = stripped[5:].rstrip()
            if condition.endswith(":"):
                condition = condition[:-1]
            if stack and stack[-1][0] == indent:
                stack.pop()
            stack.append((indent, condition))
            continue
        if stripped.startswith("else:"):
            if stack and stack[-1][0] == indent:
                stack.pop()
            stack.append((indent, "__NEGATED_BRANCH__"))
            continue
        if not re.match(r"^(import|export|from)\b", stripped):
            continue
        conditions = " ".join(cond for _, cond in stack)
        if legacy_re.search(stripped):
            if "rustcryptoBn254Legacy" not in conditions:
                errors.append(
                    f"{path}:{lineno}: legacy BN254 import/export outside "
                    f"`when defined(rustcryptoBn254Legacy)` guard: {stripped}"
                )
        if field_re.search(stripped):
            if not (
                "rustcryptoBn254Legacy" in conditions
                or "rustcryptoBn254FieldOnly" in conditions
            ):
                errors.append(
                    f"{path}:{lineno}: BN254 field/hash import/export outside "
                    "`when defined(rustcryptoBn254Legacy)` / "
                    f"`when defined(rustcryptoBn254FieldOnly)` guard: {stripped}"
                )

if errors:
    raise SystemExit("\n".join(errors))
print("Nim umbrella/ffi BN254 imports and exports are guarded by opt-in defines")
PY
pass "Nim umbrella/ffi static guard check"

direct_legacy="$tmp/direct_legacy.nim"
cat > "$direct_legacy" <<'NIM'
import rustcrypto/algorithm/bn254

var point: Bn254G1
doAssert Bn254.isValidG1(point)
NIM

direct_log="$tmp/direct-legacy-no-define.log"
if nim c --hints:off --warnings:off --path:"$repo_root/src" \
  -o:"$tmp/direct-legacy-no-define" "$direct_legacy" >"$direct_log" 2>&1; then
  fail "direct import of algorithm/bn254 without -d:rustcryptoBn254Legacy unexpectedly compiled"
fi
if ! grep -Eq 'rustcryptoBn254Legacy|bn254-legacy|opt-in' "$direct_log"; then
  cat "$direct_log" >&2
  fail "direct legacy import failure lacks the explicit opt-in message"
fi
pass "direct import of legacy module without define fails with explicit opt-in message"

direct_field="$tmp/direct_field.nim"
cat > "$direct_field" <<'NIM'
import std/strutils
import rustcrypto/algorithm/bn254_field

let value = fromHexFr("00".repeat(32))
doAssert Bn254Field.isCanonicalFr(value)
NIM
if nim c --hints:off --warnings:off --path:"$repo_root/src" \
  -o:"$tmp/direct-field-no-define" "$direct_field" >"$tmp/direct-field-no-define.log" 2>&1; then
  fail "direct import of algorithm/bn254_field without an opt-in define unexpectedly compiled"
fi
if ! grep -Eq 'rustcryptoBn254FieldOnly|rustcryptoBn254Legacy|opt-in' \
  "$tmp/direct-field-no-define.log"; then
  cat "$tmp/direct-field-no-define.log" >&2
  fail "direct field-only import failure lacks the explicit opt-in message"
fi
pass "direct import of field/hash module without define fails with explicit opt-in message"

echo "==> 7. Static checks for explicit opt-in CI scripts"
legacy_scripts=(
  ci/test_halo2_wasm.sh
  ci/test_halo2_ipa_wasm.sh
  ci/test_halo2_ipa_msm_wasm.sh
  ci/test_halo2_lookup_probe.sh
  ci/test_poseidon2_halo2_wasm.sh
  ci/test_halo2_ipa_codec_robustness.sh
  ci/benchmarks_branch85.sh
  ci/benchmarks_branch88.sh
  ci/benchmarks_halo2_range_lookup.sh
  ci/benchmarks_halo2_range_lookup_sweep.sh
  ci/halo2_ipa_params_artifacts.sh
)
for script in "${legacy_scripts[@]}"; do
  [[ -f "$repo_root/$script" ]] || fail "missing legacy CI script: $script"
  if ! grep -q 'bn254-legacy' "$repo_root/$script"; then
    fail "$script does not explicitly opt in to bn254-legacy"
  fi
done
for script in ci/test_poseidon1_wasm.sh ci/test_poseidon2_wasm.sh; do
  [[ -f "$repo_root/$script" ]] || fail "missing field-only CI script: $script"
  if ! grep -q 'bn254-field-only' "$repo_root/$script"; then
    fail "$script does not explicitly opt in to bn254-field-only"
  fi
done
for script in ci/test_field_profiles.sh ci/test_field_profiles_c_header.sh ci/test_bn254_legacy_optin.sh; do
  [[ -f "$repo_root/$script" ]] || fail "missing opt-in gate script: $script"
done
grep -q 'rustcryptoBn254FieldOnly' "$repo_root/ci/test_field_profiles.sh" \
  || fail "test_field_profiles.sh must use -d:rustcryptoBn254FieldOnly"
grep -q 'rustcryptoBn254Legacy' "$repo_root/ci/test_bn254_legacy_optin.sh" \
  || fail "test_bn254_legacy_optin.sh must use -d:rustcryptoBn254Legacy"
if ! grep -q 'test_bn254_legacy_optin.sh' "$repo_root/.github/workflows/test.yml"; then
  # R10.4 consolidates the opt-in contract gates into ci/test_contract.sh.
  grep -q 'ci/test_contract.sh' "$repo_root/.github/workflows/test.yml" \
    || fail "test workflow must wire the contract gate (ci/test_contract.sh)"
  [[ -f "$repo_root/ci/test_contract.sh" ]] \
    || fail "test_contract.sh is missing"
  grep -q 'test_bn254_legacy_optin.sh' "$repo_root/ci/test_contract.sh" \
    || fail "ci/test_contract.sh must wire the explicit BN254 opt-in gate"
fi
for needle in 'bn254-legacy' 'bn254-field-only'; do
  grep -q "$needle" "$repo_root/.github/workflows/release.yml" \
    || fail "release workflow must build/upload the $needle opt-in bundle"
done

python3 - "$repo_root" <<'PY'
import pathlib
import sys
import tomllib

repo = pathlib.Path(sys.argv[1])
icp_manifests = [
    "examples/halo2-ipa-external-circuit/Cargo.toml",
    "examples/halo2-ipa-external-circuit-wasm/Cargo.toml",
    "examples/halo2-ipa-external-circuit-ic-verifier/Cargo.toml",
    "examples/halo2-ipa-composite-ic-verifier/Cargo.toml",
    "examples/halo2-ipa-ic-verifier/Cargo.toml",
    "examples/halo2-ipa-poseidon2-ic-verifier/Cargo.toml",
    "examples/poseidon2-ic-hash/Cargo.toml",
]
for relative in icp_manifests:
    path = repo / relative
    if not path.is_file():
        raise SystemExit(f"missing ICP example manifest: {relative}")
    doc = tomllib.loads(path.read_text(encoding="utf-8"))
    deps = doc.get("dependencies", {})
    ffi = deps.get("rustcrypto-ffi")
    if ffi is None:
        # Direct arkworks legacy fixture: it never relies on the default
        # rustcrypto-ffi bundle for BN254.
        continue
    if isinstance(ffi, dict):
        features = ffi.get("features", [])
        if "bn254-legacy" not in features:
            raise SystemExit(
                f"{relative}: rustcrypto-ffi dependency must explicitly enable bn254-legacy"
            )
    else:
        raise SystemExit(f"{relative}: unexpected rustcrypto-ffi dependency form: {ffi!r}")
print("ICP example manifests are explicit opt-in or direct legacy fixtures")
PY
pass "legacy/field-only CI scripts and ICP manifests are explicit opt-in"

echo "==> 8. Standard manifest checks (existing dist/vendor + fresh build)"
python3 - "$repo_root" <<'PY'
import json
import pathlib
import sys

repo = pathlib.Path(sys.argv[1])
forbidden = {
    "bn254", "bn254_field", "poseidon", "poseidon2", "groth16",
    "groth16_prover", "plonk_bn254", "halo2_kzg", "halo2_ipa",
}
candidates = [
    repo / "rustcrypto-ffi" / "dist" / "linux-x86_64" / "release" / "manifest.json",
    repo / "src" / "rustcrypto" / "vendor" / "rustcrypto-ffi" / "linux-x86_64" / "release" / "manifest.json",
]
for path in candidates:
    if not path.is_file():
        continue
    manifest = json.loads(path.read_text(encoding="utf-8"))
    ids = set(manifest.get("archives", {})) | set(manifest.get("algorithms", []))
    bad = sorted(forbidden & ids)
    if bad:
        raise SystemExit(f"{path}: standard manifest contains BN254 archives: {bad}")
    print(f"standard manifest has no BN254 archives: {path}")
PY
pass "existing standard dist/vendor manifests (if present) contain no BN254 archives"

echo "==> Building fresh standard native bundle in temporary profile"
(
  cd "$crate_dir"
  cargo build --locked --release --lib
  staging="$cargo_target_dir/release/librust_crypto_ffi.a"
  [[ -s "$staging" ]] || {
    echo "missing standard staging staticlib: $staging" >&2
    exit 1
  }
  rm -rf "$std_dir"
  mkdir -p "$(dirname "$std_dir")"
  python3 tools/build_archives.py \
    --target linux-x86_64 \
    --profile release \
    --staging "$staging" \
    --output "$std_dir"
)
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$std_dir" linux-x86_64 "$version" release standard
python3 - "$std_dir/manifest.json" <<'PY'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
forbidden = {
    "bn254", "bn254_field", "poseidon", "poseidon2", "groth16",
    "groth16_prover", "plonk_bn254", "halo2_kzg", "halo2_ipa",
}
ids = set(manifest.get("archives", {})) | set(manifest.get("algorithms", []))
bad = sorted(forbidden & ids)
if bad:
    raise SystemExit(f"fresh standard manifest contains BN254 archives: {bad}")
print("fresh standard manifest contains no BN254 archives")
PY

defined_symbols() {
  nm -g --defined-only "$1" 2>/dev/null | awk 'NF > 0 {print $NF}'
}

assert_no_prefix() {
  local binary="$1"
  local prefix="$2"
  local offenders
  offenders="$(defined_symbols "$binary" | grep -E "^${prefix}" || true)"
  if [[ -n "$offenders" ]]; then
    fail "$binary contains forbidden ${prefix}* symbols: $(echo "$offenders" | tr '\n' ' ')"
  fi
}

assert_has_symbol() {
  local binary="$1"
  local symbol="$2"
  if ! defined_symbols "$binary" | grep -qx "$symbol"; then
    fail "$binary is missing defined symbol $symbol"
  fi
}

echo "==> Inspecting standard archive symbols"
for archive in "$std_dir"/*.a; do
  for prefix in \
    rustcrypto_bn254_ \
    rustcrypto_groth16_ \
    rustcrypto_halo2_ \
    rustcrypto_plonk_ \
    rustcrypto_poseidon; do
    assert_no_prefix "$archive" "$prefix"
  done
done
assert_has_symbol "$std_dir/librust_crypto_ffi_sha256.a" rustcrypto_sha256
assert_has_symbol "$std_dir/librust_crypto_ffi_field_profile.a" rustcrypto_field_profile_validate
pass "standard archives contain no BN254/legacy C ABI roots"

echo "==> Building/running fresh standard consumer (umbrella, no manual passL)"
std_consumer_src="$tmp/standard_consumer.nim"
std_consumer="$tmp/standard_consumer"
cat > "$std_consumer_src" <<'NIM'
import std/strutils
import rustcrypto

doAssert sha256Hex("abc") ==
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
let zero: array[32, byte] = default(array[32, byte])
doAssert FieldProfile.validate(fpBn254FrLegacy, zero)
let goldilocks = [1'u8, 0, 0, 0, 0, 0, 0, 0]
doAssert FieldProfile.validate(fpGoldilocks, goldilocks)
doAssert FieldProfile.statusRaw(99'u32, zero) == fpsUnsupportedProfile
echo "standard-ok"
NIM
(
  cd "$repo_root"
  nim c --hints:off --warnings:off \
    -d:rustCryptoProfile="$std_profile" \
    --path:"$repo_root/src" \
    -o:"$std_consumer" "$std_consumer_src"
)
std_output="$("$std_consumer")"
[[ "$std_output" == "standard-ok" ]] || fail "unexpected standard consumer output: $std_output"
for prefix in \
  rustcrypto_bn254_ \
  rustcrypto_groth16_ \
  rustcrypto_halo2_ \
  rustcrypto_plonk_ \
  rustcrypto_poseidon; do
  assert_no_prefix "$std_consumer" "$prefix"
done
assert_has_symbol "$std_consumer" rustcrypto_sha256
assert_has_symbol "$std_consumer" rustcrypto_field_profile_validate
pass "standard Nim umbrella consumer links and has no BN254/legacy roots"

echo "==> Standard manifest rejects legacy resolver/import/link"
resolver_log="$tmp/resolver-standard-legacy.log"
if nim r --hints:off --warnings:off \
  "$repo_root/src/rustcrypto/tools/resolve_rustcrypto_ffi.nim" \
  --link-table --profile="$std_profile" --algorithm=bn254 linux-x86_64 \
  >"$resolver_log" 2>&1; then
  fail "resolver resolved legacy archive bn254 against the standard manifest"
fi
grep -q 'bn254' "$resolver_log" || {
  cat "$resolver_log" >&2
  fail "resolver failure for bn254 did not mention bn254"
}

link_log="$tmp/link-standard-legacy.log"
if nim c --hints:off --warnings:off \
  -d:rustcryptoBn254Legacy \
  -d:rustCryptoProfile="$std_profile" \
  --path:"$repo_root/src" \
  -o:"$tmp/link-standard-legacy" "$direct_legacy" >"$link_log" 2>&1; then
  fail "legacy consumer compiled against the standard manifest unexpectedly"
fi
grep -q 'bn254' "$link_log" || {
  cat "$link_log" >&2
  fail "legacy compile against standard manifest did not fail on bn254 archive"
}
pass "standard manifest fails legacy link resolution"

echo "==> Staging standard tarball (policy standard) and inspecting listing"
stage_root="$tmp/standard-stage/dist"
mkdir -p "$stage_root/linux-x86_64"
cp -a "$std_dir" "$stage_root/linux-x86_64/release"
bash "$repo_root/ci/stage_rustcrypto_ffi_release.sh" \
  "$stage_root" linux-x86_64 "$version" standard >/dev/null
std_tarball="$stage_root/rustcrypto-ffi-v${version}-linux-x86_64.tar.gz"
[[ -s "$std_tarball" && -s "$std_tarball.sha256" ]] \
  || fail "standard release tarball staging failed"
tar -tzf "$std_tarball" > "$tmp/standard-listing.txt"
for archive_id in bn254 bn254_field poseidon poseidon2 groth16 groth16_prover plonk_bn254 halo2_kzg halo2_ipa; do
  if grep -Fqx "linux-x86_64/release/librust_crypto_ffi_${archive_id}.a" \
    "$tmp/standard-listing.txt"; then
    fail "standard tarball contains forbidden BN254 archive $archive_id"
  fi
done
grep -Fqx "linux-x86_64/release/librust_crypto_ffi_field_profile.a" \
  "$tmp/standard-listing.txt" || fail "standard tarball missing field_profile archive"
grep -Fqx "linux-x86_64/release/librust_crypto_ffi_sha256.a" \
  "$tmp/standard-listing.txt" || fail "standard tarball missing sha256 archive"
pass "standard tarball listing contains no BN254 archives"

echo "==> 9. Explicit BN254 legacy/field-only opt-in gate"
bash "$repo_root/ci/test_bn254_legacy_optin.sh"
pass "opt-in legacy and field-only bundles, tarballs, and Nim consumers passed"

echo "==> 10. Optional preferred-profile KAT suites"
if [[ "${RUN_PROFILE_TESTS:-0}" == "1" ]]; then
  (
    cd "$crate_dir"
    cargo test --locked --no-default-features --features plonky3 --lib plonky3
    cargo test --locked --no-default-features --features zakura --lib zakura
    cargo test --locked --no-default-features \
      --features groth16-bls12381-prover --lib groth16
  )
  pass "preferred-profile KAT suites (Goldilocks / Pasta / BLS hash-reject)"
else
  echo "SKIP: profile KAT suites (set RUN_PROFILE_TESTS=1)"
fi

scope_icp="NOT EXECUTED HERE (ICP runtime is outside the Nim/WASI/Bare test platform; opt-in metadata checked statically)"
scope_macos="NOT EXECUTED ON THIS HOST (release workflow validates standard/legacy/field-only macOS assets)"
scope_summary="$(cat <<EOF
BN254 migration priority (Stage C) verification scope
- linux-x86_64 native: EXECUTED (feature closure, compile checks, standard bundle/consumer/tarball, opt-in legacy/field-only bundle/tarball/consumer)
- macos-arm64: $scope_macos
- wasm32-unknown-unknown: $scope_wasm_unknown
- wasm32-wasip1: $scope_wasm_wasi
- ICP verify-only: $scope_icp
EOF
)"
printf '%s\n' "$scope_summary"
if [[ -n "${MIGRATION_PRIORITY_SUMMARY:-}" ]]; then
  mkdir -p "$(dirname "$MIGRATION_PRIORITY_SUMMARY")"
  printf '%s\n' "$scope_summary" >>"$MIGRATION_PRIORITY_SUMMARY"
fi

echo "==> Migration priority gate passed"
