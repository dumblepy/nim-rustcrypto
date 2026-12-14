#!/usr/bin/env bash
# Branch 124 / ADR-0114: migration priority gate.
#
# Policy:
#   1. BN254 abolition is the top priority. New BN254 coupling is blocked.
#   2. Goldilocks (Plonky3) and Pasta (Zakura) are the preferred migration
#      targets and must not pull ark-bn254 or the legacy BN254 proof modules.
#   3. BLS12-381/Groth16 is a fallback, opt-in profile. It must not pull
#      ark-bn254 either. BLS hash gadgets remain unsupported (ADR-0113).
#
# This script is intentionally dependency-light: it reads Cargo metadata via
# `cargo tree` and the checked-in allowlist. Set RUN_PROFILE_TESTS=1 to also
# run the preferred-profile KAT suites (slower).
#
# Usage:
#   ci/test_migration_priority.sh
#   RUN_PROFILE_TESTS=1 ci/test_migration_priority.sh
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

tmp="$(mktemp -d "${TMPDIR:-/tmp}/migration-priority.XXXXXX")"
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT

echo "==> 1. Preferred profiles must be BN254-free"
for features in "minimal,plonky3" "minimal,zakura" "minimal,groth16-bls12381"; do
  tree_file="$tmp/tree-${features//,/-}.txt"
  (
    cd "$crate_dir"
    cargo tree --locked --no-default-features --features "$features" -e normal
  ) >"$tree_file" 2>"$tmp/tree.err" || {
    cat "$tmp/tree.err" >&2
    fail "cargo tree failed for features: $features"
  }
  if grep -qE '(^|[^a-z0-9_-])ark-bn254([^a-z0-9_-]|$)' "$tree_file"; then
    fail "features '$features' enable ark-bn254"
  fi
  pass "features '$features' do not enable ark-bn254"
done

echo "==> 2. BLS fallback stays opt-in (not default / not in full)"
python3 - "$crate_dir/Cargo.toml" <<'PY'
import sys, tomllib

with open(sys.argv[1], "rb") as f:
    features = tomllib.load(f)["features"]

if "groth16-bls12381" in features.get("default", []):
    raise SystemExit("FAIL: groth16-bls12381 is in default features")
if "groth16-bls12381" in features.get("full", []):
    raise SystemExit("FAIL: groth16-bls12381 is in full features")
if "bn254-legacy" not in features:
    raise SystemExit("FAIL: missing bn254-legacy feature boundary (ADR-0114 Stage B)")
if "bn254-legacy" not in features.get("full", []):
    raise SystemExit("FAIL: full no longer includes bn254-legacy (update ADR-0114 Stage C)")
for name in ("plonky3", "zakura", "groth16-bls12381"):
    entries = features.get(name)
    if entries is None:
        raise SystemExit(f"FAIL: missing feature {name}")
    bad = [e for e in entries if "bn254" in e.lower()]
    if bad:
        raise SystemExit(f"FAIL: feature {name} includes BN254 dependency: {bad}")
print("PASS: BLS fallback is opt-in; preferred features are BN254-free; bn254-legacy boundary exists")
PY

echo "==> 2b. bn254-legacy boundary compiles as an explicit opt-in"
(
  cd "$crate_dir"
  cargo check --locked --lib --no-default-features --features minimal,bn254-legacy
) >"$tmp/bn254-legacy-check.log" 2>&1 || {
  cat "$tmp/bn254-legacy-check.log" >&2
  fail "minimal,bn254-legacy does not compile"
}
pass "minimal,bn254-legacy compiles (legacy is usable as an explicit opt-in)"

echo "==> 3. BN254 legacy boundary allowlist"
referenced="$tmp/referenced.txt"
allowed="$tmp/allowed.txt"

grep -vE '^[[:space:]]*(#|$)' "$allowlist" | sed 's#^\./##' | sort -u >"$allowed"

# Code-level BN254 coupling markers. Comments that merely mention BN254 are
# not matched; these tokens correspond to real dependency edges.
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
pass "all $count BN254-coupled source files are allowlisted"

echo "==> 4. Optional preferred-profile KAT suites"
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

echo "==> Migration priority gate passed"
