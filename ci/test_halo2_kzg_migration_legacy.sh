#!/usr/bin/env bash
# K5 legacy Halo2 KZG/BN254 SHPLONK Rust regression gate.
#
# Runs the historical legacy Rust suites with an explicit bn254-legacy opt-in
# and verifies every suite actually executed and passed at least one test:
#   - lib unit tests filtered by `halo2`
#   - halo2_multi_fixture integration test
#   - halo2_robustness integration test
#   - halo2_kzg_migration integration test (old/new cross-profile isolation)
#
# Fail-closed: missing tools, cargo failure, 0 passed, ignored/failed tests, or
# malformed output are errors. No default features are used; the legacy profile
# must be requested explicitly with full,bn254-legacy.
set -euo pipefail

fail() {
  echo "test_halo2_kzg_migration_legacy: ERROR: $*" >&2
  exit 1
}

for tool in cargo rustc; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    fail "required tool not found on PATH: $tool"
  fi
done

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
[[ -d "$crate_dir" ]] || fail "rustcrypto-ffi directory is missing: $crate_dir"

cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir" || fail "failed to create CARGO_TARGET_DIR: $cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"
echo "CARGO_TARGET_DIR: $CARGO_TARGET_DIR"

tmp_base="/tmp/opencode"
mkdir -p "$tmp_base" || fail "failed to create temporary base directory: $tmp_base"
work_dir="$(mktemp -d "$tmp_base/halo2-kzg-migration.XXXXXX")" || \
  fail "failed to create temporary workspace under $tmp_base"
cleanup() {
  local status=$?
  rm -rf -- "$work_dir"
  exit "$status"
}
trap cleanup EXIT

cd "$crate_dir" || fail "failed to change directory to $crate_dir"

legacy_test_args=(
  --locked
  --no-default-features
  --features full,bn254-legacy
)

declare -a summary=()

# Run one cargo test suite, require exit 0 and at least one passed test, and
# fail closed on any failed, ignored, malformed, or zero-test result line.
run_suite() {
  local label="$1"
  shift
  local log_file="$work_dir/${label}.log"
  echo "==> cargo test ($label): cargo test ${legacy_test_args[*]} $*"
  if ! cargo test "${legacy_test_args[@]}" "$@" 2>&1 | tee "$log_file"; then
    fail "cargo test failed for $label"
  fi

  local passed
  passed="$(awk '
    /^test result: FAILED/ { bad = 1 }
    /^test result: ok\./ {
      if ($4 !~ /^[0-9]+$/ || $6 !~ /^[0-9]+$/ || $8 !~ /^[0-9]+$/) {
        bad = 1
      } else {
        passed += $4
        failed += $6
        ignored += $8
      }
      lines += 1
    }
    END {
      if (bad || failed > 0 || ignored > 0 || lines == 0 || passed <= 0) {
        print "INVALID"
      } else {
        print passed
      }
    }
  ' "$log_file")" || fail "failed to parse test output for $label"

  if [[ "$passed" == "INVALID" || ! "$passed" =~ ^[0-9]+$ || "$passed" -le 0 ]]; then
    fail "$label: expected 'test result: ok' with >0 passed and 0 failed/ignored tests"
  fi

  echo "PASS: $label: $passed passed"
  summary+=("$label: $passed passed")
}

run_suite "lib_halo2" --lib halo2
run_suite "halo2_multi_fixture" --test halo2_multi_fixture
run_suite "halo2_robustness" --test halo2_robustness
run_suite "halo2_kzg_migration" --test halo2_kzg_migration

echo "PASS: Halo2 KZG/BN254 legacy migration Rust gate (features=full,bn254-legacy, locked)"
echo "  rustc: $(rustc --version)"
echo "  cargo: $(cargo --version)"
for entry in "${summary[@]}"; do
  echo "  $entry"
done
