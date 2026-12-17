#!/usr/bin/env bash
# Plonky3 external-AIR application regression (native Nim / Rust / bundles).
#
# Usage: ci/test_plonky3_application.sh [output-dir]
#
# This is the application-profile sibling of ci/test_plonky3.sh. It exercises
# the external AIR crate, generates the shared native fixtures, runs the Nim
# application suites, and audits both the prover and verify-only application
# bundles.
#
# All generated reports/fixtures/binaries live under the output directory. The
# existing ci/build_plonky3_application_bundle.sh keeps its own dist output by
# design; only the copied manifests/checksums/symbol audits are consumed here.
#
# Environment:
#   CARGO_TARGET_DIR  override the shared Cargo target directory.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"

if [[ $# -ge 1 ]]; then
  out_dir="$1"
else
  out_dir="$(mktemp -d "${TMPDIR:-/tmp}/plonky3-application.XXXXXX")"
fi
mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd)"

cleanup_plonky3_application() {
  local status=$?
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup_plonky3_application EXIT

# Hold the shared archive workspace lock for the entire application gate:
# bundle builds, dev tests, fresh consumers, tamper checks and symbol audits.
if ! shared_archive_lock_acquire "$repo_root"; then
  echo "test_plonky3_application: ERROR: failed to acquire shared archive lock" >&2
  exit 1
fi

cargo_target="${CARGO_TARGET_DIR:-$out_dir/cargo-target}"
mkdir -p "$cargo_target"
cargo_target="$(cd "$cargo_target" && pwd)"
export CARGO_TARGET_DIR="$cargo_target"

report="$out_dir/report.txt"
: > "$report"
report_line() {
  echo "$*" | tee -a "$report"
}

report_line "plonky3 application CI"
report_line "repo=$repo_root"
report_line "out=$out_dir"

# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------
write_env_value() {
  local key="$1"
  shift
  if command -v "$1" >/dev/null 2>&1; then
    echo "$key=$("$@" 2>&1 | head -n 1)"
  else
    echo "$key=not found"
  fi
}

{
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  write_env_value rustc rustc --version
  write_env_value cargo cargo --version
  write_env_value nim nim --version
  echo "uname=$(uname -a)"
} > "$out_dir/environment.txt"

# ---------------------------------------------------------------------------
# Framework boundary gate
# ---------------------------------------------------------------------------
echo "==> Plonky3 framework boundary audit"
if bash "$repo_root/ci/test_plonky3_framework_boundary.sh" \
  "$out_dir/framework-boundary" >"$out_dir/framework-boundary.log" 2>&1; then
  cp "$out_dir/framework-boundary/framework-boundary-report.txt" \
    "$out_dir/framework-boundary-report.txt"
  report_line "PASS framework-boundary"
else
  cat "$out_dir/framework-boundary.log" >&2
  report_line "FAIL framework-boundary"
  exit 1
fi

# ---------------------------------------------------------------------------
# Rust library and external application crate
# ---------------------------------------------------------------------------
echo "==> Rust library tests (plonky3)"
(
  cd "$repo_root/rustcrypto-ffi"
  cargo test --locked --release --features plonky3 --lib plonky3
)
report_line "PASS rust-library-plonky3"

# `--lib plonky3` only runs in-crate unit tests; the Goldilocks PRF integration
# tests live in `tests/` and were never connected to this gate. Run both
# targets explicitly with the same feature set the library tests use.
echo "==> Rust PRF integration tests (plonky3)"
(
  cd "$repo_root/rustcrypto-ffi"
  cargo test --locked --release --no-default-features --features plonky3 \
    --test plonky3_prf 2>&1 | tee "$out_dir/rust-plonky3-prf.txt"
)
grep -Eq 'test result: ok\. [1-9][0-9]* passed' "$out_dir/rust-plonky3-prf.txt"
report_line "PASS rust-integration-plonky3-prf"

echo "==> Rust PRF independent KAT (plonky3)"
(
  cd "$repo_root/rustcrypto-ffi"
  cargo test --locked --release --no-default-features --features plonky3 \
    --test plonky3_prf_independent_kat 2>&1 \
    | tee "$out_dir/rust-plonky3-prf-independent-kat.txt"
)
grep -Eq 'test result: ok\. [1-9][0-9]* passed' \
  "$out_dir/rust-plonky3-prf-independent-kat.txt"
report_line "PASS rust-integration-plonky3-prf-independent-kat"

echo "==> External AIR crate tests (prover)"
(
  cd "$repo_root/rustcrypto-ffi"
  cargo test --locked --release \
    --manifest-path "$repo_root/examples/plonky3-external-air/Cargo.toml" \
    2>&1 | tee "$out_dir/external-air-prover-tests.txt"
)
grep -Eq 'test result: ok\. [1-9][0-9]* passed' \
  "$out_dir/external-air-prover-tests.txt"
report_line "PASS external-air-prover-tests"

echo "==> External AIR crate tests (verify-only)"
(
  cd "$repo_root/rustcrypto-ffi"
  cargo test --locked --release \
    --manifest-path "$repo_root/examples/plonky3-external-air/Cargo.toml" \
    --features verify-only 2>&1 | tee "$out_dir/external-air-verify-only-tests.txt"
)
grep -Eq 'test result: ok\. [1-9][0-9]* passed' \
  "$out_dir/external-air-verify-only-tests.txt"
report_line "PASS external-air-verify-only-tests"

echo "==> Generate shared fixtures"
fixtures="$out_dir/fixtures"
mkdir -p "$fixtures"
# Deterministic witness copies for the Nim prover smoke live in a separate
# transient directory. The shared proof/public fixture set stays witness-free.
witnesses="$out_dir/witnesses"
mkdir -p "$witnesses"
(
  cd "$repo_root/rustcrypto-ffi"
  cargo run --locked --release \
    --manifest-path "$repo_root/examples/plonky3-external-air/Cargo.toml" \
    --example fixtures -- "$fixtures" "$witnesses"
)
for fixture in deposit.proof deposit.public spend.proof spend.public \
  spend_u128.proof spend_u128.public \
  spend_u128_prf.proof spend_u128_prf.public \
  prf_unit.proof prf_unit.public; do
  if [[ ! -s "$fixtures/$fixture" ]]; then
    echo "missing or empty fixture: $fixtures/$fixture" >&2
    exit 1
  fi
done
for witness in spend_u128 spend_u128_prf prf_unit; do
  if [[ ! -s "$witnesses/$witness.witness" ]]; then
    echo "missing or empty witness fixture: $witnesses/$witness.witness" >&2
    exit 1
  fi
done
(
  cd "$fixtures"
  sha256sum deposit.proof deposit.public spend.proof spend.public \
    spend_u128.proof spend_u128.public \
    spend_u128_prf.proof spend_u128_prf.public \
    prf_unit.proof prf_unit.public
) > "$out_dir/fixtures-sha256.txt"
report_line "PASS fixtures"

# ---------------------------------------------------------------------------
# Application bundles
# ---------------------------------------------------------------------------
assert_manifest_symbol() {
  local manifest="$1"
  local symbol="$2"
  local mode="$3"
  python3 - "$manifest" "$symbol" "$mode" <<'PY'
import json
import sys

manifest, symbol, mode = sys.argv[1:4]
with open(manifest, "r", encoding="utf-8") as handle:
    data = json.load(handle)

owners = data.get("symbolOwners") or {}
if not isinstance(owners, dict):
    owners = {}
archive_symbols = set()
for archive in (data.get("archives") or {}).values():
    if isinstance(archive, dict):
        for name in archive.get("symbols") or []:
            archive_symbols.add(name)

owner = owners.get(symbol)
listed = owner is not None or symbol in archive_symbols
location = f"owner={owner}" if owner is not None else "archive symbol list"

if mode == "require":
    if not listed:
        print(f"{manifest}: required symbol {symbol} is not listed", file=sys.stderr)
        raise SystemExit(1)
    print(f"{manifest}: requires {symbol} ({location})")
elif mode == "forbid":
    if listed:
        print(
            f"{manifest}: forbidden symbol {symbol} is listed ({location})",
            file=sys.stderr,
        )
        raise SystemExit(1)
    print(f"{manifest}: correctly omits {symbol}")
else:
    raise SystemExit(f"unknown manifest assertion mode: {mode}")
PY
}

echo "==> Build prover application bundle (example wrapper)"
prover_bundle="$(
  bash "$repo_root/ci/build_plonky3_example_bundle.sh" linux-x86_64 prover \
    | tail -n 1
)"
test -s "$prover_bundle/manifest.json"
test -s "$prover_bundle/archive-sha256.txt"
cp "$prover_bundle/manifest.json" "$out_dir/manifest-prover.json"
cp "$prover_bundle/archive-sha256.txt" "$out_dir/sha256-prover.txt"
cp "$prover_bundle/symbols-plonky3_app.txt" "$out_dir/symbols-prover.txt"
assert_manifest_symbol "$out_dir/manifest-prover.json" \
  rustcrypto_plonky3_app_prove require
# Rust is the source of truth for the profile/wire constants. The Nim wrapper
# verifies these at runtime; the bundle must export them in both modes.
for sym in rustcrypto_plonky3_app_profile_id \
  rustcrypto_plonky3_app_profile_revision \
  rustcrypto_plonky3_app_header_len \
  rustcrypto_plonky3_app_digest_len \
  rustcrypto_plonky3_app_max_public_fields; do
  grep -q "$sym" "$out_dir/symbols-prover.txt"
done
report_line "PASS bundle-prover"

echo "==> Build verify-only application bundle (example wrapper)"
verify_bundle="$(
  bash "$repo_root/ci/build_plonky3_example_bundle.sh" linux-x86_64 verify-only \
    | tail -n 1
)"
test -s "$verify_bundle/manifest.json"
test -s "$verify_bundle/archive-sha256.txt"
cp "$verify_bundle/manifest.json" "$out_dir/manifest-verify-only.json"
cp "$verify_bundle/archive-sha256.txt" "$out_dir/sha256-verify-only.txt"
cp "$verify_bundle/symbols-plonky3_app.txt" "$out_dir/symbols-verify-only.txt"
assert_manifest_symbol "$out_dir/manifest-verify-only.json" \
  rustcrypto_plonky3_app_prove forbid
for sym in rustcrypto_plonky3_app_profile_id \
  rustcrypto_plonky3_app_profile_revision \
  rustcrypto_plonky3_app_header_len \
  rustcrypto_plonky3_app_digest_len \
  rustcrypto_plonky3_app_max_public_fields; do
  grep -q "$sym" "$out_dir/symbols-verify-only.txt"
done
report_line "PASS bundle-verify-only"

# ---------------------------------------------------------------------------
# Nim application wrapper
# ---------------------------------------------------------------------------
nim_test="$repo_root/tests/algorithm/test_plonky3_app.nim"
if [[ -f "$nim_test" ]]; then
  echo "==> Nim application wrapper"
  (
    cd "$repo_root"
    PLONKY3_APP_FIXTURES="$fixtures" \
      nim c -r --hints:off --warnings:off --path:src \
      --path:examples/plonky3-external-air/nim \
      -d:rustCryptoProfile=plonky3-app \
      -d:rustcryptoTestProfile=plonky3-app \
      -d:rustcryptoTestEntrypoint=plonky3_app_suite \
      -o:"$out_dir/test_plonky3_app" \
      tests/algorithm/test_plonky3_app.nim
  ) 2>&1 | tee "$out_dir/nim-test.txt"
  python3 "$repo_root/ci/validate_test_cases.py" --target native --profile plonky3-app \
    --entry plonky3_app_suite --log "$out_dir/nim-test.txt"
  report_line "PASS nim-application"
else
  echo "FAIL: tests/algorithm/test_plonky3_app.nim is required but missing." \
    | tee "$out_dir/nim-test.txt"
  report_line "FAIL nim-application (tests/algorithm/test_plonky3_app.nim missing)"
  exit 1
fi

# Typed (distinct Proof/PublicInputs/Digest) API surface. This is a separate
# compile/run target so a break in the type-first wrappers is not masked by the
# byte-buffer regression above.
nim_typed_test="$repo_root/tests/algorithm/test_plonky3_app_typed.nim"
if [[ -f "$nim_typed_test" ]]; then
  echo "==> Nim typed application wrapper"
  (
    cd "$repo_root"
    nim c -r --hints:off --warnings:off --path:src \
      --path:examples/plonky3-external-air/nim \
      -d:rustCryptoProfile=plonky3-app \
      -d:rustcryptoTestProfile=plonky3-app \
      -d:rustcryptoTestEntrypoint=plonky3_app_typed_suite \
      -o:"$out_dir/test_plonky3_app_typed" \
      tests/algorithm/test_plonky3_app_typed.nim
  ) 2>&1 | tee "$out_dir/nim-typed-test.txt"
  python3 "$repo_root/ci/validate_test_cases.py" --target native --profile plonky3-app \
    --entry plonky3_app_typed_suite --log "$out_dir/nim-typed-test.txt"
  report_line "PASS nim-application-typed"
else
  echo "FAIL: tests/algorithm/test_plonky3_app_typed.nim is required but missing." \
    | tee "$out_dir/nim-typed-test.txt"
  report_line "FAIL nim-application-typed (test file missing)"
  exit 1
fi

# Real prove/verify for the P1 AIR 6/8/9 registry. This is a separate binary so
# a break in the descriptor-bound proving path is not masked by the byte-buffer
# regression above. The archive comes from the manifest link; no --passL.
nim_air_prf_smoke="$repo_root/examples/plonky3-external-air/nim/air_prf_smoke.nim"
if [[ -f "$nim_air_prf_smoke" ]]; then
  echo "==> Nim P1 AIR 6/8/9 real prove/verify smoke"
  (
    cd "$repo_root"
    PLONKY3_APP_FIXTURES="$fixtures" \
      PLONKY3_APP_WITNESSES="$witnesses" \
      nim c -r --hints:off --warnings:off --path:src \
      --path:examples/plonky3-external-air/nim \
      -d:rustCryptoProfile=plonky3-app \
      -d:rustcryptoTestProfile=plonky3-app \
      -d:rustcryptoTestEntrypoint=air_prf_smoke \
      -o:"$out_dir/test_plonky3_app_air_prf_smoke" \
      examples/plonky3-external-air/nim/air_prf_smoke.nim
  ) 2>&1 | tee "$out_dir/nim-air-prf-smoke.txt"
  python3 "$repo_root/ci/validate_test_cases.py" --target native --profile plonky3-app \
    --entry air_prf_smoke --log "$out_dir/nim-air-prf-smoke.txt"
  report_line "PASS nim-application-air-prf-smoke"
else
  echo "FAIL: $nim_air_prf_smoke is required but missing." \
    | tee "$out_dir/nim-air-prf-smoke.txt"
  report_line "FAIL nim-application-air-prf-smoke (test file missing)"
  exit 1
fi

# Generic provider / cap contract. This test uses synthetic providers and does
# not need a second Rust archive, so it stays a separate compile/run target.
nim_provider_test="$repo_root/tests/algorithm/test_plonky3_app_provider.nim"
if [[ -f "$nim_provider_test" ]]; then
  echo "==> Nim generic provider / cap contract"
  (
    cd "$repo_root"
    nim c -r --hints:off --warnings:off --path:src \
      -d:rustcryptoTestProfile=plonky3-app \
      -d:rustcryptoTestEntrypoint=plonky3_app_provider_suite \
      -o:"$out_dir/test_plonky3_app_provider" \
      tests/algorithm/test_plonky3_app_provider.nim
  ) 2>&1 | tee "$out_dir/nim-provider-test.txt"
  python3 "$repo_root/ci/validate_test_cases.py" --target native --profile plonky3-app \
    --entry plonky3_app_provider_suite --log "$out_dir/nim-provider-test.txt"
  report_line "PASS nim-application-provider"
else
  echo "FAIL: tests/algorithm/test_plonky3_app_provider.nim is required but missing." \
    | tee "$out_dir/nim-provider-test.txt"
  report_line "FAIL nim-application-provider (test file missing)"
  exit 1
fi

# Import coexistence: generic backend + example provider + typed example in
# one translation unit. It uses the prover archive built above.
nim_coexistence_test="$repo_root/tests/algorithm/test_plonky3_app_coexistence.nim"
[[ -f "$nim_coexistence_test" ]] \
  || { echo "FAIL: $nim_coexistence_test is required but missing." >&2; exit 1; }
echo "==> Nim generic/example import coexistence"
(
  cd "$repo_root"
  nim c -r --hints:off --warnings:off --path:src \
    --path:examples/plonky3-external-air/nim \
    -d:rustCryptoProfile=plonky3-app \
    -d:rustcryptoTestProfile=plonky3-app \
    -d:rustcryptoTestEntrypoint=plonky3_app_coexistence_suite \
    -o:"$out_dir/test_plonky3_app_coexistence" \
    tests/algorithm/test_plonky3_app_coexistence.nim
) 2>&1 | tee "$out_dir/nim-coexistence-test.txt"
python3 "$repo_root/ci/validate_test_cases.py" --target native --profile plonky3-app \
    --entry plonky3_app_coexistence_suite --log "$out_dir/nim-coexistence-test.txt"
  report_line "PASS nim-application-coexistence"

# Explicit example provider; verify-only archive. The test asserts the prover
# hook and raw prove declaration are absent at compile time.
nim_verify_only_test="$repo_root/tests/algorithm/test_plonky3_app_verify_only.nim"
[[ -f "$nim_verify_only_test" ]] \
  || { echo "FAIL: $nim_verify_only_test is required but missing." >&2; exit 1; }
echo "==> Nim verify-only capability"
(
  cd "$repo_root"
  PLONKY3_APP_FIXTURES="$fixtures" \
    nim c -r --hints:off --warnings:off --path:src \
    --path:examples/plonky3-external-air/nim \
    -d:rustCryptoProfile=plonky3-app-verify-only \
    -d:rustcryptoTestProfile=plonky3-app-verify-only \
    -d:rustcryptoTestEntrypoint=plonky3_app_verify_only_suite \
    -o:"$out_dir/test_plonky3_app_verify_only" \
    tests/algorithm/test_plonky3_app_verify_only.nim
) 2>&1 | tee "$out_dir/nim-verify-only-test.txt"
command -v nm >/dev/null 2>&1 \
  || { echo "FAIL: nm is required for the verify-only symbol audit." >&2; exit 1; }
if nm -g "$out_dir/test_plonky3_app_verify_only" \
  | grep -q 'rustcrypto_plonky3_app_prove'; then
  echo "FAIL: verify-only Nim binary references rustcrypto_plonky3_app_prove" >&2
  exit 1
fi
python3 "$repo_root/ci/validate_test_cases.py" --target native --profile plonky3-app-verify-only \
    --entry plonky3_app_verify_only_suite --log "$out_dir/nim-verify-only-test.txt"
  report_line "PASS nim-application-verify-only"

# Removed compatibility module paths, old type names and missing example
# archive fail-closed checks.
echo "==> Nim removed application API isolation"
bash "$repo_root/ci/test_plonky3_removed_nim_api.sh" "$out_dir/app-contracts" \
  > "$out_dir/app-contracts.log" 2>&1
cp "$out_dir/app-contracts/removed-nim-api-report.txt" \
  "$out_dir/app-contracts-report.txt"
report_line "PASS nim-application-contracts"

# ---------------------------------------------------------------------------
# Minimal dependency graph / wasm size audit
# ---------------------------------------------------------------------------
echo "==> Minimal dependency graph audit"
bash "$repo_root/ci/test_plonky3_minimal_deps.sh" "$out_dir/minimal-deps" \
  > "$out_dir/minimal-deps.log" 2>&1
cp "$out_dir/minimal-deps/minimal-deps-report.txt" "$out_dir/minimal-deps-report.txt"
report_line "PASS minimal-deps"

echo "==> Fresh consumer bundle install"
bash "$repo_root/ci/test_plonky3_fresh_consumer.sh" "$out_dir/fresh-consumer" \
  > "$out_dir/fresh-consumer.log" 2>&1
cp "$out_dir/fresh-consumer/fresh-consumer-report.txt" "$out_dir/fresh-consumer-report.txt"
report_line "PASS fresh-consumer"

echo "==> Manifest checksum fail-closed (tamper)"
bash "$repo_root/ci/test_plonky3_bundle_tamper.sh" "$out_dir/tamper" \
  > "$out_dir/tamper.log" 2>&1
cp "$out_dir/tamper/tamper-report.txt" "$out_dir/tamper-report.txt"
report_line "PASS bundle-tamper"

echo "==> Independent fresh AIR consumer (different AIR id/revision/schema)"
bash "$repo_root/ci/test_plonky3_fresh_air_consumer.sh" \
  "$out_dir/fresh-air-consumer" > "$out_dir/fresh-air-consumer.log" 2>&1
cp "$out_dir/fresh-air-consumer/fresh-air-consumer-report.txt" \
  "$out_dir/fresh-air-consumer-report.txt"
report_line "PASS fresh-air-consumer"

# ---------------------------------------------------------------------------
# External Git dependency consumer (published commit only)
# ---------------------------------------------------------------------------
git_consumer_sha="${PLONKY3_EXTERNAL_GIT_SHA:-${PLONKY3_GIT_CONSUMER_SHA:-}}"
if [[ -n "$git_consumer_sha" ]]; then
  echo "==> External Git consumer ($git_consumer_sha)"
  if bash "$repo_root/ci/test_plonky3_external_git_consumer.sh" \
    "$git_consumer_sha" "$out_dir/external-git-consumer" \
    > "$out_dir/external-git-consumer.log" 2>&1; then
    cp "$out_dir/external-git-consumer/git-consumer-report.txt" \
      "$out_dir/external-git-consumer-report.txt"
    report_line "PASS external-git-consumer"
  else
    cat "$out_dir/external-git-consumer.log" >&2
    report_line "FAIL external-git-consumer"
    exit 1
  fi
else
  echo "SKIP: external Git consumer requires a published full SHA; set PLONKY3_EXTERNAL_GIT_SHA. Local uncommitted work is covered by ci/test_plonky3_fresh_air_consumer.sh." \
    | tee "$out_dir/external-git-consumer.log"
  report_line "SKIP external-git-consumer (PLONKY3_EXTERNAL_GIT_SHA not set; path-based fresh consumer tests used)"
fi

echo "plonky3 application CI passed; reports in $out_dir"
report_line "DONE"
