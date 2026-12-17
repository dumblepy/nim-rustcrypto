#!/usr/bin/env bash
# Compile-negative/positive isolation for the removed Nim application API.
#
# Usage: ci/test_plonky3_removed_nim_api.sh [output-dir]
#
# Mandatory checks (never SKIP):
#   * the two obsolete library modules are physically absent;
#   * the generic provider test compiles with only `--path:src`;
#   * the removed imports fail with a module-not-found diagnostic, with and
#     without the example Nim path;
#   * AppPlonky3Stark / Plonky3AppCompatProvider / AppCompatBackend are
#     undeclared while the generic/example positive control compiles;
#   * an explicit example-provider import fails closed when the selected
#     profile has no `plonky3_app` archive (no silent fallback).
#
# Environment-dependent checks (explicit SKIP if the bundle is absent):
#   * the example provider compiles with `--path:examples/plonky3-external-air/nim`;
#   * verify-only exposes inspect/verify/validate but not the prove hook or
#     `rustcrypto_plonky3_app_prove` symbol.
#
# This script builds no archive. It uses the existing linux-x86_64 example
# bundle if present and never modifies the checkout.
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"
if [[ $# -gt 1 ]]; then
  echo "usage: $0 [output-dir]" >&2
  exit 2
fi
if [[ $# -eq 1 ]]; then
  out_dir="$1"
else
  out_dir="$(mktemp -d "${TMPDIR:-/tmp}/plonky3-removed-nim-api.XXXXXX")"
fi
mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd -P)"

cleanup_removed_api() {
  local status=$?
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup_removed_api EXIT
if ! shared_archive_lock_acquire "$repo_root"; then
  echo "plonky3 removed Nim application API isolation: cannot acquire shared archive lock" >&2
  exit 1
fi

report="$out_dir/removed-nim-api-report.txt"
: > "$report"
pass_count=0
fail_count=0
skip_count=0

log() {
  echo "$*" | tee -a "$report"
}
pass() {
  pass_count=$((pass_count + 1))
  log "PASS $*"
}
fail() {
  fail_count=$((fail_count + 1))
  log "FAIL $*"
}
skip() {
  skip_count=$((skip_count + 1))
  log "SKIP $*"
}

# The ownership checks are mandatory. Missing Nim is a hard failure, not a SKIP.
if ! command -v nim >/dev/null 2>&1; then
  echo "required tool not found: nim" >&2
  exit 1
fi

example_nim="$repo_root/examples/plonky3-external-air/nim"
src_path="$repo_root/src"
profile="${PLONKY3_APP_PROFILE:-plonky3-app}"
verify_profile="${PLONKY3_APP_VERIFY_ONLY_PROFILE:-plonky3-app-verify-only}"

log "plonky3 removed Nim application API isolation"
log "repo=$repo_root"
log "out=$out_dir"

find_bundle() {
  local wanted_profile="$1"
  local candidate
  for candidate in \
    "${PLONKY3_APP_BUNDLE_DIR:-}" \
    "$repo_root/rustcrypto-ffi/dist/linux-x86_64/$wanted_profile" \
    "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/linux-x86_64/$wanted_profile"; do
    if [[ -n "$candidate" && -s "$candidate/manifest.json" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

prover_bundle="$(find_bundle "$profile" || true)"
verify_bundle="$(find_bundle "$verify_profile" || true)"

compile_source() {
  local name="$1"
  local source="$2"
  shift 2
  local log_path="$out_dir/$name.log"
  local cache_path="$out_dir/nimcache-$name"
  (
    cd "$repo_root"
    nim c --compileOnly --hints:off --warnings:off \
      --nimcache:"$cache_path" "$@" "$source"
  ) >"$log_path" 2>&1
}

check_source() {
  local name="$1"
  local source="$2"
  shift 2
  local log_path="$out_dir/$name.log"
  local cache_path="$out_dir/nimcache-$name"
  (
    cd "$repo_root"
    nim check --hints:off --warnings:off \
      --nimcache:"$cache_path" "$@" "$source"
  ) >"$log_path" 2>&1
}

expect_compile_failure() {
  local name="$1"
  local source="$2"
  local expected="$3"
  shift 3
  if check_source "$name" "$source" "$@"; then
    log "unexpected success in $name"
    fail "$name (compilation succeeded)"
    return 1
  fi
  if ! grep -Eqi "$expected" "$out_dir/$name.log"; then
    log "unexpected diagnostic in $name:"
    cat "$out_dir/$name.log" | tee -a "$report"
    fail "$name (failed for an unexpected reason)"
    return 1
  fi
  pass "$name"
}

# ---------------------------------------------------------------------------
# 1. Physical absence of the removed library modules
# ---------------------------------------------------------------------------
echo "==> Removed library modules"
for relative in \
  src/rustcrypto/algorithm/plonky3_app_compat.nim \
  src/rustcrypto/algorithm/ffi/plonky3_app.nim; do
  if [[ -e "$repo_root/$relative" ]]; then
    fail "removed-module-absent ($relative still exists)"
  else
    pass "removed-module-absent ($relative)"
  fi
done

# ---------------------------------------------------------------------------
# 2. Positive control: generic provider test compiles without the example path
# ---------------------------------------------------------------------------
echo "==> Generic provider positive control (library only)"
generic_test="$repo_root/tests/algorithm/test_plonky3_app_provider.nim"
if [[ ! -f "$generic_test" ]]; then
  fail "generic-provider-compile (missing $generic_test)"
elif compile_source generic-provider "$generic_test" --path:"$src_path"; then
  pass "generic-provider-compile (no example path, no example archive)"
else
  cat "$out_dir/generic-provider.log" | tee -a "$report"
  fail "generic-provider-compile"
fi

# ---------------------------------------------------------------------------
# 3. Positive example provider control (requires the example bundle)
# ---------------------------------------------------------------------------
provider_module=""
if [[ -f "$example_nim/plonky3_app_example_provider.nim" ]]; then
  provider_module="plonky3_app_example_provider"
elif [[ -f "$example_nim/plonky3_app_example.nim" ]]; then
  provider_module="plonky3_app_example"
fi

positive_source="$out_dir/positive_example_provider.nim"
positive_name="example-provider-compile"
if [[ -z "$provider_module" ]]; then
  fail "$positive_name (no example provider module under examples/plonky3-external-air/nim)"
elif [[ -z "$prover_bundle" ]]; then
  skip "$positive_name (no linux-x86_64/$profile example bundle; run ci/build_plonky3_example_bundle.sh first)"
else
  cat >"$positive_source" <<NIM
import rustcrypto/algorithm/plonky3_app
import $provider_module

static:
  doAssert Plonky3ExampleBackend is Plonky3Backend[Plonky3ExampleProvider]

discard Plonky3ExampleBackend.abiMatchesRust()
discard Plonky3ExampleBackend.inspect(3'u32, 1'u32)
discard Plonky3ExampleBackend.validateProof(3'u32, 1'u32, newSeq[byte](1))
discard Plonky3ExampleBackend.validatePublicValues(
  3'u32, 1'u32, newSeq[byte](1)
)
NIM
  if compile_source "$positive_name" "$positive_source" \
    --path:"$src_path" --path:"$example_nim" \
    -d:rustCryptoProfile="$profile"; then
    pass "$positive_name ($provider_module with example path and archive)"
  else
    cat "$out_dir/$positive_name.log" | tee -a "$report"
    fail "$positive_name"
  fi
fi

# ---------------------------------------------------------------------------
# 4. Removed module paths fail with a module-not-found diagnostic
# ---------------------------------------------------------------------------
echo "==> Removed module imports"
for module in \
  rustcrypto/algorithm/plonky3_app_compat \
  rustcrypto/algorithm/ffi/plonky3_app; do
  label="${module//\//-}"
  for variant in library example-path; do
    source="$out_dir/removed_${label//-/_}_${variant//-/_}.nim"
    printf 'import %s\n' "$module" >"$source"
    args=(--path:"$src_path")
    if [[ "$variant" == "example-path" ]]; then
      args+=(--path:"$example_nim")
    fi
    name="removed-module-${label}-${variant}"
    if check_source "$name" "$source" "${args[@]}"; then
      cat "$out_dir/$name.log" | tee -a "$report"
      fail "$name (removed module unexpectedly resolved)"
    elif grep -Fq "$module" "$out_dir/$name.log" &&
      grep -Eqi 'cannot open file|not found' "$out_dir/$name.log"; then
      pass "$name (unresolved: $module)"
    else
      cat "$out_dir/$name.log" | tee -a "$report"
      fail "$name (failed for an unexpected reason)"
    fi
  done
done

# ---------------------------------------------------------------------------
# 5. Removed type names are undeclared in a positive-capable translation unit
# ---------------------------------------------------------------------------
echo "==> Removed type names"
for type_name in AppPlonky3Stark Plonky3AppCompatProvider AppCompatBackend; do
  source="$out_dir/removed_type_${type_name}.nim"
  cat >"$source" <<NIM
import rustcrypto/algorithm/plonky3_app

var value: $type_name
discard value
NIM
  name="removed-type-$type_name"
  expect_compile_failure "$name" "$source" \
    "undeclared identifier: '$type_name'" \
    --path:"$src_path" --path:"$example_nim"
done

# ---------------------------------------------------------------------------
# 6. Missing example archive fails closed (no fallback)
# ---------------------------------------------------------------------------
echo "==> Missing example archive"
if [[ -z "$provider_module" ]]; then
  fail "missing-archive (no example provider module)"
else
  missing_source="$out_dir/missing_archive.nim"
  printf 'import %s\n' "$provider_module" >"$missing_source"
  missing_profile="plonky3-app-no-example-$$"
  missing_args=(--path:"$src_path" --path:"$example_nim"
    -d:rustCryptoProfile="$missing_profile")
  if check_source missing-archive "$missing_source" "${missing_args[@]}"; then
    cat "$out_dir/missing-archive.log" | tee -a "$report"
    fail "missing-archive (explicit provider import succeeded without plonky3_app)"
  elif grep -Fq "plonky3_app" "$out_dir/missing-archive.log" &&
    grep -Eqi 'not present|no .*manifest|manifest.*not' "$out_dir/missing-archive.log"; then
    pass "missing-archive (fail closed: plonky3_app is not present in the selected profile)"
  else
    cat "$out_dir/missing-archive.log" | tee -a "$report"
    fail "missing-archive (failed without the expected resolver diagnostic)"
  fi
fi

# ---------------------------------------------------------------------------
# 7. Verify-only: positive inspect/verify/validate, prove hook and symbol absent
# ---------------------------------------------------------------------------
echo "==> Verify-only isolation"
if [[ -z "$provider_module" ]]; then
  fail "verify-only (no example provider module)"
elif [[ -z "$verify_bundle" ]]; then
  skip "verify-only (no linux-x86_64/$verify_profile bundle; run ci/build_plonky3_example_bundle.sh first)"
else
  verify_positive="$out_dir/verify_only_positive.nim"
  cat >"$verify_positive" <<NIM
import rustcrypto/algorithm/plonky3_app
import $provider_module

static:
  doAssert not Plonky3ExampleBackend.supportsProve

proc verifyOnlySurface() =
  discard Plonky3ExampleBackend.inspect(3'u32, 1'u32)
  discard Plonky3ExampleBackend.validateProof(3'u32, 1'u32, newSeq[byte](1))
  discard Plonky3ExampleBackend.validatePublicValues(
    3'u32, 1'u32, newSeq[byte](1)
  )
  discard Plonky3ExampleBackend.verify(
    3'u32, 1'u32, newSeq[byte](1), newSeq[byte](1)
  )
NIM
  verify_name="verify-only-surface"
  if compile_source "$verify_name" "$verify_positive" \
    --path:"$src_path" --path:"$example_nim" \
    -d:rustCryptoProfile="$verify_profile"; then
    pass "$verify_name (inspect/verify/validate compile, supportsProve=false)"
  else
    cat "$out_dir/$verify_name.log" | tee -a "$report"
    fail "$verify_name"
  fi

  verify_negative="$out_dir/verify_only_prove.nim"
  cat >"$verify_negative" <<NIM
import rustcrypto/algorithm/plonky3_app
import $provider_module

proc proveSurface() =
  discard Plonky3ExampleBackend.prove(
    3'u32, 1'u32, newSeq[byte](1), newSeq[byte](1)
  )
NIM
  expect_compile_failure "verify-only-prove-absent" "$verify_negative" \
    "undeclared routine: 'prove'" \
    --path:"$src_path" --path:"$example_nim" \
    -d:rustCryptoProfile="$verify_profile"

  verify_archive="$verify_bundle/librust_crypto_ffi_plonky3_app.a"
  if [[ ! -s "$verify_archive" ]]; then
    skip "verify-only-prove-symbol (archive missing: $verify_archive)"
  elif ! command -v nm >/dev/null 2>&1; then
    skip "verify-only-prove-symbol (nm not installed)"
  elif nm -g --defined-only "$verify_archive" 2>/dev/null |
    grep -q 'rustcrypto_plonky3_app_prove'; then
    fail "verify-only-prove-symbol (prove symbol is present in the verify-only archive)"
  else
    pass "verify-only-prove-symbol (prove symbol absent from $verify_profile archive)"
  fi
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
log
log "summary: pass=$pass_count fail=$fail_count skip=$skip_count"
log "report=$report"
if [[ "$fail_count" -ne 0 ]]; then
  log "plonky3 removed Nim API isolation FAILED"
  exit 1
fi
log "plonky3 removed Nim API isolation PASSED"
