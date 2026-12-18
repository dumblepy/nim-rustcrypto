#!/usr/bin/env bash
# Fail-closed contract tests for the new Nim/WASI/Bare-Wasm test gates.
#
# This replaces the old Node/report-parser based strict-gate contract with
# real executions: a successful Wasmer run, an intentional Nim assertion
# failure, timeout, missing runtime/toolchain/archive/fixture, empty test
# inventory, and Bare Wasm validation negatives.
#
# Usage:
#   bash ci/test_fail_closed_contract.sh
#
# Environment:
#   WASI_SDK_PATH         default /opt/wasi-sdk (validated)
#   WASMER                default `wasmer` on PATH (validated)
#   CONTRACT_PREPARE_WASI set to 1 to build wasm32-wasip1 archives first;
#                         default reuses the already-synced vendor bundle.
#
# Requires the wasm32-wasip1 vendor bundle prepared by ci/test_wasi.sh
# (or set CONTRACT_PREPARE_WASI=1).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

# shellcheck source=ci/lib/wasi_toolchain.sh
source "$repo_root/ci/lib/wasi_toolchain.sh"

tmp_root="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_root"
tmp="$(mktemp -d "$tmp_root/rustcrypto-contract.XXXXXX")"
cleanup() {
  local status=$?
  rm -rf "$tmp"
  exit "$status"
}
trap cleanup EXIT

fail() {
  echo "FAIL fail-closed contract: $*" >&2
  exit 1
}

expect_pass() {
  local description="$1"
  shift
  if ! "$@" >"$tmp/last.log" 2>&1; then
    cat "$tmp/last.log" >&2
    fail "expected success but failed: $description"
  fi
  echo "PASS expected success: $description"
}

expect_fail() {
  local description="$1"
  shift
  if "$@" >"$tmp/last.log" 2>&1; then
    cat "$tmp/last.log" >&2
    fail "expected nonzero exit but succeeded: $description"
  fi
  echo "PASS fail-closed: $description"
}

# Validate the pinned toolchain once and export resolved paths so child scripts
# use the same binaries in this environment.
wasi_validate_toolchain
export WASI_SDK_PATH
export WASMER="$WASMER_BIN"
export NIM="$NIM_BIN"

for tool in rustc clang python3 timeout; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool missing: $tool"
done
[[ -f "$repo_root/ci/test_wasi.sh" ]] || fail "missing ci/test_wasi.sh"
[[ -f "$repo_root/ci/build_wasm.sh" ]] || fail "missing ci/build_wasm.sh"
[[ -f "$repo_root/ci/wasm/validate_wasm.py" ]] || fail "missing ci/wasm/validate_wasm.py"

wasi_args=(--no-prepare-archives)
if [[ "${CONTRACT_PREPARE_WASI:-0}" == "1" ]]; then
  wasi_args=()
fi

expect_pass "CI scenario consolidation and coverage wiring" \
  python3 "$repo_root/ci/test_ci_consolidation.py"

expect_pass "contract cleanup and staging policy static checks" \
  python3 "$repo_root/ci/test_contract_cleanup.py"

expect_pass "prepared bundle identity and release distribution contract" \
  bash "$repo_root/ci/test_prepared_bundle_contract.sh"

expect_pass "shared archive lock / atomic publish concurrency contract" \
  python3 "$repo_root/ci/test_shared_archive_concurrency.py"

expect_pass "proof interop runner fail-closed contract" \
  bash "$repo_root/ci/test_proof_interop_contract.sh"

expect_pass "checked-in case inventory and missing/skip/duplicate contract" \
  python3 "$repo_root/ci/test_validate_test_cases.py"

expect_pass "unregistered test file/wrapper/entrypoint audit" \
  python3 "$repo_root/ci/audit_test_entrypoints.py"

expect_pass "archive coverage planning negative contracts" \
  python3 "$repo_root/ci/wasm/test_archive_coverage.py"

expect_pass "verify-only scheme-specific negative contracts" \
  python3 "$repo_root/ci/wasm/test_verify_only_policy.py"

expect_pass "verify_report real-file consistency contracts" \
  python3 "$repo_root/ci/wasm/test_verify_report.py"

expect_pass "pinned toolchain consistency and mismatch contracts" \
  bash "$repo_root/ci/test_toolchain_contract.sh"

expect_pass "WASI success/failure artifact contract" bash "$repo_root/ci/test_wasi_artifacts.sh"

# --- R02 opt-in Bulletproofs missing-define contract -------------------------
bulletproofs_source="$repo_root/tests/optin/test_bulletproofs_r1cs.nim"
[[ -f "$bulletproofs_source" ]] || \
  fail "missing opt-in Bulletproofs test source: $bulletproofs_source"
bulletproofs_negative_log="$tmp/bulletproofs-missing-define.log"
if "$NIM_BIN" c --compileOnly --hints:off \
    "--nimcache:$tmp/bulletproofs-missing-define-nimcache" \
    --path:"$repo_root/src" \
    "$bulletproofs_source" >"$bulletproofs_negative_log" 2>&1; then
  cat "$bulletproofs_negative_log" >&2
  fail "opt-in Bulletproofs test compiled without -d:rustcryptoBulletproofsR1csPoc"
fi
if ! grep -Fq \
    'Bulletproofs R1CS tests require -d:rustcryptoBulletproofsR1csPoc' \
    "$bulletproofs_negative_log"; then
  cat "$bulletproofs_negative_log" >&2
  fail "missing -d:rustcryptoBulletproofsR1csPoc did not emit the explicit compile-time error"
fi
echo "PASS fail-closed: opt-in Bulletproofs test rejects missing define at compile time"

# --- S2 WASI runner contract -------------------------------------------------
# Functional algorithm/root inventory is mandatory in S2, not duplicated here.
# The positive runner contract still compiles/links/executes actual SHA-256 KATs
# and requires a nonempty, zero-failure summary.
expect_pass "real Wasmer SHA-256 runner smoke" \
  bash "$repo_root/ci/test_wasi.sh" --suite smoke "${wasi_args[@]}"
expect_pass "intentional Nim assertion failure exits nonzero under Wasmer" \
  bash "$repo_root/ci/test_wasi.sh" --suite failure --no-prepare-archives

expect_fail "failing suite is not reported as PASS" \
  bash "$repo_root/ci/test_wasi.sh" --source ci/wasi_smoke_fail.nim --contract-only --no-prepare-archives

cat >"$tmp/unittest_check_fail.nim" <<'NIM'
import std/unittest
import rustcrypto/algorithm/sha256
doAssert sha256Hex("abc").len == 64
suite "contract":
  test "must fail":
    check 1 == 2
NIM
expect_fail "std/unittest check failure propagates as nonzero Wasmer exit" \
  bash "$repo_root/ci/test_wasi.sh" --source "$tmp/unittest_check_fail.nim" --contract-only --no-prepare-archives
expect_fail "missing Wasmer binary fails" \
  env WASMER=/nonexistent/wasmer bash "$repo_root/ci/test_wasi.sh" --no-prepare-archives
expect_fail "missing WASI SDK fails" \
  env WASI_SDK_PATH=/nonexistent/wasi-sdk bash "$repo_root/ci/test_wasi.sh" --no-prepare-archives
expect_fail "missing fixture fails" \
  env WASI_REQUIRED_FIXTURES=missing-contract-fixture.hex \
  bash "$repo_root/ci/test_wasi.sh" --no-prepare-archives
expect_fail "wrong profile bundle fails" \
  bash "$repo_root/ci/test_wasi.sh" --no-prepare-archives --profile-label contract-missing-profile

cat >"$tmp/empty_inventory.nim" <<'NIM'
import rustcrypto/algorithm/sha256
echo "WASI_TESTS_EXECUTED 0"
echo "WASI_TESTS_FAILED 0"
doAssert sha256Hex("abc").len == 64
NIM
expect_fail "zero executed tests fails" \
  bash "$repo_root/ci/test_wasi.sh" --source "$tmp/empty_inventory.nim" --contract-only --no-prepare-archives

cat >"$tmp/missing_summary.nim" <<'NIM'
import rustcrypto/algorithm/sha256
doAssert sha256Hex("abc").len == 64
NIM
expect_fail "missing test summary fails" \
  bash "$repo_root/ci/test_wasi.sh" --source "$tmp/missing_summary.nim" --contract-only --no-prepare-archives
expect_fail "unregistered custom source cannot substitute for required gate" \
  bash "$repo_root/ci/test_wasi.sh" --source "$tmp/empty_inventory.nim" --no-prepare-archives
expect_fail "registered formal source cannot use --contract-only bypass" \
  bash "$repo_root/ci/test_wasi.sh" --source tests/wasi/shared_suite.nim --contract-only --no-prepare-archives

python3 - "$tmp" "$repo_root" <<'PY'
import json
import pathlib
import sys

tmp = pathlib.Path(sys.argv[1])
repo = pathlib.Path(sys.argv[2])
sys.path.insert(0, str(repo / "ci"))
import validate_test_cases as validator

records = validator.read_expected_records("wasi", "plonky3-app", "air_prf_smoke")


def event(record, *, profile="plonky3-app", entry="air_prf_smoke", status="PASS"):
    return "RUSTCRYPTO_TEST_EVENT " + json.dumps({
        "schema_version": 1,
        "suite_id": record["suite_id"],
        "case_id": record["case_id"],
        "suite": record["suite"],
        "test": record["test"],
        "status": status,
        "target": "wasi",
        "profile": profile,
        "entrypoint": entry,
    }, separators=(",", ":"))


ordered = [records[cid] for cid in sorted(records)]
valid = "\n".join(event(r) for r in ordered) + "\nWASI_TESTS_EXECUTED 3\nWASI_TESTS_FAILED 0\n"
forged = "\n".join(event(r) for r in ordered) + "\nWASI_TESTS_EXECUTED 2\nWASI_TESTS_FAILED 0\n"
skipped = "\n".join([event(ordered[0], status="SKIP")] + [event(r) for r in ordered[1:]]) + \
    "\nWASI_TESTS_EXECUTED 3\nWASI_TESTS_FAILED 0\n"
wrong_profile = "\n".join(event(r, profile="release") for r in ordered) + \
    "\nWASI_TESTS_EXECUTED 3\nWASI_TESTS_FAILED 0\n"
console_only = "[Suite] Plonky3 AIR PRF smoke\n  [OK] spend_u128\n  [OK] spend_u128_prf\n  [OK] prf_unit\nWASI_TESTS_EXECUTED 3\nWASI_TESTS_FAILED 0\n"
for name, text in (
    ("structured-valid.log", valid),
    ("structured-forged-summary.log", forged),
    ("structured-skip.log", skipped),
    ("structured-wrong-profile.log", wrong_profile),
    ("structured-console-only.log", console_only),
):
    (tmp / name).write_text(text, encoding="utf-8")
PY
expect_pass "strict structured validator accepts complete event log" \
  python3 "$repo_root/ci/validate_test_cases.py" --target wasi --profile plonky3-app \
  --entry air_prf_smoke --log "$tmp/structured-valid.log"
expect_fail "strict structured validator rejects forged summary count" \
  python3 "$repo_root/ci/validate_test_cases.py" --target wasi --profile plonky3-app \
  --entry air_prf_smoke --log "$tmp/structured-forged-summary.log"
expect_fail "strict structured validator rejects SKIP" \
  python3 "$repo_root/ci/validate_test_cases.py" --target wasi --profile plonky3-app \
  --entry air_prf_smoke --log "$tmp/structured-skip.log"
expect_fail "strict structured validator rejects wrong profile" \
  python3 "$repo_root/ci/validate_test_cases.py" --target wasi --profile plonky3-app \
  --entry air_prf_smoke --log "$tmp/structured-wrong-profile.log"
expect_fail "strict structured validator rejects missing structured events" \
  python3 "$repo_root/ci/validate_test_cases.py" --target wasi --profile plonky3-app \
  --entry air_prf_smoke --log "$tmp/structured-console-only.log"

cat >"$tmp/timeout_inventory.nim" <<'NIM'
import rustcrypto/algorithm/sha256
echo "WASI_TESTS_EXECUTED 1"
echo "WASI_TESTS_FAILED 0"
doAssert sha256Hex("abc").len == 64
proc spin() =
  {.emit: "for (;;) {}".}
spin()
NIM
expect_fail "Wasmer timeout fails" \
  bash "$repo_root/ci/test_wasi.sh" --source "$tmp/timeout_inventory.nim" --contract-only \
  --no-prepare-archives --timeout 2

# --- S3 Bare Wasm contract ---------------------------------------------------
wasm_out="$tmp/wasm-out"
expect_pass "Nim consumer final Wasm link and static validation" \
  bash "$repo_root/ci/build_wasm.sh" --out-dir "$wasm_out"
probe_wasm="$wasm_out/probe.wasm"
[[ -s "$probe_wasm" ]] || fail "build_wasm did not produce probe.wasm"

expect_fail "unsupported Bare Wasm target fails" \
  bash "$repo_root/ci/build_wasm.sh" --target linux-x86_64 --out-dir "$tmp/wasm-bad-target"

rust_sysroot="$(rustc --print sysroot)"
rust_host="$(rustc -vV | sed -n 's/^host: //p')"
rust_bin="$rust_sysroot/lib/rustlib/$rust_host/bin"
nm_tool="$rust_bin/llvm-nm"
if [[ ! -x "$nm_tool" ]]; then
  if resolved_nm="$(command -v llvm-nm 2>/dev/null)"; then
    nm_tool="$resolved_nm"
  fi
fi
[[ -n "$nm_tool" && -x "$nm_tool" ]] || fail "llvm-nm is required for contract validation"

expect_fail "missing required FFI symbol fails validation" \
  python3 "$repo_root/ci/wasm/validate_wasm.py" \
  --wasm "$probe_wasm" \
  --import-allowlist "$repo_root/ci/wasm/import_allowlist.txt" \
  --nm "$nm_tool" \
  --require-symbol rustcrypto_contract_missing_symbol

cat >"$tmp/bad_import.c" <<'C'
extern int unexpected_host(void);
int entry(void) { return unexpected_host(); }
C
clang --target=wasm32-unknown-unknown -c "$tmp/bad_import.c" -o "$tmp/bad_import.o"
linker="$rust_bin/rust-lld"
if [[ ! -x "$linker" ]]; then
  if resolved_linker="$(command -v wasm-ld 2>/dev/null)"; then
    linker="$resolved_linker"
  fi
fi
[[ -n "$linker" && -x "$linker" ]] || fail "linker is required for negative import fixture"
if [[ "$linker" == *rust-lld ]]; then
  "$linker" -flavor wasm --no-entry --export=entry --allow-undefined \
    "$tmp/bad_import.o" -o "$tmp/bad_import.wasm"
else
  "$linker" --no-entry --export=entry --allow-undefined \
    "$tmp/bad_import.o" -o "$tmp/bad_import.wasm"
fi
expect_fail "unexpected host import fails validation" \
  python3 "$repo_root/ci/wasm/validate_wasm.py" \
  --wasm "$tmp/bad_import.wasm" \
  --import-allowlist "$repo_root/ci/wasm/import_allowlist.txt" \
  --nm "$nm_tool"

# --- Static fail-closed hygiene ---------------------------------------------
hygiene_scripts=(
  "$repo_root/ci/test_native.sh"
  "$repo_root/ci/test_wasi.sh"
  "$repo_root/ci/test_plonky3_app_wasi.sh"
  "$repo_root/ci/test_bulletproofs_wasi.sh"
  "$repo_root/ci/build_wasm.sh"
  "$repo_root/ci/build_test_archives.sh"
  "$repo_root/ci/lib/wasi_toolchain.sh"
  "$repo_root/ci/test_native_profiles.sh"
  "$repo_root/ci/test_wasi_profiles.sh"
  "$repo_root/ci/build_bare_wasm_profiles.sh"
  "$repo_root/ci/test_bn254_standalone.sh"
  "$repo_root/ci/test_retired_bn254_rejection.sh"
  "$repo_root/ci/test_contract.sh"
)
hygiene_status=0
grep -nE '\|\|[[:space:]]*true|set[[:space:]]+\+e' \
  "${hygiene_scripts[@]}" >"$tmp/hygiene.log" 2>&1 || hygiene_status=$?
if [[ "$hygiene_status" -eq 0 ]]; then
  cat "$tmp/hygiene.log" >&2
  fail "new gate scripts contain forbidden failure-swallowing patterns"
elif [[ "$hygiene_status" -ne 1 ]]; then
  cat "$tmp/hygiene.log" >&2
  fail "static hygiene scan failed (grep exit $hygiene_status)"
fi
echo "PASS static hygiene: no failure-swallowing patterns in new gate scripts"

echo "ALL FAIL-CLOSED CONTRACT TESTS PASSED"
