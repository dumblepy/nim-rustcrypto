#!/usr/bin/env bash
# Contract tests for ci/lib/test_artifacts.sh (R07).
#
# All scenarios use synthetic workspaces/directories only; no real Wasmer,
# compiler, or cryptographic fixture is required or executed.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lib="$repo_root/ci/lib/test_artifacts.sh"
tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base"
tmp="$(mktemp -d "$tmp_base/rustcrypto-artifact-contract.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

fail() {
  printf 'FAIL artifact contract: %s\n' "$*" >&2
  exit 1
}

pass() {
  printf 'PASS artifact contract: %s\n' "$*"
}

assert_eq() {
  local actual="$1" expected="$2" message="$3"
  if [[ "$actual" != "$expected" ]]; then
    fail "$message (expected '$expected', got '$actual')"
  fi
}

assert_contains() {
  local file="$1" needle="$2" message="$3"
  if ! grep -Fq -- "$needle" "$file"; then
    fail "$message (missing '$needle' in $file)"
  fi
}

hash_file() {
  local file="$1" output
  if command -v sha256sum >/dev/null 2>&1; then
    output="$(sha256sum "$file")"
    printf '%s\n' "${output%% *}"
  elif command -v shasum >/dev/null 2>&1; then
    output="$(shasum -a 256 "$file")"
    printf '%s\n' "${output%% *}"
  else
    fail "sha256sum or shasum is required"
  fi
}

summary_value() {
  local summary="$1" key="$2"
  local line
  if ! line="$(grep -m1 -- "^${key}=" "$summary")"; then
    fail "summary is missing key '$key': $summary"
  fi
  printf '%s\n' "${line#*=}"
}

artifact_dirs() {
  local root="$1" entry
  for entry in "$root"/*; do
    if [[ -d "$entry" ]]; then
      printf '%s\n' "$entry"
    fi
  done
}

count_artifact_dirs() {
  local root="$1" count=0 entry
  if [[ ! -d "$root" ]]; then
    printf '0\n'
    return 0
  fi
  for entry in "$root"/*; do
    if [[ -d "$entry" ]]; then
      count=$((count + 1))
    fi
  done
  printf '%s\n' "$count"
}

single_artifact_dir() {
  local root="$1" found="" count=0 entry
  for entry in "$root"/*; do
    if [[ -d "$entry" ]]; then
      found="$entry"
      count=$((count + 1))
    fi
  done
  if [[ "$count" -ne 1 ]]; then
    fail "expected exactly one artifact directory under $root, found $count"
  fi
  printf '%s\n' "$found"
}

runner="$tmp/synthetic_runner.sh"
cat > "$runner" <<'RUNNER'
#!/usr/bin/env bash
set -euo pipefail
source "$ARTIFACT_LIB"
mode="${SYNTH_MODE:?}"
work_root="${SYNTH_WORK_ROOT:-}"

export TEST_ARTIFACT_ROOT="${ARTIFACT_ROOT:?}"
export TEST_ARTIFACT_TARGET="${SYNTH_TARGET:-linux-x86_64}"
export TEST_ARTIFACT_PROFILE="${SYNTH_PROFILE:-release}"
export TEST_ARTIFACT_ENTRYPOINT="${SYNTH_ENTRYPOINT:-suite}"
export TEST_ARTIFACT_SOURCE="${SYNTH_SOURCE:-tests/synthetic/$mode.nim}"
export TEST_ARTIFACT_SOURCE_REVISION="${SYNTH_REVISION:-deadbeef}"
export TEST_ARTIFACT_NIM_VERSION="${SYNTH_NIM_VERSION:-2.2.12}"
export TEST_ARTIFACT_RUST_VERSION="${SYNTH_RUST_VERSION:-1.99.1}"
export TEST_ARTIFACT_WASMER_VERSION="${SYNTH_WASMER_VERSION:-7.6.0}"
export TEST_ARTIFACT_WASI_SDK_VERSION="${SYNTH_WASI_SDK_VERSION:-35}"
if [[ -n "${SYNTH_RUN_ID:-}" ]]; then
  export TEST_ARTIFACT_RUN_ID="$SYNTH_RUN_ID"
else
  unset TEST_ARTIFACT_RUN_ID
fi
if [[ -n "${SYNTH_TIMEOUT_SECONDS:-}" ]]; then
  export TEST_ARTIFACT_TIMEOUT_SECONDS="$SYNTH_TIMEOUT_SECONDS"
fi
TEST_ARTIFACT_WORK_DIR="$work_root"
TEST_ARTIFACT_PHASE="toolchain"

cleanup_workspace() {
  if [[ "${SYNTH_REENTRANT_TRAP:-0}" == "1" ]]; then
    test_artifact_exit_trap
  fi
  if [[ -n "${SYNTH_CLEANUP_MARKER:-}" ]]; then
    local saved_count
    saved_count="$(find "$TEST_ARTIFACT_ROOT" -type f -name summary.txt | wc -l | tr -d ' ')"
    if [[ "$saved_count" -lt 1 ]]; then
      printf 'cleanup: artifact summary was not saved before cleanup\n' >&2
      return 1
    fi
    printf 'saved-before-cleanup\n' > "$SYNTH_CLEANUP_MARKER"
  fi
  if [[ -n "$work_root" && -d "$work_root" ]]; then
    rm -rf "$work_root"
  fi
  if [[ "${SYNTH_CLEANUP_FAIL:-0}" == "1" ]]; then
    return 1
  fi
  return 0
}

# Install the trap before creating the work directory (integration contract).
test_artifact_install_exit_trap cleanup_workspace

if [[ "${SYNTH_CREATE_WORKDIR:-1}" == "1" && -n "$work_root" ]]; then
  mkdir -p "$work_root"
fi

case "$mode" in
  success)
    test_artifact_set_phase archive
    printf 'archive ok\n' > "$work_root/archive.log"
    test_artifact_set_phase compile
    printf 'build ok\n' > "$work_root/build.log"
    test_artifact_set_phase validate
    printf 'validate ok\n' > "$work_root/report.log"
    printf 'custom report ok\n' > "$work_root/custom-report.log"
    test_artifact_add_file "custom-report.log" "$work_root/custom-report.log"
    test_artifact_set_phase run
    printf 'fake wasm bytes\n' > "$work_root/generated.wasm"
    TEST_ARTIFACT_WASM="$work_root/generated.wasm"
    printf '{"schema_version":1}\n' > "$work_root/manifest.json"
    TEST_ARTIFACT_MANIFEST="$work_root/manifest.json"
    printf 'stdout ok\n' > "$work_root/stdout.log"
    printf 'stderr ok\n' > "$work_root/stderr.log"
    TEST_ARTIFACT_RUN_EXIT=0
    TEST_ARTIFACT_TESTS_EXECUTED=3
    TEST_ARTIFACT_TESTS_FAILED=0
    TEST_ARTIFACT_EXECUTED=3
    TEST_ARTIFACT_FAILURES=0
    TEST_ARTIFACT_UNEXECUTED=0
    test_artifact_set_phase summary
    test_artifact_set_phase complete
    exit 0
    ;;
  compile_failure)
    test_artifact_set_phase compile
    printf 'error: undefined symbol in compile\n' > "$work_root/build.log"
    TEST_ARTIFACT_FAILURE_REASON="compile failure"
    exit "${SYNTH_EXIT_CODE:-1}"
    ;;
  missing_tool)
    test_artifact_set_phase toolchain
    TEST_ARTIFACT_FAILURE_REASON="missing tool: wasmer"
    exit "${SYNTH_EXIT_CODE:-1}"
    ;;
  unittest_failure)
    test_artifact_set_phase run
    printf 'wasm bytes for unittest\n' > "$work_root/generated.wasm"
    TEST_ARTIFACT_WASM="$work_root/generated.wasm"
    printf '[Suite] contract\n[FAILED] must fail\n' > "$work_root/stdout.log"
    printf 'AssertionDefect: check 1 == 2\n' > "$work_root/stderr.log"
    TEST_ARTIFACT_RUN_EXIT=1
    TEST_ARTIFACT_TESTS_EXECUTED=2
    TEST_ARTIFACT_TESTS_FAILED=1
    TEST_ARTIFACT_EXECUTED=2
    TEST_ARTIFACT_FAILURES=1
    TEST_ARTIFACT_UNEXECUTED=0
    TEST_ARTIFACT_FAILURE_REASON="unittest failure"
    exit "${SYNTH_EXIT_CODE:-1}"
    ;;
  summary_mismatch)
    test_artifact_set_phase summary
    printf 'WASI_TESTS_EXECUTED 2\nWASI_TESTS_FAILED 0\n' > "$work_root/stdout.log"
    TEST_ARTIFACT_RUN_EXIT=0
    TEST_ARTIFACT_TESTS_EXECUTED=2
    TEST_ARTIFACT_TESTS_FAILED=0
    TEST_ARTIFACT_EXECUTED=1
    TEST_ARTIFACT_UNEXECUTED=1
    TEST_ARTIFACT_FAILURE_REASON="summary mismatch"
    exit 1
    ;;
  timeout)
    test_artifact_set_phase run
    printf 'wasm bytes for timeout\n' > "$work_root/generated.wasm"
    TEST_ARTIFACT_WASM="$work_root/generated.wasm"
    printf 'spin\n' > "$work_root/stdout.log"
    printf 'killed by timeout\n' > "$work_root/stderr.log"
    TEST_ARTIFACT_RUN_EXIT=124
    TEST_ARTIFACT_TIMEOUT_SECONDS=2
    TEST_ARTIFACT_TESTS_EXECUTED=0
    TEST_ARTIFACT_TESTS_FAILED=0
    TEST_ARTIFACT_FAILURE_REASON="timeout after 2s"
    exit 124
    ;;
  secrets)
    test_artifact_set_phase compile
    printf 'safe build log\n' > "$work_root/build.log"
    printf 'safe report log\n' > "$work_root/report.log"
    printf 'safe stdout log\n' > "$work_root/stdout.log"
    test_artifact_set_phase complete
    TEST_ARTIFACT_RUN_EXIT=0
    TEST_ARTIFACT_TESTS_EXECUTED=1
    TEST_ARTIFACT_TESTS_FAILED=0
    TEST_ARTIFACT_EXECUTED=1
    TEST_ARTIFACT_FAILURES=0
    TEST_ARTIFACT_UNEXECUTED=0
    exit 0
    ;;
  *)
    printf 'unknown synthetic mode: %s\n' "$mode" >&2
    exit 2
    ;;
esac
RUNNER
chmod 755 "$runner"

# --- 1. success ---------------------------------------------------------------
success_root="$tmp/artifacts-success"
success_work="$tmp/work-success"
success_marker="$tmp/success-cleanup-marker"
success_log="$tmp/success.log"
if ! env ARTIFACT_LIB="$lib" SYNTH_MODE=success ARTIFACT_ROOT="$success_root" \
    SYNTH_WORK_ROOT="$success_work" \
    SYNTH_CLEANUP_MARKER="$success_marker" \
    SYNTH_TARGET=wasm32-wasip1 SYNTH_PROFILE=bls-prover \
    SYNTH_ENTRYPOINT=groth16_suite SYNTH_SOURCE=tests/wasi/prover_suite.nim \
    SYNTH_REVISION=abc123 \
    bash "$runner" >"$success_log" 2>&1; then
  cat "$success_log" >&2
  fail "success scenario exited nonzero"
fi
success_dir="$(single_artifact_dir "$success_root")"
assert_eq "$(summary_value "$success_dir/summary.txt" target)" "wasm32-wasip1" "success target"
assert_eq "$(summary_value "$success_dir/summary.txt" profile)" "bls-prover" "success profile"
assert_eq "$(summary_value "$success_dir/summary.txt" entrypoint)" "groth16_suite" "success entrypoint"
assert_eq "$(summary_value "$success_dir/summary.txt" source_revision)" "abc123" "success revision"
assert_eq "$(summary_value "$success_dir/summary.txt" phase)" "complete" "success phase"
assert_eq "$(summary_value "$success_dir/summary.txt" runner_exit)" "0" "success exit"
assert_eq "$(summary_value "$success_dir/summary.txt" run_exit)" "0" "success run exit"
assert_eq "$(summary_value "$success_dir/summary.txt" timed_out)" "0" "success timeout flag"
assert_eq "$(summary_value "$success_dir/summary.txt" executed)" "3" "success executed"
assert_eq "$(summary_value "$success_dir/summary.txt" failures)" "0" "success failures"
assert_eq "$(summary_value "$success_dir/summary.txt" unexecuted)" "0" "success unexecuted"
assert_eq "$(summary_value "$success_dir/summary.txt" wasm_present)" "1" "success wasm present"
# The cleanup hook removed work_root after saving; use the copied wasm for hash checks.
assert_eq "$(hash_file "$success_dir/suite.wasm")" \
  "$(summary_value "$success_dir/summary.txt" wasm_sha256)" "success wasm sha matches copy"
[[ -s "$success_dir/suite.wasm" ]] || fail "success did not copy wasm"
[[ -f "$success_dir/build.log" ]] || fail "success did not copy build.log"
[[ -f "$success_dir/stdout.log" ]] || fail "success did not copy stdout.log"
[[ -f "$success_dir/stderr.log" ]] || fail "success did not copy stderr.log"
[[ -f "$success_dir/archive.log" ]] || fail "success did not copy archive.log"
[[ -f "$success_dir/report.log" ]] || fail "success did not copy report.log"
[[ -f "$success_dir/custom-report.log" ]] || fail "success did not copy registered report log"
[[ "$(summary_value "$success_dir/summary.txt" nim)" == "2.2.12" ]] || fail "success nim version"
[[ -s "$success_marker" ]] || fail "cleanup did not run after artifact save"
[[ ! -e "$success_work" ]] || fail "cleanup did not remove work directory"
run_id="$(summary_value "$success_dir/summary.txt" run_id)"
[[ -n "$run_id" ]] || fail "success summary has empty run_id"
case "$(basename "$success_dir")" in
  *"${run_id}"*) ;;
  *) fail "artifact directory name does not include run_id: $(basename "$success_dir") vs $run_id" ;;
esac
pass "success: metadata, logs, wasm hash, cleanup order"

# --- 2. compile failure -------------------------------------------------------
compile_root="$tmp/artifacts-compile"
compile_work="$tmp/work-compile"
compile_log="$tmp/compile.log"
if env ARTIFACT_LIB="$lib" SYNTH_MODE=compile_failure ARTIFACT_ROOT="$compile_root" \
    SYNTH_WORK_ROOT="$compile_work" bash "$runner" >"$compile_log" 2>&1; then
  fail "compile failure scenario unexpectedly succeeded"
fi
compile_dir="$(single_artifact_dir "$compile_root")"
assert_eq "$(summary_value "$compile_dir/summary.txt" phase)" "compile" "compile phase"
assert_eq "$(summary_value "$compile_dir/summary.txt" runner_exit)" "1" "compile exit"
assert_eq "$(summary_value "$compile_dir/summary.txt" wasm_present)" "0" "compile no wasm"
assert_eq "$(summary_value "$compile_dir/summary.txt" wasm_sha256)" "unavailable" "compile wasm sha"
assert_eq "$(summary_value "$compile_dir/summary.txt" failure_reason)" "compile failure" "compile reason"
[[ -f "$compile_dir/build.log" ]] || fail "compile failure did not copy build.log"
assert_contains "$compile_dir/build.log" "undefined symbol" "compile build log content"
[[ ! -e "$compile_dir/suite.wasm" ]] || fail "compile failure fabricated suite.wasm"
[[ ! -e "$compile_dir/stdout.log" ]] || fail "compile failure fabricated stdout.log"
[[ ! -e "$compile_dir/stderr.log" ]] || fail "compile failure fabricated stderr.log"
pass "compile failure: save-on-failure, no fabricated wasm/logs"

# --- 3. missing tool ----------------------------------------------------------
tool_root="$tmp/artifacts-missing-tool"
tool_log="$tmp/missing-tool.log"
if env ARTIFACT_LIB="$lib" SYNTH_MODE=missing_tool ARTIFACT_ROOT="$tool_root" \
    SYNTH_WORK_ROOT="" SYNTH_CREATE_WORKDIR=0 bash "$runner" >"$tool_log" 2>&1; then
  fail "missing tool scenario unexpectedly succeeded"
fi
tool_dir="$(single_artifact_dir "$tool_root")"
assert_eq "$(summary_value "$tool_dir/summary.txt" phase)" "toolchain" "missing tool phase"
assert_eq "$(summary_value "$tool_dir/summary.txt" runner_exit)" "1" "missing tool exit"
assert_eq "$(summary_value "$tool_dir/summary.txt" failure_reason)" "missing tool: wasmer" "missing tool reason"
[[ ! -e "$tool_dir/suite.wasm" ]] || fail "missing tool fabricated wasm"
[[ ! -e "$tool_dir/build.log" ]] || fail "missing tool fabricated build.log"
[[ -f "$tool_dir/summary.txt" ]] || fail "missing tool did not save summary"
pass "missing tool: early failure without workdir saves metadata only"

# --- 4. unittest failure ------------------------------------------------------
unit_root="$tmp/artifacts-unittest"
unit_work="$tmp/work-unittest"
unit_log="$tmp/unittest.log"
if env ARTIFACT_LIB="$lib" SYNTH_MODE=unittest_failure ARTIFACT_ROOT="$unit_root" \
    SYNTH_WORK_ROOT="$unit_work" bash "$runner" >"$unit_log" 2>&1; then
  fail "unittest failure scenario unexpectedly succeeded"
fi
unit_dir="$(single_artifact_dir "$unit_root")"
assert_eq "$(summary_value "$unit_dir/summary.txt" phase)" "run" "unittest phase"
assert_eq "$(summary_value "$unit_dir/summary.txt" runner_exit)" "1" "unittest exit"
assert_eq "$(summary_value "$unit_dir/summary.txt" run_exit)" "1" "unittest run exit"
assert_eq "$(summary_value "$unit_dir/summary.txt" tests_executed)" "2" "unittest executed"
assert_eq "$(summary_value "$unit_dir/summary.txt" tests_failed)" "1" "unittest failed"
assert_eq "$(summary_value "$unit_dir/summary.txt" failures)" "1" "unittest failures"
assert_eq "$(summary_value "$unit_dir/summary.txt" failure_reason)" "unittest failure" "unittest reason"
[[ -f "$unit_dir/stdout.log" ]] || fail "unittest did not copy stdout.log"
[[ -f "$unit_dir/stderr.log" ]] || fail "unittest did not copy stderr.log"
[[ -s "$unit_dir/suite.wasm" ]] || fail "unittest did not copy generated wasm"
assert_contains "$unit_dir/stdout.log" "[FAILED]" "unittest stdout content"
pass "unittest failure: status, summary counts, logs and wasm preserved"

# --- 5. summary mismatch ------------------------------------------------------
mismatch_root="$tmp/artifacts-summary-mismatch"
mismatch_work="$tmp/work-summary-mismatch"
mismatch_log="$tmp/summary-mismatch.log"
if env ARTIFACT_LIB="$lib" SYNTH_MODE=summary_mismatch ARTIFACT_ROOT="$mismatch_root" \
    SYNTH_WORK_ROOT="$mismatch_work" bash "$runner" >"$mismatch_log" 2>&1; then
  fail "summary mismatch scenario unexpectedly succeeded"
fi
mismatch_dir="$(single_artifact_dir "$mismatch_root")"
assert_eq "$(summary_value "$mismatch_dir/summary.txt" phase)" "summary" "summary mismatch phase"
assert_eq "$(summary_value "$mismatch_dir/summary.txt" runner_exit)" "1" "summary mismatch exit"
assert_eq "$(summary_value "$mismatch_dir/summary.txt" executed)" "1" "summary mismatch executed"
assert_eq "$(summary_value "$mismatch_dir/summary.txt" unexecuted)" "1" "summary mismatch unexecuted"
assert_eq "$(summary_value "$mismatch_dir/summary.txt" failure_reason)" "summary mismatch" "summary mismatch reason"
[[ -f "$mismatch_dir/stdout.log" ]] || fail "summary mismatch did not copy stdout.log"
[[ ! -e "$mismatch_dir/suite.wasm" ]] || fail "summary mismatch fabricated wasm"
pass "summary mismatch: failure metadata and unexecuted count preserved"

# --- 6. timeout (124) ---------------------------------------------------------
timeout_root="$tmp/artifacts-timeout"
timeout_work="$tmp/work-timeout"
timeout_log="$tmp/timeout.log"
timeout_rc=0
if env ARTIFACT_LIB="$lib" SYNTH_MODE=timeout ARTIFACT_ROOT="$timeout_root" \
    SYNTH_WORK_ROOT="$timeout_work" bash "$runner" >"$timeout_log" 2>&1; then
  timeout_rc=0
else
  timeout_rc=$?
fi
assert_eq "$timeout_rc" "124" "timeout original exit status preserved"
timeout_dir="$(single_artifact_dir "$timeout_root")"
assert_eq "$(summary_value "$timeout_dir/summary.txt" phase)" "run" "timeout phase"
assert_eq "$(summary_value "$timeout_dir/summary.txt" runner_exit)" "124" "timeout runner exit"
assert_eq "$(summary_value "$timeout_dir/summary.txt" run_exit)" "124" "timeout run exit"
assert_eq "$(summary_value "$timeout_dir/summary.txt" timed_out)" "1" "timeout flag"
assert_eq "$(summary_value "$timeout_dir/summary.txt" timeout_seconds)" "2" "timeout seconds"
assert_eq "$(summary_value "$timeout_dir/summary.txt" failure_reason)" "timeout after 2s" "timeout reason"
[[ -f "$timeout_dir/stdout.log" ]] || fail "timeout did not copy stdout.log"
[[ -f "$timeout_dir/stderr.log" ]] || fail "timeout did not copy stderr.log"
[[ -s "$timeout_dir/suite.wasm" ]] || fail "timeout did not copy generated wasm"
pass "timeout 124: status preserved, timeout metadata and logs saved"

# --- 7. artifact write failures (dest is file / readonly) ---------------------
not_a_dir="$tmp/not-a-directory"
printf 'this is a file\n' > "$not_a_dir"
write_err_log="$tmp/write-failure.log"
# Success gate (body exit 0) must flip to nonzero when saving fails.
if env ARTIFACT_LIB="$lib" SYNTH_MODE=success ARTIFACT_ROOT="$not_a_dir" \
    SYNTH_WORK_ROOT="$tmp/work-write-fail-success" \
    bash "$runner" >"$write_err_log" 2>&1; then
  fail "artifact write failure on success path was ignored"
else
  flipped_write_rc=$?
fi
assert_eq "$flipped_write_rc" "1" "artifact write failure flips success gate to 1"
assert_contains "$write_err_log" "test_artifact: ERROR:" "artifact write failure diagnostic"
[[ -f "$not_a_dir" && ! -d "$not_a_dir" ]] || fail "test fixture changed unexpectedly"
# Existing failure status (7) must be preserved even when saving fails.
if env ARTIFACT_LIB="$lib" SYNTH_MODE=compile_failure ARTIFACT_ROOT="$not_a_dir" \
    SYNTH_WORK_ROOT="$tmp/work-write-fail-failure" SYNTH_EXIT_CODE=7 \
    bash "$runner" >"$write_err_log" 2>&1; then
  fail "failing run with artifact write failure unexpectedly succeeded"
else
  preserved_rc=$?
fi
assert_eq "$preserved_rc" "7" "artifact write failure preserves existing nonzero status"
# Readonly destination: as non-root chmod 500 suffices; as root use nobody.
ro_parent="$tmp/readonly-root-parent"
mkdir -p "$ro_parent"
chmod 500 "$ro_parent"
if [[ "$(id -u)" -ne 0 ]]; then
  if env ARTIFACT_LIB="$lib" SYNTH_MODE=success ARTIFACT_ROOT="$ro_parent/artifacts" \
      SYNTH_WORK_ROOT="$tmp/work-ro" bash "$runner" >"$write_err_log" 2>&1; then
    fail "readonly artifact destination unexpectedly succeeded"
  else
    ro_rc=$?
  fi
else
  if command -v runuser >/dev/null 2>&1 && id nobody >/dev/null 2>&1; then
    chmod 755 "$tmp" "$ro_parent"
    chmod 500 "$ro_parent"
    nobody_work_parent="$tmp/nobody-work"
    mkdir -p "$nobody_work_parent"
    chmod 777 "$nobody_work_parent"
    if runuser -u nobody -- env ARTIFACT_LIB="$lib" SYNTH_MODE=success \
        ARTIFACT_ROOT="$ro_parent/artifacts" \
        SYNTH_WORK_ROOT="$nobody_work_parent/run" \
        bash "$runner" >"$write_err_log" 2>&1; then
      fail "readonly artifact destination unexpectedly succeeded"
    else
      ro_rc=$?
    fi
  else
    fail "cannot test readonly destination as root without runuser/nobody"
  fi
fi
assert_eq "$ro_rc" "1" "readonly artifact destination flips success gate to 1"
assert_contains "$write_err_log" "test_artifact: ERROR:" "readonly artifact diagnostic"
chmod 700 "$ro_parent"
pass "artifact write failure: dest-file/readonly detected, 0->1 flip, 7 preserved"

# --- 8. unique names across concurrent/profile/source runs --------------------
unique_root="$tmp/artifacts-unique"
pids=()
unique_work_pids=()
for spec in \
  "wasm32-wasip1|release|algorithm|tests/wasi/shared_suite.nim|run-explicit-same|arc1" \
  "wasm32-wasip1|release|algorithm|tests/wasi/other_suite.nim|run-explicit-same|arc2" \
  "linux-x86_64|field-only|native-root|tests/test_algorithm.nim||arc3" \
  "wasm32-unknown-unknown|zakura|bare-probe|ci/wasm/zakura_probe.nim||arc4" \
  "wasm32-wasip1|bls-prover|interop|tests/interop/groth16_bls12381_interop.nim||arc5" \
  "wasm32-wasip1|release|algorithm|tests/wasi/shared_suite.nim||arc6"; do
  IFS='|' read -r u_target u_profile u_entry u_source u_runid u_tag <<< "$spec"
  work="$tmp/work-unique-$u_tag"
  log="$tmp/unique-$u_tag.log"
  if [[ -n "$u_runid" ]]; then
    env ARTIFACT_LIB="$lib" SYNTH_MODE=success ARTIFACT_ROOT="$unique_root" \
      SYNTH_TARGET="$u_target" SYNTH_PROFILE="$u_profile" \
      SYNTH_ENTRYPOINT="$u_entry" SYNTH_SOURCE="$u_source" \
      SYNTH_RUN_ID="$u_runid" SYNTH_WORK_ROOT="$work" \
      bash "$runner" >"$log" 2>&1 &
  else
    env ARTIFACT_LIB="$lib" SYNTH_MODE=success ARTIFACT_ROOT="$unique_root" \
      SYNTH_TARGET="$u_target" SYNTH_PROFILE="$u_profile" \
      SYNTH_ENTRYPOINT="$u_entry" SYNTH_SOURCE="$u_source" \
      SYNTH_WORK_ROOT="$work" \
      bash "$runner" >"$log" 2>&1 &
  fi
  pids+=("$!")
done
for pid in "${pids[@]}"; do
  if ! wait "$pid"; then
    fail "concurrent synthetic run failed (pid $pid)"
  fi
done
assert_eq "$(count_artifact_dirs "$unique_root")" "6" "concurrent run artifact count"
explicit_same_count=0
while IFS= read -r dir; do
  [[ -n "$dir" ]] || continue
  assert_eq "$(summary_value "$dir/summary.txt" target)" \
    "$(case "$dir" in *field-only*) printf 'linux-x86_64' ;; *zakura*) printf 'wasm32-unknown-unknown' ;; *interop*) printf 'wasm32-wasip1' ;; *bls-prover*) printf 'wasm32-wasip1' ;; *) printf 'wasm32-wasip1' ;; esac)" \
    "concurrent target metadata matches directory"
  if grep -q '^run_id=run-explicit-same$' "$dir/summary.txt"; then
    explicit_same_count=$((explicit_same_count + 1))
  fi
done < <(artifact_dirs "$unique_root")
assert_eq "$explicit_same_count" "2" "same explicit run_id created distinct directories"
# All six source/profile/entrypoint combinations must be retained.
hash_work="$(artifact_dirs "$unique_root" | wc -l | tr -d ' ')"
assert_eq "$hash_work" "6" "all concurrent directories distinct"
all_sources="$(grep -h '^source=' "$unique_root"/*/summary.txt | sort -u | wc -l | tr -d ' ')"
assert_eq "$all_sources" "5" "distinct sources retained across concurrent runs"
pass "unique artifact directories across concurrent/profile/entrypoint/source runs"

# --- 9. no secrets env/fixture/witness/PK copied ------------------------------
secrets_root="$tmp/artifacts-secrets"
secrets_work="$tmp/work-secrets"
mkdir -p "$secrets_work/fixtures" "$secrets_work/witness" \
  "$secrets_work/secrets" "$secrets_work/pk"
secret_env_value="ENV_SECRET_VALUE_DO_NOT_COPY_9f3a"
secret_fixture_value="FIXTURE_SECRET_VALUE_DO_NOT_COPY_7b2c"
secret_witness_value="WITNESS_SECRET_VALUE_DO_NOT_COPY_4d1e"
secret_pk_value="PROVING_KEY_SECRET_VALUE_DO_NOT_COPY_8a6f"
printf '%s\n' "$secret_fixture_value" > "$secrets_work/fixtures/private_vector.txt"
printf '%s\n' "$secret_witness_value" > "$secrets_work/witness/witness.txt"
printf '%s\n' "$secret_pk_value" > "$secrets_work/pk/proving.key"
printf '%s\n' "$secret_env_value" > "$secrets_work/secret.key"
printf '%s\n' "$secret_witness_value" > "$secrets_work/witness.txt"
printf '%s\n' "$secret_fixture_value" > "$secrets_work/fixtures.log"
secrets_log="$tmp/secrets.log"
if ! env ARTIFACT_LIB="$lib" SYNTH_MODE=secrets ARTIFACT_ROOT="$secrets_root" \
    SYNTH_WORK_ROOT="$secrets_work" \
    SECRET_ENV_VALUE="$secret_env_value" \
    API_SECRET_TOKEN="$secret_env_value" \
    PROVING_KEY_PASSWORD="$secret_pk_value" \
    WITNESS_CONTENT="$secret_witness_value" \
    bash "$runner" >"$secrets_log" 2>&1; then
  cat "$secrets_log" >&2
  fail "secrets scenario failed"
fi
secrets_dir="$(single_artifact_dir "$secrets_root")"
if grep -R -F -q -- "$secret_env_value" "$secrets_dir"; then
  fail "environment secret value leaked into artifact directory"
fi
if grep -R -F -q -- "$secret_fixture_value" "$secrets_dir"; then
  fail "fixture directory content leaked into artifact directory"
fi
if grep -R -F -q -- "$secret_witness_value" "$secrets_dir"; then
  fail "witness content leaked into artifact directory"
fi
if grep -R -F -q -- "$secret_pk_value" "$secrets_dir"; then
  fail "PK content leaked into artifact directory"
fi
for forbidden in fixtures witness witness.txt secret.key proving.key pk fixtures.log; do
  if [[ -e "$secrets_dir/$forbidden" ]]; then
    fail "forbidden fixture/secret/PK entry copied: $forbidden"
  fi
done
[[ -f "$secrets_dir/build.log" ]] || fail "safe build.log was not copied"
[[ -f "$secrets_dir/report.log" ]] || fail "safe report.log was not copied"
[[ -f "$secrets_dir/stdout.log" ]] || fail "safe stdout.log was not copied"
[[ ! -e "$secrets_dir/pk" ]] || fail "pk directory copied"
pass "no secrets/env values/fixture/witness/PK directories copied"

# --- 10. exit status preservation (1 vs 0 flip on save failure) ---------------
status_root="$tmp/artifacts-status"
status_bad="$tmp/status-not-a-directory"
printf 'not a directory\n' > "$status_bad"
status_log="$tmp/status.log"
if env ARTIFACT_LIB="$lib" SYNTH_MODE=success ARTIFACT_ROOT="$status_bad" \
    SYNTH_WORK_ROOT="$tmp/work-status-ok" bash "$runner" >"$status_log" 2>&1; then
  fail "success plus save failure must exit nonzero"
else
  flipped_rc=$?
fi
assert_eq "$flipped_rc" "1" "success + save failure flips to 1"
if env ARTIFACT_LIB="$lib" SYNTH_MODE=compile_failure ARTIFACT_ROOT="$status_bad" \
    SYNTH_WORK_ROOT="$tmp/work-status-one" SYNTH_EXIT_CODE=1 \
    bash "$runner" >"$status_log" 2>&1; then
  fail "failure(1) plus save failure unexpectedly succeeded"
else
  one_rc=$?
fi
assert_eq "$one_rc" "1" "failure(1) + save failure preserves 1"
if env ARTIFACT_LIB="$lib" SYNTH_MODE=compile_failure ARTIFACT_ROOT="$status_bad" \
    SYNTH_WORK_ROOT="$tmp/work-status-seven" SYNTH_EXIT_CODE=7 \
    bash "$runner" >"$status_log" 2>&1; then
  fail "failure(7) plus save failure unexpectedly succeeded"
else
  seven_rc=$?
fi
assert_eq "$seven_rc" "7" "failure(7) + save failure preserves 7"
# Successful save preserves original failure status too.
if env ARTIFACT_LIB="$lib" SYNTH_MODE=compile_failure ARTIFACT_ROOT="$status_root" \
    SYNTH_WORK_ROOT="$tmp/work-status-save" SYNTH_EXIT_CODE=7 \
    bash "$runner" >"$status_log" 2>&1; then
  fail "failure(7) with successful save unexpectedly succeeded"
else
  saved_failure_rc=$?
fi
assert_eq "$saved_failure_rc" "7" "failure(7) with successful save preserves 7"
pass "exit status preservation: 0->1 on save failure, 1/7/124 preserved"

# --- 11. no stale results -----------------------------------------------------
stale_root="$tmp/artifacts-stale"
stale_old="$stale_root/linux-x86_64-release-suite-stale-old"
mkdir -p "$stale_old"
printf 'phase=old\nrunner_exit=0\nrun_id=old\n' > "$stale_old/summary.txt"
printf 'stale wasm\n' > "$stale_old/suite.wasm"
printf 'stale log\n' > "$stale_old/build.log"
stale_old_hash="$(hash_file "$stale_old/summary.txt")"
stale_log="$tmp/stale.log"
if env ARTIFACT_LIB="$lib" SYNTH_MODE=compile_failure ARTIFACT_ROOT="$stale_root" \
    SYNTH_WORK_ROOT="$tmp/work-stale" SYNTH_RUN_ID=run-1 \
    bash "$runner" >"$stale_log" 2>&1; then
  fail "stale scenario unexpectedly succeeded"
fi
assert_eq "$(count_artifact_dirs "$stale_root")" "2" "stale old dir plus new dir"
assert_eq "$(hash_file "$stale_old/summary.txt")" "$stale_old_hash" "stale old summary unchanged"
new_stale_dir=""
for entry in "$stale_root"/*; do
  if [[ -d "$entry" && "$entry" != "$stale_old" ]]; then
    new_stale_dir="$entry"
  fi
done
[[ -n "$new_stale_dir" ]] || fail "new artifact directory missing"
assert_eq "$(summary_value "$new_stale_dir/summary.txt" phase)" "compile" "new stale-check phase"
assert_eq "$(summary_value "$new_stale_dir/summary.txt" run_id)" "run-1" "new stale-check run_id"
assert_eq "$(summary_value "$new_stale_dir/summary.txt" wasm_present)" "0" "new stale-check no wasm"
[[ ! -e "$new_stale_dir/suite.wasm" ]] || fail "new run reused stale wasm"
[[ ! -e "$new_stale_dir/stdout.log" ]] || fail "new run reused stale stdout"
# Explicit same run_id must not overwrite an earlier result.
stale_second_root="$tmp/artifacts-stale-same-runid"
if ! env ARTIFACT_LIB="$lib" SYNTH_MODE=success ARTIFACT_ROOT="$stale_second_root" \
    SYNTH_WORK_ROOT="$tmp/work-stale-a" SYNTH_RUN_ID=same-id \
    bash "$runner" >"$stale_log" 2>&1; then
  fail "first same-runid run failed"
fi
if ! env ARTIFACT_LIB="$lib" SYNTH_MODE=compile_failure ARTIFACT_ROOT="$stale_second_root" \
    SYNTH_WORK_ROOT="$tmp/work-stale-b" SYNTH_RUN_ID=same-id \
    bash "$runner" >"$stale_log" 2>&1; then
  :
else
  fail "second same-runid failure unexpectedly succeeded"
fi
assert_eq "$(count_artifact_dirs "$stale_second_root")" "2" "same run_id creates two distinct dirs"
pass "no stale results: fresh unique directories, old artifacts untouched"

# --- 12. trap reentrancy ------------------------------------------------------
reentrant_root="$tmp/artifacts-reentrant"
reentrant_work="$tmp/work-reentrant"
reentrant_log="$tmp/reentrant.log"
if ! env ARTIFACT_LIB="$lib" SYNTH_MODE=success ARTIFACT_ROOT="$reentrant_root" \
    SYNTH_WORK_ROOT="$reentrant_work" SYNTH_REENTRANT_TRAP=1 \
    bash "$runner" >"$reentrant_log" 2>&1; then
  cat "$reentrant_log" >&2
  fail "reentrant success trap exited nonzero"
fi
assert_eq "$(count_artifact_dirs "$reentrant_root")" "1" "reentrant success saves once"
reentrant_dir="$(single_artifact_dir "$reentrant_root")"
assert_eq "$(summary_value "$reentrant_dir/summary.txt" runner_exit)" "0" "reentrant success exit"
assert_contains "$reentrant_log" "reentrant EXIT trap ignored" "reentrant trap warning"
# Reentrant trap with failing status must preserve the original status and save once.
reentrant_fail_root="$tmp/artifacts-reentrant-fail"
if env ARTIFACT_LIB="$lib" SYNTH_MODE=compile_failure ARTIFACT_ROOT="$reentrant_fail_root" \
    SYNTH_WORK_ROOT="$tmp/work-reentrant-fail" SYNTH_REENTRANT_TRAP=1 \
    SYNTH_EXIT_CODE=5 bash "$runner" >"$reentrant_log" 2>&1; then
  fail "reentrant failure trap unexpectedly succeeded"
else
  reentrant_rc=$?
fi
assert_eq "$reentrant_rc" "5" "reentrant failure trap preserves status"
assert_eq "$(count_artifact_dirs "$reentrant_fail_root")" "1" "reentrant failure saves once"
reentrant_fail_dir="$(single_artifact_dir "$reentrant_fail_root")"
assert_eq "$(summary_value "$reentrant_fail_dir/summary.txt" runner_exit)" "5" "reentrant failure summary exit"
pass "trap reentrancy: single save, original status preserved"

echo "ALL ARTIFACT CONTRACT TESTS PASSED"
