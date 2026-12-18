#!/usr/bin/env bash
# Cross-Bash regression harness for ci/test_plonky3_framework_boundary.sh.
#
# Usage: ci/test_plonky3_framework_boundary_compat.sh [output-dir]
#
# The harness invokes the real boundary audit (not a mock of its arguments)
# with a selectable Bash so the macOS system Bash 3.2 empty-array/nounset
# regression and the current Linux Bash are both exercised against the same
# fixtures. Every audit invocation gets an isolated environment and a unique
# output directory.
#
# Environment:
#   PLONKY3_BOUNDARY_BASH            Bash executable under test.
#                                    Default: $BASH when set, otherwise "bash".
#   PLONKY3_BOUNDARY_REQUIRE_BASH32  "1" fails unless the selected Bash reports
#                                    a 3.2.x BASH_VERSION.
#
# This file must stay Bash 3.2 compatible because macOS invokes it as
# `/bin/bash ci/test_plonky3_framework_boundary_compat.sh ...`. It therefore
# avoids arrays, associative arrays, ${var,,}/${var^^}, mapfile/readarray,
# `local -n`, negative array indices and globstar. `set -e` is deliberately
# not used so negative cases can capture non-zero exit codes.
set -uo pipefail

usage() {
  echo "usage: $0 [output-dir]" >&2
}

log() {
  echo "$*" | tee -a "$compat_report"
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

if [[ $# -gt 1 ]]; then
  usage
  exit 2
fi
if [[ $# -eq 1 ]]; then
  out_dir="$1"
else
  out_dir="$(mktemp -d "${TMPDIR:-/tmp}/plonky3-boundary-compat.XXXXXX")"
fi
mkdir -p "$out_dir" || {
  echo "cannot create output dir: $out_dir" >&2
  exit 2
}
out_dir="$(cd "$out_dir" && pwd -P)" || exit 2
compat_report="$out_dir/compat-report.txt"
: > "$compat_report"

fatal() {
  echo "compat harness fatal: $*" >&2
  log "FATAL: $*"
  exit 2
}

# ---------------------------------------------------------------------------
# Locate the checkout without arrays ($0 is the script path as invoked).
# ---------------------------------------------------------------------------
self_dir="$(cd "$(dirname "$0")" && pwd -P)" || {
  echo "cannot resolve script directory" >&2
  exit 2
}
repo_root="$(cd "$self_dir/.." && pwd -P)" || {
  echo "cannot resolve repo root" >&2
  exit 2
}
audit_script="$repo_root/ci/test_plonky3_framework_boundary.sh"
self_script="$repo_root/ci/test_plonky3_framework_boundary_compat.sh"
archives_config="$repo_root/rustcrypto-ffi/tools/archives.json"

# ---------------------------------------------------------------------------
# Select and identify the Bash under test.
# ---------------------------------------------------------------------------
if [[ -n "${PLONKY3_BOUNDARY_BASH:-}" ]]; then
  bash_requested="$PLONKY3_BOUNDARY_BASH"
elif [[ -n "${BASH:-}" ]]; then
  bash_requested="$BASH"
else
  bash_requested="bash"
fi
bash_resolved="$(command -v "$bash_requested" 2>/dev/null || true)"
if [[ -z "$bash_resolved" || ! -x "$bash_resolved" ]]; then
  fatal "selected Bash is not executable: $bash_requested"
fi
bash_dir="$(cd "$(dirname "$bash_resolved")" && pwd -P)" || fatal "cannot resolve Bash directory"
bash_bin="$bash_dir/$(basename "$bash_resolved")"

bash_version="$("$bash_bin" -c 'printf "%s" "$BASH_VERSION"' 2>/dev/null || true)"
if [[ -z "$bash_version" ]]; then
  fatal "cannot query BASH_VERSION from $bash_bin"
fi
bash_version_line="$("$bash_bin" --version 2>/dev/null | head -n 1 || true)"
require_bash32="${PLONKY3_BOUNDARY_REQUIRE_BASH32:-0}"
uname_s="$(uname -s 2>/dev/null || true)"
uname_m="$(uname -m 2>/dev/null || true)"

log "plonky3 framework boundary compat harness"
log "repo=$repo_root"
log "out=$out_dir"
log "selected_bash=$bash_bin"
log "selected_bash_version=$bash_version"
log "selected_bash_version_line=$bash_version_line"
log "harness_bash_version=${BASH_VERSION:-unknown}"
log "uname_s=$uname_s"
log "uname_m=$uname_m"
log "require_bash32=$require_bash32"
log "audit_script=$audit_script"
log "archives_config=$archives_config"

if [[ "$require_bash32" == "1" ]]; then
  case "$bash_version" in
    3.2.*) : ;;
    *)
      fatal "PLONKY3_BOUNDARY_REQUIRE_BASH32=1 but selected Bash reports $bash_version ($bash_bin)"
      ;;
  esac
  log "bash32 requirement satisfied: $bash_version"
fi

# ---------------------------------------------------------------------------
# Preflight: required files/tools and syntax checks under the selected Bash.
# ---------------------------------------------------------------------------
[[ -f "$audit_script" ]] || fatal "audit script not found: $audit_script"
[[ -f "$self_script" ]] || fatal "compat harness not found: $self_script"
[[ -f "$archives_config" ]] || fatal "standard archives config not found: $archives_config"
if ! command -v python3 >/dev/null 2>&1; then
  fatal "required tool not found: python3"
fi

if "$bash_bin" -n "$audit_script"; then
  log "syntax check OK: $audit_script under $bash_bin"
else
  fatal "syntax check failed: $audit_script under $bash_bin"
fi
if "$bash_bin" -n "$self_script"; then
  log "syntax check OK: $self_script under $bash_bin"
else
  fatal "syntax check failed: $self_script under $bash_bin"
fi

# ---------------------------------------------------------------------------
# Case scaffolding.
# ---------------------------------------------------------------------------
pass_count=0
fail_count=0
skip_count=0
cases_root="$out_dir/cases"
mkdir -p "$cases_root" || fatal "cannot create $cases_root"
case_seq=0
current_case=""
current_case_dir=""
current_audit_dir=""
case_assert_failures=0

start_case() {
  current_case="$1"
  case_seq=$((case_seq + 1))
  current_case_dir="$cases_root/$(printf '%03d' "$case_seq")-$current_case"
  current_audit_dir="$current_case_dir/run"
  # A reused output directory must not leak prior fixtures/symlinks into the
  # same numbered case (e.g. T12's isolated repo symlinks). Start clean.
  rm -rf -- "$current_case_dir" || fatal "cannot clean $current_case_dir"
  mkdir -p "$current_audit_dir" || fatal "cannot create $current_audit_dir"
  case_assert_failures=0
  log "==> CASE $current_case"
}

cok() {
  log "  ok: $*"
}
cfail() {
  case_assert_failures=$((case_assert_failures + 1))
  log "  ASSERTION FAILED: $*"
}

cleanup_case_artifacts() {
  # Keep the audit's small reports/logs but drop the multi-hundred-MB per-case
  # Nimble copies so many cases fit on the runner's temp volume.
  rm -rf "$current_audit_dir/nimble-package" \
    "$current_audit_dir/nimble-cache" \
    "$current_audit_dir/nimble-home"
}

finish_case() {
  cleanup_case_artifacts
  if [[ "$case_assert_failures" -eq 0 ]]; then
    pass "$current_case"
  else
    fail "$current_case ($case_assert_failures assertion(s) failed; logs: $current_case_dir)"
  fi
}

# Run the real audit with an isolated environment. Extra positional arguments
# are VAR=VALUE assignments for exactly this case. The subshell drops every
# PLONKY3 control variable so a caller/CI environment cannot influence a case.
run_audit() {
  audit_script_path="$1"
  audit_run_dir="$2"
  shift 2
  (
    unset PLONKY3_RELEASE_MANIFEST PLONKY3_RELEASE_DIST
    unset PLONKY3_BOUNDARY_CONSUMER_CHECK PLONKY3_NIM_INSTALL_AUDIT
    unset PLONKY3_BOUNDARY_BASH PLONKY3_BOUNDARY_REQUIRE_BASH32
    unset PLONKY3_APP_PROFILE PLONKY3_APP_VERIFY_ONLY_PROFILE PLONKY3_APP_BUNDLE_DIR
    for audit_assignment in "$@"; do
      export "$audit_assignment"
    done
    exec "$bash_bin" "$audit_script_path" "$audit_run_dir"
  ) >"$current_case_dir/audit-stdout.log" 2>&1
}

audit_report_path() {
  printf '%s/framework-boundary-report.txt' "$current_audit_dir"
}

assert_report_exists() {
  if [[ -s "$(audit_report_path)" ]]; then
    cok "audit report exists"
  else
    cfail "audit report missing or empty: $(audit_report_path)"
  fi
}

assert_exit_zero() {
  if [[ "$1" -eq 0 ]]; then
    cok "audit exit=0"
  else
    cfail "audit exit=$1 (expected 0)"
  fi
}

assert_exit_nonzero() {
  if [[ "$1" -ne 0 ]]; then
    cok "audit exit=$1 (expected non-zero)"
  else
    cfail "audit exit=0 (expected non-zero)"
  fi
}

assert_report_contains() {
  if grep -Fq -- "$1" "$(audit_report_path)" 2>/dev/null; then
    cok "report contains [$1]"
  else
    cfail "report does not contain [$1]"
  fi
}

assert_report_lacks() {
  if grep -Fq -- "$1" "$(audit_report_path)" 2>/dev/null; then
    cfail "report unexpectedly contains [$1]"
  else
    cok "report lacks [$1]"
  fi
}

assert_file_contains() {
  local file_path="$1"
  local needle="$2"
  if [[ -f "$file_path" ]] && grep -Fq -- "$needle" "$file_path" 2>/dev/null; then
    cok "$(basename "$file_path") contains [$needle]"
  else
    cfail "$(basename "$file_path") missing [$needle]"
  fi
}

assert_file_matches() {
  local file_path="$1"
  local pattern="$2"
  if [[ -f "$file_path" ]] && grep -Eq -- "$pattern" "$file_path" 2>/dev/null; then
    cok "$(basename "$file_path") matches [$pattern]"
  else
    cfail "$(basename "$file_path") does not match [$pattern]"
  fi
}

assert_summary_fail() {
  local line
  local n
  line="$(grep -E '^summary: pass=[0-9]+ fail=[0-9]+ skip=[0-9]+$' "$(audit_report_path)" 2>/dev/null | tail -n 1 || true)"
  if [[ -z "$line" ]]; then
    cfail "audit summary line missing (audit did not reach the summary)"
    return
  fi
  n="$(printf '%s\n' "$line" | sed -n 's/.* fail=\([0-9][0-9]*\).*/\1/p')"
  if [[ -z "$n" ]]; then
    cfail "cannot parse fail count from [$line]"
    return
  fi
  if [[ "$1" == "zero" ]]; then
    if [[ "$n" -eq 0 ]]; then
      cok "summary fail=0"
    else
      cfail "summary fail=$n (expected 0)"
    fi
  else
    if [[ "$n" -ge 1 ]]; then
      cok "summary fail=$n (expected >=1)"
    else
      cfail "summary fail=$n (expected >=1)"
    fi
  fi
}

assert_no_expansion_error() {
  local stdout_log="$current_case_dir/audit-stdout.log"
  local report_path
  report_path="$(audit_report_path)"
  if grep -Fq 'unbound variable' "$stdout_log" 2>/dev/null ||
    grep -Fq 'unbound variable' "$report_path" 2>/dev/null; then
    cfail "shell expansion error 'unbound variable' detected"
  else
    cok "no 'unbound variable' expansion error"
  fi
  if grep -Fq 'bad array subscript' "$stdout_log" 2>/dev/null ||
    grep -Fq 'bad array subscript' "$report_path" 2>/dev/null; then
    cfail "shell expansion error 'bad array subscript' detected"
  else
    cok "no 'bad array subscript' expansion error"
  fi
  if grep -Eq '^[^:]+: line [0-9]+: ' "$stdout_log" 2>/dev/null; then
    cfail "shell 'line N:' diagnostic detected in audit output"
  else
    cok "no shell 'line N:' diagnostic in audit output"
  fi
}

write_normal_manifest() {
  cat >"$1" <<'JSON'
{"schemaVersion":1,"package":"rustcrypto-ffi","archives":{},"symbolOwners":{},"algorithms":[]}
JSON
}

# ---------------------------------------------------------------------------
# T01: MANIFEST/DIST unset -> config PASS, release-dist SKIP, exit 0.
# ---------------------------------------------------------------------------
start_case T01
if run_audit "$audit_script" "$current_audit_dir"; then
  audit_status=0
else
  audit_status=$?
fi
assert_exit_zero "$audit_status"
assert_report_exists
assert_report_contains "PASS standard-archives"
assert_report_contains "SKIP release-dist"
assert_report_lacks "FAIL release-dist"
assert_report_lacks "PASS release-dist"
assert_file_contains "$current_audit_dir/archive-audit.txt" "(config)"
assert_summary_fail zero
assert_no_expansion_error
# The audit must log which shell actually ran it (needed in release logs).
assert_report_contains "shell_bash_path=$bash_bin"
assert_report_contains "shell_bash_version=$bash_version"
assert_report_contains "shell_uname_s=$uname_s"
assert_report_contains "shell_uname_m=$uname_m"
finish_case

# ---------------------------------------------------------------------------
# T02: MANIFEST/DIST empty strings -> same as T01. If an empty dummy argument
# reached Python, open("") would fail and standard-archives would not PASS.
# ---------------------------------------------------------------------------
start_case T02
if run_audit "$audit_script" "$current_audit_dir" \
  "PLONKY3_RELEASE_MANIFEST=" "PLONKY3_RELEASE_DIST="; then
  audit_status=0
else
  audit_status=$?
fi
assert_exit_zero "$audit_status"
assert_report_exists
assert_report_contains "PASS standard-archives"
assert_report_contains "SKIP release-dist"
assert_report_lacks "FAIL release-dist"
assert_file_contains "$current_audit_dir/archive-audit.txt" "(config)"
assert_summary_fail zero
assert_no_expansion_error
finish_case

# ---------------------------------------------------------------------------
# T03: one normal MANIFEST -> config audit includes it and passes.
# ---------------------------------------------------------------------------
start_case T03
manifest_path="$current_case_dir/release manifest.json"
write_normal_manifest "$manifest_path"
if run_audit "$audit_script" "$current_audit_dir" \
  "PLONKY3_RELEASE_MANIFEST=$manifest_path"; then
  audit_status=0
else
  audit_status=$?
fi
assert_exit_zero "$audit_status"
assert_report_exists
assert_report_contains "PASS standard-archives"
assert_report_contains "SKIP release-dist"
assert_report_lacks "FAIL standard-archives"
assert_file_contains "$current_audit_dir/archive-audit.txt" "(config + $manifest_path)"
assert_summary_fail zero
assert_no_expansion_error
finish_case

# ---------------------------------------------------------------------------
# T04: DIST only with one normal manifest -> both inventories PASS (the
# original macOS 3.2 failure path).
# ---------------------------------------------------------------------------
start_case T04
dist_dir="$current_case_dir/dist"
mkdir -p "$dist_dir/fixture-target/release"
write_normal_manifest "$dist_dir/fixture-target/release/manifest.json"
if run_audit "$audit_script" "$current_audit_dir" \
  "PLONKY3_RELEASE_DIST=$dist_dir"; then
  audit_status=0
else
  audit_status=$?
fi
assert_exit_zero "$audit_status"
assert_report_exists
assert_report_contains "PASS standard-archives"
assert_report_contains "PASS release-dist"
assert_report_lacks "FAIL release-dist"
assert_file_contains "$current_audit_dir/release-dist-audit.txt" \
  "release dist manifests contain no legacy/example Plonky3 archive or symbol"
assert_summary_fail zero
assert_no_expansion_error
finish_case

# ---------------------------------------------------------------------------
# T05: DIST with multiple normal manifests -> every manifest audited, PASS.
# ---------------------------------------------------------------------------
start_case T05
dist_dir="$current_case_dir/dist"
mkdir -p "$dist_dir/a-target/release" "$dist_dir/b-target/release"
write_normal_manifest "$dist_dir/a-target/release/manifest.json"
write_normal_manifest "$dist_dir/b-target/release/manifest.json"
if run_audit "$audit_script" "$current_audit_dir" \
  "PLONKY3_RELEASE_DIST=$dist_dir"; then
  audit_status=0
else
  audit_status=$?
fi
assert_exit_zero "$audit_status"
assert_report_exists
assert_report_contains "PASS standard-archives"
assert_report_contains "PASS release-dist"
assert_report_lacks "FAIL release-dist"
assert_summary_fail zero
assert_no_expansion_error
finish_case

# ---------------------------------------------------------------------------
# T06: MANIFEST and DIST together -> both inventories are audited.
# ---------------------------------------------------------------------------
start_case T06
manifest_path="$current_case_dir/manifest.json"
write_normal_manifest "$manifest_path"
dist_dir="$current_case_dir/dist"
mkdir -p "$dist_dir/fixture-target/release"
write_normal_manifest "$dist_dir/fixture-target/release/manifest.json"
if run_audit "$audit_script" "$current_audit_dir" \
  "PLONKY3_RELEASE_MANIFEST=$manifest_path" \
  "PLONKY3_RELEASE_DIST=$dist_dir"; then
  audit_status=0
else
  audit_status=$?
fi
assert_exit_zero "$audit_status"
assert_report_exists
assert_report_contains "PASS standard-archives"
assert_report_contains "PASS release-dist"
assert_report_lacks "FAIL standard-archives"
assert_report_lacks "FAIL release-dist"
assert_file_contains "$current_audit_dir/archive-audit.txt" "(config + $manifest_path)"
assert_summary_fail zero
assert_no_expansion_error
finish_case

# ---------------------------------------------------------------------------
# T07: paths with spaces and parentheses must stay single arguments.
# ---------------------------------------------------------------------------
start_case T07
manifest_dir="$current_case_dir/manifest dir (fixture)"
mkdir -p "$manifest_dir"
manifest_path="$manifest_dir/manifest file (normal).json"
write_normal_manifest "$manifest_path"
dist_dir="$current_case_dir/dist (fixture)"
mkdir -p "$dist_dir/target with space/release"
write_normal_manifest "$dist_dir/target with space/release/manifest.json"
if run_audit "$audit_script" "$current_audit_dir" \
  "PLONKY3_RELEASE_MANIFEST=$manifest_path" \
  "PLONKY3_RELEASE_DIST=$dist_dir"; then
  audit_status=0
else
  audit_status=$?
fi
assert_exit_zero "$audit_status"
assert_report_exists
assert_report_contains "PASS standard-archives"
assert_report_contains "PASS release-dist"
assert_report_lacks "FAIL standard-archives"
assert_report_lacks "FAIL release-dist"
assert_file_contains "$current_audit_dir/archive-audit.txt" "$manifest_path"
assert_summary_fail zero
assert_no_expansion_error
finish_case

# ---------------------------------------------------------------------------
# T08a: DIST exists but has zero */release/manifest.json -> FAIL, exit 1.
# ---------------------------------------------------------------------------
start_case T08a
dist_dir="$current_case_dir/dist-empty"
mkdir -p "$dist_dir/target-without-manifest/release"
if run_audit "$audit_script" "$current_audit_dir" \
  "PLONKY3_RELEASE_DIST=$dist_dir"; then
  audit_status=0
else
  audit_status=$?
fi
assert_exit_nonzero "$audit_status"
assert_report_exists
assert_report_contains "PASS standard-archives"
assert_report_contains "FAIL release-dist"
assert_report_lacks "PASS release-dist"
assert_report_contains "no <target>/release/manifest.json"
assert_summary_fail positive
assert_no_expansion_error
finish_case

# ---------------------------------------------------------------------------
# T08b: nonexistent DIST path -> same fail-closed release-dist FAIL.
# ---------------------------------------------------------------------------
start_case T08b
dist_dir="$current_case_dir/dist-does-not-exist"
if run_audit "$audit_script" "$current_audit_dir" \
  "PLONKY3_RELEASE_DIST=$dist_dir"; then
  audit_status=0
else
  audit_status=$?
fi
assert_exit_nonzero "$audit_status"
assert_report_exists
assert_report_contains "PASS standard-archives"
assert_report_contains "FAIL release-dist"
assert_report_lacks "PASS release-dist"
assert_summary_fail positive
assert_no_expansion_error
finish_case

# ---------------------------------------------------------------------------
# T09a: explicit nonexistent MANIFEST -> standard-archives FAIL, non-zero.
# ---------------------------------------------------------------------------
start_case T09a
manifest_path="$current_case_dir/does-not-exist/manifest.json"
if run_audit "$audit_script" "$current_audit_dir" \
  "PLONKY3_RELEASE_MANIFEST=$manifest_path"; then
  audit_status=0
else
  audit_status=$?
fi
assert_exit_nonzero "$audit_status"
assert_report_exists
assert_report_contains "FAIL standard-archives"
assert_report_lacks "PASS standard-archives"
assert_file_contains "$current_audit_dir/archive-audit.txt" "$manifest_path"
assert_summary_fail positive
assert_no_expansion_error
finish_case

# ---------------------------------------------------------------------------
# T09b: malformed MANIFEST JSON -> standard-archives FAIL, non-zero.
# ---------------------------------------------------------------------------
start_case T09b
manifest_path="$current_case_dir/malformed.json"
printf '{ "schemaVersion": 1, "archives": { \n' >"$manifest_path"
if run_audit "$audit_script" "$current_audit_dir" \
  "PLONKY3_RELEASE_MANIFEST=$manifest_path"; then
  audit_status=0
else
  audit_status=$?
fi
assert_exit_nonzero "$audit_status"
assert_report_exists
assert_report_contains "FAIL standard-archives"
assert_report_lacks "PASS standard-archives"
assert_file_matches "$current_audit_dir/archive-audit.txt" "JSONDecodeError|Expecting"
assert_summary_fail positive
assert_no_expansion_error
finish_case

# ---------------------------------------------------------------------------
# T10: every forbidden archive/symbol shape is reported by release-dist,
# including a symbol that only exists as a symbolOwners key.
# ---------------------------------------------------------------------------
start_case T10
dist_dir="$current_case_dir/dist"
mkdir -p "$dist_dir/a-forbidden-id/release" \
  "$dist_dir/b-forbidden-file/release" \
  "$dist_dir/c-forbidden-symbol/release" \
  "$dist_dir/d-forbidden-owner-symbol/release"
id_manifest="$dist_dir/a-forbidden-id/release/manifest.json"
file_manifest="$dist_dir/b-forbidden-file/release/manifest.json"
symbol_manifest="$dist_dir/c-forbidden-symbol/release/manifest.json"
owner_manifest="$dist_dir/d-forbidden-owner-symbol/release/manifest.json"
cat >"$id_manifest" <<'JSON'
{"schemaVersion":1,"package":"rustcrypto-ffi","archives":{"plonky3":{"file":"librust_crypto_ffi_sha256.a","symbols":[]}},"symbolOwners":{},"algorithms":[]}
JSON
cat >"$file_manifest" <<'JSON'
{"schemaVersion":1,"package":"rustcrypto-ffi","archives":{"sha256":{"file":"librust_crypto_ffi_plonky3.a","symbols":[]}},"symbolOwners":{},"algorithms":[]}
JSON
cat >"$symbol_manifest" <<'JSON'
{"schemaVersion":1,"package":"rustcrypto-ffi","archives":{"sha256":{"file":"librust_crypto_ffi_sha256.a","symbols":["rustcrypto_plonky3_c_symbol"]}},"symbolOwners":{},"algorithms":[]}
JSON
cat >"$owner_manifest" <<'JSON'
{"schemaVersion":1,"package":"rustcrypto-ffi","archives":{"sha256":{"file":"librust_crypto_ffi_sha256.a","symbols":[]}},"symbolOwners":{"rustcrypto_fresh_air_owners_symbol":"sha256"},"algorithms":[]}
JSON
if run_audit "$audit_script" "$current_audit_dir" \
  "PLONKY3_RELEASE_DIST=$dist_dir"; then
  audit_status=0
else
  audit_status=$?
fi
assert_exit_nonzero "$audit_status"
assert_report_exists
assert_report_contains "PASS standard-archives"
assert_report_contains "FAIL release-dist"
assert_report_lacks "PASS release-dist"
assert_file_contains "$current_audit_dir/release-dist-audit.txt" \
  "legacy/example archive id present"
assert_file_contains "$current_audit_dir/release-dist-audit.txt" \
  "librust_crypto_ffi_plonky3.a"
assert_file_contains "$current_audit_dir/release-dist-audit.txt" \
  "rustcrypto_plonky3_c_symbol"
assert_file_contains "$current_audit_dir/release-dist-audit.txt" \
  "rustcrypto_fresh_air_owners_symbol"
# All four manifests, including the symbolOwners-only violation, were inspected.
assert_file_contains "$current_audit_dir/release-dist-audit.txt" "$id_manifest"
assert_file_contains "$current_audit_dir/release-dist-audit.txt" "$file_manifest"
assert_file_contains "$current_audit_dir/release-dist-audit.txt" "$symbol_manifest"
assert_file_contains "$current_audit_dir/release-dist-audit.txt" "$owner_manifest"
assert_summary_fail positive
assert_no_expansion_error
finish_case

# ---------------------------------------------------------------------------
# T11: only the lexically last manifest is forbidden; release-dist must still
# inspect it (not just the first manifest).
# ---------------------------------------------------------------------------
start_case T11
dist_dir="$current_case_dir/dist"
mkdir -p "$dist_dir/a-normal/release" "$dist_dir/z-forbidden/release"
write_normal_manifest "$dist_dir/a-normal/release/manifest.json"
forbidden_manifest="$dist_dir/z-forbidden/release/manifest.json"
cat >"$forbidden_manifest" <<'JSON'
{"schemaVersion":1,"package":"rustcrypto-ffi","archives":{"sha256":{"file":"librust_crypto_ffi_sha256.a","symbols":["rustcrypto_plonky3_last_manifest_symbol"]}},"symbolOwners":{},"algorithms":[]}
JSON
if run_audit "$audit_script" "$current_audit_dir" \
  "PLONKY3_RELEASE_DIST=$dist_dir"; then
  audit_status=0
else
  audit_status=$?
fi
assert_exit_nonzero "$audit_status"
assert_report_exists
assert_report_contains "PASS standard-archives"
assert_report_contains "FAIL release-dist"
assert_report_lacks "PASS release-dist"
assert_file_contains "$current_audit_dir/release-dist-audit.txt" "$forbidden_manifest"
assert_file_contains "$current_audit_dir/release-dist-audit.txt" \
  "rustcrypto_plonky3_last_manifest_symbol"
assert_summary_fail positive
assert_no_expansion_error
finish_case

# ---------------------------------------------------------------------------
# T12: isolated checkout with a forbidden algorithm id/source and v1 identity.
# The real checkout (including the real archives.json) is never modified.
# ---------------------------------------------------------------------------
start_case T12
iso_repo="$current_case_dir/repo"
iso_ci="$iso_repo/ci"
iso_library="$iso_repo/rustcrypto-ffi"
iso_tools="$iso_library/tools"
mkdir -p "$iso_ci" "$iso_tools"

# ci/* including the audit script itself; invoking through the symlink makes
# the audit's dirname(BASH_SOURCE)/.. resolve to the isolated repo root.
if ! (
  set -e
  shopt -s nullglob dotglob
  for entry in "$repo_root"/ci/*; do
    ln -s "$entry" "$iso_ci/$(basename "$entry")"
  done
); then
  cfail "failed to symlink ci/ into the isolated repo"
fi

# Every other root entry (including .git, .github, src, examples, ...).
if ! (
  set -e
  shopt -s nullglob dotglob
  for entry in "$repo_root"/*; do
    name="$(basename "$entry")"
    if [[ "$name" == "ci" || "$name" == "rustcrypto-ffi" ]]; then
      continue
    fi
    ln -s "$entry" "$iso_repo/$name"
  done
); then
  cfail "failed to symlink root entries into the isolated repo"
fi

# rustcrypto-ffi entries except tools and src. Copy src so the forbidden
# identity fixture never changes the real checkout.
if ! (
  set -e
  shopt -s nullglob dotglob
  for entry in "$repo_root"/rustcrypto-ffi/*; do
    name="$(basename "$entry")"
    if [[ "$name" == "tools" || "$name" == "src" ]]; then
      continue
    fi
    ln -s "$entry" "$iso_library/$name"
  done
); then
  cfail "failed to symlink rustcrypto-ffi entries into the isolated repo"
fi

if cp -R "$repo_root/rustcrypto-ffi/src" "$iso_library/src"; then
  printf '\nconst PROFILE_ID: u32 = 0x5033_0001;\n' >> "$iso_library/src/plonky3/boundary_forbidden_fixture.rs" || cfail "failed to write forbidden identity fixture"
else
  cfail "failed to copy Rust source for forbidden identity fixture"
fi

# tools entries except archives.json.
if ! (
  set -e
  shopt -s nullglob dotglob
  for entry in "$repo_root"/rustcrypto-ffi/tools/*; do
    name="$(basename "$entry")"
    if [[ "$name" == "archives.json" ]]; then
      continue
    fi
    ln -s "$entry" "$iso_tools/$name"
  done
); then
  cfail "failed to symlink tools entries into the isolated repo"
fi

if python3 - "$archives_config" "$iso_tools/archives.json" >"$current_case_dir/inject.log" 2>&1 <<'PY'
import json
import sys

source, target = sys.argv[1], sys.argv[2]
with open(source, encoding="utf-8") as handle:
    config = json.load(handle)
config.setdefault("algorithms", []).append(
    {
        "id": "plonky3",
        "title": "forbidden compat fixture",
        "files": ["src/plonky3/air.rs"],
        "optional": True,
        "forbiddenSymbolPrefixes": [],
        "systemLinkFlags": [],
    }
)
with open(target, "w", encoding="utf-8") as handle:
    json.dump(config, handle, indent=2)
    handle.write("\n")
print("injected forbidden algorithm into isolated archives.json")
PY
then
  cok "isolated archives.json injected"
else
  cfail "failed to inject isolated archives.json (see $current_case_dir/inject.log)"
fi

if run_audit "$iso_repo/ci/test_plonky3_framework_boundary.sh" "$current_audit_dir"; then
  audit_status=0
else
  audit_status=$?
fi
assert_exit_nonzero "$audit_status"
assert_report_exists
assert_report_contains "FAIL static-fixed-identity"
assert_report_lacks "PASS static-fixed-identity"
assert_file_matches "$current_audit_dir/fixed-identity-scan.txt" \
  'src/plonky3/boundary_forbidden_fixture\.rs:[0-9]+: v1_profile_constant: PROFILE_ID'
assert_file_matches "$current_audit_dir/fixed-identity-scan.txt" \
  'src/plonky3/boundary_forbidden_fixture\.rs:[0-9]+: v1_profile_hex: 0x5033_0001'
assert_report_contains "FAIL standard-archives"
assert_report_lacks "PASS standard-archives"
assert_file_contains "$current_audit_dir/archive-audit.txt" \
  "non-standard archive id 'plonky3'"
assert_file_contains "$current_audit_dir/archive-audit.txt" \
  "owns fixed AIR/legacy source src/plonky3/air.rs"
assert_summary_fail positive
assert_no_expansion_error
finish_case

# ---------------------------------------------------------------------------
# Smoke: real release manifests from the checkout when the build produced
# them. This is environment-dependent (a PR job may not have built dist), so
# its absence is a SKIP, never a failure.
# ---------------------------------------------------------------------------
start_case SMOKE
smoke_dist="$repo_root/rustcrypto-ffi/dist"
smoke_found=0
for smoke_candidate in "$smoke_dist"/*/release/manifest.json; do
  if [[ -f "$smoke_candidate" ]]; then
    smoke_found=1
    break
  fi
done
if [[ "$smoke_found" -eq 1 ]]; then
  if run_audit "$audit_script" "$current_audit_dir" \
    "PLONKY3_RELEASE_DIST=$smoke_dist"; then
    audit_status=0
  else
    audit_status=$?
  fi
  assert_exit_zero "$audit_status"
  assert_report_exists
  assert_report_contains "PASS standard-archives"
  assert_report_contains "PASS release-dist"
  assert_report_lacks "FAIL release-dist"
  assert_summary_fail zero
  assert_no_expansion_error
  finish_case
else
  skip "SMOKE (no $smoke_dist/*/release/manifest.json; PR job may not have built dist)"
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
log
log "summary: pass=$pass_count fail=$fail_count skip=$skip_count"
log "compat-report=$compat_report"
if [[ "$fail_count" -ne 0 ]]; then
  log "plonky3 framework boundary compat harness FAILED"
  exit 1
fi
log "plonky3 framework boundary compat harness PASSED"
