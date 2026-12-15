#!/usr/bin/env bash
# Shared fail-closed diagnostic artifact helper for WASI, Native, Bare and
# interop runners.  This file is sourced; it does not change shell options.
#
# Design goals (R07 / design §9):
#   * EXIT trap saves diagnostics before cleanup and preserves the original
#     exit status.  A failed save flips a success gate to nonzero, while an
#     already-failing status (for example 124, 1, or 7) is kept unchanged.
#   * Only explicitly allowlisted regular files are copied.  Directories
#     (fixtures, witnesses, secrets, proving-key trees) and environment values
#     are never copied or dumped.  Missing wasm/logs are never fabricated.
#   * Each save creates a fresh unique directory containing
#     target/profile/entrypoint/run-id, so parallel or repeated runs cannot
#     collide or overwrite stale results.
#   * The trap and save routine are reentrancy-safe.
#
# Minimal runner integration:
#   1. Before creating a work directory, configure:
#        TEST_ARTIFACT_ROOT=/path/to/artifact-root       # empty disables saves
#        TEST_ARTIFACT_TARGET=wasm32-wasip1
#        TEST_ARTIFACT_PROFILE=release
#        TEST_ARTIFACT_ENTRYPOINT=algorithm
#        TEST_ARTIFACT_SOURCE_REVISION=${GITHUB_SHA:-}
#        TEST_ARTIFACT_RUN_ID=                            # optional; auto unique
#      Optional: TEST_ARTIFACT_SOURCE, TEST_ARTIFACT_SUITE,
#      TEST_ARTIFACT_WORK_DIR, TEST_ARTIFACT_WASM, TEST_ARTIFACT_MANIFEST,
#      TEST_ARTIFACT_NIM_VERSION, TEST_ARTIFACT_RUST_VERSION,
#      TEST_ARTIFACT_WASMER_VERSION, TEST_ARTIFACT_WASI_SDK_VERSION.
#   2. Define a cleanup function that only cleans up and RETURNS its status
#      (it must not call `exit`), then install the trap before workdir creation:
#        cleanup_workspace() { ...; }
#        test_artifact_install_exit_trap cleanup_workspace
#   3. Transition phases with `test_artifact_set_phase <phase>` using
#      toolchain/archive/resolver/compile/validate/run/summary/interop/complete
#      (fixture/archives are also accepted for the existing WASI runner).
#   4. Record metadata in canonical variables:
#        TEST_ARTIFACT_RUN_EXIT=<process exit status or empty>
#        TEST_ARTIFACT_TIMED_OUT=1|0
#        TEST_ARTIFACT_TIMEOUT_SECONDS=<seconds>
#        TEST_ARTIFACT_TESTS_EXECUTED / TEST_ARTIFACT_TESTS_FAILED
#        TEST_ARTIFACT_EXECUTED / TEST_ARTIFACT_FAILURES /
#        TEST_ARTIFACT_UNEXECUTED / TEST_ARTIFACT_FAILURE_REASON
#      Known top-level logs in TEST_ARTIFACT_WORK_DIR (archive.log, build.log,
#      compile.log, stdout.log, stderr.log, report.log, result.log,
#      validate.log, interop.log) are copied when present.  Additional report
#      files are registered with:
#        test_artifact_add_file <safe-name> <path>
#   5. The EXIT trap calls `test_artifact_save "$status"` and then the cleanup
#      hook.  `test_artifact_save` can also be called directly and returns
#      nonzero if artifact creation/copy/summary writing fails.

TEST_ARTIFACT_FILE_NAMES=()
TEST_ARTIFACT_FILE_PATHS=()

_test_artifact_error() {
  printf 'test_artifact: ERROR: %s\n' "$*" >&2
}

_test_artifact_sanitize_line() {
  local value="$1"
  printf '%s' "$value" | tr '\r\n' '  '
}

_test_artifact_valid_name() {
  local name="$1"
  [[ -n "$name" ]] || return 1
  case "$name" in
    .|..|*/*|*\\*) return 1 ;;
  esac
  [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || return 1
  return 0
}

_test_artifact_sha256() {
  local file="$1" output=""
  if command -v sha256sum >/dev/null 2>&1; then
    if ! output="$(sha256sum "$file" 2>/dev/null)"; then
      return 1
    fi
    printf '%s\n' "${output%% *}"
    return 0
  fi
  if command -v shasum >/dev/null 2>&1; then
    if ! output="$(shasum -a 256 "$file" 2>/dev/null)"; then
      return 1
    fi
    printf '%s\n' "${output%% *}"
    return 0
  fi
  return 1
}

_test_artifact_remove_partial() {
  local target="$1"
  if [[ -z "$target" || ! -d "$target" ]]; then
    return 0
  fi
  if ! rm -rf "$target" >/dev/null 2>&1; then
    return 1
  fi
  return 0
}

test_artifact_set_phase() {
  local next="${1:-}"
  if [[ -z "$next" ]]; then
    _test_artifact_error "phase must not be empty"
    return 1
  fi
  if ! [[ "$next" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    _test_artifact_error "invalid phase name: $next"
    return 1
  fi
  TEST_ARTIFACT_PHASE="$next"
  return 0
}

test_artifact_add_file() {
  local name="${1:-}" path="${2:-}" default_name existing=""
  local index=0 count
  if ! _test_artifact_valid_name "$name"; then
    _test_artifact_error "invalid artifact file name: $name"
    return 1
  fi
  for default_name in archive.log build.log compile.log stdout.log stderr.log \
      report.log result.log validate.log interop.log; do
    if [[ "$name" == "$default_name" ]]; then
      _test_artifact_error "artifact file name is reserved for work-dir log discovery: $name"
      return 1
    fi
  done
  if [[ -z "$path" ]]; then
    _test_artifact_error "artifact path must not be empty for $name"
    return 1
  fi
  count=${#TEST_ARTIFACT_FILE_NAMES[@]}
  while [[ "$index" -lt "$count" ]]; do
    existing="${TEST_ARTIFACT_FILE_NAMES[$index]}"
    if [[ "$existing" == "$name" ]]; then
      _test_artifact_error "duplicate artifact file name: $name"
      return 1
    fi
    index=$((index + 1))
  done
  TEST_ARTIFACT_FILE_NAMES+=("$name")
  TEST_ARTIFACT_FILE_PATHS+=("$path")
  return 0
}

_test_artifact_save_impl() {
  local status="${1:-1}"
  local root="${TEST_ARTIFACT_ROOT:-}"
  if [[ -z "$root" ]]; then
    return 0
  fi

  local target="${TEST_ARTIFACT_TARGET:-unknown}"
  local profile="${TEST_ARTIFACT_PROFILE:-unknown}"
  local entrypoint="${TEST_ARTIFACT_ENTRYPOINT:-${TEST_ARTIFACT_SUITE:-unknown}}"
  local suite_name="${TEST_ARTIFACT_SUITE:-$entrypoint}"
  local source_path="${TEST_ARTIFACT_SOURCE:-$entrypoint}"
  local phase="${TEST_ARTIFACT_PHASE:-unknown}"
  local work_dir="${TEST_ARTIFACT_WORK_DIR:-}"
  local wasm_path="${TEST_ARTIFACT_WASM:-}"
  local manifest_path="${TEST_ARTIFACT_MANIFEST:-}"
  local wasm_name="${TEST_ARTIFACT_WASM_NAME:-suite.wasm}"
  local default_log src name index count
  local manifest_sha="unavailable" wasm_sha="unavailable" wasm_present=0
  local base stamp token dest="" run_id="" summary_tmp

  if ! _test_artifact_valid_name "$wasm_name"; then
    _test_artifact_error "invalid wasm artifact name: $wasm_name"
    return 1
  fi
  if ! mkdir -p "$root"; then
    _test_artifact_error "cannot create artifact root: $root"
    return 1
  fi
  if [[ ! -d "$root" ]]; then
    _test_artifact_error "artifact root is not a directory: $root"
    return 1
  fi

  base="$(printf '%s-%s-%s' "$target" "$profile" "$entrypoint" \
    | tr -c 'A-Za-z0-9._-' '_')"
  case "$base" in
    .*|-*) base="_${base}" ;;
  esac
  if ! stamp="$(date -u +%Y%m%dT%H%M%SZ 2>/dev/null)"; then
    stamp="unknown"
  fi

  if [[ -n "${TEST_ARTIFACT_RUN_ID:-}" ]]; then
    local explicit_slug
    explicit_slug="$(printf '%s' "${TEST_ARTIFACT_RUN_ID}" \
      | tr -c 'A-Za-z0-9._-' '_')"
    if [[ -z "$explicit_slug" ]]; then
      explicit_slug="run"
    fi
    if ! dest="$(mktemp -d "$root/${base}-${explicit_slug}.XXXXXX" 2>/dev/null)"; then
      _test_artifact_error "cannot create unique artifact directory under: $root"
      return 1
    fi
    run_id="${TEST_ARTIFACT_RUN_ID}"
  else
    if ! dest="$(mktemp -d "$root/${base}-${stamp}-$$-XXXXXX" 2>/dev/null)"; then
      _test_artifact_error "cannot create unique artifact directory under: $root"
      return 1
    fi
    token="${dest##*-}"
    run_id="${stamp}-$$-${token}"
  fi
  if [[ ! -d "$dest" ]]; then
    _test_artifact_error "artifact destination was not created: $dest"
    return 1
  fi

  # Copy only known top-level regular files from the work directory.  Never
  # recurse and never follow symlinks into fixture/secret/PK trees.
  if [[ -n "$work_dir" && -d "$work_dir" ]]; then
    for default_log in archive.log build.log compile.log stdout.log \
        stderr.log report.log result.log validate.log interop.log; do
      src="$work_dir/$default_log"
      if [[ -f "$src" && ! -L "$src" ]]; then
        if ! cp "$src" "$dest/$default_log"; then
          _test_artifact_error "failed to copy log: $src"
          _test_artifact_remove_partial "$dest"
          return 1
        fi
      fi
    done
  fi

  if [[ -n "$manifest_path" && -f "$manifest_path" && ! -L "$manifest_path" ]]; then
    if ! manifest_sha="$(_test_artifact_sha256 "$manifest_path")"; then
      _test_artifact_error "failed to hash manifest: $manifest_path"
      _test_artifact_remove_partial "$dest"
      return 1
    fi
  fi

  if [[ -n "$wasm_path" && -f "$wasm_path" && ! -L "$wasm_path" && -s "$wasm_path" ]]; then
    if ! cp "$wasm_path" "$dest/$wasm_name"; then
      _test_artifact_error "failed to copy wasm artifact: $wasm_path"
      _test_artifact_remove_partial "$dest"
      return 1
    fi
    if ! wasm_sha="$(_test_artifact_sha256 "$dest/$wasm_name")"; then
      _test_artifact_error "failed to hash wasm artifact: $dest/$wasm_name"
      _test_artifact_remove_partial "$dest"
      return 1
    fi
    wasm_present=1
  fi

  index=0
  count=${#TEST_ARTIFACT_FILE_NAMES[@]}
  while [[ "$index" -lt "$count" ]]; do
    name="${TEST_ARTIFACT_FILE_NAMES[$index]}"
    src="${TEST_ARTIFACT_FILE_PATHS[$index]}"
    index=$((index + 1))
    if [[ -n "$src" && -f "$src" && ! -L "$src" ]]; then
      if ! cp "$src" "$dest/$name"; then
        _test_artifact_error "failed to copy registered artifact: $src"
        _test_artifact_remove_partial "$dest"
        return 1
      fi
    fi
  done

  local source_revision="${TEST_ARTIFACT_SOURCE_REVISION:-}"
  if [[ -z "$source_revision" ]]; then
    source_revision="${GITHUB_SHA:-}"
  fi
  if [[ -z "$source_revision" ]] && command -v git >/dev/null 2>&1; then
    if ! source_revision="$(git rev-parse HEAD 2>/dev/null)"; then
      source_revision=""
    fi
  fi
  source_revision="${source_revision:-unknown}"

  local nim_version="${TEST_ARTIFACT_NIM_VERSION:-${NIM_EXPECTED_VERSION:-${NIM_TEST_VERSION:-unknown}}}"
  local rust_version="${TEST_ARTIFACT_RUST_VERSION:-${RUST_EXPECTED_VERSION:-${RUST_TEST_VERSION:-unknown}}}"
  local wasmer_version="${TEST_ARTIFACT_WASMER_VERSION:-${WASMER_EXPECTED_VERSION:-${WASMER_TEST_VERSION:-unknown}}}"
  local wasi_sdk_version="${TEST_ARTIFACT_WASI_SDK_VERSION:-${WASI_SDK_EXPECTED_VERSION:-${WASI_SDK_TEST_VERSION:-unknown}}}"

  local run_exit_value="${TEST_ARTIFACT_RUN_EXIT:-}"
  local run_exit_display="${run_exit_value:-not-run}"
  local timed_out=0
  if [[ "${TEST_ARTIFACT_TIMED_OUT:-}" == "1" ]]; then
    timed_out=1
  elif [[ "$run_exit_value" == "124" || "$run_exit_value" == "137" ]]; then
    timed_out=1
  fi
  local timeout_seconds_value="${TEST_ARTIFACT_TIMEOUT_SECONDS:-not-configured}"
  local tests_executed_value="${TEST_ARTIFACT_TESTS_EXECUTED:-not-reported}"
  local tests_failed_value="${TEST_ARTIFACT_TESTS_FAILED:-not-reported}"
  local executed_value="${TEST_ARTIFACT_EXECUTED:-$tests_executed_value}"
  local failures_value="${TEST_ARTIFACT_FAILURES:-$tests_failed_value}"
  local unexecuted_value="${TEST_ARTIFACT_UNEXECUTED:-not-reported}"
  local failure_reason_value="${TEST_ARTIFACT_FAILURE_REASON:-none}"
  if [[ "$status" -ne 0 && ( -z "$failure_reason_value" || "$failure_reason_value" == "none" ) ]]; then
    failure_reason_value="failed in phase $(printf '%s' "$phase" | tr '\r\n' '  ') (exit $status)"
  fi
  local created_at
  if ! created_at="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)"; then
    created_at="unknown"
  fi

  summary_tmp="$dest/.summary.txt.tmp"
  if ! {
    printf 'schema_version=1\n'
    printf 'target=%s\n' "$(_test_artifact_sanitize_line "$target")"
    printf 'profile=%s\n' "$(_test_artifact_sanitize_line "$profile")"
    printf 'entrypoint=%s\n' "$(_test_artifact_sanitize_line "$entrypoint")"
    printf 'suite=%s\n' "$(_test_artifact_sanitize_line "$suite_name")"
    printf 'source=%s\n' "$(_test_artifact_sanitize_line "$source_path")"
    printf 'source_revision=%s\n' "$(_test_artifact_sanitize_line "$source_revision")"
    printf 'run_id=%s\n' "$(_test_artifact_sanitize_line "$run_id")"
    printf 'phase=%s\n' "$(_test_artifact_sanitize_line "$phase")"
    printf 'created_at=%s\n' "$created_at"
    printf 'runner_exit=%s\n' "$status"
    printf 'run_exit=%s\n' "$(_test_artifact_sanitize_line "$run_exit_display")"
    if [[ -n "${TEST_ARTIFACT_WASMER_EXIT+x}" ]]; then
      printf 'wasmer_exit=%s\n' "$(_test_artifact_sanitize_line "$TEST_ARTIFACT_WASMER_EXIT")"
    fi
    printf 'timed_out=%s\n' "$timed_out"
    printf 'timeout_seconds=%s\n' "$(_test_artifact_sanitize_line "$timeout_seconds_value")"
    printf 'executed=%s\n' "$(_test_artifact_sanitize_line "$executed_value")"
    printf 'tests_executed=%s\n' "$(_test_artifact_sanitize_line "$tests_executed_value")"
    printf 'failures=%s\n' "$(_test_artifact_sanitize_line "$failures_value")"
    printf 'tests_failed=%s\n' "$(_test_artifact_sanitize_line "$tests_failed_value")"
    printf 'unexecuted=%s\n' "$(_test_artifact_sanitize_line "$unexecuted_value")"
    printf 'failure_reason=%s\n' "$(_test_artifact_sanitize_line "$failure_reason_value")"
    printf 'manifest_sha256=%s\n' "$manifest_sha"
    printf 'wasm_sha256=%s\n' "$wasm_sha"
    printf 'wasm_present=%s\n' "$wasm_present"
    printf 'nim=%s\n' "$(_test_artifact_sanitize_line "$nim_version")"
    printf 'rust=%s\n' "$(_test_artifact_sanitize_line "$rust_version")"
    printf 'wasmer=%s\n' "$(_test_artifact_sanitize_line "$wasmer_version")"
    printf 'wasi_sdk=%s\n' "$(_test_artifact_sanitize_line "$wasi_sdk_version")"
  } > "$summary_tmp"; then
    _test_artifact_error "failed to write artifact summary under: $dest"
    _test_artifact_remove_partial "$dest"
    return 1
  fi
  if [[ ! -s "$summary_tmp" ]]; then
    _test_artifact_error "artifact summary is empty under: $dest"
    _test_artifact_remove_partial "$dest"
    return 1
  fi
  if ! mv "$summary_tmp" "$dest/summary.txt"; then
    _test_artifact_error "failed to finalize artifact summary under: $dest"
    _test_artifact_remove_partial "$dest"
    return 1
  fi
  printf 'artifacts: %s\n' "$dest"
  return 0
}

test_artifact_save() {
  local status="${1:-1}"
  if [[ "${TEST_ARTIFACT_SAVE_RUNNING:-0}" == "1" ]]; then
    _test_artifact_error "reentrant artifact save ignored"
    return 1
  fi
  if [[ -z "${TEST_ARTIFACT_ROOT:-}" ]]; then
    return 0
  fi
  TEST_ARTIFACT_SAVE_RUNNING=1
  local rc=0
  if ! _test_artifact_save_impl "$status"; then
    rc=1
  fi
  TEST_ARTIFACT_SAVE_RUNNING=0
  return "$rc"
}

test_artifact_exit_trap() {
  local status=$?
  if [[ "${TEST_ARTIFACT_TRAP_RUNNING:-0}" == "1" ]]; then
    printf 'test_artifact: WARN: reentrant EXIT trap ignored\n' >&2
    return 0
  fi
  TEST_ARTIFACT_TRAP_RUNNING=1
  trap - EXIT
  local save_failed=0 cleanup_failed=0
  if ! test_artifact_save "$status"; then
    printf 'test_artifact: ERROR: failed to save diagnostic artifacts\n' >&2
    save_failed=1
  fi
  if [[ -n "${TEST_ARTIFACT_CLEANUP_FN:-}" ]]; then
    if ! "$TEST_ARTIFACT_CLEANUP_FN"; then
      printf 'test_artifact: ERROR: cleanup hook failed\n' >&2
      cleanup_failed=1
    fi
  fi
  if [[ "$status" -eq 0 ]]; then
    if [[ "$save_failed" -ne 0 || "$cleanup_failed" -ne 0 ]]; then
      status=1
    fi
  fi
  exit "$status"
}

test_artifact_install_exit_trap() {
  local cleanup_fn="${1:-}"
  if [[ -n "$cleanup_fn" ]]; then
    if ! declare -F "$cleanup_fn" >/dev/null 2>&1; then
      _test_artifact_error "cleanup function is not defined: $cleanup_fn"
      return 1
    fi
  fi
  TEST_ARTIFACT_CLEANUP_FN="$cleanup_fn"
  TEST_ARTIFACT_TRAP_RUNNING=0
  trap 'test_artifact_exit_trap' EXIT
  return 0
}
