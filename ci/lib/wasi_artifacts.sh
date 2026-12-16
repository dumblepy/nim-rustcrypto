#!/usr/bin/env bash
# Compatibility wrapper around ci/lib/test_artifacts.sh for the existing
# ci/test_wasi.sh call convention: `wasi_save_artifacts "$status"`.
#
# Only runner-generated diagnostic files are saved; guest fixture directories,
# environment values, witnesses and proving keys are never copied.  The caller
# invokes this function in a conditional from an EXIT trap so a failed save can
# flip a success gate to nonzero while an existing failure status is preserved.
#
# shellcheck source=ci/lib/test_artifacts.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/test_artifacts.sh"

wasi_save_artifacts() {
  local status="$1"
  [[ -n "${WASI_ARTIFACT_DIR:-}" ]] || return 0

  local source_path="${suite_source:-${source_override:-unknown}}"
  local entrypoint="${suite:-unknown}"
  if [[ "$entrypoint" == "custom" ]]; then
    entrypoint="$(basename "$source_path" .nim)"
  fi

  TEST_ARTIFACT_ROOT="$WASI_ARTIFACT_DIR"
  TEST_ARTIFACT_TARGET="wasm32-wasip1"
  TEST_ARTIFACT_PROFILE="${profile_label:-unknown}"
  TEST_ARTIFACT_ENTRYPOINT="$entrypoint"
  TEST_ARTIFACT_SUITE="${suite:-unknown}"
  TEST_ARTIFACT_SOURCE="$source_path"
  TEST_ARTIFACT_SOURCE_REVISION="${GITHUB_SHA:-}"
  TEST_ARTIFACT_WORK_DIR="${work_root:-}"
  TEST_ARTIFACT_WASM="${wasm_path:-}"
  TEST_ARTIFACT_MANIFEST="${manifest_path:-}"
  TEST_ARTIFACT_PHASE="${phase:-unknown}"
  TEST_ARTIFACT_RUN_EXIT="${run_status:-}"
  TEST_ARTIFACT_WASMER_EXIT="${run_status:-not-run}"
  TEST_ARTIFACT_TIMED_OUT="${timed_out:-}"
  TEST_ARTIFACT_TIMEOUT_SECONDS="${timeout_seconds:-}"
  TEST_ARTIFACT_TESTS_EXECUTED="${tests_executed:-not-reported}"
  TEST_ARTIFACT_TESTS_FAILED="${tests_failed:-not-reported}"
  TEST_ARTIFACT_EXECUTED="${tests_executed:-not-reported}"
  TEST_ARTIFACT_FAILURES="${tests_failed:-not-reported}"
  TEST_ARTIFACT_UNEXECUTED="${unexecuted:-not-reported}"
  local reason="${failure_reason:-}"
  if [[ -z "$reason" || "$reason" == "none" ]] && [[ "$status" -ne 0 ]]; then
    reason="failed in phase ${phase:-unknown} (exit $status)"
  fi
  TEST_ARTIFACT_FAILURE_REASON="${reason:-none}"
  if [[ -n "${NIM_EXPECTED_VERSION:-${NIM_TEST_VERSION:-}}" ]]; then
    TEST_ARTIFACT_NIM_VERSION="${NIM_EXPECTED_VERSION:-$NIM_TEST_VERSION}"
  fi
  if [[ -n "${RUST_EXPECTED_VERSION:-${RUST_TEST_VERSION:-}}" ]]; then
    TEST_ARTIFACT_RUST_VERSION="${RUST_EXPECTED_VERSION:-$RUST_TEST_VERSION}"
  fi
  if [[ -n "${WASMER_EXPECTED_VERSION:-${WASMER_TEST_VERSION:-}}" ]]; then
    TEST_ARTIFACT_WASMER_VERSION="${WASMER_EXPECTED_VERSION:-$WASMER_TEST_VERSION}"
  fi
  if [[ -n "${WASI_SDK_EXPECTED_VERSION:-${WASI_SDK_TEST_VERSION:-}}" ]]; then
    TEST_ARTIFACT_WASI_SDK_VERSION="${WASI_SDK_EXPECTED_VERSION:-$WASI_SDK_TEST_VERSION}"
  fi

  test_artifact_save "$status"
}
