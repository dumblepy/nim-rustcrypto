#!/usr/bin/env bash
# Save only runner-generated diagnostic files, never guest fixture directories,
# environment values, witnesses or proving keys. Explicit checks are required:
# the caller invokes this function in a conditional from an EXIT trap.
wasi_save_artifacts() {
  local status="$1"
  [[ -n "${WASI_ARTIFACT_DIR:-}" ]] || return 0
  local name dest log_file checksum
  name="$(printf '%s' "${profile_label:-unknown}-${suite:-unknown}-$(basename "${suite_source:-${source_override:-unknown}}" .nim)" | tr -c 'A-Za-z0-9._-' '_')" || return 1
  mkdir -p "$WASI_ARTIFACT_DIR" || return 1
  dest="$(mktemp -d "$WASI_ARTIFACT_DIR/$name.XXXXXX")" || return 1
  for log_file in archive.log build.log stdout.log stderr.log; do
    if [[ -f "$work_root/$log_file" ]]; then
      cp "$work_root/$log_file" "$dest/$log_file" || return 1
    fi
  done
  if [[ -n "${wasm_path:-}" && -s "$wasm_path" ]]; then
    cp "$wasm_path" "$dest/suite.wasm" || return 1
  fi
  checksum=unavailable
  if [[ -n "${manifest_path:-}" && -f "$manifest_path" ]]; then
    checksum="$(sha256sum "$manifest_path")" || return 1
    checksum="${checksum%% *}"
  fi
  {
    printf 'target=wasm32-wasip1\nprofile=%s\nsuite=%s\nsource=%s\n' \
      "${profile_label:-unknown}" "${suite:-unknown}" "${suite_source:-${source_override:-unknown}}"
    printf 'phase=%s\nrunner_exit=%s\nwasmer_exit=%s\n' \
      "${phase:-unknown}" "$status" "${run_status:-not-run}"
    printf 'tests_executed=%s\ntests_failed=%s\nmanifest_sha256=%s\n' \
      "${tests_executed:-not-reported}" "${tests_failed:-not-reported}" "$checksum"
    printf 'source_revision=%s\n' "${GITHUB_SHA:-unknown}"
    printf 'nim=%s\nrust=%s\nwasmer=%s\nwasi_sdk=%s\n' \
      "${NIM_EXPECTED_VERSION:-2.2.12}" "${RUST_EXPECTED_VERSION:-1.99.1}" \
      "${WASMER_EXPECTED_VERSION:-7.6.0}" "${WASI_SDK_EXPECTED_VERSION:-35}"
  } > "$dest/summary.txt" || return 1
  printf 'artifacts: %s\n' "$dest"
}
