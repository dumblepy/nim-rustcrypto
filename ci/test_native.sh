#!/usr/bin/env bash
# S1 Native functional gate for the shared Nim test suite.
#
# Usage:
#   bash ci/test_native.sh
#
# Environment:
#   RUSTCRYPTO_TEST_PROFILE   release (default) or bn254.
#                             The bn254 profile is opt-in and requires the
#                             standalone minimal,bn254 archives.
#   NATIVE_TIMEOUT            optional positive timeout in seconds for running
#                             the opt-in delta suite binary.
#
# Behavior:
#   * Fails closed on missing tools, archives, manifests, or Nim resolver
#     target/profile mismatches.
#   * If ci/build_test_archives.sh exists, builds the required native vendor
#     bundle from source first. Otherwise validates the already-present vendor
#     bundle (never falls back to an aggregate .a archive).
#   * release/default runs `nimble test -y` and requires the root modules and
#     required suites recorded in tests/wasi/root_tests.txt and
#     tests/wasi/default_suites.txt (native-root, 240 cases).
#   * bn254 compiles and runs the shared standalone delta wrapper
#     tests/wasi/bn254_suite.nim directly instead of re-running unchanged
#     common suites through nimble discovery.
#   * Every profile validates its structured test events against
#     tests/inventory/*.json; zero tests, skipped/missing/extra cases or
#     nonzero compile/run exits are failures.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ci/lib/test_artifacts.sh
source "$repo_root/ci/lib/test_artifacts.sh"

work_root=""
native_target="unknown"
profile_label="unknown"
manifest_path=""
run_status=""

# Artifact saving is a no-op when NATIVE_ARTIFACT_DIR is unset/empty.
TEST_ARTIFACT_ROOT="${NATIVE_ARTIFACT_DIR:-}"
TEST_ARTIFACT_TARGET="unknown"
TEST_ARTIFACT_PROFILE="unknown"
TEST_ARTIFACT_ENTRYPOINT="native-root"
TEST_ARTIFACT_SUITE="native-root"
TEST_ARTIFACT_SOURCE="nimble test -y"
TEST_ARTIFACT_SOURCE_REVISION="${GITHUB_SHA:-}"
TEST_ARTIFACT_WORK_DIR=""
TEST_ARTIFACT_MANIFEST=""
TEST_ARTIFACT_PHASE="toolchain"
TEST_ARTIFACT_FAILURE_REASON="none"

fail() {
  TEST_ARTIFACT_FAILURE_REASON="$*"
  printf 'test_native: ERROR: %s\n' "$*" >&2
  exit 1
}

cleanup_native() {
  if [[ -n "${work_root:-}" && -e "$work_root" ]]; then
    if ! rm -rf -- "$work_root"; then
      return 1
    fi
  fi
  return 0
}
# Install the shared EXIT trap before any validation/workspace creation.  The
# helper saves artifacts first (only when NATIVE_ARTIFACT_DIR is set) and
# preserves the original exit status, flipping 0 to 1 only when saving or
# cleanup fails.
test_artifact_install_exit_trap cleanup_native || fail "failed to install artifact EXIT trap"

log() {
  printf '==> %s\n' "$*"
}

for tool in nim nimble python3 rustc cargo; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    fail "required tool not found on PATH: $tool"
  fi
done
source "$repo_root/ci/lib/test_toolchain.sh"
test_toolchain_validate nim || fail "test toolchain version mismatch"
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
  fail "sha256sum or shasum is required for manifest/archive verification"
fi
[[ -f "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" ]] || \
  fail "bundle validator is missing: ci/validate_rustcrypto_ffi_bundle.sh"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target="linux-x86_64" ;;
  Darwin-arm64) native_target="macos-arm64" ;;
  *)
    fail "unsupported S1 native host: $(uname -s)/$(uname -m) (expected Linux x86_64 or macOS arm64)"
    ;;
esac
TEST_ARTIFACT_TARGET="$native_target"

profile="${RUSTCRYPTO_TEST_PROFILE:-release}"
if ! [[ "$profile" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  fail "invalid RUSTCRYPTO_TEST_PROFILE: $profile"
fi
TEST_ARTIFACT_PROFILE="$profile"

build_profile="release"
profile_label="$profile"
policy="standard"
build_extra=()
test_defines=()
profile_entry="native-root"
delta_source=""
case "$profile" in
  release|default)
    profile_label="release"
    ;;
  bn254)
    profile_label="bn254"
    policy="bn254"
    build_extra+=(--no-default-features --features "minimal,bn254")
    profile_entry="bn254_suite"
    delta_source="tests/wasi/bn254_suite.nim"
    test_defines+=("-d:rustcryptoBn254" "-d:rustCryptoProfile=bn254")
    ;;
  field-only|legacy)
    fail "RUSTCRYPTO_TEST_PROFILE=$profile was retired in 0.4.0; use RUSTCRYPTO_TEST_PROFILE=bn254 with -d:rustcryptoBn254 and the standalone bn254 bundle"
    ;;
  *)
    fail "unsupported RUSTCRYPTO_TEST_PROFILE: $profile (expected release, default, or bn254)"
    ;;
esac
test_defines+=("-d:rustcryptoTestProfile=$profile_label" "-d:rustcryptoTestEntrypoint=$profile_entry")
TEST_ARTIFACT_PROFILE="$profile_label"
TEST_ARTIFACT_ENTRYPOINT="$profile_entry"
TEST_ARTIFACT_SUITE="$profile_entry"
if [[ "$profile_entry" == "native-root" ]]; then
  TEST_ARTIFACT_SOURCE="nimble test -y"
  for inventory_file in \
    "$repo_root/tests/wasi/root_tests.txt" \
    "$repo_root/tests/wasi/default_suites.txt"; do
    [[ -s "$inventory_file" ]] || fail "shared test inventory is missing or empty: $inventory_file"
  done
else
  TEST_ARTIFACT_SOURCE="$delta_source"
  [[ -f "$repo_root/$delta_source" ]] || \
    fail "native delta suite source is missing: $delta_source"
fi

bundle_dir="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target/$profile_label"
manifest_path="$bundle_dir/manifest.json"
TEST_ARTIFACT_MANIFEST="$manifest_path"
version="$(awk -F'"' '/^[[:space:]]*version[[:space:]]*=/{print $2; exit}' "$repo_root/rustcrypto.nimble")"
[[ -n "$version" ]] || fail "failed to read package version from rustcrypto.nimble"

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base" || fail "failed to create temporary base directory: $temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-native-test.XXXXXX")" || \
  fail "failed to create temporary workspace under: $temp_base"
TEST_ARTIFACT_WORK_DIR="$work_root"
if [[ "$profile_entry" == "native-root" ]]; then
  test_artifact_add_file "nimble-test.log" "$work_root/nimble-test.log" || \
    fail "failed to register nimble test log for artifacts"
fi

test_artifact_set_phase archive
build_script="$repo_root/ci/build_test_archives.sh"
if [[ -f "$build_script" ]]; then
  for tool in cargo rustc; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      fail "required build tool not found on PATH: $tool (needed by ci/build_test_archives.sh)"
    fi
  done
  log "building native archives ($native_target/$profile_label, policy=$policy)"
  build_args=(
    --target "$native_target"
    --profile "$build_profile"
    --profile-label "$profile_label"
    --policy "$policy"
  )
  if [[ ${#build_extra[@]} -gt 0 ]]; then
    build_args+=("${build_extra[@]}")
  fi
  if ! bash "$build_script" "${build_args[@]}" 2>&1 | tee "$work_root/archive.log"; then
    fail "native archive build failed ($native_target/$profile_label)"
  fi
else
  log "ci/build_test_archives.sh is not present; validating existing native vendor archives"
fi

[[ -d "$bundle_dir" ]] || fail "native archive bundle directory is missing: $bundle_dir"
[[ -f "$manifest_path" ]] || fail "native archive manifest is missing: $manifest_path"
if [[ -e "$bundle_dir/librust_crypto_ffi.a" ]]; then
  fail "legacy aggregate archive must not be used for native tests: $bundle_dir/librust_crypto_ffi.a"
fi

log "validating native manifest and archive checksums ($native_target/$profile_label)"
if ! bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
    "$bundle_dir" "$native_target" "$version" "$profile_label" "$policy"; then
  fail "native archive bundle validation failed ($native_target/$profile_label)"
fi

test_artifact_set_phase resolver
log "validating manifest-aware Nim resolver target/profile"
resolved_manifest="$(
  cd "$repo_root"
  nim r --hints:off --warnings:off \
    src/rustcrypto/tools/resolve_rustcrypto_ffi.nim \
    --manifest-path --profile="$profile_label" "$native_target"
)"
resolved_manifest="$(printf '%s' "$resolved_manifest" | tr -d "'" | tr -d '\r' | sed 's/[[:space:]]*$//')"
expected_manifest="$(cd "$bundle_dir" && pwd -P)/manifest.json"
if [[ "$resolved_manifest" != "$expected_manifest" ]]; then
  fail "Nim resolver selected unexpected manifest: '$resolved_manifest' (expected '$expected_manifest')"
fi

link_table="$(
  cd "$repo_root"
  nim r --hints:off --warnings:off \
    src/rustcrypto/tools/resolve_rustcrypto_ffi.nim \
    --link-table --profile="$profile_label" "$native_target"
)"
if [[ "$policy" == "bn254" ]]; then
  link_probe_id="bn254"
else
  link_probe_id="sha256"
fi
link_probe_line="$(printf '%s\n' "$link_table" | awk -F'\t' -v id="$link_probe_id" '$1 == id {print $2}')"
[[ -n "$link_probe_line" ]] || fail "Nim resolver link table has no $link_probe_id entry for $native_target/$profile_label"
case "$link_probe_line" in
  *"$bundle_dir/librust_crypto_ffi_${link_probe_id}.a"*)
    ;;
  *)
    fail "$link_probe_id link args do not use the native vendor archive: $link_probe_line"
    ;;
esac
case "$link_probe_line" in
  *librust_crypto_ffi.a*|*wasm32-*|*macos-arm64*)
    [[ "$native_target" == "macos-arm64" && "$link_probe_line" == *macos-arm64* ]] || \
      fail "$link_probe_id link args reference an aggregate or wrong-target archive: $link_probe_line"
    ;;
esac
if [[ "$policy" == "bn254" ]]; then
  printf '%s\n' "$link_table" | awk -F'\t' '$1 == "sha256" {found=1} END {exit found ? 0 : 1}' && \
    fail "bn254 resolver link table unexpectedly exposes sha256"
fi

if [[ "$profile_entry" == "native-root" ]]; then
  test_artifact_set_phase compile
  log "running nimble test -y ${test_defines[*]:-}"
  if [[ ${#test_defines[@]} -gt 0 ]]; then
    nimble_test_args=(test -y "${test_defines[@]}")
  else
    nimble_test_args=(test -y)
  fi
  test_log="$work_root/nimble-test.log"
  if (cd "$repo_root" && nimble "${nimble_test_args[@]}") >"$test_log" 2>&1; then
    run_status=0
  else
    run_status=$?
  fi
else
  test_artifact_set_phase compile
  log "compiling native delta suite $delta_source (profile=$profile_label entry=$profile_entry)"
  delta_binary="$work_root/$profile_entry"
  compile_log="$work_root/compile.log"
  compile_cmd=(
    nim c --hints:off --warnings:off
    "--path:$repo_root/src"
    "--nimcache:$work_root/nimcache"
    "-o:$delta_binary"
  )
  compile_cmd+=("${test_defines[@]}")
  compile_cmd+=("$repo_root/$delta_source")
  if (cd "$repo_root" && "${compile_cmd[@]}") >"$compile_log" 2>&1; then
    compile_status=0
  else
    compile_status=$?
  fi
  if [[ "$compile_status" -ne 0 ]]; then
    cat "$compile_log" >&2
    fail "native delta compile failed ($profile_label/$profile_entry)"
  fi

  test_artifact_set_phase run
  log "running native delta suite $profile_entry"
  test_log="$work_root/stdout.log"
  run_cmd=("$delta_binary")
  if [[ -n "${NATIVE_TIMEOUT:-}" ]]; then
    if ! [[ "$NATIVE_TIMEOUT" =~ ^[1-9][0-9]*$ ]]; then
      fail "NATIVE_TIMEOUT must be a positive integer number of seconds: $NATIVE_TIMEOUT"
    fi
    command -v timeout >/dev/null 2>&1 || \
      fail "timeout command is required when NATIVE_TIMEOUT is set"
    TEST_ARTIFACT_TIMEOUT_SECONDS="$NATIVE_TIMEOUT"
    if timeout --kill-after=5 "${NATIVE_TIMEOUT}s" \
        "${run_cmd[@]}" >"$test_log" 2>&1; then
      run_status=0
    else
      run_status=$?
    fi
    if [[ "$run_status" -eq 124 || "$run_status" -eq 137 ]]; then
      TEST_ARTIFACT_TIMED_OUT=1
      TEST_ARTIFACT_RUN_EXIT="$run_status"
      cat "$test_log" >&2
      fail "native delta suite timed out after ${NATIVE_TIMEOUT}s"
    fi
  else
    if "${run_cmd[@]}" >"$test_log" 2>&1; then
      run_status=0
    else
      run_status=$?
    fi
  fi
fi
TEST_ARTIFACT_RUN_EXIT="$run_status"
if [[ -f "$test_log" ]]; then
  log_ok="$(awk '/\[OK\]/{count++} END{printf "%d", count+0}' "$test_log")"
  log_failed="$(awk '/\[FAILED\]/{count++} END{printf "%d", count+0}' "$test_log")"
  TEST_ARTIFACT_TESTS_EXECUTED="$((log_ok + log_failed))"
  TEST_ARTIFACT_TESTS_FAILED="$log_failed"
  TEST_ARTIFACT_EXECUTED="$((log_ok + log_failed))"
  TEST_ARTIFACT_FAILURES="$log_failed"
fi
if [[ "$run_status" -ne 0 ]]; then
  cat "$test_log" >&2
  if [[ "$profile_entry" == "native-root" ]]; then
    fail "nimble test failed"
  fi
  fail "native delta suite failed ($profile_label/$profile_entry)"
fi
cat "$test_log"

test_artifact_set_phase summary
if [[ "$profile_entry" == "native-root" ]]; then
log "verifying non-empty execution and shared test inventory coverage"
if ! python3 - "$test_log" "$repo_root" "$repo_root/tests/wasi/root_tests.txt" \
  "$repo_root/tests/wasi/default_suites.txt" "$profile_label" <<'PY'
import pathlib
import re
import sys

log_path = pathlib.Path(sys.argv[1])
repo_root = pathlib.Path(sys.argv[2]).resolve()
root_inventory_path = pathlib.Path(sys.argv[3])
suite_inventory_path = pathlib.Path(sys.argv[4])
profile = sys.argv[5]


def read_inventory(path: pathlib.Path) -> list[str]:
    entries = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        entries.append(line)
    return entries


def fail(message: str) -> None:
    print(f"test_native: ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


raw = log_path.read_text(encoding="utf-8", errors="replace")
text = re.sub(r"\x1b\[[0-9;]*m", "", raw)

expected_modules = {
    pathlib.PurePosixPath(entry).name.removesuffix(".nim")
    for entry in read_inventory(root_inventory_path)
}
expected_suites = set(read_inventory(suite_inventory_path))
if not expected_modules:
    fail("root test module inventory is empty")
if not expected_suites:
    fail("default suite inventory is empty")

compiled = set()
for match in re.finditer(r"^  Compiling (\S+?) \(from package rustcrypto\)", text, re.MULTILINE):
    module_path = match.group(1)
    compiled.add(pathlib.PurePosixPath(module_path).name)

missing_modules = sorted(expected_modules - compiled)
unexpected_modules = sorted(compiled - expected_modules)
if missing_modules:
    fail(f"nimble test did not compile expected root test modules: {missing_modules}")
if unexpected_modules:
    fail(f"nimble test compiled root test modules missing from shared inventory: {unexpected_modules}")

suite_names = set()
for match in re.finditer(r"\[Suite\]\s+([^\r\n]+)", text):
    suite_names.add(match.group(1).strip())
ok_count = len(re.findall(r"\[OK\]", text))
failed_count = len(re.findall(r"\[FAILED\]", text))

if failed_count != 0:
    fail(f"nimble test log contains {failed_count} [FAILED] result(s)")
if ok_count == 0:
    fail("nimble test executed 0 tests ([OK] count is zero)")
if not suite_names:
    fail("nimble test executed 0 suites ([Suite] count is zero)")

missing_suites = sorted(expected_suites - suite_names)
if missing_suites:
    fail(f"nimble test did not execute required suites: {missing_suites}")

print(
    f"test_native: PASS profile={profile} modules={len(compiled)} "
    f"suites={len(suite_names)} passed={ok_count} failed={failed_count}"
)
PY
then
  fail "native test log inventory validation failed"
fi
else
  log "validating native delta suite case inventory ($profile_entry)"
fi

if ! python3 "$repo_root/ci/validate_test_cases.py" --target native --profile "$profile_label" \
    --entry "$profile_entry" --log "$test_log"; then
  fail "native case inventory validation failed"
fi
if [[ "$profile_entry" != "native-root" ]]; then
  printf 'test_native: PASS profile=%s entry=%s passed=%s failed=%s\n' \
    "$profile_label" "$profile_entry" \
    "${TEST_ARTIFACT_TESTS_EXECUTED:-unknown}" "${TEST_ARTIFACT_TESTS_FAILED:-unknown}"
fi

TEST_ARTIFACT_UNEXECUTED="0"
test_artifact_set_phase complete
log "native gate passed ($native_target/$profile_label)"
