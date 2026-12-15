#!/usr/bin/env bash
# S1 Native functional gate for the shared Nim test suite.
#
# Usage:
#   bash ci/test_native.sh
#
# Environment:
#   RUSTCRYPTO_TEST_PROFILE   release (default), field-only, or legacy.
#                             Non-release profiles are opt-in and require the
#                             matching per-algorithm archives.
#
# Behavior:
#   * Fails closed on missing tools, archives, manifests, or Nim resolver
#     target/profile mismatches.
#   * If ci/build_test_archives.sh exists, builds the required native vendor
#     bundle from source first. Otherwise validates the already-present vendor
#     bundle (never falls back to an aggregate .a archive).
#   * Runs `nimble test -y` and requires the same root modules and required
#     suites recorded in tests/wasi/root_tests.txt and
#     tests/wasi/default_suites.txt; zero tests or zero suites is a failure.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

fail() {
  printf 'test_native: ERROR: %s\n' "$*" >&2
  exit 1
}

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
for inventory_file in \
  "$repo_root/tests/wasi/root_tests.txt" \
  "$repo_root/tests/wasi/default_suites.txt"; do
  [[ -s "$inventory_file" ]] || fail "shared test inventory is missing or empty: $inventory_file"
done

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target="linux-x86_64" ;;
  Darwin-arm64) native_target="macos-arm64" ;;
  *)
    fail "unsupported S1 native host: $(uname -s)/$(uname -m) (expected Linux x86_64 or macOS arm64)"
    ;;
esac

profile="${RUSTCRYPTO_TEST_PROFILE:-release}"
if ! [[ "$profile" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  fail "invalid RUSTCRYPTO_TEST_PROFILE: $profile"
fi

build_profile="release"
profile_label="$profile"
policy="standard"
build_extra=()
nim_args=()
case "$profile" in
  release|default)
    profile_label="release"
    ;;
  field-only)
    profile_label="field-only"
    policy="field-only"
    build_extra+=(--features "full,bn254-field-only")
    nim_args+=("-d:rustcryptoBn254FieldOnly" "-d:rustCryptoProfile=field-only")
    ;;
  legacy)
    profile_label="legacy"
    policy="legacy"
    build_extra+=(--no-default-features --features "full,bn254-legacy")
    nim_args+=("-d:rustcryptoBn254Legacy" "-d:rustCryptoProfile=legacy")
    ;;
  *)
    fail "unsupported RUSTCRYPTO_TEST_PROFILE: $profile (expected release, field-only, or legacy)"
    ;;
esac

bundle_dir="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target/$profile_label"
manifest_path="$bundle_dir/manifest.json"
version="$(awk -F'"' '/^[[:space:]]*version[[:space:]]*=/{print $2; exit}' "$repo_root/rustcrypto.nimble")"
[[ -n "$version" ]] || fail "failed to read package version from rustcrypto.nimble"

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-native-test.XXXXXX")"
cleanup() {
  local status=$?
  rm -rf "$work_root"
  exit "$status"
}
trap cleanup EXIT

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
  if ! bash "$build_script" "${build_args[@]}"; then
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
sha256_line="$(printf '%s\n' "$link_table" | awk -F'\t' '$1 == "sha256" {print $2}')"
[[ -n "$sha256_line" ]] || fail "Nim resolver link table has no sha256 entry for $native_target/$profile_label"
case "$sha256_line" in
  *"$bundle_dir/librust_crypto_ffi_sha256.a"*)
    ;;
  *)
    fail "sha256 link args do not use the native vendor archive: $sha256_line"
    ;;
esac
case "$sha256_line" in
  *librust_crypto_ffi.a*|*wasm32-*|*macos-arm64*)
    [[ "$native_target" == "macos-arm64" && "$sha256_line" == *macos-arm64* ]] || \
      fail "sha256 link args reference an aggregate or wrong-target archive: $sha256_line"
    ;;
esac

log "running nimble test -y ${nim_args[*]:-}"
if [[ ${#nim_args[@]} -gt 0 ]]; then
  nimble_test_args=(test -y "${nim_args[@]}")
else
  nimble_test_args=(test -y)
fi
test_log="$work_root/nimble-test.log"
if ! (cd "$repo_root" && nimble "${nimble_test_args[@]}") >"$test_log" 2>&1; then
  cat "$test_log" >&2
  fail "nimble test failed"
fi
cat "$test_log"

log "verifying non-empty execution and shared test inventory coverage"
python3 - "$test_log" "$repo_root" "$repo_root/tests/wasi/root_tests.txt" \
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

python3 "$repo_root/ci/validate_test_cases.py" --target native --profile "$profile_label" \
  --entry native-root --log "$test_log"

log "native gate passed ($native_target/$profile_label)"
