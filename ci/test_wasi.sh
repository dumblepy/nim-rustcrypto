#!/usr/bin/env bash
# Fail-closed WASI runner (Wasmer 7.6.0 + WASI SDK 35 + Nim 2.2.12).
#
# Usage:
#   bash ci/test_wasi.sh [options]
#
# Options:
#   --suite NAME           algorithm (default), roots, smoke, exec-smoke, or failure
#                          algorithm  tests/wasi/shared_suite.nim: the canonical
#                                     shared Nim test suite with summary output
#                          roots      tests/wasi/root_suite.nim: bitcoin/ethereum/
#                                     jwt/lightning root modules
#                          smoke      ci/wasi/sha256_smoke.nim with a runtime
#                                     test-count summary
#                          exec-smoke ci/rustcrypto_exec_smoke.nim (T02 smoke)
#                          failure    ci/wasi_smoke_fail.nim; succeeds only if
#                                     Wasmer exits non-zero and the deliberate
#                                     Nim assertion failure is observed
#   --source PATH          compile a formal registered entrypoint (validated
#                          against the checked-in case inventory) or, with
#                          --contract-only, an isolated contract fixture.  A
#                          contract fixture must emit exactly one
#                          `WASI_TESTS_EXECUTED <n>` line (n > 0) and one
#                          `WASI_TESTS_FAILED <m>` line (m == 0).
#   --contract-only        permit an unregistered --source contract fixture;
#                          never valid for formal registered entrypoints or
#                          required gates.
#   --profile PROFILE      release (default) or debug
#   --features LIST        Cargo features for ci/build_test_archives.sh
#   --no-default-features  pass --no-default-features to Cargo while preparing
#                          archives (required for standalone bn254)
#   --profile-label LABEL  archive profile label (default: PROFILE)
#   --policy POLICY        archive bundle validation policy: any|standard|bn254
#                          (default: standard)
#   --nim-define NAME      extra `-d:NAME` passed to the Nim compile (repeatable)
#   --require-symbol NAME  required defined WASM symbol (repeatable; default: rustcrypto_sha256)
#   --env KEY=VALUE        environment variable passed to Wasmer (repeatable)
#   --app-arg VALUE        command-line argument passed to the WASM module (repeatable)
#   --timeout SECONDS      Wasmer run timeout (default: 60)
#   --no-prepare-archives  use the already-synced vendor bundle after full
#                          manifest/checksum/resolver validation
#   --require-prepared-identity
#                          require and validate the prepared-bundle identity
#                          sidecar (outside the bundle) for target/profile/
#                          features/package version/source revision/Cargo.lock/
#                          toolchain/manifest/archive hashes.  Also enabled by
#                          RUSTCRYPTO_REQUIRE_PREPARED_IDENTITY=1.  Default
#                          standalone --no-prepare-archives remains opt-in for
#                          identity enforcement.
#
# Environment:
#   RUSTCRYPTO_REQUIRE_PREPARED_IDENTITY
#                          1 to require prepared-bundle identity validation
#   RUSTCRYPTO_PREPARED_IDENTITY_ROOT
#                          override identity sidecar root (default
#                          rustcrypto-ffi/dist/.build-identity)
#   WASI_SDK_PATH          default /opt/wasi-sdk
#   WASMER                 default `wasmer` on PATH
#   NIM                    default `nim` on PATH
#   WASI_FIXTURE_ROOT      default tests/fixtures
#   WASI_REQUIRED_FIXTURES comma-separated fixture paths relative to fixture root
#   WASI_PREOPEN           optional host:guest volume mapping passed to Wasmer
#   WASI_STACK_SIZE        Wasmer stack size in bytes (default: 1048576)
#   WASI_ARTIFACT_DIR      if set, copy wasm/logs/results here for CI artifacts
#
# There is no alternative WASI runtime path, no optional-runtime success path,
# and no fallback to native execution.  Missing tools, archives, fixtures,
# summaries, zero executed tests, timeouts, traps, and non-zero exits all fail.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ci/lib/wasi_toolchain.sh
source "$repo_root/ci/lib/wasi_toolchain.sh"
# shellcheck source=ci/lib/wasi_artifacts.sh
source "$repo_root/ci/lib/wasi_artifacts.sh"
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"

suite="algorithm"
source_override=""
profile="release"
features=""
no_default_features=0
profile_label=""
policy="standard"
nim_defines=()
required_symbols=()
wasi_envs=()
app_args=()
timeout_seconds="${WASI_TIMEOUT:-60}"
prepare_archives="${WASI_PREPARE_ARCHIVES:-1}"
stack_size="${WASI_STACK_SIZE:-1048576}"
contract_only=0
require_prepared_identity="${RUSTCRYPTO_REQUIRE_PREPARED_IDENTITY:-0}"

# Initialize diagnostic/artifact state before any failure can occur.
work_root=""
phase=fixture
suite_source=""
manifest_path=""
wasm_path=""
run_status=""
timed_out=0
failure_reason="none"
tests_executed=""
tests_failed=""
unexecuted=""

usage() {
  cat >&2 <<'USAGE'
usage: bash ci/test_wasi.sh [--suite algorithm|roots|smoke|exec-smoke|failure] [--source PATH]
       [--contract-only] [--profile release|debug] [--features LIST]
       [--no-default-features]
       [--profile-label LABEL] [--policy any|standard|bn254]
       [--nim-define NAME] [--require-symbol NAME] [--env KEY=VALUE]
       [--app-arg VALUE] [--timeout SECONDS] [--no-prepare-archives]
       [--require-prepared-identity]
USAGE
}

fail_with_status() {
  local status="$1"
  shift
  failure_reason="$*"
  printf 'test_wasi: ERROR: %s\n' "$*" >&2
  exit "$status"
}

fail() {
  fail_with_status 1 "$@"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --suite)
      [[ $# -ge 2 ]] || { usage; fail "--suite requires a value"; }
      suite="$2"; shift 2 ;;
    --source)
      [[ $# -ge 2 ]] || { usage; fail "--source requires a value"; }
      source_override="$2"; suite="custom"; shift 2 ;;
    --contract-only)
      contract_only=1; shift ;;
    --profile)
      [[ $# -ge 2 ]] || { usage; fail "--profile requires a value"; }
      profile="$2"; shift 2 ;;
    --features)
      [[ $# -ge 2 ]] || { usage; fail "--features requires a value"; }
      features="$2"; shift 2 ;;
    --no-default-features)
      no_default_features=1; shift ;;
    --profile-label)
      [[ $# -ge 2 ]] || { usage; fail "--profile-label requires a value"; }
      profile_label="$2"; shift 2 ;;
    --policy)
      [[ $# -ge 2 ]] || { usage; fail "--policy requires a value"; }
      policy="$2"; shift 2 ;;
    --nim-define)
      [[ $# -ge 2 ]] || { usage; fail "--nim-define requires a value"; }
      nim_defines+=("$2"); shift 2 ;;
    --nim-define=*)
      nim_defines+=("${1#*=}"); shift ;;
    --require-symbol)
      [[ $# -ge 2 ]] || { usage; fail "--require-symbol requires a value"; }
      required_symbols+=("$2"); shift 2 ;;
    --require-symbol=*)
      required_symbols+=("${1#*=}"); shift ;;
    --env)
      [[ $# -ge 2 ]] || { usage; fail "--env requires KEY=VALUE"; }
      wasi_envs+=("$2"); shift 2 ;;
    --env=*)
      wasi_envs+=("${1#*=}"); shift ;;
    --app-arg)
      [[ $# -ge 2 ]] || { usage; fail "--app-arg requires a value"; }
      app_args+=("$2"); shift 2 ;;
    --app-arg=*)
      app_args+=("${1#*=}"); shift ;;
    --timeout)
      [[ $# -ge 2 ]] || { usage; fail "--timeout requires a value"; }
      timeout_seconds="$2"; shift 2 ;;
    --no-prepare-archives)
      prepare_archives=0; shift ;;
    --require-prepared-identity)
      require_prepared_identity=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      usage; fail "unknown argument: $1" ;;
  esac
done

case "$suite" in
  algorithm|roots|smoke|exec-smoke|failure|custom) ;;
  *) usage; fail "unsupported suite: $suite" ;;
esac
if [[ "$contract_only" -eq 1 && "$suite" != "custom" ]]; then
  fail "--contract-only is only valid with an unregistered --source contract fixture"
fi
case "$profile" in
  release|debug) ;;
  *) usage; fail "unsupported profile: $profile" ;;
esac
case "$require_prepared_identity" in
  0|1) ;;
  *) fail "RUSTCRYPTO_REQUIRE_PREPARED_IDENTITY must be 0 or 1: $require_prepared_identity" ;;
esac
case "$policy" in
  any|standard|bn254) ;;
  *) usage; fail "invalid policy: $policy" ;;
esac
if ! [[ "$timeout_seconds" =~ ^[1-9][0-9]*$ ]]; then
  fail "--timeout must be a positive integer number of seconds: $timeout_seconds"
fi
if ! [[ "$stack_size" =~ ^[1-9][0-9]*$ ]]; then
  fail "WASI_STACK_SIZE must be a positive integer: $stack_size"
fi
if [[ -z "$profile_label" ]]; then
  profile_label="$profile"
fi
if ! [[ "$profile_label" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  fail "invalid --profile-label: $profile_label"
fi
if [[ -n "$features" && "$features" != "full" && "$profile_label" == "$profile" ]]; then
  fail "opt-in --features requires a distinct --profile-label"
fi
if [[ "$no_default_features" -eq 1 && "$profile_label" == "$profile" ]]; then
  fail "--no-default-features requires a distinct --profile-label"
fi
if [[ "$no_default_features" -eq 1 && "$features" == "full" ]]; then
  fail "--no-default-features cannot be combined with --features full"
fi

# Install the EXIT trap before creating the diagnostic workspace so early
# failures still save only the metadata/logs that were actually acquired.
umask 077
work_root=""
cleanup() {
  local status=$?
  trap - EXIT
  if ! wasi_save_artifacts "$status"; then
    echo "test_wasi: ERROR: failed to save diagnostics" >&2
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  if [[ -n "${work_root:-}" && -e "$work_root" ]]; then
    if ! rm -rf -- "$work_root"; then
      echo "test_wasi: ERROR: failed to remove temporary workspace" >&2
      if [[ "$status" -eq 0 ]]; then status=1; fi
    fi
  fi
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup EXIT

temp_base="${TMPDIR:-/tmp/opencode}"
if ! mkdir -p "$temp_base"; then
  fail "failed to create temporary base directory: $temp_base"
fi
if ! work_root="$(mktemp -d "$temp_base/rustcrypto-wasi.XXXXXX")"; then
  fail "failed to create temporary workspace under: $temp_base"
fi

# Validate fixture presence before compiling or running anything.
fixture_root="${WASI_FIXTURE_ROOT:-$repo_root/tests/fixtures}"
if [[ ! -d "$fixture_root" ]]; then
  fail "fixture directory is missing: $fixture_root"
fi
fixture_root="$(cd "$fixture_root" && pwd -P)"
required_fixtures="${WASI_REQUIRED_FIXTURES:-}"
if [[ -n "$required_fixtures" ]]; then
  IFS=',' read -r -a fixture_items <<< "$required_fixtures"
  for relative in "${fixture_items[@]}"; do
    relative="${relative#"${relative%%[![:space:]]*}"}"
    relative="${relative%"${relative##*[![:space:]]}"}"
    [[ -n "$relative" ]] || continue
    case "$relative" in
      /*|*..*)
        fail "invalid required fixture path (must stay under fixture root): $relative"
        ;;
    esac
    if [[ ! -e "$fixture_root/$relative" ]]; then
      fail "required fixture is missing: $fixture_root/$relative"
    fi
  done
fi

preopen_volume=""
preopen_spec="${WASI_PREOPEN:-}"
if [[ -n "$preopen_spec" ]]; then
  case "$preopen_spec" in
    *:*)
      preopen_host="${preopen_spec%%:*}"
      preopen_guest="${preopen_spec#*:}"
      [[ -n "$preopen_guest" ]] || fail "WASI_PREOPEN guest path is empty: $preopen_spec"
      [[ -d "$preopen_host" ]] || fail "WASI_PREOPEN host directory is missing: $preopen_host"
      preopen_volume="--volume=$preopen_host:$preopen_guest"
      ;;
    *)
      fail "WASI_PREOPEN must be host:guest: $preopen_spec"
      ;;
  esac
fi

# Fail closed on missing/mismatched Wasmer, WASI SDK, and Nim.
phase=toolchain
wasi_validate_toolchain
wasi_require_command timeout
wasi_require_command python3
llvm_nm="$WASI_SDK_PATH/bin/llvm-nm"
if [[ ! -x "$llvm_nm" ]]; then
  fail "WASI SDK llvm-nm is missing: $llvm_nm"
fi

cargo_toml="$repo_root/rustcrypto-ffi/Cargo.toml"
[[ -f "$cargo_toml" ]] || fail "Cargo.toml not found: $cargo_toml"
cargo_version="$(awk -F'"' '/^[[:space:]]*version[[:space:]]*=/{print $2; exit}' "$cargo_toml")"
[[ -n "$cargo_version" ]] || fail "failed to read package version from $cargo_toml"

phase=archive
# Hold/reuse the shared archive workspace lock across archive preparation,
# resolver lookup, Nim compile/link and consumer execution.
if ! shared_archive_lock_acquire "$repo_root"; then
  fail "failed to acquire shared archive lock"
fi
if [[ "$prepare_archives" -eq 1 ]]; then
  build_args=(
    --target wasm32-wasip1
    --profile "$profile"
    --profile-label "$profile_label"
    --policy "$policy"
  )
  if [[ "$no_default_features" -eq 1 ]]; then
    build_args+=(--no-default-features)
  fi
  if [[ -n "$features" ]]; then
    build_args+=(--features "$features")
  fi
  echo "==> preparing wasm32-wasip1 archives (profile=$profile_label policy=$policy)"
  if ! bash "$repo_root/ci/build_test_archives.sh" "${build_args[@]}" 2>&1 | tee "$work_root/archive.log"; then
    fail "archive preparation failed"
  fi
fi

phase=resolver
echo "==> validating manifest-aware Nim resolver target"
resolved_manifest="$(
  cd "$repo_root"
  "$NIM_BIN" r --hints:off --warnings:off \
    src/rustcrypto/tools/resolve_rustcrypto_ffi.nim \
    --manifest-path --profile="$profile_label" wasm32-wasip1
)"
resolved_manifest="$(printf '%s' "$resolved_manifest" | tr -d "'" | tr -d '\r' | sed 's/[[:space:]]*$//')"
if [[ -z "$resolved_manifest" || ! -f "$resolved_manifest" ]]; then
  fail "Nim resolver could not find a wasm32-wasip1 manifest for profile '$profile_label'"
fi
bundle_dir="$(cd "$(dirname "$resolved_manifest")" && pwd -P)"
manifest_path="$bundle_dir/manifest.json"
if [[ "$(basename "$resolved_manifest")" != "manifest.json" ]]; then
  fail "Nim resolver selected an unexpected manifest: $resolved_manifest"
fi
if [[ -e "$bundle_dir/librust_crypto_ffi.a" ]]; then
  fail "legacy aggregate archive must not be used for WASI builds: $bundle_dir/librust_crypto_ffi.a"
fi

echo "==> validating wasm32-wasip1 manifest and checksums"
if ! bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
    "$bundle_dir" wasm32-wasip1 "$cargo_version" "$profile_label" "$policy"; then
  fail "wasm32-wasip1 manifest validation failed"
fi

if [[ "$require_prepared_identity" -eq 1 ]]; then
  echo "==> validating prepared bundle identity (strict)"
  prepared_helper="$repo_root/ci/lib/prepared_bundle.py"
  if [[ ! -f "$prepared_helper" ]]; then
    fail "prepared bundle helper is missing: $prepared_helper"
  fi
  prepared_args=(
    "$prepared_helper" verify
    --repo-root "$repo_root"
    --bundle "$bundle_dir"
    --target wasm32-wasip1
    --profile "$profile"
    --profile-label "$profile_label"
    --features "$features"
    --policy "$policy"
    --package-version "$cargo_version"
  )
  if [[ "$no_default_features" -eq 1 ]]; then
    prepared_args+=(--no-default-features)
  fi
  if ! python3 "${prepared_args[@]}"; then
    fail "prepared bundle identity validation failed for wasm32-wasip1/$profile_label"
  fi
fi

link_table="$(
  cd "$repo_root"
  "$NIM_BIN" r --hints:off --warnings:off \
    src/rustcrypto/tools/resolve_rustcrypto_ffi.nim \
    --link-table --profile="$profile_label" wasm32-wasip1
)"
if [[ "$policy" == "bn254" ]]; then
  link_probe_id="bn254"
else
  link_probe_id="sha256"
fi
link_probe_line="$(printf '%s\n' "$link_table" | awk -F'\t' -v id="$link_probe_id" '$1 == id {print $2}')"
if [[ -z "$link_probe_line" ]]; then
  fail "Nim resolver link table has no $link_probe_id entry for wasm32-wasip1/$profile_label"
fi
case "$link_probe_line" in
  *"$bundle_dir/librust_crypto_ffi_${link_probe_id}.a"*)
    ;;
  *)
    fail "$link_probe_id link args do not use the resolved wasm32-wasip1 archive: $link_probe_line"
    ;;
esac
case "$link_probe_line" in
  *librust_crypto_ffi.a*|*linux-x86_64*|*macos-arm64*|*wasm32-unknown-unknown*)
    fail "$link_probe_id link args reference an aggregate or wrong-target archive: $link_probe_line"
    ;;
esac
if [[ "$policy" == "bn254" ]]; then
  printf '%s\n' "$link_table" | awk -F'\t' '$1 == "sha256" {found=1} END {exit found ? 0 : 1}' && \
    fail "bn254 resolver link table unexpectedly exposes sha256"
fi

case "$suite" in
  algorithm)
    suite_source="$repo_root/tests/wasi/shared_suite.nim"
    ;;
  roots)
    suite_source="$repo_root/tests/wasi/root_suite.nim"
    ;;
  smoke)
    suite_source="$repo_root/ci/wasi/sha256_smoke.nim"
    ;;
  exec-smoke)
    suite_source="$repo_root/ci/rustcrypto_exec_smoke.nim"
    ;;
  failure)
    suite_source="$repo_root/ci/wasi_smoke_fail.nim"
    ;;
  custom)
    if [[ "$source_override" = /* ]]; then
      suite_source="$source_override"
    else
      suite_source="$repo_root/$source_override"
    fi
    ;;
esac
if [[ ! -f "$suite_source" ]]; then
  fail "suite source is missing: $suite_source"
fi
formal_entry=""
case "$suite_source" in
  "$repo_root"/tests/wasi/shared_suite.nim) formal_entry="shared_suite" ;;
  "$repo_root"/tests/wasi/root_suite.nim) formal_entry="root_suite" ;;
  "$repo_root"/tests/wasi/bn254_suite.nim) formal_entry="bn254_suite" ;;
  "$repo_root"/tests/wasi/groth16_bls12381_suite.nim) formal_entry="groth16_bls12381_suite" ;;
  "$repo_root"/tests/wasi/groth16_bls12381_prover_suite.nim) formal_entry="groth16_bls12381_prover_suite" ;;
  "$repo_root"/tests/wasi/zakura_suite.nim) formal_entry="zakura_suite" ;;
  "$repo_root"/tests/wasi/zakura_verifyonly_suite.nim) formal_entry="zakura_verifyonly_suite" ;;
  "$repo_root"/tests/wasi/bulletproofs_suite.nim) formal_entry="bulletproofs_suite" ;;
  "$repo_root"/tests/wasi/plonky3_app_suite.nim) formal_entry="plonky3_app_suite" ;;
  "$repo_root"/tests/wasi/plonky3_app_typed_suite.nim) formal_entry="plonky3_app_typed_suite" ;;
  "$repo_root"/tests/wasi/plonky3_app_provider_suite.nim) formal_entry="plonky3_app_provider_suite" ;;
  "$repo_root"/tests/wasi/plonky3_app_coexistence_suite.nim) formal_entry="plonky3_app_coexistence_suite" ;;
  "$repo_root"/tests/wasi/plonky3_app_verify_only_suite.nim) formal_entry="plonky3_app_verify_only_suite" ;;
  "$repo_root"/examples/plonky3-external-air/nim/air_prf_smoke.nim) formal_entry="air_prf_smoke" ;;
  "$repo_root"/tests/wasi/halo2_kzg_migration_fri_suite.nim) formal_entry="halo2_kzg_migration_fri_suite" ;;
  "$repo_root"/tests/wasi/halo2_kzg_migration_fri_verify_only_suite.nim) formal_entry="halo2_kzg_migration_fri_verify_only_suite" ;;
  "$repo_root"/tests/wasi/plonk_bn254_migration_fri_suite.nim) formal_entry="plonk_bn254_migration_fri_suite" ;;
  "$repo_root"/tests/wasi/plonk_bn254_migration_fri_verify_only_suite.nim) formal_entry="plonk_bn254_migration_fri_verify_only_suite" ;;
  "$repo_root"/tests/interop/groth16_bls12381_interop.nim) formal_entry="groth16_bls12381_interop" ;;
esac
if [[ "$suite" == "custom" ]]; then
  if [[ -n "$formal_entry" ]]; then
    if [[ "$contract_only" -eq 1 ]]; then
      fail "--contract-only cannot be used with registered suite source: $suite_source"
    fi
  elif [[ "$contract_only" -ne 1 ]]; then
    fail "unregistered --source requires --contract-only (contract fixtures cannot substitute for required gates)"
  fi
fi
if [[ "$suite" == "exec-smoke" ]]; then
  if ! grep -Fq 'sha256Hex("abc")' "$suite_source" ||
      ! grep -Fq 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' "$suite_source"; then
    fail "exec-smoke source no longer contains the SHA-256 KAT: $suite_source"
  fi
fi
if [[ "$suite" == "failure" ]] &&
    ! grep -Fq 'WASI_SMOKE_INTENTIONAL_FAILURE' "$suite_source"; then
  fail "failure fixture is missing the deliberate failure marker: $suite_source"
fi


phase=compile
wrapper_c="$work_root/wasi_main.c"
wrapper_o="$work_root/wasi_main.o"
echo "==> building WASI entry wrapper"
wasi_build_entry_wrapper "$wrapper_c" "$wrapper_o"

nimcache="$work_root/nimcache-$suite"
wasm_path="$work_root/$suite.wasm"
build_log="$work_root/build.log"
echo "==> compiling $suite_source to wasm32-wasip1"
# Verified T02 toolchain/flags (Nim 2.2.12, WASI SDK 35 / clang
# 23.1.6-wasi-sdk, Wasmer 7.6.0):
#   $WASI_SDK_PATH/bin/clang --target=wasm32-wasip1 \
#     --sysroot=$WASI_SDK_PATH/share/wasi-sysroot -O2 -c wasi_main.c -o wasi_main.o
#   nim c --os:linux --cpu:wasm32 --cc:clang \
#     --clang.exe:$WASI_SDK_PATH/bin/clang \
#     --clang.linkerexe:$WASI_SDK_PATH/bin/clang \
#     --passC:--target=wasm32-wasip1 \
#     --passC:--sysroot=$WASI_SDK_PATH/share/wasi-sysroot \
#     --passL:--target=wasm32-wasip1 \
#     --passL:--sysroot=$WASI_SDK_PATH/share/wasi-sysroot \
#     --mm:arc --threads:off --exceptions:goto \
#     -d:useMalloc -d:noSignalHandler -d:rustcryptoWasi -d:release \
#     -d:rustCryptoProfile=release --noMain --passL:wasi_main.o \
#     --path:src -o:smoke.wasm ci/rustcrypto_exec_smoke.nim
#   wasmer validate smoke.wasm
#   wasmer run --disable-cache --deny-multiple-wasi-versions \
#     --stack-size=1048576 smoke.wasm
# The --noMain + wasi_main.c shim is required: Nim's generated
# main(int, char**, char**) does not match wasi-libc's command CRT signature
# and silently becomes an undefined-weak main trap.
nim_args=(
  c
  --os:linux
  --cpu:wasm32
  --cc:clang
  "--clang.exe:$WASI_CLANG"
  "--clang.linkerexe:$WASI_CLANG"
  "--passC:--target=wasm32-wasip1"
  "--passC:--sysroot=$WASI_SYSROOT"
  "--passL:--target=wasm32-wasip1"
  "--passL:--sysroot=$WASI_SYSROOT"
  --mm:arc
  --threads:off
  --exceptions:goto
  -d:useMalloc
  -d:noSignalHandler
  -d:rustcryptoWasi
  -d:release
  "-d:rustCryptoProfile=$profile_label"
  "-d:rustcryptoTestProfile=$profile_label"
  "-d:rustcryptoTestEntrypoint=${formal_entry:-${suite}}"
  --noMain
  "--passL:$wrapper_o"
  "--path:$repo_root/src"
  "--nimcache:$nimcache"
  "-o:$wasm_path"
)
for define_name in "${nim_defines[@]}"; do
  if ! [[ "$define_name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
    fail "invalid --nim-define name: $define_name"
  fi
  nim_args+=("-d:$define_name")
done
nim_args+=("$suite_source")
if ! (cd "$repo_root" && "$NIM_BIN" "${nim_args[@]}" >"$build_log" 2>&1); then
  cat "$build_log" >&2
  fail "Nim WASI compile/link failed for $suite_source"
fi
if [[ ! -s "$wasm_path" ]]; then
  fail "WASI wasm output is missing or empty: $wasm_path"
fi

phase=validate
echo "==> validating wasm imports/exports and symbol closure"
wasi_validate_wasm_imports "$wasm_path"
python3 "$repo_root/ci/wasm/verify_only_policy.py" --profile "$profile_label" \
  --manifest "$manifest_path" --nm "$llvm_nm" --wasm "$wasm_path"
nm_output="$("$llvm_nm" "$wasm_path")"
if grep -Fq 'undefined_weak:' <<<"$nm_output"; then
  fail "wasm contains an unresolved weak symbol stub (likely C ABI/main mismatch)"
fi
if [[ ${#required_symbols[@]} -eq 0 ]]; then
  if [[ "$policy" == "bn254" ]]; then
    required_symbols=(rustcrypto_bn254_g1_validate)
  else
    required_symbols=(rustcrypto_sha256)
  fi
fi
for required_symbol in "${required_symbols[@]}"; do
  if ! [[ "$required_symbol" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
    fail "invalid required symbol name: $required_symbol"
  fi
  if ! grep -Eq "(^|[[:space:]])[tT] ${required_symbol}\$" <<<"$nm_output"; then
    fail "wasm does not define ${required_symbol}; FFI archive was not linked"
  fi
done

stdout_log="$work_root/stdout.log"
stderr_log="$work_root/stderr.log"
run_args=(
  run
  --disable-cache
  --deny-multiple-wasi-versions
  "--stack-size=$stack_size"
)
if [[ -n "$preopen_volume" ]]; then
  run_args+=("$preopen_volume")
fi
for entry in "${wasi_envs[@]}"; do
  if [[ "$entry" != *=* ]]; then
    fail "--env value must be KEY=VALUE: $entry"
  fi
  run_args+=(--env "$entry")
done
run_args+=("$wasm_path")
if [[ ${#app_args[@]} -gt 0 ]]; then
  run_args+=("${app_args[@]}")
fi

phase=run
echo "==> running Wasmer (timeout ${timeout_seconds}s)"
if timeout --kill-after=5 "${timeout_seconds}s" \
    "$WASMER_BIN" "${run_args[@]}" >"$stdout_log" 2>"$stderr_log"; then
  run_status=0
else
  run_status=$?
fi

dump_logs() {
  if [[ -s "$stdout_log" ]]; then
    cat "$stdout_log" >&2
  fi
  if [[ -s "$stderr_log" ]]; then
    cat "$stderr_log" >&2
  fi
}

if [[ "$run_status" -eq 124 || "$run_status" -eq 137 ]]; then
  timed_out=1
  dump_logs
  fail_with_status "$run_status" "Wasmer run timed out after ${timeout_seconds}s"
fi

phase=summary
tests_executed=""
tests_failed=""
case "$suite" in
  failure)
    if [[ "$run_status" -eq 0 ]]; then
      dump_logs
      fail "deliberate failure fixture exited 0 instead of propagating failure"
    fi
    if ! grep -Fq 'WASI_SMOKE_INTENTIONAL_FAILURE' "$stdout_log" &&
        ! grep -Fq 'WASI_SMOKE_INTENTIONAL_FAILURE' "$stderr_log"; then
      dump_logs
      fail "failure fixture did not emit its deliberate failure marker (exit $run_status)"
    fi
    if ! grep -Fq 'AssertionDefect' "$stderr_log"; then
      dump_logs
      fail "failure fixture exited non-zero but without an AssertionDefect (exit $run_status)"
    fi
    tests_executed="1"
    tests_failed="0"
    unexecuted="0"
    echo "PASS failure propagation: wasmer exit status=$run_status (AssertionDefect observed)"
    ;;
  *)
    if [[ "$run_status" -ne 0 ]]; then
      dump_logs
      fail "Wasmer run failed with exit status $run_status"
    fi
    if [[ "$suite" == "exec-smoke" ]]; then
      tests_executed="1"
      tests_failed="0"
      echo "PASS exec-smoke: SHA-256 KAT source present, wasmer exit status=0"
    else
      tests_executed="$(awk '
        $1 == "WASI_TESTS_EXECUTED" && NF == 2 { count++; value = $2 }
        END { if (count == 1) print value; else print "" }
      ' "$stdout_log")"
      tests_failed="$(awk '
        $1 == "WASI_TESTS_FAILED" && NF == 2 { count++; value = $2 }
        END { if (count == 1) print value; else print "" }
      ' "$stdout_log")"
      if ! [[ "$tests_executed" =~ ^[0-9]+$ ]]; then
        dump_logs
        fail "suite output has missing/invalid/duplicate WASI_TESTS_EXECUTED summary"
      fi
      if ! [[ "$tests_failed" =~ ^[0-9]+$ ]]; then
        dump_logs
        fail "suite output has missing/invalid/duplicate WASI_TESTS_FAILED summary"
      fi
      if [[ "$tests_executed" -eq 0 ]]; then
        dump_logs
        fail "suite executed 0 tests/assertions"
      fi
      if [[ "$tests_failed" -ne 0 ]]; then
        dump_logs
        fail "suite reported $tests_failed failure(s)"
      fi
      # Formal unittest entrypoints are pinned to a checked-in case inventory.
      if [[ -n "$formal_entry" ]]; then
        if ! python3 "$repo_root/ci/validate_test_cases.py" --target wasi --profile "$profile_label" \
            --entry "$formal_entry" --log "$stdout_log"; then
          fail "case inventory validation failed for $formal_entry"
        fi
        unexecuted="0"
      elif [[ "$suite" != "custom" ]]; then
        unexecuted="0"
      fi
      echo "PASS $suite: tests_executed=$tests_executed failures=$tests_failed wasmer_exit=0"
    fi
    ;;
esac

wasm_size="$(wc -c < "$wasm_path" | tr -d '[:space:]')"
echo "result: source=$suite_source wasm=$wasm_size bytes profile=$profile_label policy=$policy"

phase=complete
