#!/usr/bin/env bash
# Native / wasm32-wasip1 entropy-failure and verify-only isolation gate for
# the Zakura namespace (T15a-d).
#
# What this script executes and enforces (all failures are fatal):
#   1. Pinned toolchain validation via ci/lib/wasi_toolchain.sh.  When the
#      environment leaves WASI_SDK_PATH / WASMER unset, the explicit container
#      defaults are used (no arbitrary PATH or alternate-runtime fallback).
#   2. Native and wasm32-wasip1 (Wasmer 7.6.0) execution of the three
#      cfg(test) entropy-failure tests through the real prover RNG path:
#        - zakura::registry::tests::entropy_failure_returns_random_failed_without_fallback
#        - zakura::external::tests::external_entropy_failure_is_fail_closed
#        - zakura::ffi::tests::c_abi_entropy_failure_returns_random_failed
#      Logs are parsed mechanically: the exact expected test set must run and
#      pass, 0 failed / 0 ignored / 0 measured, no unexpected passed tests, the
#      filtered count must account for the complete listed test inventory, and
#      Wasmer/cargo must exit 0 within the bounded timeout.  Wasmer imports are
#      restricted to wasi_snapshot_preview1 with a _start export.
#   3. Native and Wasmer execution of the verify-only tests:
#        - zakura::ffi::tests::verify_only_capabilities_and_prove_rejection
#        - zakura::ffi::tests::verify_only_fixture_verify_and_prove_contract
#        - zakura::registry::tests::u128_conservation_verify_only_prepare_works_and_prove_rejected
#      These verify VK prepare/fixture verification, UNSUPPORTED_PROFILE (27)
#      probe rejection with unchanged output/out_len, and the absence of a
#      prover/entropy path from the verify-only build.
#   4. Product separation (T15d): release archives for native, wasm32-wasip1
#      and wasm32-unknown-unknown are freshly built and split into a temporary
#      output directory for both full,zakura and full,zakura-verify-only.  The
#      per-algorithm librust_crypto_ffi_zakura.a defined-symbol table (nm /
#      llvm-nm, mangled and demangled) must contain the public root and no
#      test-only fault-injection symbol (force_rng_failure_for_test,
#      FORCE_RNG_FAILURE, force_proof_error_for_test, FORCE_PROOF_ERROR, etc.).
#
# Environment:
#   WASI_SDK_PATH   default /tmp/opencode/wasi-sdk (pinned WASI SDK 35)
#   WASMER          default /tmp/opencode/wasmer-extract/bin/wasmer (pinned 7.6.0)
#   CARGO_TARGET_DIR optional isolated Cargo target directory
#   ZAKURA_ENTROPY_TIMEOUT optional per-Wasmer-run timeout in seconds (default 180)
#
# There is no skip flag, no optional-runtime success path, and no fallback to
# a native run when Wasmer is missing or fails.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"

# Resolve the container-pinned tools explicitly.  These are defaults, not
# fallbacks: validation below rejects a missing or mismatched toolchain.
export WASI_SDK_PATH="${WASI_SDK_PATH:-/tmp/opencode/wasi-sdk}"
export WASMER="${WASMER:-/tmp/opencode/wasmer-extract/bin/wasmer}"
timeout_seconds="${ZAKURA_ENTROPY_TIMEOUT:-180}"

# shellcheck source=ci/lib/wasi_toolchain.sh
source "$repo_root/ci/lib/wasi_toolchain.sh"

fail() {
  printf 'test_zakura_entropy_fault: ERROR: %s\n' "$*" >&2
  exit 1
}

if ! [[ "$timeout_seconds" =~ ^[1-9][0-9]*$ ]]; then
  fail "ZAKURA_ENTROPY_TIMEOUT must be a positive integer: $timeout_seconds"
fi

for tool in cargo rustc python3 timeout; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    fail "required tool not found on PATH: $tool"
  fi
done

# Validates Rust 1.99.1, Nim, WASI SDK 35, Wasmer 7.6.0 and the host toolchain.
wasi_validate_toolchain

wasm_target_libdir="$(rustc --print target-libdir --target wasm32-wasip1 2>/dev/null || true)"
if [[ -z "$wasm_target_libdir" || ! -d "$wasm_target_libdir" ]]; then
  fail "Rust target wasm32-wasip1 is not installed (target-libdir: '$wasm_target_libdir')"
fi
if command -v rustup >/dev/null 2>&1; then
  if ! rustup target list --installed 2>/dev/null | grep -qx 'wasm32-wasip1'; then
    fail "rustup reports wasm32-wasip1 is not installed"
  fi
fi

find_llvm_nm() {
  local candidate path
  if [[ -n "${HOST_NM:-}" ]]; then
    if [[ "$HOST_NM" == */* ]]; then
      [[ -x "$HOST_NM" ]] || return 1
      printf '%s\n' "$HOST_NM"
      return 0
    fi
    path="$(command -v "$HOST_NM" 2>/dev/null || true)"
    [[ -n "$path" && -x "$path" ]] || return 1
    printf '%s\n' "$path"
    return 0
  fi
  local rust_sysroot rust_host
  rust_sysroot="$(rustc --print sysroot 2>/dev/null || true)"
  rust_host="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
  if [[ -n "$rust_sysroot" && -n "$rust_host" && -x "$rust_sysroot/lib/rustlib/$rust_host/bin/llvm-nm" ]]; then
    printf '%s\n' "$rust_sysroot/lib/rustlib/$rust_host/bin/llvm-nm"
    return 0
  fi
  for candidate in llvm-nm llvm-nm-23 llvm-nm-22 llvm-nm-21 llvm-nm-20 llvm-nm-19 llvm-nm-18 llvm-nm-17; do
    if path="$(command -v "$candidate" 2>/dev/null)" && [[ -n "$path" && -x "$path" ]]; then
      printf '%s\n' "$path"
      return 0
    fi
  done
  return 1
}
NM_BIN="$(find_llvm_nm)" || fail "llvm-nm is required for product archive inspection"

cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
if [[ "$cargo_target_dir" != /* ]]; then
  cargo_target_dir="$crate_dir/$cargo_target_dir"
fi
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd -P)"
export CARGO_TARGET_DIR="$cargo_target_dir"

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work_dir="$(mktemp -d "$temp_base/zakura-entropy-fault.XXXXXX")"
cleanup() {
  rm -rf "$work_dir"
}
trap cleanup EXIT

entropy_tests=(
  "zakura::registry::tests::entropy_failure_returns_random_failed_without_fallback"
  "zakura::external::tests::external_entropy_failure_is_fail_closed"
  "zakura::ffi::tests::c_abi_entropy_failure_returns_random_failed"
)
verify_only_tests=(
  "zakura::ffi::tests::verify_only_capabilities_and_prove_rejection"
  "zakura::ffi::tests::verify_only_fixture_verify_and_prove_contract"
  "zakura::registry::tests::u128_conservation_verify_only_prepare_works_and_prove_rejected"
)

validate_libtest_log() {
  local label="$1"
  local log_path="$2"
  local all_list_path="$3"
  local ignored_list_path="$4"
  shift 4
  python3 - "$label" "$log_path" "$all_list_path" "$ignored_list_path" "$@" <<'PY'
import re
import sys

label, log_path, all_path, ignored_path, *expected = sys.argv[1:]
if not expected:
    raise SystemExit(f"{label}: no expected test names supplied")
if len(set(expected)) != len(expected):
    raise SystemExit(f"{label}: duplicate expected test name")


def read(path):
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


ansi_re = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def clean(text):
    return ansi_re.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


def parse_list(path, what):
    text = clean(read(path))
    names = []
    for raw in text.splitlines():
        line = raw.strip()
        match = re.match(r"^(.+): test$", line)
        if match:
            names.append(match.group(1))
    summary = re.search(r"^(\d+) tests?, (\d+) benchmarks?$", text, re.M)
    if summary is None:
        raise SystemExit(f"{label}: missing {what} inventory summary")
    if int(summary.group(1)) != len(names):
        raise SystemExit(
            f"{label}: {what} summary says {summary.group(1)} tests but listed {len(names)}"
        )
    if len(set(names)) != len(names):
        raise SystemExit(f"{label}: duplicate names in {what} inventory")
    return set(names)


all_names = parse_list(all_path, "full test")
ignored_names = parse_list(ignored_path, "ignored test")
if not ignored_names <= all_names:
    raise SystemExit(f"{label}: ignored inventory is not a subset of the full inventory")

expected_set = set(expected)
for name in expected:
    if name not in all_names:
        raise SystemExit(f"{label}: expected test missing from compiled inventory: {name}")
    if name in ignored_names:
        raise SystemExit(f"{label}: expected test is marked ignored: {name}")

text = clean(read(log_path))
results = []
for raw in text.splitlines():
    line = raw.strip()
    match = re.match(r"^test (\S+) \.\.\. (ok|FAILED|ignored)(?:, .*)?$", line)
    if match:
        results.append((match.group(1), match.group(2)))

summaries = re.findall(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"(\d+) measured; (\d+) filtered out; finished in .*$",
    text,
    re.M,
)
if len(summaries) != 1:
    raise SystemExit(f"{label}: expected exactly one libtest summary, found {len(summaries)}")
status, passed, failed, ignored, measured, filtered = summaries[0]
passed = int(passed)
failed = int(failed)
ignored = int(ignored)
measured = int(measured)
filtered = int(filtered)

if status != "ok" or failed != 0 or ignored != 0 or measured != 0:
    raise SystemExit(
        f"{label}: rejected summary status={status} failed={failed} "
        f"ignored={ignored} measured={measured}"
    )
if passed != len(expected):
    raise SystemExit(f"{label}: expected {len(expected)} passed, found {passed}")

for name in expected:
    states = [state for candidate, state in results if candidate == name]
    if states != ["ok"]:
        raise SystemExit(f"{label}: required test did not pass exactly once: {name}: {states}")

unexpected_ok = sorted(
    name for name, state in results if state == "ok" and name not in expected_set
)
if unexpected_ok:
    raise SystemExit(f"{label}: unexpected passing tests: {unexpected_ok}")
bad_lines = sorted(
    name for name, state in results if state != "ok"
)
if bad_lines:
    raise SystemExit(f"{label}: failed/ignored test lines present: {bad_lines}")

accounted = passed + failed + ignored + filtered
if accounted != len(all_names):
    raise SystemExit(
        f"{label}: filtered accounting mismatch: passed+failed+ignored+filtered="
        f"{accounted} but compiled inventory has {len(all_names)} tests"
    )
expected_filtered = len(all_names) - len(expected)
if filtered != expected_filtered:
    raise SystemExit(
        f"{label}: filter mismatch: filtered={filtered}, expected {expected_filtered} "
        f"for exact required set"
    )

print(
    f"{label}: {passed} passed; 0 failed; 0 ignored; {filtered} filtered out "
    f"(compiled inventory {len(all_names)}, ignored inventory {len(ignored_names)})"
)
PY
}

run_native_test() {
  local label="$1"
  local feature="$2"
  local filter="$3"
  local log_path="$4"
  local all_list_path="$5"
  local ignored_list_path="$6"
  shift 6

  if ! (cd "$crate_dir" && CARGO_TERM_COLOR=never cargo test --locked \
      --no-default-features --features "$feature" --lib -- --list) \
      > "$all_list_path" 2>&1; then
    cat "$all_list_path" >&2
    fail "$label: native test inventory listing failed"
  fi
  if ! (cd "$crate_dir" && CARGO_TERM_COLOR=never cargo test --locked \
      --no-default-features --features "$feature" --lib -- --list --ignored) \
      > "$ignored_list_path" 2>&1; then
    cat "$ignored_list_path" >&2
    fail "$label: native ignored test inventory listing failed"
  fi
  if ! (cd "$crate_dir" && CARGO_TERM_COLOR=never cargo test --locked \
      --no-default-features --features "$feature" --lib "$filter" -- --nocapture) \
      > "$log_path" 2>&1; then
    cat "$log_path" >&2
    fail "$label: native cargo test failed"
  fi
  cat "$log_path"
  validate_libtest_log "$label" "$log_path" "$all_list_path" "$ignored_list_path" "$@"
}

build_wasi_test_wasm() {
  local label="$1"
  local feature="$2"
  local filter="$3"
  local json_path="$4"
  local stderr_path="$5"

  if ! (cd "$crate_dir" && CARGO_TERM_COLOR=never cargo test --locked \
      --no-default-features --features "$feature" --target wasm32-wasip1 \
      --lib "$filter" --no-run --message-format=json-render-diagnostics) \
      > "$json_path" 2> "$stderr_path"; then
    cat "$stderr_path" >&2
    fail "$label: wasm32-wasip1 cargo test --no-run failed"
  fi
  local wasm_path
  if ! wasm_path="$(python3 - "$json_path" <<'PY'
import json
import sys

path = sys.argv[1]
executables = set()
with open(path, encoding="utf-8", errors="replace") as handle:
    for line in handle:
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if message.get("reason") != "compiler-artifact":
            continue
        target = message.get("target", {})
        if target.get("name") != "rust_crypto_ffi":
            continue
        executable = message.get("executable")
        if executable:
            executables.add(executable)
if len(executables) != 1:
    print(
        f"expected exactly one rust_crypto_ffi test wasm artifact, found {sorted(executables)}",
        file=sys.stderr,
    )
    sys.exit(1)
executable = next(iter(executables))
if not executable.endswith(".wasm"):
    print(f"test artifact is not a .wasm module: {executable}", file=sys.stderr)
    sys.exit(1)
print(executable)
PY
)"; then
    fail "$label: failed to resolve wasm32-wasip1 test artifact"
  fi
  if [[ ! -s "$wasm_path" ]]; then
    fail "$label: wasm32-wasip1 test artifact is missing or empty: $wasm_path"
  fi
  wasi_validate_wasm_imports "$wasm_path"
  printf '%s\n' "$wasm_path"
}

run_wasmer() {
  local label="$1"
  local wasm_path="$2"
  local log_path="$3"
  shift 3
  local rc=0
  if timeout --kill-after=5 "$timeout_seconds" "$WASMER_BIN" run --disable-cache \
      "$wasm_path" -- "$@" > "$log_path" 2>&1; then
    rc=0
  else
    rc=$?
  fi
  if [[ "$rc" -eq 124 || "$rc" -eq 137 ]]; then
    cat "$log_path" >&2
    fail "$label: Wasmer timed out after ${timeout_seconds}s"
  fi
  if [[ "$rc" -ne 0 ]]; then
    cat "$log_path" >&2
    fail "$label: Wasmer exited with status $rc"
  fi
}

run_wasi_test() {
  local label="$1"
  local feature="$2"
  local filter="$3"
  local prefix="$4"
  shift 4

  local wasm_path
  wasm_path="$(build_wasi_test_wasm "$label" "$feature" "$filter" \
    "$prefix.json" "$prefix.stderr")"
  local all_list_path="$prefix.all.list"
  local ignored_list_path="$prefix.ignored.list"
  local log_path="$prefix.log"

  run_wasmer "$label inventory" "$wasm_path" "$all_list_path" --list
  run_wasmer "$label ignored inventory" "$wasm_path" "$ignored_list_path" --list --ignored
  run_wasmer "$label run" "$wasm_path" "$log_path" "$filter" --nocapture
  cat "$log_path"
  validate_libtest_log "$label" "$log_path" "$all_list_path" "$ignored_list_path" "$@"
}

inspect_product_archive() {
  local label="$1"
  local archive="$2"
  local nm_plain="$work_dir/$(printf '%s' "$label" | tr '/' '_').nm"
  local nm_demangled="$work_dir/$(printf '%s' "$label" | tr '/' '_').demangled.nm"
  if [[ ! -s "$archive" ]]; then
    fail "$label: product archive missing or empty: $archive"
  fi
  if ! "$NM_BIN" -g --defined-only "$archive" > "$nm_plain" 2> "$nm_plain.err"; then
    cat "$nm_plain.err" >&2
    fail "$label: nm failed for $archive"
  fi
  if ! "$NM_BIN" -g --defined-only -C "$archive" > "$nm_demangled" 2> "$nm_demangled.err"; then
    cat "$nm_demangled.err" >&2
    fail "$label: demangled nm failed for $archive"
  fi
  python3 - "$label" "$archive" "$nm_plain" "$nm_demangled" <<'PY'
import os
import re
import sys

label, archive, plain_path, demangled_path = sys.argv[1:]
patterns = [
    "force_rng_failure_for_test",
    "FORCE_RNG_FAILURE",
    "force_proof_error_for_test",
    "FORCE_PROOF_ERROR",
    "RngFailureGuard",
    "ProofErrorGuard",
    "force_params_generation_panic_once_for_test",
    "FORCE_PARAMS_GENERATION_PANIC",
    "observe_witness_drops_for_test",
    "WitnessDropObserver",
    "record_witness_drop",
]


def symbol_names(path):
    names = set()
    with open(path, encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.endswith(":"):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            names.add(parts[-1])
    return names


plain = symbol_names(plain_path)
demangled = symbol_names(demangled_path)
defined = plain | demangled
if not defined:
    raise SystemExit(f"{label}: archive has no defined global symbols: {archive}")
if not any(name == "rustcrypto_zakura_verify" for name in defined):
    raise SystemExit(f"{label}: required root rustcrypto_zakura_verify is missing")
hits = sorted(
    name
    for name in defined
    for pattern in patterns
    if pattern.lower() in name.lower()
)
if hits:
    raise SystemExit(f"{label}: test-only fault-injection symbols found: {hits[:8]}")
print(
    f"T15d {label}: nm ok ({os.path.getsize(archive)} bytes, "
    f"{len(defined)} defined symbols, 0 test-only hook symbols)"
)
PY
}

build_and_inspect_archive() {
  local target="$1"
  local triple="$2"
  local feature="$3"
  local profile_label="$4"
  local allow_missing_roots="$5"
  local build_log="$work_dir/archive-build-${profile_label}-${target}.log"
  local split_log="$work_dir/archive-split-${profile_label}-${target}.log"

  local build_args=(build --locked --release --lib --features "$feature")
  if [[ -n "$triple" ]]; then
    build_args+=(--target "$triple")
  fi
  if ! (cd "$crate_dir" && CARGO_TERM_COLOR=never cargo "${build_args[@]}") \
      > "$build_log" 2>&1; then
    cat "$build_log" >&2
    fail "$target/$profile_label: product staticlib build failed"
  fi

  local staging
  if [[ -n "$triple" ]]; then
    staging="$cargo_target_dir/$triple/release/librust_crypto_ffi.a"
  else
    staging="$cargo_target_dir/release/librust_crypto_ffi.a"
  fi
  if [[ ! -s "$staging" ]]; then
    fail "$target/$profile_label: product staging staticlib missing: $staging"
  fi

  local out_dir="$work_dir/product-archives/$target/$profile_label"
  mkdir -p "$(dirname "$out_dir")"
  local split_args=(
    --target "$target"
    --profile release
    --profile-label "$profile_label"
    --staging "$staging"
    --output "$out_dir"
  )
  if [[ "$allow_missing_roots" -eq 1 ]]; then
    split_args+=(--allow-missing-roots)
  fi
  if ! python3 "$crate_dir/tools/build_archives.py" "${split_args[@]}" \
      > "$split_log" 2>&1; then
    cat "$split_log" >&2
    fail "$target/$profile_label: product archive split failed"
  fi
  inspect_product_archive "$target/$profile_label" \
    "$out_dir/librust_crypto_ffi_zakura.a"
}

echo "==> T15 toolchain validated"
echo "==> T15a/b Native entropy-failure prover tests"
run_native_test "native entropy fault" "zakura" "entropy_failure" \
  "$work_dir/native-entropy.log" \
  "$work_dir/native-entropy.all.list" \
  "$work_dir/native-entropy.ignored.list" \
  "${entropy_tests[@]}"

echo "==> T15a/b/c wasm32-wasip1 (Wasmer) entropy-failure prover tests"
run_wasi_test "wasi entropy fault" "zakura" "entropy_failure" \
  "$work_dir/wasi-entropy" \
  "${entropy_tests[@]}"

echo "==> T15b Native verify-only fixture/entropy-independence tests"
run_native_test "native verify-only" "zakura-verify-only" "verify_only" \
  "$work_dir/native-verify-only.log" \
  "$work_dir/native-verify-only.all.list" \
  "$work_dir/native-verify-only.ignored.list" \
  "${verify_only_tests[@]}"

echo "==> T15b/c wasm32-wasip1 (Wasmer) verify-only fixture/entropy-independence tests"
run_wasi_test "wasi verify-only" "zakura-verify-only" "verify_only" \
  "$work_dir/wasi-verify-only" \
  "${verify_only_tests[@]}"

echo "==> T15d product archive symbol separation (native / wasm32-wasip1 / wasm32-unknown-unknown)"
build_and_inspect_archive "linux-x86_64" "" "full,zakura" "zakura" 0
build_and_inspect_archive "wasm32-wasip1" "wasm32-wasip1" "full,zakura" "zakura" 0
build_and_inspect_archive "wasm32-unknown-unknown" "wasm32-unknown-unknown" "full,zakura" "zakura" 0
build_and_inspect_archive "linux-x86_64" "" "full,zakura-verify-only" "zakura-verify-only" 1
build_and_inspect_archive "wasm32-wasip1" "wasm32-wasip1" "full,zakura-verify-only" "zakura-verify-only" 1
build_and_inspect_archive "wasm32-unknown-unknown" "wasm32-unknown-unknown" "full,zakura-verify-only" "zakura-verify-only" 1

echo "==> T15 entropy failure and product separation gate passed"
