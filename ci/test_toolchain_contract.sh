#!/usr/bin/env bash
# Contract tests for the pinned toolchain definitions and fail-closed checks.
#
# Requires the pinned WASI SDK/Wasmer/Nim/Rust/host tools to be installed:
#   WASI_SDK_PATH (default /opt/wasi-sdk)
#   WASMER        (default wasmer on PATH)
#   NIM           (default nim on PATH)
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

sdk_path="${WASI_SDK_PATH:-/opt/wasi-sdk}"
wasmer_bin="${WASMER:-wasmer}"
nim_bin="${NIM:-nim}"

tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base"
tmp="$(mktemp -d "$tmp_base/rustcrypto-toolchain-contract.XXXXXX")"
cleanup() {
  local status=$?
  rm -rf "$tmp"
  exit "$status"
}
trap cleanup EXIT

fail() {
  echo "FAIL toolchain contract: $*" >&2
  exit 1
}

last_log="$tmp/last.log"

expect_pass() {
  local description="$1"
  shift
  if ! "$@" >"$last_log" 2>&1; then
    cat "$last_log" >&2
    fail "expected success but failed: $description"
  fi
  echo "PASS expected success: $description"
}

expect_fail_contains() {
  local description="$1" needle="$2"
  shift 2
  if "$@" >"$last_log" 2>&1; then
    cat "$last_log" >&2
    fail "expected nonzero exit but succeeded: $description"
  fi
  if ! grep -Fq "$needle" "$last_log"; then
    cat "$last_log" >&2
    fail "failure diagnostic for '$description' did not contain '$needle'"
  fi
  echo "PASS fail-closed: $description"
}

run_test_toolchain() {
  bash -c 'source "$1/ci/lib/test_toolchain.sh"; test_toolchain_validate "$2"' _ "$repo_root" "${1:-nim}"
}

run_wasi_validation() {
  bash -c 'source "$1/ci/lib/wasi_toolchain.sh"; wasi_validate_toolchain' _ "$repo_root"
}

run_host_validation() {
  bash -c 'source "$1/ci/lib/test_toolchain.sh"; host_toolchain_validate' _ "$repo_root"
}

# --- Static consistency checker and negative fixtures ------------------------
expect_pass "static toolchain consistency checker" \
  python3 "$repo_root/ci/check_toolchain.py" --root "$repo_root"
expect_pass "static checker negative contract tests" \
  bash -c 'cd "$1" && python3 -m unittest ci/test_check_toolchain.py' _ "$repo_root"

# --- Real pinned toolchain validation ----------------------------------------
expect_pass "pinned Rust/Cargo/Nim versions" run_test_toolchain "$nim_bin"
expect_pass "host clang/LLVM/wasm-ld/nm policy" run_host_validation
expect_pass "real pinned WASI SDK/Wasmer/Nim/Rust/host toolchain" \
  env WASI_SDK_PATH="$sdk_path" WASMER="$wasmer_bin" NIM="$nim_bin" \
  bash -c 'source "$1/ci/lib/wasi_toolchain.sh"; wasi_validate_toolchain' _ "$repo_root"

# --- Version mismatch negatives ----------------------------------------------
mkdir -p "$tmp/fake-rustc" "$tmp/fake-cargo"
cat >"$tmp/fake-rustc/rustc" <<'SH'
#!/usr/bin/env bash
echo "rustc 1.98.0 (fake)"
SH
cat >"$tmp/fake-cargo/cargo" <<'SH'
#!/usr/bin/env bash
echo "cargo 1.98.0 (fake)"
SH
chmod +x "$tmp/fake-rustc/rustc" "$tmp/fake-cargo/cargo"
expect_fail_contains "Rust version mismatch rejected" "unexpected Rust" \
  env PATH="$tmp/fake-rustc:$PATH" bash -c \
  'source "$1/ci/lib/test_toolchain.sh"; test_toolchain_validate nim' _ "$repo_root"
expect_fail_contains "Cargo version mismatch rejected" "unexpected Cargo" \
  env PATH="$tmp/fake-cargo:$PATH" bash -c \
  'source "$1/ci/lib/test_toolchain.sh"; test_toolchain_validate nim' _ "$repo_root"
cat >"$tmp/fake-nim" <<'SH'
#!/usr/bin/env bash
echo "Nim Compiler Version 2.2.10 [Linux: amd64]"
SH
chmod +x "$tmp/fake-nim"
expect_fail_contains "Nim version mismatch rejected" "unexpected Nim" \
  bash -c 'source "$1/ci/lib/test_toolchain.sh"; test_toolchain_validate "$2"' _ "$repo_root" "$tmp/fake-nim"

# Experimental overrides are successful only when explicit and warn loudly.
mkdir -p "$tmp/experimental-bin"
cat >"$tmp/experimental-bin/rustc" <<'SH'
#!/usr/bin/env bash
echo "rustc 1.98.0 (experimental)"
SH
cat >"$tmp/experimental-bin/cargo" <<'SH'
#!/usr/bin/env bash
echo "cargo 1.98.0 (experimental)"
SH
chmod +x "$tmp/experimental-bin/rustc" "$tmp/experimental-bin/cargo"
expect_pass "explicit experimental override succeeds with warning" \
  env PATH="$tmp/experimental-bin:$PATH" RUST_EXPECTED_VERSION=1.98.0 bash -c \
  'source "$1/ci/lib/test_toolchain.sh"; test_toolchain_validate "$2"' _ "$repo_root" "$nim_bin"
if ! grep -Fq 'experimental override RUST_EXPECTED_VERSION=1.98.0' "$last_log"; then
  cat "$last_log" >&2
  fail "experimental override did not emit an explicit warning"
fi

cat >"$tmp/fake-wasmer" <<'SH'
#!/usr/bin/env bash
echo "wasmer 7.5.0"
SH
chmod +x "$tmp/fake-wasmer"
expect_fail_contains "Wasmer exact version mismatch rejected" "Wasmer version mismatch" \
  env WASI_SDK_PATH="$sdk_path" WASMER="$tmp/fake-wasmer" NIM="$nim_bin" \
  bash -c 'source "$1/ci/lib/wasi_toolchain.sh"; wasi_validate_toolchain' _ "$repo_root"
expect_fail_contains "WASI validator rejects mismatched Rust" "unexpected Rust" \
  env PATH="$tmp/fake-rustc:$PATH" WASI_SDK_PATH="$sdk_path" WASMER="$wasmer_bin" NIM="$nim_bin" \
  bash -c 'source "$1/ci/lib/wasi_toolchain.sh"; wasi_validate_toolchain' _ "$repo_root"

# --- WASI SDK clang/LLVM verification and host/SDK confusion negatives --------
make_fake_sdk() {
  local dir="$1" version_line="$2" llvm_line="$3" clang_line="$4"
  mkdir -p "$dir/bin" "$dir/share/wasi-sysroot/include/wasm32-wasip1"
  {
    printf '%s\n' "$version_line"
    printf 'wasi-libc: fake\n'
    printf 'llvm: fake\n'
    if [[ -n "$llvm_line" ]]; then
      printf 'llvm-version: %s\n' "$llvm_line"
    fi
  } >"$dir/VERSION"
  cat >"$dir/bin/clang" <<EOF
#!/usr/bin/env bash
echo "$clang_line"
EOF
  chmod +x "$dir/bin/clang"
}

sdk_ok="$tmp/sdk-ok"
make_fake_sdk "$sdk_ok" "35.0+m" "23.1.6" "clang version 23.1.6-wasi-sdk (fake)"
expect_pass "fake pinned SDK structure accepted with real Wasmer/Nim/Rust" \
  env WASI_SDK_PATH="$sdk_ok" WASMER="$wasmer_bin" NIM="$nim_bin" \
  bash -c 'source "$1/ci/lib/wasi_toolchain.sh"; wasi_validate_toolchain' _ "$repo_root"

sdk_bad_version="$tmp/sdk-bad-version"
make_fake_sdk "$sdk_bad_version" "34.0+m" "23.1.6" "clang version 23.1.6-wasi-sdk (fake)"
expect_fail_contains "WASI SDK major version mismatch rejected" "WASI SDK version mismatch" \
  env WASI_SDK_PATH="$sdk_bad_version" WASMER="$wasmer_bin" NIM="$nim_bin" \
  bash -c 'source "$1/ci/lib/wasi_toolchain.sh"; wasi_validate_toolchain' _ "$repo_root"

sdk_bad_llvm="$tmp/sdk-bad-llvm"
make_fake_sdk "$sdk_bad_llvm" "35.0+m" "21.1.8" "clang version 23.1.6-wasi-sdk (fake)"
expect_fail_contains "WASI SDK VERSION llvm mismatch rejected" "WASI SDK LLVM version mismatch" \
  env WASI_SDK_PATH="$sdk_bad_llvm" WASMER="$wasmer_bin" NIM="$nim_bin" \
  bash -c 'source "$1/ci/lib/wasi_toolchain.sh"; wasi_validate_toolchain' _ "$repo_root"

sdk_no_llvm="$tmp/sdk-no-llvm"
make_fake_sdk "$sdk_no_llvm" "35.0+m" "" "clang version 23.1.6-wasi-sdk (fake)"
expect_fail_contains "WASI SDK VERSION without llvm-version rejected" "no llvm-version" \
  env WASI_SDK_PATH="$sdk_no_llvm" WASMER="$wasmer_bin" NIM="$nim_bin" \
  bash -c 'source "$1/ci/lib/wasi_toolchain.sh"; wasi_validate_toolchain' _ "$repo_root"

sdk_bad_clang="$tmp/sdk-bad-clang"
make_fake_sdk "$sdk_bad_clang" "35.0+m" "23.1.6" "clang version 21.1.8-wasi-sdk (fake)"
expect_fail_contains "WASI SDK clang/LLVM mismatch rejected" "WASI SDK clang version mismatch" \
  env WASI_SDK_PATH="$sdk_bad_clang" WASMER="$wasmer_bin" NIM="$nim_bin" \
  bash -c 'source "$1/ci/lib/wasi_toolchain.sh"; wasi_validate_toolchain' _ "$repo_root"

sdk_host_clang="$tmp/sdk-host-clang"
make_fake_sdk "$sdk_host_clang" "35.0+m" "23.1.6" "clang version 23.1.6-wasi-sdk (fake)"
rm -f "$sdk_host_clang/bin/clang"
ln -s /usr/bin/clang "$sdk_host_clang/bin/clang"
expect_fail_contains "host clang mistakenly placed in WASI SDK rejected" "resolves outside the SDK" \
  env WASI_SDK_PATH="$sdk_host_clang" WASMER="$wasmer_bin" NIM="$nim_bin" \
  bash -c 'source "$1/ci/lib/wasi_toolchain.sh"; wasi_validate_toolchain' _ "$repo_root"

expect_fail_contains "WASI SDK clang rejected as host clang" "host clang is a WASI SDK clang" \
  env HOST_CLANG="$sdk_path/bin/clang" bash -c \
  'source "$1/ci/lib/test_toolchain.sh"; host_toolchain_validate' _ "$repo_root"

sdk_path_confusion="$tmp/sdk-path-confusion"
make_fake_sdk "$sdk_path_confusion" "35.0+m" "23.1.6" "clang version 23.1.6-wasi-sdk (fake)"
expect_fail_contains "host clang and SDK clang resolving to the same binary rejected" "resolve to the same binary" \
  env PATH="$sdk_path_confusion/bin:$PATH" WASI_SDK_PATH="$sdk_path_confusion" \
  WASMER="$wasmer_bin" NIM="$nim_bin" \
  bash -c 'source "$1/ci/lib/wasi_toolchain.sh"; wasi_validate_toolchain' _ "$repo_root"

# --- Host clang/LLVM/wasm-ld/nm policy negatives ------------------------------
cat >"$tmp/fake-host-clang" <<'SH'
#!/usr/bin/env bash
echo "Ubuntu clang version 16.0.0"
SH
chmod +x "$tmp/fake-host-clang"
expect_fail_contains "host clang outside allowed range rejected" "outside allowed major range" \
  env HOST_CLANG="$tmp/fake-host-clang" bash -c \
  'source "$1/ci/lib/test_toolchain.sh"; host_toolchain_validate' _ "$repo_root"

cat >"$tmp/fake-llvm-config" <<'SH'
#!/usr/bin/env bash
echo "16.0.0"
SH
cat >"$tmp/fake-wasm-ld" <<'SH'
#!/usr/bin/env bash
echo "LLD 16.0.0 (fake)"
SH
cat >"$tmp/fake-gnu-nm" <<'SH'
#!/usr/bin/env bash
echo "GNU nm (GNU Binutils) 2.30"
SH
chmod +x "$tmp/fake-llvm-config" "$tmp/fake-wasm-ld" "$tmp/fake-gnu-nm"
expect_fail_contains "host LLVM outside allowed range rejected" "host LLVM 16.0.0 is outside allowed major range" \
  env HOST_LLVM_CONFIG="$tmp/fake-llvm-config" bash -c \
  'source "$1/ci/lib/test_toolchain.sh"; host_toolchain_validate' _ "$repo_root"
expect_fail_contains "host wasm-ld outside allowed range rejected" "outside allowed major range" \
  env HOST_WASM_LD="$tmp/fake-wasm-ld" bash -c \
  'source "$1/ci/lib/test_toolchain.sh"; host_toolchain_validate' _ "$repo_root"
expect_fail_contains "host GNU nm outside allowed range rejected" "outside allowed range 2.38..2.46" \
  env HOST_NM="$tmp/fake-gnu-nm" bash -c \
  'source "$1/ci/lib/test_toolchain.sh"; host_toolchain_validate' _ "$repo_root"

expect_pass "host GNU nm 2.46 inside allowed range accepted" \
  env HOST_NM=/usr/bin/nm bash -c \
  'source "$1/ci/lib/test_toolchain.sh"; host_toolchain_validate' _ "$repo_root"

echo "ALL TOOLCHAIN CONTRACT TESTS PASSED"
