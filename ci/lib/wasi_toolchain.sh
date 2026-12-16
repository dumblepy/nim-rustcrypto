#!/usr/bin/env bash
# Shared, fail-closed WASI toolchain helpers for ci/ scripts.
#
# Pinned defaults from ci/toolchain.env (override only for an explicit local
# toolchain experiment; overrides print a warning):
#   WASI_SDK_PATH                 default /opt/wasi-sdk (WASI SDK 35)
#   WASI_SDK_EXPECTED_VERSION     default 35
#   WASI_SDK_LLVM_EXPECTED_VERSION default 23.1.6 (WASI SDK clang/LLVM)
#   WASMER                        default `wasmer` on PATH (Wasmer 7.6.0)
#   WASMER_EXPECTED_VERSION       default 7.6.0
#   NIM                           default `nim` on PATH (Nim 2.2.12)
#   NIM_EXPECTED_VERSION          default 2.2.12
#   RUST_EXPECTED_VERSION         default 1.99.1
#   HOST_CLANG / HOST_LLVM_CONFIG / HOST_WASM_LD / HOST_NM
#                                 optional explicit host tool overrides
#
# This file is sourced by other scripts; it does not change shell options.
# All checks fail closed with a non-zero exit status and a diagnostic.

# shellcheck source=ci/lib/test_toolchain.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/test_toolchain.sh"

wasi_log() {
  printf 'wasi: %s\n' "$*" >&2
}

wasi_fail() {
  printf 'wasi: ERROR: %s\n' "$*" >&2
  exit 1
}

wasi_require_command() {
  local name="$1"
  if ! command -v "$name" >/dev/null 2>&1; then
    wasi_fail "required tool not found on PATH: $name"
  fi
}

wasi_resolve_tool() {
  local tool="$1"
  if [[ "$tool" == */* ]]; then
    if [[ ! -x "$tool" ]]; then
      wasi_fail "tool is not executable: $tool"
    fi
    printf '%s\n' "$tool"
    return
  fi
  local resolved=""
  if resolved="$(command -v "$tool" 2>/dev/null)"; then
    :
  fi
  if [[ -z "$resolved" || ! -x "$resolved" ]]; then
    wasi_fail "required tool not found on PATH: $tool"
  fi
  printf '%s\n' "$resolved"
}

wasi_validate_toolchain() {
  # Resolve and validate the pinned WASI SDK, Wasmer, and Nim toolchains.
  # Sets the following globals for the caller:
  #   WASI_SDK_PATH WASI_CLANG WASI_SYSROOT WASMER_BIN NIM_BIN
  local sdk_path="${WASI_SDK_PATH:-/opt/wasi-sdk}"
  local expected_sdk_version="${WASI_SDK_EXPECTED_VERSION:-$WASI_SDK_TEST_VERSION}"
  local expected_sdk_llvm_version="${WASI_SDK_LLVM_EXPECTED_VERSION:-$WASI_SDK_TEST_LLVM_VERSION}"
  local wasmer_tool="${WASMER:-wasmer}"
  local expected_wasmer_version="${WASMER_EXPECTED_VERSION:-$WASMER_TEST_VERSION}"
  local nim_tool="${NIM:-nim}"
  local expected_nim_version="${NIM_EXPECTED_VERSION:-$NIM_TEST_VERSION}"

  _toolchain_note_override WASI_SDK_EXPECTED_VERSION "$expected_sdk_version" "$WASI_SDK_TEST_VERSION"
  _toolchain_note_override WASI_SDK_LLVM_EXPECTED_VERSION "$expected_sdk_llvm_version" "$WASI_SDK_TEST_LLVM_VERSION"
  _toolchain_note_override WASMER_EXPECTED_VERSION "$expected_wasmer_version" "$WASMER_TEST_VERSION"
  _toolchain_note_override NIM_EXPECTED_VERSION "$expected_nim_version" "$NIM_TEST_VERSION"
  _toolchain_note_override RUST_EXPECTED_VERSION "${RUST_EXPECTED_VERSION:-$RUST_TEST_VERSION}" "$RUST_TEST_VERSION"

  if [[ ! -d "$sdk_path" ]]; then
    wasi_fail "WASI SDK not found at WASI_SDK_PATH=$sdk_path"
  fi
  sdk_path="$(cd "$sdk_path" && pwd -P)"
  WASI_CLANG="$sdk_path/bin/clang"
  WASI_SYSROOT="$sdk_path/share/wasi-sysroot"
  if [[ ! -x "$WASI_CLANG" ]]; then
    wasi_fail "WASI SDK clang is missing or not executable: $WASI_CLANG"
  fi
  local sdk_real clang_real
  sdk_real="$(cd "$sdk_path" && pwd -P)"
  clang_real="$(readlink -f "$WASI_CLANG" 2>/dev/null || printf '%s' "$WASI_CLANG")"
  case "$clang_real" in
    "$sdk_real"/bin/*)
      ;;
    *)
      wasi_fail "WASI SDK clang resolves outside the SDK directory: $WASI_CLANG -> $clang_real"
      ;;
  esac
  if [[ ! -d "$WASI_SYSROOT" ]]; then
    wasi_fail "WASI SDK sysroot is missing: $WASI_SYSROOT"
  fi
  if [[ ! -d "$WASI_SYSROOT/include/wasm32-wasip1" ]]; then
    wasi_fail "WASI SDK wasm32-wasip1 sysroot headers are missing: $WASI_SYSROOT/include/wasm32-wasip1"
  fi
  if [[ ! -f "$sdk_path/VERSION" ]]; then
    wasi_fail "WASI SDK VERSION file is missing: $sdk_path/VERSION"
  fi
  local sdk_version
  sdk_version="$(head -n 1 "$sdk_path/VERSION" | tr -d '[:space:]')"
  case "$sdk_version" in
    "$expected_sdk_version"|"$expected_sdk_version".*)
      ;;
    *)
      wasi_fail "WASI SDK version mismatch: expected $expected_sdk_version.x, found '$sdk_version' at $sdk_path"
      ;;
  esac
  local sdk_llvm_version
  sdk_llvm_version="$(sed -n 's/^llvm-version:[[:space:]]*//p' "$sdk_path/VERSION" | head -n 1 | tr -d '[:space:]')"
  if [[ -z "$sdk_llvm_version" ]]; then
    wasi_fail "WASI SDK VERSION file has no llvm-version: $sdk_path/VERSION"
  fi
  if [[ "$sdk_llvm_version" != "$expected_sdk_llvm_version" ]]; then
    wasi_fail "WASI SDK LLVM version mismatch: expected $expected_sdk_llvm_version, found '$sdk_llvm_version' in $sdk_path/VERSION"
  fi
  local clang_version clang_version_number host_clang_real
  clang_version="$("$WASI_CLANG" --version 2>&1 | head -n 1 | tr -d '\r')"
  case "$clang_version" in
    *wasi-sdk*)
      ;;
    *)
      wasi_fail "clang at $WASI_CLANG is not a WASI SDK clang: $clang_version"
      ;;
  esac
  clang_version_number="$(printf '%s\n' "$clang_version" | sed -n 's/.*clang version \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p' | head -n 1)"
  if [[ -z "$clang_version_number" ]]; then
    wasi_fail "unable to parse WASI SDK clang version: $clang_version"
  fi
  if [[ "$clang_version_number" != "$expected_sdk_llvm_version" ]]; then
    wasi_fail "WASI SDK clang version mismatch: expected $expected_sdk_llvm_version-wasi-sdk, found '$clang_version' at $WASI_CLANG"
  fi
  if host_clang_real="$(command -v clang 2>/dev/null)"; then
    host_clang_real="$(readlink -f "$host_clang_real" 2>/dev/null || printf '%s' "$host_clang_real")"
    if [[ "$host_clang_real" == "$clang_real" ]]; then
      wasi_fail "host clang and WASI SDK clang resolve to the same binary: $clang_real"
    fi
  fi

  WASMER_BIN="$(wasi_resolve_tool "$wasmer_tool")"
  local wasmer_version
  wasmer_version="$("$WASMER_BIN" --version 2>&1 | head -n 1 | tr -d '\r' | sed 's/[[:space:]]*$//')"
  if [[ "$wasmer_version" != "wasmer $expected_wasmer_version" ]]; then
    wasi_fail "Wasmer version mismatch: expected 'wasmer $expected_wasmer_version', found '$wasmer_version' at $WASMER_BIN"
  fi

  NIM_BIN="$(wasi_resolve_tool "$nim_tool")"
  local nim_version
  nim_version="$("$NIM_BIN" --version 2>&1 | head -n 1)"
  case "$nim_version" in
    "Nim Compiler Version $expected_nim_version "*)
      ;;
    *)
      wasi_fail "Nim version mismatch: expected 'Nim Compiler Version $expected_nim_version', found '$nim_version' at $NIM_BIN"
      ;;
  esac

  test_toolchain_validate "$NIM_BIN" || wasi_fail "test toolchain version mismatch"
  host_toolchain_validate || wasi_fail "host toolchain validation failed (host clang/LLVM/wasm-ld/nm must match ci/toolchain.env policy and differ from WASI SDK clang)"

  WASI_SDK_PATH="$sdk_path"
  export WASI_SDK_PATH WASI_CLANG WASI_SYSROOT WASMER_BIN NIM_BIN
  wasi_log "WASI SDK $sdk_version (LLVM $sdk_llvm_version; $clang_version) at $WASI_SDK_PATH"
  wasi_log "Wasmer $expected_wasmer_version at $WASMER_BIN"
  wasi_log "$nim_version at $NIM_BIN"
}

wasi_build_entry_wrapper() {
  # Nim 2.2 emits main(int, char**, char**).  wasi-libc's command CRT expects
  # main(void) or main(int, char**); with the 3-argument signature wasm-ld
  # silently leaves an undefined-weak main stub and _start traps.  Compile
  # Nim with --noMain and link this tiny WASI entry shim instead.  It also
  # provides the cmdCount/cmdLine/gEnv globals referenced by std/cmdline.
  local output_c="$1"
  local output_o="$2"
  cat > "$output_c" <<'EOF'
/* WASI command entry shim for Nim --noMain output. */
int cmdCount;
char** cmdLine;
char** gEnv;
extern char** environ;
extern void NimMain(void);
extern int nim_program_result;

int main(int argc, char** argv) {
  cmdCount = argc;
  cmdLine = argv;
  gEnv = environ;
  NimMain();
  return nim_program_result;
}
EOF
  if ! "$WASI_CLANG" \
      --target=wasm32-wasip1 \
      "--sysroot=$WASI_SYSROOT" \
      -O2 -c "$output_c" -o "$output_o"; then
    wasi_fail "failed to compile WASI entry wrapper: $output_c"
  fi
}

wasi_validate_wasm_imports() {
  # Validate the final wasm and restrict host imports to WASI preview 1.
  local wasm="$1"
  if [[ ! -s "$wasm" ]]; then
    wasi_fail "wasm binary is missing or empty: $wasm"
  fi
  if ! "$WASMER_BIN" validate "$wasm" >/dev/null 2>&1; then
    wasi_fail "Wasmer rejected the wasm binary: $wasm"
  fi

  local inspect_output
  if ! inspect_output="$("$WASMER_BIN" inspect "$wasm" 2>&1)"; then
    wasi_fail "wasmer inspect failed for $wasm: $inspect_output"
  fi

  local modules
  modules="$(printf '%s\n' "$inspect_output" \
    | sed -n 's/^[[:space:]]*"\([^"]*\)"\."[^"]*".*/\1/p' \
    | sort -u)"
  if [[ -z "$modules" ]]; then
    wasi_fail "wasm has no host imports; expected WASI preview 1 imports for $wasm"
  fi
  if [[ "$modules" != "wasi_snapshot_preview1" ]]; then
    wasi_fail "unexpected host import module(s) in $wasm: $(printf '%s' "$modules" | tr '\n' ' ') (allowlist: wasi_snapshot_preview1 only)"
  fi
  if ! printf '%s\n' "$inspect_output" | grep -Fq '"_start":'; then
    wasi_fail "wasm does not export the WASI command entry point _start: $wasm"
  fi
}
