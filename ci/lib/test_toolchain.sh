#!/usr/bin/env bash
# Resolve and validate the canonical test toolchain pins.
#
# Pins live in ci/toolchain.env. Explicit *_EXPECTED_VERSION overrides are
# treated as local experiments and always print a warning so they cannot be
# mistaken for a formal gate run.
_toolchain_lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_toolchain_repo_root="$(cd "$_toolchain_lib_dir/../.." && pwd)"
# shellcheck source=ci/toolchain.env
source "$_toolchain_lib_dir/../toolchain.env"

_toolchain_note_override() {
  local name="$1" expected="$2" pinned="$3"
  if [[ "$expected" != "$pinned" ]]; then
    printf 'test toolchain: WARNING: experimental override %s=%s (pinned %s)\n' \
      "$name" "$expected" "$pinned" >&2
  fi
}

test_toolchain_contract_validate() {
  local root="${1:-$_toolchain_repo_root}" output
  if ! command -v python3 >/dev/null 2>&1; then
    echo "test toolchain: ERROR: python3 is required for toolchain contract validation" >&2
    return 1
  fi
  if ! output="$(python3 "$root/ci/check_toolchain.py" --root "$root" 2>&1)"; then
    printf '%s\n' "$output" >&2
    return 1
  fi
  return 0
}

test_toolchain_validate() {
  local nim_bin="${1:-nim}"
  local expected_rust="${RUST_EXPECTED_VERSION:-$RUST_TEST_VERSION}"
  local expected_nim="${NIM_EXPECTED_VERSION:-$NIM_TEST_VERSION}"
  local rust_version cargo_version nim_version

  _toolchain_note_override RUST_EXPECTED_VERSION "$expected_rust" "$RUST_TEST_VERSION"
  _toolchain_note_override NIM_EXPECTED_VERSION "$expected_nim" "$NIM_TEST_VERSION"

  test_toolchain_contract_validate || return 1

  rust_version="$(rustc --version)" || return 1
  cargo_version="$(cargo --version)" || return 1
  nim_version="$("$nim_bin" --version)" || return 1
  nim_version="${nim_version%%$'\n'*}"
  case "$rust_version" in
    "rustc ${expected_rust} "*) ;;
    *) echo "test toolchain: unexpected Rust: $rust_version (expected rustc $expected_rust)" >&2; return 1 ;;
  esac
  case "$cargo_version" in
    "cargo ${expected_rust} "*) ;;
    *) echo "test toolchain: unexpected Cargo: $cargo_version (expected cargo $expected_rust)" >&2; return 1 ;;
  esac
  case "$nim_version" in
    "Nim Compiler Version ${expected_nim} "*) ;;
    *) echo "test toolchain: unexpected Nim: $nim_version (expected Nim Compiler Version $expected_nim)" >&2; return 1 ;;
  esac
  printf 'test toolchain: %s; %s; %s\n' "$rust_version" "$cargo_version" "$nim_version"
}

_host_resolve_tool() {
  local tool="$1"
  if [[ "$tool" == */* ]]; then
    if [[ ! -x "$tool" ]]; then
      printf 'host toolchain: ERROR: tool is not executable: %s\n' "$tool" >&2
      return 1
    fi
    printf '%s\n' "$tool"
    return 0
  fi
  local resolved=""
  if resolved="$(command -v "$tool" 2>/dev/null)" && [[ -n "$resolved" && -x "$resolved" ]]; then
    printf '%s\n' "$resolved"
    return 0
  fi
  printf 'host toolchain: ERROR: required tool not found on PATH: %s\n' "$tool" >&2
  return 1
}

_host_version_parse() {
  printf '%s\n' "$1" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true
}

_host_version_in_range() {
  local version="$1" minimum="$2" maximum="$3" lowest highest
  lowest="$(printf '%s\n%s\n' "$minimum" "$version" | LC_ALL=C sort -V | head -n 1)"
  highest="$(printf '%s\n%s\n' "$version" "$maximum" | LC_ALL=C sort -V | tail -n 1)"
  [[ "$lowest" == "$minimum" && "$highest" == "$maximum" ]]
}

_host_find_llvm_nm() {
  local candidate path rust_sysroot rust_host
  for candidate in llvm-nm llvm-nm-23 llvm-nm-22 llvm-nm-21 llvm-nm-20 llvm-nm-19 llvm-nm-18 llvm-nm-17; do
    if path="$(command -v "$candidate" 2>/dev/null)" && [[ -n "$path" && -x "$path" ]]; then
      printf '%s\n' "$path"
      return 0
    fi
  done
  rust_sysroot="$(rustc --print sysroot 2>/dev/null || true)"
  rust_host="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
  if [[ -n "$rust_sysroot" && -n "$rust_host" && -x "$rust_sysroot/lib/rustlib/$rust_host/bin/llvm-nm" ]]; then
    printf '%s\n' "$rust_sysroot/lib/rustlib/$rust_host/bin/llvm-nm"
    return 0
  fi
  return 1
}

host_toolchain_validate() {
  # Validate host clang/LLVM/wasm-ld/nm against ci/toolchain.env.
  # The WASI SDK clang is validated separately by wasi_validate_toolchain and
  # must never be accepted as the host clang.
  if [[ "$(uname -s)" != "Linux" ]]; then
    printf 'host toolchain: skipped non-Linux host (%s)\n' "$(uname -s)" >&2
    return 0
  fi

  local clang_tool="${HOST_CLANG:-clang}"
  local clang_path clang_line clang_version clang_major
  clang_path="$(_host_resolve_tool "$clang_tool")" || return 1
  clang_line="$("$clang_path" --version 2>&1 | head -n 1 | tr -d '\r')" || return 1
  case "$clang_line" in
    *wasi-sdk*)
      echo "host toolchain: ERROR: host clang is a WASI SDK clang ($clang_path: $clang_line); set WASI_CLANG/WASI_SDK_PATH separately from host clang" >&2
      return 1
      ;;
  esac
  clang_version="$(_host_version_parse "$clang_line")"
  if [[ -z "$clang_version" ]]; then
    echo "host toolchain: ERROR: unable to parse host clang version: $clang_line" >&2
    return 1
  fi
  clang_major="${clang_version%%.*}"
  if (( clang_major < HOST_CLANG_MIN_MAJOR || clang_major > HOST_CLANG_MAX_MAJOR )); then
    echo "host toolchain: ERROR: host clang $clang_version ($clang_path) is outside allowed major range ${HOST_CLANG_MIN_MAJOR}..${HOST_CLANG_MAX_MAJOR}" >&2
    return 1
  fi

  local llvm_cfg="" llvm_line="" llvm_version llvm_major candidate
  if [[ -n "${HOST_LLVM_CONFIG:-}" ]]; then
    llvm_cfg="$(_host_resolve_tool "$HOST_LLVM_CONFIG")" || return 1
  else
    for candidate in llvm-config llvm-config-23 llvm-config-22 llvm-config-21 llvm-config-20 llvm-config-19 llvm-config-18 llvm-config-17; do
      if llvm_cfg="$(command -v "$candidate" 2>/dev/null)" && [[ -n "$llvm_cfg" && -x "$llvm_cfg" ]]; then
        break
      fi
      llvm_cfg=""
    done
  fi
  if [[ -n "$llvm_cfg" ]]; then
    llvm_line="$("$llvm_cfg" --version 2>&1 | head -n 1 | tr -d '\r')" || return 1
    llvm_version="$(_host_version_parse "$llvm_line")"
  else
    local llvm_nm=""
    if llvm_nm="$(_host_find_llvm_nm 2>/dev/null)"; then
      llvm_line="$("$llvm_nm" --version 2>&1 | grep -m 1 'LLVM version' | tr -d '\r')" || true
      llvm_version="$(_host_version_parse "$llvm_line")"
    fi
  fi
  if [[ -z "$llvm_version" ]]; then
    echo "host toolchain: ERROR: unable to determine host LLVM version (install llvm-config or LLVM llvm-nm)" >&2
    return 1
  fi
  llvm_major="${llvm_version%%.*}"
  if (( llvm_major < HOST_LLVM_MIN_MAJOR || llvm_major > HOST_LLVM_MAX_MAJOR )); then
    echo "host toolchain: ERROR: host LLVM $llvm_version is outside allowed major range ${HOST_LLVM_MIN_MAJOR}..${HOST_LLVM_MAX_MAJOR}" >&2
    return 1
  fi

  local linker_path="" linker_line="" linker_version linker_major
  if [[ -n "${HOST_WASM_LD:-}" ]]; then
    linker_path="$(_host_resolve_tool "$HOST_WASM_LD")" || return 1
    if [[ "$linker_path" == *rust-lld* ]]; then
      linker_line="$("$linker_path" -flavor wasm --version 2>&1 | head -n 1 | tr -d '\r')" || return 1
    else
      linker_line="$("$linker_path" --version 2>&1 | head -n 1 | tr -d '\r')" || return 1
    fi
  else
    local rust_sysroot rust_host
    rust_sysroot="$(rustc --print sysroot 2>/dev/null || true)"
    rust_host="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
    if [[ -n "$rust_sysroot" && -n "$rust_host" && -x "$rust_sysroot/lib/rustlib/$rust_host/bin/rust-lld" ]]; then
      linker_path="$rust_sysroot/lib/rustlib/$rust_host/bin/rust-lld"
      linker_line="$("$linker_path" -flavor wasm --version 2>&1 | head -n 1 | tr -d '\r')" || return 1
    elif command -v wasm-ld >/dev/null 2>&1; then
      linker_path="$(command -v wasm-ld)"
      linker_line="$("$linker_path" --version 2>&1 | head -n 1 | tr -d '\r')" || return 1
    else
      echo "host toolchain: ERROR: no host wasm linker found (need Rust rust-lld or wasm-ld on PATH)" >&2
      return 1
    fi
  fi
  linker_version="$(printf '%s\n' "$linker_line" | sed -n 's/.*LLD \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p' | head -n 1)"
  if [[ -z "$linker_version" ]]; then
    echo "host toolchain: ERROR: unable to parse host wasm linker version: $linker_line" >&2
    return 1
  fi
  linker_major="${linker_version%%.*}"
  if (( linker_major < HOST_WASM_LD_MIN_MAJOR || linker_major > HOST_WASM_LD_MAX_MAJOR )); then
    echo "host toolchain: ERROR: host wasm linker $linker_version ($linker_path) is outside allowed major range ${HOST_WASM_LD_MIN_MAJOR}..${HOST_WASM_LD_MAX_MAJOR}" >&2
    return 1
  fi

  local nm_path="" nm_full="" nm_line="" nm_version="" nm_major
  if [[ -n "${HOST_NM:-}" ]]; then
    nm_path="$(_host_resolve_tool "$HOST_NM")" || return 1
  else
    local rust_sysroot rust_host
    rust_sysroot="$(rustc --print sysroot 2>/dev/null || true)"
    rust_host="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
    if [[ -n "$rust_sysroot" && -n "$rust_host" && -x "$rust_sysroot/lib/rustlib/$rust_host/bin/llvm-nm" ]]; then
      nm_path="$rust_sysroot/lib/rustlib/$rust_host/bin/llvm-nm"
    elif nm_path="$(_host_find_llvm_nm 2>/dev/null)"; then
      :
    elif command -v nm >/dev/null 2>&1; then
      nm_path="$(command -v nm)"
    else
      echo "host toolchain: ERROR: no host nm found (need llvm-nm or GNU nm)" >&2
      return 1
    fi
  fi
  nm_full="$("$nm_path" --version 2>&1)" || return 1
  case "${HOST_NM_POLICY:-}" in
    llvm-nm-or-gnu-nm)
      if printf '%s\n' "$nm_full" | grep -q 'LLVM version'; then
        nm_line="$(printf '%s\n' "$nm_full" | grep -m 1 'LLVM version' | tr -d '\r')"
        nm_version="$(_host_version_parse "$nm_line")"
        if [[ -z "$nm_version" ]]; then
          echo "host toolchain: ERROR: unable to parse llvm-nm version: $nm_line" >&2
          return 1
        fi
        nm_major="${nm_version%%.*}"
        if (( nm_major < HOST_LLVM_MIN_MAJOR || nm_major > HOST_LLVM_MAX_MAJOR )); then
          echo "host toolchain: ERROR: host llvm-nm $nm_version ($nm_path) is outside allowed LLVM major range ${HOST_LLVM_MIN_MAJOR}..${HOST_LLVM_MAX_MAJOR}" >&2
          return 1
        fi
      else
        nm_line="$(printf '%s\n' "$nm_full" | head -n 1 | tr -d '\r')"
        nm_version="$(printf '%s\n' "$nm_line" | grep -oE '[0-9]+\.[0-9]+' | tail -n 1 || true)"
        if [[ -z "$nm_version" ]]; then
          echo "host toolchain: ERROR: unable to parse GNU nm version: $nm_line" >&2
          return 1
        fi
        if ! _host_version_in_range "$nm_version" "$HOST_NM_MIN_VERSION" "$HOST_NM_MAX_VERSION"; then
          echo "host toolchain: ERROR: host nm $nm_version ($nm_path) is outside allowed range ${HOST_NM_MIN_VERSION}..${HOST_NM_MAX_VERSION}" >&2
          return 1
        fi
      fi
      ;;
    *)
      echo "host toolchain: ERROR: unsupported HOST_NM_POLICY: ${HOST_NM_POLICY:-<unset>}" >&2
      return 1
      ;;
  esac

  printf 'host toolchain: clang %s (%s); LLVM %s; wasm linker %s (%s); nm %s (%s)\n' \
    "$clang_version" "$clang_path" "$llvm_version" "$linker_version" \
    "$linker_path" "$nm_version" "$nm_path"
}
