#!/usr/bin/env bash
# Resolve the canonical test toolchain pins. Overrides are explicit experiments.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/toolchain.env"
test_toolchain_validate() {
  local nim_bin="${1:-nim}" rust_version cargo_version nim_version
  rust_version="$(rustc --version)" || return 1
  cargo_version="$(cargo --version)" || return 1
  nim_version="$("$nim_bin" --version | head -n 1)" || return 1
  case "$rust_version" in
    "rustc ${RUST_EXPECTED_VERSION:-$RUST_TEST_VERSION} "*) ;;
    *) echo "test toolchain: unexpected Rust: $rust_version" >&2; return 1 ;;
  esac
  case "$cargo_version" in
    "cargo ${RUST_EXPECTED_VERSION:-$RUST_TEST_VERSION} "*) ;;
    *) echo "test toolchain: unexpected Cargo: $cargo_version" >&2; return 1 ;;
  esac
  case "$nim_version" in
    "Nim Compiler Version ${NIM_EXPECTED_VERSION:-$NIM_TEST_VERSION} "*) ;;
    *) echo "test toolchain: unexpected Nim: $nim_version" >&2; return 1 ;;
  esac
  printf 'test toolchain: %s; %s; %s\n' "$rust_version" "$cargo_version" "$nim_version"
}
