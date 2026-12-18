#!/usr/bin/env bash
# S1 Native functional gate entrypoint.
#
# Delegates archive build/split/validation and the shared Nim unittest suite to
# ci/test_native.sh.  Opt-in native gates remain available through the existing
# environment switches.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ci/lib/test_toolchain.sh
source "$repo_root/ci/lib/test_toolchain.sh"
test_toolchain_validate nim || { echo "test.sh: ERROR: pinned toolchain validation failed" >&2; exit 1; }
host_toolchain_validate || { echo "test.sh: ERROR: host toolchain validation failed" >&2; exit 1; }
crate_dir="$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

find_llvm_tool() {
  local base="$1"
  for candidate in "$base" "$base"-21 "$base"-20 "$base"-19 "$base"-18 "$base"-17; do
    if command -v "$candidate" >/dev/null 2>&1; then
      command -v "$candidate"
      return
    fi
  done
  local sysroot
  sysroot="$(rustc --print sysroot 2>/dev/null || true)"
  local sysroot_tool=""
  if [[ -n "$sysroot" ]]; then
    sysroot_tool="$(find "$sysroot" -type f -name "$base" 2>/dev/null | head -n 1)"
  fi
  if [[ -n "$sysroot_tool" ]]; then
    echo "$sysroot_tool"
    return
  fi
  find /usr/lib/llvm-*/bin -type f -name "$base" 2>/dev/null | sort -V | tail -n 1
}

if [[ "$(uname -s)" == "Darwin" ]]; then
  # Xcode's nm/ar (LLVM 17) cannot read Mach-O objects emitted by newer rustc.
  # Install the matching LLVM tools from the active rustup toolchain so
  # build_archives.py can inspect symbols and create deterministic archives.
  echo "==> Installing rustup llvm-tools-preview (macOS)"
  rustup component add llvm-tools-preview
  export NM="$(find_llvm_tool llvm-nm)"
  export AR="$(find_llvm_tool llvm-ar)"
  test -n "$NM" -a -n "$AR"
fi

echo "==> S1 Native gate (ci/test_native.sh)"
bash "$repo_root/ci/test_native.sh"

echo "==> Nim exec smoke (native, ci/rustcrypto_exec_smoke.nim)"
cd "$repo_root"
nim r --hints:off --warnings:off --path:src ci/rustcrypto_exec_smoke.nim

if [[ "${RUSTCRYPTO_LEAN:-0}" == "1" ]]; then
  echo "==> Opt-in lean PQ surface (ci/test_lean.sh)"
  bash "$repo_root/ci/test_lean.sh"
fi

if [[ "${RUSTCRYPTO_BN254_OPTIN:-0}" == "1" ]]; then
  echo "==> Independent BN254 standalone gate (ci/test_bn254_standalone.sh)"
  bash "$repo_root/ci/test_bn254_standalone.sh"
  echo "==> Retired BN254 rejection gate (ci/test_retired_bn254_rejection.sh)"
  bash "$repo_root/ci/test_retired_bn254_rejection.sh"
fi
