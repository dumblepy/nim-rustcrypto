#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    native_target=linux-x86_64
    ;;
  Darwin-arm64)
    native_target=macos-arm64
    ;;
  *)
    echo "unsupported test.sh host: $(uname -s) $(uname -m)" >&2
    exit 1
    ;;
esac

sync_bundle() {
  local target="$1"
  local src="$crate_dir/dist/$target/release"
  local dst="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$target/release"
  rm -rf "$dst"
  mkdir -p "$(dirname "$dst")"
  cp -a "$src" "$dst"
  # 旧集約 archive は resolver が移行エラーにするため、vendor tree から除く。
  rm -f "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$target/librust_crypto_ffi.a"
  find "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$target" -maxdepth 1 -type f \
    -name 'librust_crypto_ffi-*.a' -delete
}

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

echo "==> Rust tests"
cd "$crate_dir"
cargo test --locked

echo "==> Rust static archive (staging) and per-algorithm bundle ($native_target)"
cargo build --locked --release --lib
test -s "$cargo_target_dir/release/librust_crypto_ffi.a"
rm -rf "$crate_dir/dist/$native_target/release"
python3 tools/build_archives.py \
  --target "$native_target" \
  --profile release \
  --staging "$cargo_target_dir/release/librust_crypto_ffi.a"
python3 tools/build_archives.py --target "$native_target" --verify

if [[ "$(uname -s)" == "Darwin" ]]; then
  echo "==> Skip wasm/wasi cross-build on macOS (use Linux CI for wasm targets; blst needs clang with wasm32 support)"
else
  rustup target add wasm32-unknown-unknown wasm32-wasip1
  llvm_nm="$(find_llvm_tool llvm-nm || true)"
  llvm_ar="$(find_llvm_tool llvm-ar || true)"
  if [[ -z "$llvm_nm" || -z "$llvm_ar" ]]; then
    echo "==> Installing rustup llvm-tools-preview for wasm archive splitting"
    rustup component add llvm-tools-preview
    llvm_nm="$(find_llvm_tool llvm-nm || true)"
    llvm_ar="$(find_llvm_tool llvm-ar || true)"
  fi
  if [[ -z "$llvm_nm" || -z "$llvm_ar" ]]; then
    echo "llvm-nm and llvm-ar are required to split wasm archives" >&2
    exit 1
  fi
  for target in wasm32-unknown-unknown wasm32-wasip1; do
    echo "==> Rust static archive (staging) and per-algorithm bundle ($target)"
    cargo build --locked --release --lib --target "$target"
    test -s "$cargo_target_dir/$target/release/librust_crypto_ffi.a"
    rm -rf "$crate_dir/dist/$target/release"
    NM="$llvm_nm" AR="$llvm_ar" python3 tools/build_archives.py \
      --target "$target" --profile release
  done
fi

echo "==> Sync per-algorithm bundles to vendor tree"
cd "$repo_root"
sync_bundle "$native_target"
if [[ "$(uname -s)" != "Darwin" ]]; then
  sync_bundle wasm32-unknown-unknown
  sync_bundle wasm32-wasip1
fi

echo "==> Nim tests"
cd "$repo_root"
nimble test -y

echo "==> Nim exec smoke (native, ci/rustcrypto_exec_smoke.nim)"
nim r --hints:off --warnings:off --path:src ci/rustcrypto_exec_smoke.nim

if [[ "${RUSTCRYPTO_LEAN:-0}" == "1" ]]; then
  echo "==> Opt-in lean PQ surface (ci/test_lean.sh)"
  bash "$repo_root/ci/test_lean.sh"
fi
