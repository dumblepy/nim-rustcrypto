#!/usr/bin/env bash
# Build and test the opt-in leanEthereum post-quantum surface.
#
# The default `full` profile is unchanged.  This script adds the lean archives
# to a local per-algorithm bundle, syncs it, and runs the Nim integration tests
# with `-d:rustcryptoLean`.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target=linux-x86_64 ;;
  Darwin-arm64) native_target=macos-arm64 ;;
  *)
    echo "unsupported lean PQ test host: $(uname -s) $(uname -m)" >&2
    exit 1
    ;;
esac

lean_features="lean-sphincs,lean-xmss,lean-vm"
build_features="full,$lean_features"

echo "==> Rust lean unit tests"
cd "$crate_dir"
# leanXMSS tree building and leanVM proving are unusably slow in a debug
# build; the assertions are profile-independent, so run them optimized.
cargo test --locked --release --no-default-features --features "$lean_features" --lib

echo "==> Rust staging staticlib (full + lean)"
cargo build --locked --release --lib --features "$build_features"
test -s "$cargo_target_dir/release/librust_crypto_ffi.a"

echo "==> Split per-algorithm archives ($native_target)"
rm -rf "$crate_dir/dist/$native_target/release"
python3 tools/build_archives.py \
  --target "$native_target" \
  --profile release \
  --staging "$cargo_target_dir/release/librust_crypto_ffi.a"
python3 tools/build_archives.py --target "$native_target" --verify

echo "==> Sync bundle to vendor tree"
dst="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target/release"
rm -rf "$dst"
mkdir -p "$(dirname "$dst")"
cp -a "$crate_dir/dist/$native_target/release" "$dst"
rm -f "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target/librust_crypto_ffi.a"
find "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target" -maxdepth 1 -type f \
  -name 'librust_crypto_ffi-*.a' -delete

echo "==> Nim lean integration tests"
cd "$repo_root"
for test_file in \
  tests/algorithm/test_lean_sphincs.nim \
  tests/algorithm/test_lean_xmss.nim \
  tests/algorithm/test_lean_vm.nim; do
  if [[ -f "$test_file" ]]; then
    case_log="$(mktemp)"
    test_entry="$(basename "$test_file" .nim)"
    nim c -r --hints:off --warnings:off --path:src -d:rustcryptoLean \
      -d:rustcryptoTestProfile=lean "-d:rustcryptoTestEntrypoint=$test_entry" \
      "$test_file" 2>&1 | tee "$case_log"
    python3 "$repo_root/ci/validate_test_cases.py" --target native --profile lean \
      --entry "$(basename "$test_file" .nim)" --log "$case_log"
    rm -f "$case_log"
  else
    echo "missing $test_file" >&2
    exit 1
  fi
done

echo "==> Umbrella import smoke"
nim c -r --hints:off --warnings:off --path:src -d:rustcryptoLean ci/lean_umbrella_smoke.nim
