#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

cd "$crate_dir"
cargo build --locked --release --lib
rm -rf "$crate_dir/dist/linux-x86_64/release"
python3 tools/build_archives.py \
  --target linux-x86_64 \
  --profile release \
  --staging "$cargo_target_dir/release/librust_crypto_ffi.a"

cd "$repo_root"
archive_dir="src/rustcrypto/vendor/rustcrypto-ffi/linux-x86_64"
mkdir -p "$archive_dir"
rm -rf "$archive_dir/release"
cp -a "$crate_dir/dist/linux-x86_64/release" "$archive_dir/release"
# 旧集約 archive が残っていると resolver が移行エラーにする。
rm -f "$archive_dir/librust_crypto_ffi.a"
find "$archive_dir" -maxdepth 1 -type f -name 'librust_crypto_ffi-*.a' -delete

nim c --hints:off tests/hpke_interop.nim
cd web/hpke-interop
npm ci
npx playwright install chromium
npm test
