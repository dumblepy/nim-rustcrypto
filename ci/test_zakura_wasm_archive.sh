#!/usr/bin/env bash
# Build and split the opt-in Zakura archive for wasm32, without implying a
# Browser Worker / JS runtime test. This verifies the portable (serial) archive
# can be produced and that the per-algorithm split still finds all roots.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
cd "$crate_dir"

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
  find "$sysroot" -type f -name "$base" 2>/dev/null | head -n 1
}

NM="$(find_llvm_tool llvm-nm)"
AR="$(find_llvm_tool llvm-ar)"
if [[ -z "$NM" || -z "$AR" ]]; then
  echo "llvm-nm and llvm-ar are required for wasm archive splitting" >&2
  exit 1
fi

target="${ZAKURA_WASM_TARGET:-wasm32-unknown-unknown}"
out="${ZAKURA_WASM_OUT:-/tmp/opencode/zakura-wasm-$target}"

rustup target add "$target" >/dev/null 2>&1 || true
echo "==> Rust staging staticlib (full + zakura, $target)" >&2
cargo build --locked --release --lib --target "$target" --features full,zakura
staging="$crate_dir/target/$target/release/librust_crypto_ffi.a"
test -s "$staging"

rm -rf "$out"
echo "==> Split per-algorithm archives ($target)" >&2
NM="$NM" AR="$AR" python3 tools/build_archives.py \
  --target "$target" --profile release --staging "$staging" --output "$out"
NM="$NM" AR="$AR" python3 tools/build_archives.py \
  --target "$target" --profile release --verify --output "$out"

test -s "$out/librust_crypto_ffi_zakura.a"
python3 - "$out" <<'PY'
import json
import pathlib
import sys
out = pathlib.Path(sys.argv[1])
m = json.loads((out / "manifest.json").read_text())
assert "zakura" in m["algorithms"], "zakura missing from wasm manifest"
foreign = sorted(
    name for name, owner in m["symbolOwners"].items()
    if owner == "zakura" and not name.startswith("rustcrypto_zakura_")
)
assert not foreign, f"foreign symbols owned by zakura: {foreign[:8]}"
print(f"wasm manifest ok: zakura roots={len([1 for o in m['symbolOwners'].values() if o=='zakura'])}")
PY

echo "==> Zakura wasm archive build passed ($target)"
echo "    note: this is an archive/compile check, not a Browser Worker run" >&2
