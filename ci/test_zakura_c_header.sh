#!/usr/bin/env bash
# Compile, link and run the C header smoke for the opt-in Zakura namespace.
#
# The per-algorithm bundle archives must already exist under
# rustcrypto-ffi/dist/<target>/release (created by ci/test_zakura.sh).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=linux-x86_64 ;;
  Darwin-arm64) target=macos-arm64 ;;
  *)
    echo "unsupported zakura C header host: $(uname -s)-$(uname -m)" >&2
    exit 1
    ;;
esac

dist="$repo_root/rustcrypto-ffi/dist/$target/release"
manifest="$dist/manifest.json"
if [[ ! -f "$manifest" ]]; then
  echo "missing $manifest; run 'bash ci/test_zakura.sh' first" >&2
  exit 1
fi

compiler="${CC:-}"
if [[ -z "$compiler" ]]; then
  for candidate in cc clang gcc; do
    if command -v "$candidate" >/dev/null 2>&1; then
      compiler="$candidate"
      break
    fi
  done
fi
if [[ -z "$compiler" ]]; then
  echo "no C compiler found (tried cc, clang, gcc)" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required for the header/manifest consistency check" >&2
  exit 1
fi

archives=("$dist"/librust_crypto_ffi_*.a)
if (( ${#archives[@]} == 0 )) || [[ ! -f "${archives[0]}" ]]; then
  echo "no per-algorithm archives in $dist; run 'bash ci/test_zakura.sh' first" >&2
  exit 1
fi
if [[ ! -f "$dist/librust_crypto_ffi_zakura.a" ]]; then
  echo "missing $dist/librust_crypto_ffi_zakura.a; run 'bash ci/test_zakura.sh' first" >&2
  exit 1
fi

echo "==> Header/manifest consistency ($target)"
python3 - "$repo_root/docs/zakura.h" "$manifest" <<'PY'
import json
import re
import sys

header_path, manifest_path = sys.argv[1], sys.argv[2]
with open(header_path, encoding="utf-8") as handle:
    header = handle.read()
with open(manifest_path, encoding="utf-8") as handle:
    manifest = json.load(handle)

declaration = re.compile(
    r"(?m)^[ \t]*(?:int|uint32_t|const[ \t]+uint8_t[ \t]*\*)[ \t]*"
    r"(rustcrypto_zakura_[A-Za-z0-9_]+)[ \t]*\(",
)
header_symbols = set(declaration.findall(header))
manifest_symbols = {
    name
    for name, owner in manifest.get("symbolOwners", {}).items()
    if owner == "zakura"
}

missing_in_header = sorted(manifest_symbols - header_symbols)
missing_in_manifest = sorted(header_symbols - manifest_symbols)
failed = False
if missing_in_header:
    failed = True
    print("declared in manifest but missing from docs/zakura.h:", file=sys.stderr)
    for name in missing_in_header:
        print(f"  {name}", file=sys.stderr)
if missing_in_manifest:
    failed = True
    print("declared in docs/zakura.h but missing from manifest:", file=sys.stderr)
    for name in missing_in_manifest:
        print(f"  {name}", file=sys.stderr)
if not manifest_symbols:
    failed = True
    print("manifest has no symbolOwners entries owned by 'zakura'", file=sys.stderr)
if failed:
    sys.exit(1)

print(f"    {len(header_symbols)} zakura symbols match")
PY

work="$(mktemp -d "${TMPDIR:-/tmp/opencode}/zakura-c-smoke.XXXXXX")"
cleanup() {
  local status=$?
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT

binary="$work/zakura_smoke"

echo "==> Compile and link ($compiler, $target)"
case "$(uname -s)" in
  Linux)
    "$compiler" -std=c11 -Wall -Wextra -Werror -I"$repo_root/docs" \
      tests/ffi/zakura_smoke.c -o "$binary" \
      -Wl,--gc-sections \
      -Wl,--start-group "${archives[@]}" -Wl,--end-group \
      -lm -lpthread
    ;;
  Darwin)
    "$compiler" -std=c11 -Wall -Wextra -Werror -I"$repo_root/docs" \
      tests/ffi/zakura_smoke.c -o "$binary" \
      -Wl,-dead_strip "${archives[@]}" -lm -lpthread
    ;;
  *)
    echo "unsupported linker host: $(uname -s)" >&2
    exit 1
    ;;
esac

echo "==> Run"
"$binary"

echo "==> Zakura C header smoke passed ($target)"
