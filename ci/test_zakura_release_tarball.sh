#!/usr/bin/env bash
# Verify that a locally built full+zaku bundle can be staged as a release
# tarball through the existing per-algorithm release contract, and that the
# zakura archive is present in the resulting tarball.
#
# Run `bash ci/test_zakura.sh` first to create rustcrypto-ffi/dist/<target>/release.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=linux-x86_64 ;;
  Darwin-arm64) target=macos-arm64 ;;
  *)
    echo "unsupported zakura release tarball host: $(uname -s)-$(uname -m)" >&2
    exit 1
    ;;
esac

src="$repo_root/rustcrypto-ffi/dist/$target/release"
if [[ ! -f "$src/manifest.json" ]]; then
  echo "missing $src/manifest.json; run ci/test_zakura.sh first" >&2
  exit 1
fi

version="$(python3 - "$src/manifest.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["packageVersion"])
PY
)"

work="$(mktemp -d "${TMPDIR:-/tmp/opencode}/zakura-release.XXXXXX")"
cleanup() { local status=$?; rm -rf "$work"; exit "$status"; }
trap cleanup EXIT

mkdir -p "$work/dist/$target"
cp -a "$src" "$work/dist/$target/release"
bash ci/stage_rustcrypto_ffi_release.sh "$work/dist" "$target" "$version"

tarball="$work/dist/rustcrypto-ffi-v$version-$target.tar.gz"
test -s "$tarball"
# Materialize the listing once; piping `tar | grep -q` under pipefail can make
# tar exit 141 (SIGPIPE) even when the expected entry is present.
listing="$work/listing.txt"
tar -tzf "$tarball" > "$listing"
grep -Fqx "$target/release/librust_crypto_ffi_zakura.a" "$listing"
grep -Fqx "$target/release/manifest.json" "$listing"

echo "==> Zakura release tarball passed ($target, version $version)"
