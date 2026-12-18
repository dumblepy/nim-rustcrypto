#!/usr/bin/env bash
# Prove the Nim manifest resolver fails closed on a corrupted archive.
#
# Usage: ci/test_plonky3_bundle_tamper.sh [output-dir]
#
# The script builds the linux-x86_64 prover application bundle, copies it to a
# throwaway profile directory (`plonky3-tamper`) with only the copied manifest's
# profile label relabeled, then flips one byte inside an archive while leaving
# that throwaway manifest untouched.  It compiles a minimal Nim consumer that
# only imports `rustcrypto/algorithm/ffi/link` and links `plonky3_app`.  That
# compile MUST fail with a checksum-related message.  Restoring the original
# archive MUST make the same compile succeed.
#
# The throwaway profile is always removed by the EXIT trap; a corrupted bundle
# is never left under a real profile such as `plonky3-app`.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
out_dir="${1:-$(mktemp -d "${TMPDIR:-/tmp}/plonky3-bundle-tamper.XXXXXX")}"
mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd -P)"

# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"
target="linux-x86_64"
profile="plonky3-tamper"
bundle_parent="$repo_root/rustcrypto-ffi/dist/$target"
source_bundle="$bundle_parent/plonky3-app"
tamper_bundle="$bundle_parent/$profile"
tampered_archive_name="librust_crypto_ffi_plonky3_app.a"
tampered_archive="$tamper_bundle/$tampered_archive_name"
backup_archive="$out_dir/$tampered_archive_name.orig"
consumer_source="$out_dir/tamper_consumer.nim"
tamper_log="$out_dir/tamper-compile.log"
restored_log="$out_dir/restored-compile.log"
resolver="$repo_root/src/rustcrypto/tools/resolve_rustcrypto_ffi.nim"
tamper_resolver_log="$out_dir/tamper-resolver.log"
restored_resolver_log="$out_dir/restored-resolver.log"
report="$out_dir/tamper-report.txt"

cleanup() {
  local status=$?
  if ! rm -rf -- "$tamper_bundle"; then
    echo "bundle tamper check: failed to remove throwaway profile: $tamper_bundle" >&2
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup EXIT

# The tamper gate builds the shared prover bundle and then compiles against
# its throwaway copy; hold/reuse the shared archive workspace lock throughout.
if ! shared_archive_lock_acquire "$repo_root"; then
  echo "bundle tamper check FAILED: cannot acquire shared archive lock" >&2
  exit 1
fi

fail() {
  echo "bundle tamper check FAILED: $*" >&2
  exit 1
}

for tool in bash cargo nim python3 sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool not found: $tool"
done

echo "==> Bundle tamper check"
echo "==> repo: $repo_root"
echo "==> out:  $out_dir"

# Start from a clean throwaway profile so a stale corrupt copy cannot skew the
# result.  The EXIT trap removes it again.
rm -rf "$tamper_bundle"

# ---------------------------------------------------------------------------
# Build the real linux-x86_64 prover bundle
# ---------------------------------------------------------------------------
echo "==> Build linux-x86_64 prover application bundle"
bundle_build_log="$out_dir/bundle-build.log"
if ! bash "$repo_root/ci/build_plonky3_application_bundle.sh" \
  "$target" prover >"$bundle_build_log" 2>&1; then
  cat "$bundle_build_log" >&2
  fail "application bundle build failed"
fi
bundle="$(tail -n 1 "$bundle_build_log" | tr -d '\r')"
[[ -d "$bundle" ]] || fail "build script did not print a bundle directory: $bundle"
echo "==> bundle: $bundle"
[[ -s "$bundle/manifest.json" ]] || fail "built bundle has no manifest.json"

# ---------------------------------------------------------------------------
# Copy to a throwaway profile the resolver can find by name
# ---------------------------------------------------------------------------
echo "==> Copy bundle to throwaway profile: $tamper_bundle"
cp -a "$bundle" "$tamper_bundle"
[[ -s "$tampered_archive" ]] || fail "tampered archive is missing: $tampered_archive"
# Relabel only the throwaway manifest copy so the resolver reaches the archive
# checksum check instead of rejecting the requested throwaway profile by name.
python3 - "$tamper_bundle/manifest.json" "$profile" <<'PY'
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
manifest = json.loads(path.read_text(encoding="utf-8"))
manifest["profile"] = sys.argv[2]
path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
PY
cp "$tampered_archive" "$backup_archive"
manifest_before="$(sha256sum "$tamper_bundle/manifest.json" | awk '{print $1}')"

# Flip one byte in the middle of the archive, leaving its size and the manifest
# untouched.  The original byte is guaranteed to change because it is XORed.
echo "==> Flip one byte in $tampered_archive_name"
python3 - "$tampered_archive" <<'PY'
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
data = bytearray(path.read_bytes())
if not data:
    raise SystemExit(f"archive is empty: {path}")
offset = len(data) // 2
data[offset] ^= 0x01
path.write_bytes(data)
print(f"flipped offset {offset} of {len(data)} bytes")
PY
manifest_after="$(sha256sum "$tamper_bundle/manifest.json" | awk '{print $1}')"
[[ "$manifest_before" == "$manifest_after" ]] \
  || fail "manifest.json changed while tampering with the archive"

# ---------------------------------------------------------------------------
# Minimal consumer that resolves the manifest at compile time
# ---------------------------------------------------------------------------
cat >"$consumer_source" <<'NIM'
import rustcrypto/algorithm/ffi/link

linkRustCryptoArchive("plonky3_app")
NIM

compile_consumer() {
  local log="$1"
  local cache="$2"
  nim c --compileOnly --hints:off --warnings:off \
    --path:"$repo_root/src" \
    -d:rustCryptoProfile="$profile" \
    --nimcache:"$cache" \
    -o:"$out_dir/tamper-consumer-bin" \
    "$consumer_source" >"$log" 2>&1
}

# Nim's `staticExec` returns stdout+stderr but does not fail the compile on a
# non-zero exit code, so `link.nim` turns a failed resolver run into a generic
# "archive is not present" error.  Run the exact resolver command link.nim uses
# to capture the fail-closed reason (the checksum message) as well.
resolve_link_table() {
  local log="$1"
  nim r --hints:off --warnings:off "$resolver" --link-table \
    --profile="$profile" "$target" >"$log" 2>&1
}

echo "==> Resolve the tampered manifest (must fail closed)"
if resolve_link_table "$tamper_resolver_log"; then
  cat "$tamper_resolver_log" >&2
  fail "resolver accepted a corrupted archive"
fi
if ! grep -qiE 'checksum mismatch' "$tamper_resolver_log"; then
  cat "$tamper_resolver_log" >&2
  fail "resolver failed without a checksum mismatch message"
fi
grep -iE 'checksum mismatch' "$tamper_resolver_log" | head -n 3

echo "==> Compile against the tampered archive (must fail closed)"
if compile_consumer "$tamper_log" "$out_dir/nimcache-tampered"; then
  cat "$tamper_log" >&2
  fail "compile succeeded against a corrupted archive"
fi
cat "$tamper_log" >&2

# ---------------------------------------------------------------------------
# Restore and prove the same compile now succeeds
# ---------------------------------------------------------------------------
echo "==> Restore original archive"
cp "$backup_archive" "$tampered_archive"
[[ "$(sha256sum "$tampered_archive" | awk '{print $1}')" == \
  "$(sha256sum "$backup_archive" | awk '{print $1}')" ]] \
  || fail "archive restore did not reproduce the original bytes"

echo "==> Resolve the restored manifest (must succeed)"
if ! resolve_link_table "$restored_resolver_log"; then
  cat "$restored_resolver_log" >&2
  fail "resolver still rejects the restored archive"
fi

echo "==> Compile against the restored archive (must succeed)"
if ! compile_consumer "$restored_log" "$out_dir/nimcache-restored"; then
  cat "$restored_log" >&2
  fail "compile failed after restoring the original archive"
fi

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
{
  echo "plonky3 bundle tamper report"
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "target=$target"
  echo "profile=$profile"
  echo "source_bundle=$source_bundle"
  echo "manifest_sha256=$manifest_before"
  echo "tampered_archive=$tampered_archive_name"
  echo "tampered_compile=FAILED_AS_EXPECTED"
  echo "restored_compile=SUCCEEDED"
  echo
  echo "tampered resolver output:"
  cat "$tamper_resolver_log"
  echo
  echo "tampered compile output:"
  cat "$tamper_log"
  echo
  echo "restored resolver output:"
  cat "$restored_resolver_log"
  echo
  echo "restored compile output:"
  cat "$restored_log"
} >"$report"

echo "==> Bundle tamper check PASS (failed closed, then passed after restore)"
echo "==> report: $report"
