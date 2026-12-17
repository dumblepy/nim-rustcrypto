#!/usr/bin/env bash
# Build a per-algorithm static archive bundle for the example application AIRs.
#
# Usage: ci/build_plonky3_application_bundle.sh <target-id> [prover|verify-only]
#
# This is an EXAMPLE / CONSUMER bundle, not a normal rustcrypto-ffi library
# distribution. The example app crate owns the C ABI roots and the fixed AIR
# registry; rustcrypto-ffi supplies only the reusable generic application
# helpers and the current application profile. New callers should use
# ci/build_plonky3_example_bundle.sh, which invokes this script unchanged.
#
# The staging staticlib is split by trusted object provenance exactly like the
# library bundle, so no aggregate `.a` reaches a consumer and each C ABI root
# has one owner. The `plonky3_app` archive and its profile labels are example
# identifiers; they are not part of the standard release artifacts.
#
# Concurrency contract (T11): the shared dist/vendor/cache workspace is
# protected by ci/lib/shared_archive_lock.sh. The bundle is split, validated
# and symbol-audited in a sibling staging directory, then published atomically
# so a failed/interrupted writer never leaves a partial generation at the
# canonical dist path.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"

target="${1:-wasm32-unknown-unknown}"
kind="${2:-verify-only}"

case "$target" in
  linux-x86_64) cargo_target="" ;;
  wasm32-unknown-unknown | wasm32-wasip1) cargo_target="$target" ;;
  *)
    echo "unsupported target id: $target" >&2
    exit 2
    ;;
esac
case "$kind" in
  prover) profile_label="plonky3-app" ;;
  verify-only) profile_label="plonky3-app-verify-only" ;;
  *)
    echo "kind must be prover or verify-only" >&2
    exit 2
    ;;
esac

staging_output=""
cleanup_application_bundle() {
  local status=$?
  if [[ -n "$staging_output" && -d "$staging_output" && ! -L "$staging_output" ]]; then
    if ! rm -rf -- "$staging_output"; then
      echo "build_plonky3_application_bundle: ERROR: failed to remove staging output: $staging_output" >&2
      if [[ "$status" -eq 0 ]]; then status=1; fi
    fi
  fi
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup_application_bundle EXIT

if ! shared_archive_lock_acquire "$repo_root"; then
  echo "build_plonky3_application_bundle: ERROR: failed to acquire shared archive lock" >&2
  exit 1
fi

app_manifest="$repo_root/examples/plonky3-external-air/Cargo.toml"
extra_config="$repo_root/examples/plonky3-external-air/tools/archives-app.json"
cargo_target_dir="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$cargo_target_dir"
export CARGO_TARGET_DIR="$(cd "$cargo_target_dir" && pwd)"

features=()
missing_roots=()
if [[ "$kind" == "verify-only" ]]; then
  features=(--features verify-only)
  # The verify-only library still exposes non-prover roots. Allow the app
  # `prove` root to be absent instead of dropping the whole archive.
  missing_roots=(--allow-missing-roots)
fi

cd "$repo_root/rustcrypto-ffi"
if [[ -n "$cargo_target" ]]; then
  cargo build --locked --release --manifest-path "$app_manifest" --target "$cargo_target" "${features[@]}"
  staging="$CARGO_TARGET_DIR/$cargo_target/release/libplonky3_external_air.a"
else
  cargo build --locked --release --manifest-path "$app_manifest" "${features[@]}"
  staging="$CARGO_TARGET_DIR/release/libplonky3_external_air.a"
fi
test -s "$staging"

dist_parent="$repo_root/rustcrypto-ffi/dist/$target"
if ! mkdir -p "$dist_parent"; then
  echo "build_plonky3_application_bundle: ERROR: cannot create dist parent: $dist_parent" >&2
  exit 1
fi
output="$dist_parent/$profile_label"
if ! staging_output="$(mktemp -d "$dist_parent/.${profile_label}.staging.XXXXXX")"; then
  echo "build_plonky3_application_bundle: ERROR: cannot create staging output under $dist_parent" >&2
  exit 1
fi
python3 tools/build_archives.py \
  --target "$target" \
  --profile release \
  --profile-label "$profile_label" \
  --staging "$staging" \
  --output "$staging_output" \
  --extra-config "$extra_config" \
  "${missing_roots[@]}"
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$staging_output" "$target" "" "$profile_label"

# Symbol audit. A verify-only bundle must not contain any prover entry point.
app_archive="$staging_output/librust_crypto_ffi_plonky3_app.a"
test -s "$app_archive"
nm_tool="nm"
if [[ "$target" == wasm32* ]]; then
  llvm_nm="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-nm"
  if [[ -x "$llvm_nm" ]]; then
    nm_tool="$llvm_nm"
  else
    nm_tool="$(command -v llvm-nm)"
  fi
fi
"$nm_tool" -g --defined-only "$app_archive" | sort -u >"$staging_output/symbols-plonky3_app.txt"
for symbol in rustcrypto_plonky3_app_verify rustcrypto_plonky3_app_inspect \
  rustcrypto_plonky3_app_sponge rustcrypto_plonky3_app_merkle; do
  grep -q " T $symbol\$" "$staging_output/symbols-plonky3_app.txt"
done
if [[ "$kind" == "verify-only" ]]; then
  if grep -qE ' T rustcrypto_plonky3_app_prove$' "$staging_output/symbols-plonky3_app.txt" \
    || { [[ -f "$staging_output/librust_crypto_ffi_plonky3.a" ]] \
      && grep -qE ' T rustcrypto_plonky3_prove$' "$staging_output/librust_crypto_ffi_plonky3.a"; }; then
    echo "verify-only bundle unexpectedly exports a prover entry point" >&2
    exit 1
  fi
else
  grep -q ' T rustcrypto_plonky3_app_prove$' "$staging_output/symbols-plonky3_app.txt"
fi

sha256sum "$staging_output"/*.a >"$staging_output/archive-sha256.txt"
if ! shared_archive_publish_dir "$staging_output" "$output"; then
  echo "build_plonky3_application_bundle: ERROR: failed to publish validated bundle: $output" >&2
  exit 1
fi
staging_output=""
echo "$output"
