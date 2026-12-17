#!/usr/bin/env bash
# Build the consumer-owned static archive bundle for the independent fresh AIR.
#
# Usage:
#   ci/build_plonky3_fresh_consumer_bundle.sh <target> [prover|verify-only]
#
# This is a CONSUMER bundle, not a rustcrypto-ffi library distribution. The
# crate under examples/plonky3-fresh-consumer owns the C ABI roots
# (`rustcrypto_fresh_air_*`) and the test-only AIR registry; rustcrypto-ffi
# supplies only the generic application helpers. The staging staticlib is split
# by trusted object provenance exactly like the library bundle, so no aggregate
# `.a` reaches the consumer and each C ABI root has one owner.
#
# Output profile labels are consumer-specific:
#   prover      -> plonky3-fresh-consumer
#   verify-only -> plonky3-fresh-consumer-verify-only
#
# A verify-only bundle must not contain `rustcrypto_fresh_air_prove`.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"
target="${1:-linux-x86_64}"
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
  prover) profile_label="plonky3-fresh-consumer" ;;
  verify-only) profile_label="plonky3-fresh-consumer-verify-only" ;;
  *)
    echo "kind must be prover or verify-only" >&2
    exit 2
    ;;
esac

consumer_manifest="$repo_root/examples/plonky3-fresh-consumer/Cargo.toml"
extra_config="$repo_root/examples/plonky3-fresh-consumer/tools/archives-fresh.json"
# The shared splitter is loaded unchanged. The wrapper only narrows the base
# config to `plonky3` (optional in this narrow build) plus the fresh consumer,
# because the crate does not compile the library's unrelated algorithms.
archives_tool="$repo_root/examples/plonky3-fresh-consumer/tools/build_fresh_archives.py"
staging_output=""
cleanup_fresh_bundle() {
  local status=$?
  if [[ -n "$staging_output" && -d "$staging_output" && ! -L "$staging_output" ]]; then
    if ! rm -rf -- "$staging_output"; then
      echo "build_plonky3_fresh_consumer_bundle: ERROR: failed to remove staging output: $staging_output" >&2
      if [[ "$status" -eq 0 ]]; then status=1; fi
    fi
  fi
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup_fresh_bundle EXIT
if ! shared_archive_lock_acquire "$repo_root"; then
  echo "build_plonky3_fresh_consumer_bundle: ERROR: failed to acquire shared archive lock" >&2
  exit 1
fi

cargo_target_dir="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$cargo_target_dir"
export CARGO_TARGET_DIR="$(cd "$cargo_target_dir" && pwd)"

features=()
missing_roots=(--allow-missing-roots)
if [[ "$kind" == "verify-only" ]]; then
  features=(--features verify-only)
fi

cd "$repo_root/rustcrypto-ffi"
if [[ -n "$cargo_target" ]]; then
  cargo build --locked --release --manifest-path "$consumer_manifest" \
    --target "$cargo_target" "${features[@]}"
  staging="$CARGO_TARGET_DIR/$cargo_target/release/libplonky3_fresh_consumer.a"
else
  cargo build --locked --release --manifest-path "$consumer_manifest" "${features[@]}"
  staging="$CARGO_TARGET_DIR/release/libplonky3_fresh_consumer.a"
fi
test -s "$staging"

dist_parent="$repo_root/rustcrypto-ffi/dist/$target"
if ! mkdir -p "$dist_parent"; then
  echo "build_plonky3_fresh_consumer_bundle: ERROR: cannot create dist parent: $dist_parent" >&2
  exit 1
fi
output="$dist_parent/$profile_label"
if ! staging_output="$(mktemp -d "$dist_parent/.${profile_label}.staging.XXXXXX")"; then
  echo "build_plonky3_fresh_consumer_bundle: ERROR: cannot create staging output under $dist_parent" >&2
  exit 1
fi
python3 "$archives_tool" \
  --target "$target" \
  --profile release \
  --profile-label "$profile_label" \
  --staging "$staging" \
  --output "$staging_output" \
  --extra-config "$extra_config" \
  "${missing_roots[@]}"
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$staging_output" "$target" "" "$profile_label"

# Symbol audit. A verify-only bundle must not export the consumer prover.
archive="$staging_output/librust_crypto_ffi_plonky3_fresh_consumer.a"
test -s "$archive"
nm_tool="nm"
if [[ "$target" == wasm32* ]]; then
  llvm_nm="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-nm"
  if [[ -x "$llvm_nm" ]]; then
    nm_tool="$llvm_nm"
  else
    nm_tool="$(command -v llvm-nm)"
  fi
fi
"$nm_tool" -g --defined-only "$archive" | sort -u >"$staging_output/symbols-plonky3_fresh_consumer.txt"
for symbol in rustcrypto_fresh_air_inspect rustcrypto_fresh_air_verify \
  rustcrypto_fresh_air_proof_validate \
  rustcrypto_fresh_air_public_values_validate \
  rustcrypto_fresh_air_profile_id rustcrypto_fresh_air_profile_revision \
  rustcrypto_fresh_air_header_len rustcrypto_fresh_air_max_proof_len \
  rustcrypto_fresh_air_digest_len rustcrypto_fresh_air_max_public_fields; do
  grep -q " T $symbol\$" "$staging_output/symbols-plonky3_fresh_consumer.txt"
done
if [[ "$kind" == "verify-only" ]]; then
  if grep -qE ' T rustcrypto_fresh_air_prove$' \
    "$staging_output/symbols-plonky3_fresh_consumer.txt"; then
    echo "verify-only fresh consumer bundle unexpectedly exports a prover entry point" >&2
    exit 1
  fi
else
  grep -q ' T rustcrypto_fresh_air_prove$' \
    "$staging_output/symbols-plonky3_fresh_consumer.txt"
fi

sha256sum "$staging_output"/*.a >"$staging_output/archive-sha256.txt"
if ! shared_archive_publish_dir "$staging_output" "$output"; then
  echo "build_plonky3_fresh_consumer_bundle: ERROR: failed to publish validated bundle: $output" >&2
  exit 1
fi
staging_output=""
echo "$output"
