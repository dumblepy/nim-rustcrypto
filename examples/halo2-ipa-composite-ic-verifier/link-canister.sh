#!/usr/bin/env bash
# Links the branch-88 composite verify-only canister static archive into a
# clean wasm module.
#
# Why this exists
# ---------------
# `rustcrypto-ffi` exposes many `#[no_mangle]` C ABI entry points. Building a
# dependent crate as a `cdylib` makes rustc pass an explicit `--export` for
# every one of them, which keeps unrelated crypto (and, without the verify-only
# feature, prover) objects alive. The canister therefore builds as a
# `staticlib` and this script links the archive with `wasm-ld`, exporting only
# the six circuit update methods and the eight `k`-scaling range-lookup
# methods. `--gc-sections` drops everything else, and the final module imports
# only `ic0`.
#
# Usage:
#   link-canister.sh <output.wasm>
#
# Environment:
#   CARGO_TARGET_DIR  Cargo target directory used for the staticlib build.
#   CANISTER_ARCHIVE  Override the staticlib path.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$here/../.." && pwd)"
out="${1:?usage: link-canister.sh <output.wasm>}"
target_dir="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
case "$target_dir" in
  /*) ;;
  *) target_dir="$(cd "$target_dir" && pwd)" ;;
esac
archive="${CANISTER_ARCHIVE:-$target_dir/wasm32-unknown-unknown/release/libhalo2_ipa_composite_ic_verifier.a}"

if [[ ! -f "$archive" ]]; then
  echo "missing staticlib: $archive" >&2
  echo "build it with: cargo build --release --features canister,halo2-ipa-verify-only,halo2-ipa-params-cache,halo2-ipa-params-artifact-multi-verifier-only,rustcrypto-ffi/halo2-ipa-params-artifact-required --manifest-path examples/halo2-ipa-composite-ic-verifier/Cargo.toml --target wasm32-unknown-unknown" >&2
  exit 1
fi

sysroot="$(rustc --print sysroot)"
host="$(rustc -vV | sed -n 's/^host: //p')"
lld="$sysroot/lib/rustlib/$host/bin/rust-lld"
if [[ ! -x "$lld" ]]; then
  lld="$(command -v wasm-ld || true)"
fi
if [[ -z "$lld" || ! -x "$lld" ]]; then
  echo "wasm-ld / rust-lld is required to link the canister" >&2
  exit 1
fi

out_dir="$(dirname "$out")"
mkdir -p "$out_dir"
tmp="$out.tmp.$$"
trap 'rm -f "$tmp"' EXIT

# `--export` names are taken verbatim (the update method names contain no
# spaces here, but keep quoting exact).
"$lld" -flavor wasm \
  --no-entry \
  --gc-sections \
  -z stack-size=1048576 \
  --stack-first \
  --export="canister_update verify_u128" \
  --export="canister_update verify_merkle2" \
  --export="canister_update verify_merkle2_domain" \
  --export="canister_update verify_chained" \
  --export="canister_update verify_range_lookup8" \
  --export="canister_update verify_range_lookup4" \
  --export="canister_update verify_range_lookup4_k10" \
  --export="canister_update verify_range_lookup4_k11" \
  --export="canister_update verify_range_lookup4_k12" \
  --export="canister_update verify_range_lookup4_k13" \
  --export="canister_update verify_range_lookup8_k10" \
  --export="canister_update verify_range_lookup8_k11" \
  --export="canister_update verify_range_lookup8_k12" \
  --export="canister_update verify_range_lookup8_k13" \
  --export-memory \
  --no-demangle \
  -O3 \
  --strip-all \
  -o "$tmp" \
  "$archive"

mv "$tmp" "$out"
trap - EXIT
echo "linked $out ($(stat -c%s "$out") bytes) from $archive"
