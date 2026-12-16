#!/usr/bin/env bash
# Halo2 IPA/BN254 wasm archive build, symbol, and native fixture smoke checks.
#
# Builds both wasm static archives, checks all seven Halo2 IPA C ABI symbols
# with llvm-nm, and runs the native fixture smoke.  Runtime execution of the
# wasm artifacts belongs to the shared Nim WASI suite, not this script.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifacts="${1:-$(mktemp -d)}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"
echo "Halo2 IPA wasm artifacts: $artifacts"

run_timeout_seconds="${HALO2_IPA_WASM_TIMEOUT_SECONDS:-600}"

cd "$repo_root/rustcrypto-ffi"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$CARGO_TARGET_DIR"
export CARGO_TARGET_DIR="$(cd "$CARGO_TARGET_DIR" && pwd)"

if [[ "${ZKP_RUST_WASM_TARGETS_INSTALLED:-0}" != "1" ]]; then
  rustup target add wasm32-unknown-unknown wasm32-wasip1
fi

legacy_features=(--features full,bn254-legacy)

echo "==> Build wasm static archives"
cargo build --locked --release --lib "${legacy_features[@]}" --target wasm32-unknown-unknown
cargo build --locked --release --lib "${legacy_features[@]}" --target wasm32-wasip1

echo "==> Locate llvm-nm"
llvm_nm=""
for candidate in llvm-nm llvm-nm-21 llvm-nm-20 llvm-nm-19 llvm-nm-18; do
  if command -v "$candidate" >/dev/null 2>&1; then
    llvm_nm="$(command -v "$candidate")"
    break
  fi
done
if [[ -z "$llvm_nm" ]]; then
  llvm_nm="$(find "$(rustc --print sysroot)" -type f -name llvm-nm 2>/dev/null | head -n 1 || true)"
fi
if [[ -z "$llvm_nm" ]]; then
  echo "llvm-nm was not found; install LLVM tools to verify archive symbols" >&2
  exit 1
fi
llvm_ar=""
for candidate in llvm-ar llvm-ar-21 llvm-ar-20 llvm-ar-19 llvm-ar-18; do
  if command -v "$candidate" >/dev/null 2>&1; then
    llvm_ar="$(command -v "$candidate")"
    break
  fi
done
if [[ -z "$llvm_ar" ]]; then
  llvm_ar="$(find "$(rustc --print sysroot)" -type f -name llvm-ar 2>/dev/null | head -n 1 || true)"
fi
if [[ -z "$llvm_ar" ]]; then
  echo "llvm-ar was not found; install LLVM tools to split wasm archives" >&2
  exit 1
fi

echo "==> Split wasm archives into per-algorithm bundles"
for target in wasm32-unknown-unknown wasm32-wasip1; do
  rm -rf "$repo_root/rustcrypto-ffi/dist/$target/release"
  NM="$llvm_nm" AR="$llvm_ar" python3 tools/build_archives.py \
    --target "$target" --profile release
done

symbols=(
  rustcrypto_halo2_ipa_bn254_prepare
  rustcrypto_halo2_ipa_bn254_prove
  rustcrypto_halo2_ipa_bn254_verify
  rustcrypto_halo2_ipa_bn254_vk_validate
  rustcrypto_halo2_ipa_bn254_pk_validate
  rustcrypto_halo2_ipa_bn254_proof_validate
  rustcrypto_halo2_ipa_bn254_instances_validate
)
archives=(
  "$repo_root/rustcrypto-ffi/dist/wasm32-unknown-unknown/release/librust_crypto_ffi_halo2_ipa.a"
  "$repo_root/rustcrypto-ffi/dist/wasm32-wasip1/release/librust_crypto_ffi_halo2_ipa.a"
)

echo "==> Check Halo2 IPA C ABI symbols"
symbol_report="$artifacts/symbols.txt"
"$llvm_nm" --version | head -n 1 > "$symbol_report"
for archive in "${archives[@]}"; do
  [[ -s "$archive" ]] || { echo "missing archive: $archive" >&2; exit 1; }
  defined="$("$llvm_nm" --defined-only -g "$archive" 2>/dev/null | awk '{print $NF}')"
  for symbol in "${symbols[@]}"; do
    if ! grep -qx "$symbol" <<<"$defined"; then
      echo "missing $symbol in $archive" >&2
      exit 1
    fi
    printf '%s %s\n' "$archive" "$symbol" >> "$symbol_report"
  done
  echo "$(basename "$archive"): all Halo2 IPA symbols present"
done

echo "==> Native fixture smoke"
timeout "$run_timeout_seconds" cargo run --locked --release "${legacy_features[@]}" --example halo2_ipa_verify

{
  uname -sm
  rustc --version
  cargo --version
  "$llvm_nm" --version | head -n 1
  for archive in "${archives[@]}"; do
    printf '%s %s bytes\n' "$archive" "$(stat -c%s "$archive")"
  done
} | tee "$artifacts/environment.txt"

echo "Halo2 IPA wasm archive checks passed"
