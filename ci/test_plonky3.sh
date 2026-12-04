#!/usr/bin/env bash
# Branch 91 Plonky3 native/WASM/Nim regression.
#
# This is intentionally separate from test.sh: the Plonky3 profile is an
# optional Cargo feature and its archive bundle is not part of the default
# release asset. The script builds both the prover bundle and the verify-only
# bundle from feature-enabled staging archives, audits the exported symbols,
# runs the Rust tests, optionally runs the measurement commands, and links the
# Nim wrapper against the prover bundle via `-d:rustCryptoProfile=plonky3`.
#
# Environment:
#   PLONKY3_RUN_BENCHMARKS=0  skip `plonky3_bench` and `plonky3_param_sweep`.
#   Measurement output is not a pass/fail gate, so PR CI sets it to 0 and the
#   full run (default 1) is reserved for manual/local reproduction.
set -euo pipefail

run_benchmarks="${PLONKY3_RUN_BENCHMARKS:-1}"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out_dir="${1:-$repo_root/.plonky3-ci}"
mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd)"
cargo_target="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$cargo_target"
cargo_target="$(cd "$cargo_target" && pwd)"
export CARGO_TARGET_DIR="$cargo_target"

cd "$repo_root/rustcrypto-ffi"

{
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "rustc=$(rustc --version)"
  echo "cargo=$(cargo --version)"
  echo "nim=$(nim --version | head -n 1)"
  uname -a
} > "$out_dir/environment.txt"

echo "==> Rust unit/e2e tests (plonky3)"
cargo test --locked --release --features plonky3,plonky3-legacy --lib plonky3

echo "==> Native prover archive bundle"
cargo build --locked --release --features plonky3,plonky3-legacy --lib
prover_bundle="$repo_root/rustcrypto-ffi/dist/linux-x86_64/plonky3"
rm -rf "$prover_bundle"
python3 tools/build_archives.py \
  --target linux-x86_64 \
  --profile release \
  --staging "$cargo_target/release/librust_crypto_ffi.a" \
  --output "$prover_bundle"
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$prover_bundle" linux-x86_64 "" release
prover_archive="$prover_bundle/librust_crypto_ffi_plonky3.a"
test -s "$prover_archive"
nm -g --defined-only "$prover_archive" \
  | grep -E 'rustcrypto_plonky3' | sort -u > "$out_dir/symbols-prover.txt"
for sym in rustcrypto_plonky3_prove rustcrypto_plonky3_verify \
  rustcrypto_plonky3_proof_validate rustcrypto_plonky3_public_values_validate \
  rustcrypto_plonky3_profile_id rustcrypto_plonky3_profile_revision \
  rustcrypto_plonky3_max_proof_len; do
  grep -q " T $sym\$" "$out_dir/symbols-prover.txt"
done

echo "==> Native verify-only archive audit"
# build_archives.py treats a partially-present optional algorithm as absent, so
# the verify-only staging archive is audited directly instead of being split.
# The Nim wrapper always links the full prover bundle above.
cargo build --locked --release --features plonky3-verify-only,plonky3-legacy --lib
verify_staging="$cargo_target/release/librust_crypto_ffi.a"
test -s "$verify_staging"
nm -g --defined-only "$verify_staging" \
  | grep -E 'rustcrypto_plonky3' | sort -u > "$out_dir/symbols-verify-only.txt"
if grep -q ' T rustcrypto_plonky3_prove$' "$out_dir/symbols-verify-only.txt"; then
  echo "verify-only archive unexpectedly exports rustcrypto_plonky3_prove" >&2
  exit 1
fi
# Verify-only must keep every verifier entry point and omit only prove.
for sym in rustcrypto_plonky3_verify rustcrypto_plonky3_proof_validate \
  rustcrypto_plonky3_public_values_validate rustcrypto_plonky3_profile_id \
  rustcrypto_plonky3_profile_revision rustcrypto_plonky3_max_proof_len; do
  grep -q " T $sym\$" "$out_dir/symbols-verify-only.txt"
done

echo "==> wasm32 builds"
cargo build --locked --release --features plonky3,plonky3-legacy --lib --target wasm32-unknown-unknown
cargo build --locked --release --features plonky3,plonky3-legacy --lib --target wasm32-wasip1
test -s "$cargo_target/wasm32-unknown-unknown/release/librust_crypto_ffi.a"
test -s "$cargo_target/wasm32-wasip1/release/librust_crypto_ffi.a"

echo "==> Locate LLVM tools"
llvm_nm="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-nm"
llvm_ar="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-ar"
if [[ ! -x "$llvm_nm" ]]; then
  llvm_nm="$(command -v llvm-nm || true)"
fi
if [[ ! -x "$llvm_ar" ]]; then
  llvm_ar="$(command -v llvm-ar || true)"
fi

wasm_prover_bundle="$repo_root/rustcrypto-ffi/dist/wasm32-unknown-unknown/plonky3"
rm -rf "$wasm_prover_bundle"
if [[ -x "$llvm_nm" && -x "$llvm_ar" ]]; then
  echo "==> wasm32-unknown-unknown prover archive bundle"
  NM="$llvm_nm" AR="$llvm_ar" python3 tools/build_archives.py \
    --target wasm32-unknown-unknown \
    --profile release \
    --staging "$cargo_target/wasm32-unknown-unknown/release/librust_crypto_ffi.a" \
    --output "$wasm_prover_bundle"
  "$llvm_nm" -g --defined-only "$wasm_prover_bundle/librust_crypto_ffi_plonky3.a" \
    | grep -E 'rustcrypto_plonky3' | sort -u > "$out_dir/symbols-wasm-prover.txt"
  grep -q ' T rustcrypto_plonky3_prove$' "$out_dir/symbols-wasm-prover.txt"
else
  echo "llvm-nm/llvm-ar not found at $llvm_nm/$llvm_ar; skipping wasm archive bundles" >&2
fi

cargo build --locked --release --features plonky3-verify-only,plonky3-legacy --lib --target wasm32-unknown-unknown
if [[ -x "$llvm_nm" ]]; then
  echo "==> wasm32-unknown-unknown verify-only archive audit"
  "$llvm_nm" -g --defined-only \
    "$cargo_target/wasm32-unknown-unknown/release/librust_crypto_ffi.a" \
    | grep -E 'rustcrypto_plonky3' | sort -u > "$out_dir/symbols-wasm-verify-only.txt"
  if grep -q ' T rustcrypto_plonky3_prove$' "$out_dir/symbols-wasm-verify-only.txt"; then
    echo "verify-only wasm archive unexpectedly exports rustcrypto_plonky3_prove" >&2
    exit 1
  fi
  grep -q ' T rustcrypto_plonky3_verify$' "$out_dir/symbols-wasm-verify-only.txt"
fi

echo "==> archive SHA-256"
sha256sum "$prover_bundle"/*.a > "$out_dir/archive-sha256.txt"
if [[ -d "$wasm_prover_bundle" ]]; then
  sha256sum "$wasm_prover_bundle"/*.a >> "$out_dir/archive-sha256.txt"
fi
if [[ -x "$llvm_nm" ]]; then
  sha256sum "$verify_staging" >> "$out_dir/archive-sha256.txt"
  sha256sum "$cargo_target/wasm32-unknown-unknown/release/librust_crypto_ffi.a" \
    >> "$out_dir/archive-sha256.txt"
fi

if [[ "$run_benchmarks" == "1" ]]; then
  echo "==> Native benchmark"
  cargo run --locked --release --features plonky3,plonky3-legacy --example plonky3_bench \
    | tee "$out_dir/native-bench.csv"

  echo "==> FRI parameter sweep"
  cargo run --locked --release --features plonky3,plonky3-legacy --example plonky3_param_sweep \
    | tee "$out_dir/param-sweep.csv"
else
  # 出力ディレクトリを再利用したときに古い測定結果を artifact へ混ぜない。
  rm -f "$out_dir/native-bench.csv" "$out_dir/param-sweep.csv"
  echo "==> Skipping native benchmark and FRI parameter sweep (PLONKY3_RUN_BENCHMARKS=0)"
fi

echo "==> WASI verifier smoke"
cargo build --locked --release --features plonky3,plonky3-legacy --target wasm32-wasip1 --example plonky3_wasi
node "$repo_root/ci/plonky3_wasi_smoke.mjs" \
  "$cargo_target/wasm32-wasip1/release/examples/plonky3_wasi.wasm" \
  "$repo_root/tests/fixtures/plonky3_v1.hex" \
  | tee "$out_dir/wasi-smoke.txt"

echo "==> wasm32-unknown-unknown adapter smoke"
if command -v wasm-bindgen >/dev/null 2>&1; then
  cargo build --locked --release --features plonky3-web,plonky3-legacy --target wasm32-unknown-unknown --example plonky3_web
  wasm-bindgen --target nodejs --out-dir "$out_dir/web" \
    "$cargo_target/wasm32-unknown-unknown/release/examples/plonky3_web.wasm"
  node "$repo_root/ci/plonky3_web_smoke.cjs" "$out_dir/web" "$repo_root/tests/fixtures/plonky3_v1.hex" \
    | tee "$out_dir/web-smoke.txt"
else
  echo "wasm-bindgen not installed; skipping the wasm32-unknown-unknown adapter smoke" \
    | tee "$out_dir/web-smoke.txt"
fi

echo "==> Nim wrapper"
cd "$repo_root"
nim c -r --hints:off --warnings:off --path:"$repo_root/src" \
  -d:rustcryptoPlonky3 \
  -d:rustCryptoProfile=plonky3 \
  -o:"$out_dir/test_plonky3" \
  tests/algorithm/test_plonky3.nim | tee "$out_dir/nim-test.txt"

echo "plonky3 CI passed; reports in $out_dir"
