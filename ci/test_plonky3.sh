#!/usr/bin/env bash
# Branch 91 Plonky3 native/WASM/Nim regression.
#
# This is intentionally separate from test.sh: the Plonky3 profile is an
# optional Cargo feature and its static archive is not part of the default
# release asset. The script builds both the prover archive and the
# verify-only archive, audits the exported symbols, runs the Rust tests,
# optionally runs the measurement commands, and links the Nim wrapper against
# the prover archive.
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

cd "$repo_root/rustcrypto-ffi"

{
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "rustc=$(rustc --version)"
  echo "cargo=$(cargo --version)"
  echo "nim=$(nim --version | head -n 1)"
  uname -a
} > "$out_dir/environment.txt"

echo "==> Rust unit/e2e tests (plonky3)"
cargo test --locked --release --features plonky3 --lib plonky3

echo "==> Native prover archive"
cargo build --locked --release --features plonky3 --lib
cp "$cargo_target/release/librust_crypto_ffi.a" "$out_dir/librust_crypto_ffi-plonky3.a"
nm -g --defined-only "$out_dir/librust_crypto_ffi-plonky3.a" \
  | grep -E 'rustcrypto_plonky3' | sort -u > "$out_dir/symbols-prover.txt"
for sym in rustcrypto_plonky3_prove rustcrypto_plonky3_verify \
  rustcrypto_plonky3_proof_validate rustcrypto_plonky3_public_values_validate \
  rustcrypto_plonky3_profile_id rustcrypto_plonky3_profile_revision \
  rustcrypto_plonky3_max_proof_len; do
  grep -q " T $sym\$" "$out_dir/symbols-prover.txt"
done
echo "==> Native verify-only archive"
cargo build --locked --release --features plonky3-verify-only --lib
cp "$cargo_target/release/librust_crypto_ffi.a" "$out_dir/librust_crypto_ffi-plonky3-verify-only.a"
nm -g --defined-only "$out_dir/librust_crypto_ffi-plonky3-verify-only.a" \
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
cargo build --locked --release --features plonky3 --lib --target wasm32-unknown-unknown
cargo build --locked --release --features plonky3 --lib --target wasm32-wasip1
test -s "$cargo_target/wasm32-unknown-unknown/release/librust_crypto_ffi.a"
test -s "$cargo_target/wasm32-wasip1/release/librust_crypto_ffi.a"
cp "$cargo_target/wasm32-unknown-unknown/release/librust_crypto_ffi.a" \
  "$out_dir/librust_crypto_ffi-plonky3-wasm32-unknown-unknown.a"
cp "$cargo_target/wasm32-wasip1/release/librust_crypto_ffi.a" \
  "$out_dir/librust_crypto_ffi-plonky3-wasm32-wasip1.a"

echo "==> wasm symbol audit"
llvm_nm="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-nm"
if [[ ! -x "$llvm_nm" ]]; then
  echo "llvm-nm not found at $llvm_nm; skipping wasm symbol audit" >&2
else
  "$llvm_nm" -g --defined-only "$out_dir/librust_crypto_ffi-plonky3-wasm32-unknown-unknown.a" \
    | grep -E 'rustcrypto_plonky3' | sort -u > "$out_dir/symbols-wasm-prover.txt"
  grep -q ' T rustcrypto_plonky3_prove$' "$out_dir/symbols-wasm-prover.txt"
fi

cargo build --locked --release --features plonky3-verify-only --lib --target wasm32-unknown-unknown
cp "$cargo_target/wasm32-unknown-unknown/release/librust_crypto_ffi.a" \
  "$out_dir/librust_crypto_ffi-plonky3-verify-only-wasm32-unknown-unknown.a"
if [[ -x "$llvm_nm" ]]; then
  "$llvm_nm" -g --defined-only \
    "$out_dir/librust_crypto_ffi-plonky3-verify-only-wasm32-unknown-unknown.a" \
    | grep -E 'rustcrypto_plonky3' | sort -u > "$out_dir/symbols-wasm-verify-only.txt"
  if grep -q ' T rustcrypto_plonky3_prove$' "$out_dir/symbols-wasm-verify-only.txt"; then
    echo "verify-only wasm archive unexpectedly exports rustcrypto_plonky3_prove" >&2
    exit 1
  fi
  grep -q ' T rustcrypto_plonky3_verify$' "$out_dir/symbols-wasm-verify-only.txt"
fi

echo "==> archive SHA-256"
sha256sum "$out_dir"/librust_crypto_ffi-plonky3*.a > "$out_dir/archive-sha256.txt"

if [[ "$run_benchmarks" == "1" ]]; then
  echo "==> Native benchmark"
  cargo run --locked --release --features plonky3 --example plonky3_bench \
    | tee "$out_dir/native-bench.csv"

  echo "==> FRI parameter sweep"
  cargo run --locked --release --features plonky3 --example plonky3_param_sweep \
    | tee "$out_dir/param-sweep.csv"
else
  # 出力ディレクトリを再利用したときに古い測定結果を artifact へ混ぜない。
  rm -f "$out_dir/native-bench.csv" "$out_dir/param-sweep.csv"
  echo "==> Skipping native benchmark and FRI parameter sweep (PLONKY3_RUN_BENCHMARKS=0)"
fi

echo "==> WASI verifier smoke"
cargo build --locked --release --features plonky3 --target wasm32-wasip1 --example plonky3_wasi
node "$repo_root/ci/plonky3_wasi_smoke.mjs" \
  "$cargo_target/wasm32-wasip1/release/examples/plonky3_wasi.wasm" \
  "$repo_root/tests/fixtures/plonky3_v1.hex" \
  | tee "$out_dir/wasi-smoke.txt"

echo "==> wasm32-unknown-unknown adapter smoke"
if command -v wasm-bindgen >/dev/null 2>&1; then
  cargo build --locked --release --features plonky3-web --target wasm32-unknown-unknown --example plonky3_web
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
  -d:rustCryptoPlonky3Archive="$out_dir/librust_crypto_ffi-plonky3.a" \
  -o:"$out_dir/test_plonky3" \
  tests/algorithm/test_plonky3.nim | tee "$out_dir/nim-test.txt"

echo "plonky3 CI passed; reports in $out_dir"
