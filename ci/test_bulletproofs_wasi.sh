#!/usr/bin/env bash
# Bulletproofs R1CS profile WASI functional gate.
#
# Generates the shared fixtures with the native Rust example, prepares the
# wasm32-wasip1 Bulletproofs bundle, and runs tests/optin/test_bulletproofs_r1cs.nim
# under Wasmer with a writable preopen for fixture I/O (`nim.bin`).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-bulletproofs-wasi.XXXXXX")"
cleanup() {
  local status=$?
  rm -rf "$work_root"
  exit "$status"
}
trap cleanup EXIT

fixtures="$work_root/fixtures"
mkdir -p "$fixtures"

echo "==> generating Bulletproofs R1CS fixtures"
(
  cd "$crate_dir"
  cargo build --locked --release --features bulletproofs-r1cs-poc \
    --lib --example bulletproofs_r1cs_interop
)
interop="$cargo_target_dir/release/examples/bulletproofs_r1cs_interop"
[[ -x "$interop" ]] || {
  echo "test_bulletproofs_wasi: missing $interop" >&2
  exit 1
}
"$interop" fixture "$fixtures"
for required in circuit.bin public.bin witness.bin context.bin native.bin \
  range128.bin inspect.bin; do
  [[ -s "$fixtures/$required" ]] || {
    echo "test_bulletproofs_wasi: missing fixture $required" >&2
    exit 1
  }
done

export WASI_PREOPEN="$fixtures:/wasi/bulletproofs"
bash "$repo_root/ci/test_wasi.sh" \
  --source tests/wasi/bulletproofs_suite.nim \
  --features full,bulletproofs-r1cs-poc \
  --profile-label bulletproofs_r1cs \
  --policy any \
  --nim-define rustcryptoBulletproofsR1csPoc \
  --app-arg /wasi/bulletproofs \
  --timeout 300

echo "PASS Bulletproofs R1CS WASI gate"
