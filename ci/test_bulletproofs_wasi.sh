#!/usr/bin/env bash
# Bulletproofs R1CS profile WASI functional gate.
#
# Standalone default: generates the shared fixtures with the native Rust
# example, prepares the wasm32-wasip1 Bulletproofs bundle, and runs
# tests/optin/test_bulletproofs_r1cs.nim under Wasmer with a writable preopen
# for fixture I/O (`nim.bin`).
#
# Reuse mode (RUSTCRYPTO_REUSE_PREPARED_BUNDLES=1): copies the orchestrator's
# shared fixtures into a private writable preopen directory and reuses the
# prepared wasm32-wasip1 bulletproofs_r1cs bundle with strict identity
# validation (--no-prepare-archives).  Missing shared fixtures/identity fail
# closed; the shared fixture directory is never mutated.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

reuse_prepared="${RUSTCRYPTO_REUSE_PREPARED_BUNDLES:-0}"
case "$reuse_prepared" in
  0|1) ;;
  *)
    echo "test_bulletproofs_wasi: RUSTCRYPTO_REUSE_PREPARED_BUNDLES must be 0 or 1" >&2
    exit 1
    ;;
esac
prepared_helper="$repo_root/ci/lib/prepared_bundle.py"
[[ -f "$prepared_helper" ]] || {
  echo "test_bulletproofs_wasi: missing prepared bundle helper: $prepared_helper" >&2
  exit 1
}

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

if [[ "$reuse_prepared" == "1" ]]; then
  shared_fixtures="${RUSTCRYPTO_BULLETPROOFS_SHARED_FIXTURES:-}"
  [[ -n "$shared_fixtures" && -d "$shared_fixtures" ]] || {
    echo "test_bulletproofs_wasi: RUSTCRYPTO_BULLETPROOFS_SHARED_FIXTURES is required for reuse mode" >&2
    exit 1
  }
  echo "==> reusing shared Bulletproofs R1CS fixtures (private writable copy)"
  cp -R "$shared_fixtures"/. "$fixtures"/
else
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
fi
for required in circuit.bin public.bin witness.bin context.bin native.bin \
  range128.bin inspect.bin; do
  [[ -s "$fixtures/$required" ]] || {
    echo "test_bulletproofs_wasi: missing fixture $required" >&2
    exit 1
  }
done

export WASI_PREOPEN="$fixtures:/wasi/bulletproofs"
wasi_reuse_args=()
if [[ "$reuse_prepared" == "1" ]]; then
  python3 "$prepared_helper" verify \
    --repo-root "$repo_root" --resolve-bundle \
    --target wasm32-wasip1 --profile release --profile-label bulletproofs_r1cs \
    --features full,bulletproofs-r1cs-poc --policy any
  export RUSTCRYPTO_REQUIRE_PREPARED_IDENTITY=1
  wasi_reuse_args=(--no-prepare-archives)
fi
bash "$repo_root/ci/test_wasi.sh" \
  --source tests/wasi/bulletproofs_suite.nim \
  --features full,bulletproofs-r1cs-poc \
  --profile-label bulletproofs_r1cs \
  --policy any \
  --nim-define rustcryptoBulletproofsR1csPoc \
  --app-arg /wasi/bulletproofs \
  --timeout 300 \
  ${wasi_reuse_args[@]+"${wasi_reuse_args[@]}"}

echo "PASS Bulletproofs R1CS WASI gate"
