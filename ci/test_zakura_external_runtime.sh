#!/usr/bin/env bash
# P2 external-circuit native C ABI and verify-only build/link gate.
#
# Geometry: builds the consumer C ABI staticlib, checks symbol ownership and
# core-archive isolation, generates the native 0x2_0004 honest proof fixture,
# runs the opt-in native benchmark, and verifies the verify-only canister
# archives link without prover symbols.  Runtime execution in JS/Browser/ICP
# is outside the test platform and is not performed here.
#
# Usage: bash ci/test_zakura_external_runtime.sh [artifact-dir]
#
# Environment:
#   ZAKURA_EXTERNAL_RUN_BENCH       1 = also run the opt-in n=20 benchmark
#   ZAKURA_EXTERNAL_CHILD_TIMEOUT_SEC
#                                   optional per-child wall-clock limit
#                                   (0/empty = no shell-level limit)
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
example="$repo_root/examples/zakura-external-circuit"
ic_crate="$repo_root/examples/zakura-external-circuit-ic-verifier"
ic_prf_crate="$repo_root/examples/zakura-external-circuit-ic-verifier-prf"

# The artifact paths below are crate-local (`<crate>/target/...`). A caller's
# shared CARGO_TARGET_DIR (for example ci/test_zakura.sh in CI) would move the
# outputs away from those paths, so keep this script's paths authoritative.
unset CARGO_TARGET_DIR

child_timeout="${ZAKURA_EXTERNAL_CHILD_TIMEOUT_SEC:-0}"
[[ "$child_timeout" =~ ^[0-9]+$ ]] || {
  echo "invalid ZAKURA_EXTERNAL_CHILD_TIMEOUT_SEC=$child_timeout" >&2
  exit 2
}

run_with_timeout() {
  local seconds="$1"
  shift
  if [[ "$seconds" == "0" ]]; then
    "$@"
    return $?
  fi
  if command -v timeout >/dev/null 2>&1; then
    timeout --signal=TERM --kill-after=15 "$seconds" "$@"
    return $?
  fi
  echo "timeout(1) is unavailable; running without a shell-level limit: $*" >&2
  "$@"
}

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

on_err() {
  local status=$?
  echo "FAIL: required native/build stage aborted (exit $status): $BASH_COMMAND" >&2
  exit "$status"
}
trap on_err ERR

artifacts="${1:-$(mktemp -d "${TMPDIR:-/tmp}/zakura-external-runtime.XXXXXX")}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"
echo "artifacts: $artifacts"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target=linux-x86_64 ;;
  Darwin-arm64) native_target=macos-arm64 ;;
  *) echo "unsupported host: $(uname -s) $(uname -m)" >&2; exit 2 ;;
esac

for tool in cargo rustc nim; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool missing: $tool"
done

echo "==> native C ABI staticlib + symbol ownership"
(
  cd "$example"
  run_with_timeout "$child_timeout" cargo build --locked --release --lib
)
archive="$example/target/release/libzakura_external_circuit.a"
test -s "$archive"
roots="$(nm -g --defined-only "$archive" | awk '$3 ~ /^zakura_external_/ {print $3}' | sort -u)"
expected="$(printf '%s\n' \
  zakura_external_prf_instances \
  zakura_external_prf_prepare \
  zakura_external_prf_prove \
  zakura_external_prf_verify \
  zakura_external_prf_verify_pinned \
  zakura_external_prf_unit_instances \
  zakura_external_prf_unit_prepare \
  zakura_external_prf_unit_prove \
  zakura_external_prf_unit_verify \
  zakura_external_prf_unit_verify_pinned \
  zakura_external_two_path_u128_instances \
  zakura_external_two_path_u128_prepare \
  zakura_external_two_path_u128_prove \
  zakura_external_two_path_u128_verify \
  zakura_external_two_path_u128_verify_pinned | sort -u)"
[[ "$roots" == "$expected" ]] || {
  echo "unexpected consumer C ABI roots:" >&2
  echo "$roots" >&2
  exit 1
}
echo "consumer roots: $roots"

vendor="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target/release"
if compgen -G "$vendor/librust_crypto_ffi_*.a" >/dev/null; then
  if ! nm_output="$(nm -g --defined-only "$vendor"/librust_crypto_ffi_*.a)"; then
    fail "nm failed while scanning core archives for consumer symbols"
  fi
  grep_status=0
  leaked="$(grep -c 'zakura_external_' <<<"$nm_output")" || grep_status=$?
  if [[ "$grep_status" -eq 1 ]]; then
    leaked=0
  elif [[ "$grep_status" -ne 0 ]]; then
    fail "grep failed while scanning core archives for consumer symbols (exit $grep_status)"
  fi
  [[ "$leaked" == "0" ]] || {
    echo "core archive contains consumer external-circuit symbols" >&2
    exit 1
  }
  echo "core archive isolation: PASS"
else
  fail "vendor bundle absent: $vendor (required for the isolation check)"
fi

echo "==> 0x2_0004 native honest fixture (prepare/prove/verify)"
(
  cd "$example"
  run_with_timeout "$child_timeout" cargo run --locked --release --example gen_prf_unit_fixture -- \
    "$artifacts/prf-unit-native"
)
test -s "$artifacts/prf-unit-native/proof.bin"
test -s "$artifacts/prf-unit-native/instances.bin"

if [[ "${ZAKURA_EXTERNAL_RUN_BENCH:-0}" == "1" ]]; then
  echo "==> P2 n=20 prove/verify benchmark (opt-in; not part of the required gate)"
  (
    cd "$example"
    RUNS=20 WARMUP=2 run_with_timeout "$child_timeout" cargo run --locked --release \
      --example bench_two_path_u128_prf \
      >"$artifacts/p2-bench-n20.json" \
      2>"$artifacts/p2-bench-n20.stderr.log"
  )
  echo "P2 n=20 benchmark: PASS"
else
  echo "P2 n=20 benchmark: NOT_RUN_OPTIONAL (set ZAKURA_EXTERNAL_RUN_BENCH=1)"
fi

tools="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"

echo "==> verify-only canister build (0x2_0003, required)"
(
  cd "$example"
  run_with_timeout "$child_timeout" cargo build --locked --release --target wasm32-unknown-unknown --lib --features verify-only
)
run_with_timeout "$child_timeout" rustc --edition=2024 --target wasm32-unknown-unknown --crate-type=lib --emit=obj \
  -C opt-level=3 -C panic=abort \
  -o "$artifacts/canister.o" "$ic_crate/canister.rs"
run_with_timeout "$child_timeout" "$tools/rust-lld" -flavor wasm --no-entry --gc-sections --export-memory \
  --stack-first -z stack-size=1048576 --strip-debug -O3 \
  --export=canister_init --export="canister_update verify" \
  --export="canister_update release" \
  -o "$artifacts/zakura-external-prf-ic.wasm" \
  "$artifacts/canister.o" \
  "$example/target/wasm32-unknown-unknown/release/libzakura_external_circuit.a" \
  "$example/target/wasm32-unknown-unknown/release/libzakura_external_circuit.a"
if "$tools/llvm-nm" "$artifacts/zakura-external-prf-ic.wasm" \
  | grep -E 'zakura_external_prf_prove|create_proof|keygen_pk'; then
  echo "verify-only canister contains a prover symbol" >&2
  exit 1
fi
echo "verify-only canister build (0x2_0003): PASS ($(stat -c%s "$artifacts/zakura-external-prf-ic.wasm" 2>/dev/null || stat -f%z "$artifacts/zakura-external-prf-ic.wasm") bytes)"

echo "==> verify-only canister build (0x2_0004, required)"
run_with_timeout "$child_timeout" rustc --edition=2024 --target wasm32-unknown-unknown --crate-type=lib --emit=obj \
  -C opt-level=3 -C panic=abort \
  -o "$artifacts/canister-prf-unit.o" "$ic_prf_crate/canister.rs"
run_with_timeout "$child_timeout" "$tools/rust-lld" -flavor wasm --no-entry --gc-sections --export-memory \
  --stack-first -z stack-size=1048576 --strip-debug -O3 \
  --export=canister_init --export="canister_update verify" \
  --export="canister_update release" \
  -o "$artifacts/zakura-external-prf-unit-ic.wasm" \
  "$artifacts/canister-prf-unit.o" \
  "$example/target/wasm32-unknown-unknown/release/libzakura_external_circuit.a" \
  "$example/target/wasm32-unknown-unknown/release/libzakura_external_circuit.a"
if "$tools/llvm-nm" "$artifacts/zakura-external-prf-unit-ic.wasm" \
  | grep -E 'zakura_external_prf_unit_prove|create_proof|keygen_pk'; then
  echo "0x2_0004 verify-only canister contains a prover symbol" >&2
  exit 1
fi
echo "verify-only canister build (0x2_0004): PASS ($(stat -c%s "$artifacts/zakura-external-prf-unit-ic.wasm" 2>/dev/null || stat -f%z "$artifacts/zakura-external-prf-unit-ic.wasm") bytes)"

echo "Zakura external-circuit native/build gate passed"
