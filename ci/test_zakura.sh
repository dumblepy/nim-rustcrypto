#!/usr/bin/env bash
# Build and test the opt-in Zakura/Pasta transparent ZKP namespace.
#
# The default `full` profile is unchanged.  This script adds the `zakura`
# archive to a local per-algorithm bundle, syncs it, and runs the Nim
# integration tests with `-d:rustcryptoZakura`.
set -euo pipefail

# Standalone defaults to the complete gate. The consolidated S1 runner
# explicitly delegates cross-target runtime work to S2 and Bare closure to S3.
native_only=0
case $# in
  0) ;;
  1) [[ "$1" == "--native-only" ]] || { echo "usage: $0 [--native-only]" >&2; exit 2; }
     native_only=1 ;;
  *) echo "usage: $0 [--native-only]" >&2; exit 2 ;;
esac

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target=linux-x86_64 ;;
  Darwin-arm64) native_target=macos-arm64 ;;
  *)
    echo "unsupported zakura test host: $(uname -s) $(uname -m)" >&2
    exit 1
    ;;
esac

# ---------------------------------------------------------------------------
# Fail-closed cargo test log wrapper shared by the external and core gates.
#
# M01 (#124 / PR #127): the guard must not depend on the terminal colour mode.
# Cargo writes `ESC[1mESC[92m     RunningESC[0m tests/x.rs (...)`, which a bold
# `^\s*Running` regex rejects.  ci/parse_zakura_external_log.py normalises ANSI
# SGR/OSC and CRLF and validates the selected suite's required integration
# targets.  `set -o pipefail` keeps the cargo and tee exit statuses
# authoritative: a failed build, nonzero test result or failed tee never
# reaches the parser and never turns into PASS.
# ---------------------------------------------------------------------------
active_test_log=""
cleanup_test_log() {
  if [[ -n "$active_test_log" ]]; then
    rm -f "$active_test_log"
  fi
}
trap cleanup_test_log EXIT

run_checked_cargo_test_log() {
  local label="$1"
  local parser_suite="$2"
  shift 2
  active_test_log="$(mktemp "${TMPDIR:-/tmp}/zakura-${label}-tests.XXXXXX")"
  if ! "$@" 2>&1 | tee "$active_test_log"; then
    echo "$label cargo test failed; log kept at $active_test_log" >&2
    return 1
  fi
  if ! python3 "$repo_root/ci/parse_zakura_external_log.py" \
    --suite "$parser_suite" "$active_test_log"; then
    echo "$label test log rejected; log kept at $active_test_log" >&2
    return 1
  fi
  rm -f "$active_test_log"
  active_test_log=""
}

# ---------------------------------------------------------------------------
# Core rustcrypto-ffi integration target matrix (T13a):
#
# | target                | prover (zakura) | verify-only | excluded reason                    |
# |-----------------------|-----------------|-------------|------------------------------------|
# | zakura_codec_props    | run             | run         | codec/profile only, no prover path |
# | zakura_ffi_hardening  | run             | run         | raw C ABI contract; cfg selects the|
# |                       |                 |             | profile-specific prove test        |
# | zakura_application    | run             | excluded    | `#![cfg(all(feature = "zakura",   |
# |                       |                 |             | not(feature = "zakura-verify-only")))]`|
# |                       |                 |             | and real prepare/prove fixture     |
# | zakura_poseidon_kat   | run             | excluded    | `#![cfg(... not(zakura-verify-only))]`|
# |                       |                 |             | and real prove/verify KAT          |
# | zakura_range_lookup   | run             | excluded    | real proof roundtrip uses keygen/ |
# |                       |                 |             | create_proof; prover-only path     |
#
# Verify-only closure itself is covered by the core verify-only lib gate here,
# ci/test_zakura_verifyonly.sh and the ICP verify-only canister build in
# ci/test_zakura_external_runtime.sh.
# ---------------------------------------------------------------------------
core_prover_targets=(
  --test zakura_application
  --test zakura_codec_props
  --test zakura_ffi_hardening
  --test zakura_poseidon_kat
  --test zakura_range_lookup
)
core_verify_only_targets=(
  --test zakura_codec_props
  --test zakura_ffi_hardening
)

run_core_prover_integration_tests() {
  run_checked_cargo_test_log core-prover core-prover \
    cargo test --locked --no-default-features --features zakura \
    "${core_prover_targets[@]}"
}

run_core_verify_only_integration_tests() {
  run_checked_cargo_test_log core-verify-only core-verify-only \
    cargo test --locked --no-default-features --features zakura-verify-only \
    "${core_verify_only_targets[@]}"
}

# ---------------------------------------------------------------------------
# External Zakura circuit regression (all applicable test targets).
#
# Every integration test target of the consumer-owned example crate is part of
# this required gate: external_circuit, ffi (C ABI), prf, prf_independent_kat,
# prf_real, two_path_u128, two_path_u128_prf, two_path_u128_prf_matrix and
# descriptor_binding (T01 descriptor/digest binding).  Running the whole crate
# (instead of a `--test` subset) keeps new regression targets connected by
# default; ci/parse_zakura_external_log.py asserts that all nine required
# targets actually executed with a non-zero test count, rejecting missing,
# zero-test, failed, filtered and unexpected ignored results.
#
# T19's weighted budget is process-global. Independent k=14 roundtrip
# tests must not compete for it merely because libtest picks several
# worker threads on a larger runner (RESOURCE_LIMIT=28). Run the external
# test cases serially; explicit concurrency/resource tests still spawn
# their own threads and the production budget is unchanged.
# ---------------------------------------------------------------------------
run_external_zakura_tests() {
  run_checked_cargo_test_log external external \
    env CARGO_TERM_COLOR=never cargo test --locked --release --color never \
    --manifest-path "$repo_root/examples/zakura-external-circuit/Cargo.toml" \
    -- --test-threads=1
}

# Historical test seam retained for manual validation of the cargo|tee|parser
# wiring above. No workflow or current gate sets it; the production path below
# always runs every step.
if [[ "${ZAKURA_EXTERNAL_GUARD_CONTRACT_ONLY:-0}" == "1" ]]; then
  echo "==> [contract only] external Zakura circuit guard"
  run_external_zakura_tests
  exit 0
fi

echo "==> Rust zakura unit tests"
cd "$crate_dir"
# Keep this focused on the zakura module; `full,zakura` is only needed for the
# archive staging build below.
cargo test --locked --release --no-default-features --features zakura --lib

echo "==> Rust verifier-only unit tests"
cargo test --locked --release --no-default-features --features zakura-verify-only --lib zakura::

echo "==> Rust core integration tests (prover profile)"
run_core_prover_integration_tests

echo "==> Rust core integration tests (verify-only profile)"
run_core_verify_only_integration_tests

echo "==> Rust staging staticlib (full + zakura)"
cargo build --locked --release --lib --features full,zakura
test -s "$cargo_target_dir/release/librust_crypto_ffi.a"

echo "==> Split per-algorithm archives ($native_target)"
rm -rf "$crate_dir/dist/$native_target/release"
python3 tools/build_archives.py \
  --target "$native_target" \
  --profile release \
  --staging "$CARGO_TARGET_DIR/release/librust_crypto_ffi.a"
python3 tools/build_archives.py --target "$native_target" --verify

echo "==> Sync bundle to vendor tree"
dst="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target/release"
rm -rf "$dst"
mkdir -p "$(dirname "$dst")"
cp -a "$crate_dir/dist/$native_target/release" "$dst"
rm -f "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target/librust_crypto_ffi.a"
find "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target" -maxdepth 1 -type f \
  -name 'librust_crypto_ffi-*.a' -delete

echo "==> External Zakura circuit regression (all applicable test targets)"
run_external_zakura_tests
# `verify-only` is not a test target of this crate: it forwards to
# rustcrypto-ffi/zakura-verify-only and removes the proving roots, so the real
# proof tests above cannot compile under it. Verify-only closure is covered by
# the core `zakura-verify-only` unit test above, ci/test_zakura_verifyonly.sh
# and the ICP verify-only canister build in ci/test_zakura_external_runtime.sh.

echo "==> Nim zakura integration tests"
zakura_case_log="$(mktemp)"
cd "$repo_root"
nim c -r --hints:off --warnings:off --path:src -d:rustcryptoZakura \
  -d:rustcryptoTestProfile=zakura -d:rustcryptoTestEntrypoint=zakura_suite \
  tests/algorithm/test_zakura.nim 2>&1 | tee "$zakura_case_log"
python3 "$repo_root/ci/validate_test_cases.py" --target native --profile zakura \
  --entry zakura_suite --log "$zakura_case_log"
rm -f "$zakura_case_log"

echo "==> Zakura cross-process artifact identity (emit/verify)"
bash "$repo_root/ci/test_zakura_identity.sh"

echo "==> External Zakura circuit runtime (P2 0x2_0003 / 0x2_0004)"
bash "$repo_root/ci/test_zakura_external_runtime.sh"

if [[ "$native_only" == 0 ]]; then
  echo "==> Zakura Native/WASI entropy failure and product isolation (T15)"
  bash "$repo_root/ci/test_zakura_entropy_fault.sh"
else
  # The core Native lib/FFI tests above still execute the entropy failure
  # paths. The full T15 inventory + product scans belong to the S2 gate.
  echo "==> S1 Native: full T15 cross-target gate delegated to ci/test_wasi_profiles.sh"
fi

echo "==> Umbrella import smoke"
# `nim check` skips the compile-time `staticExec` archive resolver, so compile
# the umbrella without linking instead.
nim c --compileOnly --hints:off --warnings:off --path:src -d:rustcryptoZakura \
  src/rustcrypto.nim

echo "==> Zakura tests passed ($native_target)"
