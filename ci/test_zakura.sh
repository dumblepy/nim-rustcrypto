#!/usr/bin/env bash
# Build and test the opt-in Zakura/Pasta transparent ZKP namespace.
#
# The default `full` profile is unchanged.  This script adds the `zakura`
# archive to a local per-algorithm bundle, syncs it, and runs the Nim
# integration tests with `-d:rustcryptoZakura`.
set -euo pipefail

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
# External Zakura circuit regression (all applicable test targets).
#
# Every integration test target of the consumer-owned example crate is part of
# this required gate: external_circuit, ffi (C ABI), prf, prf_independent_kat,
# prf_real, two_path_u128, two_path_u128_prf and two_path_u128_prf_matrix.
# Running the whole crate (instead of a `--test` subset) keeps new regression
# targets connected by default; ci/parse_zakura_external_log.py asserts that
# the eight required targets actually executed with a non-zero test count.
#
# M01 (#124 / PR #127): the guard must not depend on the terminal colour mode.
# Cargo writes `ESC[1mESC[92m     RunningESC[0m tests/x.rs (...)`, which the old
# `^\s*Running` regex never matched, so a fully green run was rejected.  The
# parser normalizes ANSI SGR/OSC and CRLF, and `--color never` keeps the
# generated log plain for humans.  `set -o pipefail` keeps the cargo and tee
# exit statuses authoritative: a failed build or a failed tee never reaches the
# parser and never turns into PASS.
# ---------------------------------------------------------------------------
external_log=""
cleanup_external_log() {
  if [[ -n "$external_log" ]]; then
    rm -f "$external_log"
  fi
}
trap cleanup_external_log EXIT

run_external_zakura_tests() {
  external_log="$(mktemp "${TMPDIR:-/tmp}/zakura-external-tests.XXXXXX")"
  if ! CARGO_TERM_COLOR=never cargo test --locked --release --color never \
    --manifest-path "$repo_root/examples/zakura-external-circuit/Cargo.toml" \
    2>&1 | tee "$external_log"; then
    echo "external zakura cargo test failed; log kept at $external_log" >&2
    return 1
  fi
  if ! python3 "$repo_root/ci/parse_zakura_external_log.py" "$external_log"; then
    echo "external zakura test log rejected; log kept at $external_log" >&2
    return 1
  fi
  rm -f "$external_log"
  external_log=""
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

echo "==> Rust codec property tests"
cargo test --locked --no-default-features --features zakura --test zakura_codec_props

echo "==> Rust application-like deposit/spend/withdraw fixture"
cargo test --locked --no-default-features --features zakura --test zakura_application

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

echo "==> Umbrella import smoke"
# `nim check` skips the compile-time `staticExec` archive resolver, so compile
# the umbrella without linking instead.
nim c --compileOnly --hints:off --warnings:off --path:src -d:rustcryptoZakura \
  src/rustcrypto.nim

echo "==> Zakura tests passed ($native_target)"
