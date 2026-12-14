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
# Every integration test target of the consumer-owned example crate is part of
# this required gate: external_circuit, ffi (C ABI), prf, prf_independent_kat,
# prf_real, two_path_u128, two_path_u128_prf and two_path_u128_prf_matrix.
# Running the whole crate (instead of a `--test` subset) keeps new regression
# targets connected by default; the explicit list below only asserts that the
# expected targets were actually executed with a non-zero test count.
external_log="$(mktemp "${TMPDIR:-/tmp}/zakura-external-tests.XXXXXX")"
trap 'rm -f "$external_log"' EXIT
cargo test --locked --release \
  --manifest-path "$repo_root/examples/zakura-external-circuit/Cargo.toml" \
  2>&1 | tee "$external_log"
python3 - "$external_log" <<'PY'
import re
import sys

required = [
    "tests/external_circuit.rs",
    "tests/ffi.rs",
    "tests/prf.rs",
    "tests/prf_independent_kat.rs",
    "tests/prf_real.rs",
    "tests/two_path_u128.rs",
    "tests/two_path_u128_prf.rs",
    "tests/two_path_u128_prf_matrix.rs",
]

target = None
counts = {}
with open(sys.argv[1], encoding="utf-8", errors="replace") as handle:
    for line in handle:
        match = re.match(r"\s*Running (?:unittests )?(\S+) \(", line)
        if match:
            target = match.group(1)
            continue
        match = re.match(
            r"test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored", line
        )
        if match and target:
            passed, failed, ignored = (int(value) for value in match.groups())
            counts[target] = (passed, failed, ignored)
            target = None

missing = [name for name in required if name not in counts]
if missing:
    raise SystemExit(f"external zakura test targets were not executed: {missing}")
empty = [name for name in required if counts[name][0] == 0]
if empty:
    raise SystemExit(f"external zakura test targets executed 0 tests: {empty}")
failed = {name: counts[name] for name in counts if counts[name][1]}
if failed:
    raise SystemExit(f"external zakura test failures: {failed}")
print(
    "external zakura test targets: "
    + ", ".join(
        f"{name}={counts[name][0]} passed/{counts[name][2]} ignored"
        for name in required
    )
)
PY
# `verify-only` is not a test target of this crate: it forwards to
# rustcrypto-ffi/zakura-verify-only and removes the proving roots, so the real
# proof tests above cannot compile under it. Verify-only closure is covered by
# the core `zakura-verify-only` unit test above, ci/test_zakura_verifyonly.sh
# and the ICP verify-only canister build in ci/test_zakura_external_runtime.sh.

echo "==> Nim zakura integration tests"
cd "$repo_root"
nim c -r --hints:off --warnings:off --path:src -d:rustcryptoZakura \
  tests/algorithm/test_zakura.nim

echo "==> External Zakura circuit runtime (P2 0x2_0003 / 0x2_0004)"
bash "$repo_root/ci/test_zakura_external_runtime.sh"

echo "==> Umbrella import smoke"
# `nim check` skips the compile-time `staticExec` archive resolver, so compile
# the umbrella without linking instead.
nim c --compileOnly --hints:off --warnings:off --path:src -d:rustcryptoZakura \
  src/rustcrypto.nim

echo "==> Zakura tests passed ($native_target)"
