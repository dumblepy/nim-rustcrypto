#!/usr/bin/env bash
# Fixed v1 Plonky3 compatibility regression (now an independent package).
#
# Usage: ci/test_plonky3.sh [output-dir]
#
# Branch 107 moved the fixed v1 AIRs, registry, envelopes, fixtures, examples
# and C ABI out of rustcrypto-ffi. This script exercises the independent
# examples/plonky3-legacy-air package and keeps the old native/WASI/web/Nim
# regressions by pointing them at the moved files. It does not enable a
# `plonky3-legacy` feature in the library.
#
# Environment:
#   PLONKY3_RUN_BENCHMARKS=0       skip legacy bench / parameter sweep.
#   PLONKY3_LEGACY_DIR             override the legacy package path.
#   PLONKY3_LEGACY_PROFILE         Nim/bundle profile (default: plonky3).
#   PLONKY3_LEGACY_NIM_TEST        override the Nim legacy test path.
set -euo pipefail

run_benchmarks="${PLONKY3_RUN_BENCHMARKS:-1}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
out_dir="${1:-$repo_root/.plonky3-ci}"
mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd -P)"
cargo_target="${CARGO_TARGET_DIR:-$out_dir/cargo-target}"
mkdir -p "$cargo_target"
cargo_target="$(cd "$cargo_target" && pwd -P)"
export CARGO_TARGET_DIR="$cargo_target"

legacy_dir="${PLONKY3_LEGACY_DIR:-$repo_root/examples/plonky3-legacy-air}"
legacy_manifest="$legacy_dir/Cargo.toml"
legacy_profile="${PLONKY3_LEGACY_PROFILE:-plonky3}"
legacy_config=""
for candidate in "$legacy_dir/tools/archives.json" \
  "$legacy_dir/tools/archives-legacy.json" \
  "$legacy_dir/archives-legacy.json"; do
  if [[ -f "$candidate" ]]; then
    legacy_config="$candidate"
    break
  fi
done
nim_test="${PLONKY3_LEGACY_NIM_TEST:-}"
if [[ -z "$nim_test" ]]; then
  for candidate in "$legacy_dir/nim/test_plonky3.nim" \
    "$legacy_dir/tests/algorithm/test_plonky3.nim" \
    "$legacy_dir/tests/test_plonky3.nim" \
    "$legacy_dir/nim/plonky3_legacy_test.nim" \
    "$repo_root/tests/algorithm/test_plonky3.nim"; do
    if [[ -f "$candidate" ]]; then
      nim_test="$candidate"
      break
    fi
  done
fi

fail_missing() {
  echo "FAIL: $*" >&2
  echo "This path belongs to the parallel F1/F4 work; it was not silently skipped." >&2
  exit 1
}

[[ -f "$legacy_manifest" ]] || fail_missing "independent legacy package missing: $legacy_manifest"
[[ -n "$legacy_config" ]] || fail_missing "legacy archive config missing under $legacy_dir/tools"
[[ -n "$nim_test" ]] || fail_missing "legacy Nim test missing (checked examples/plonky3-legacy-air/nim and tests/algorithm)"

require_feature() {
  local manifest="$1" feature="$2"
  python3 - "$manifest" "$feature" <<'PY'
import json
import sys
import subprocess

manifest, feature = sys.argv[1:3]
metadata = json.loads(subprocess.check_output([
    "cargo", "metadata", "--no-deps", "--format-version", "1",
    "--manifest-path", manifest,
], text=True))
package = next(p for p in metadata["packages"] if p["manifest_path"].endswith("Cargo.toml"))
sys.exit(0 if feature in package.get("features", {}) else 1)
PY
}

legacy_has_verify_only=0
if require_feature "$legacy_manifest" verify-only; then
  legacy_has_verify_only=1
fi
legacy_has_web=0
if require_feature "$legacy_manifest" web; then
  legacy_has_web=1
fi

{
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "rustc=$(rustc --version)"
  echo "cargo=$(cargo --version)"
  echo "nim=$(nim --version | head -n 1)"
  echo "legacy_dir=$legacy_dir"
  echo "legacy_profile=$legacy_profile"
  echo "legacy_config=$legacy_config"
  uname -a
} >"$out_dir/environment.txt"

echo "==> Independent legacy package tests (prover)"
cargo test --locked --release --manifest-path "$legacy_manifest" \
  --no-default-features --lib
if [[ "$legacy_has_verify_only" == "1" ]]; then
  echo "==> Independent legacy package tests (verify-only)"
  cargo test --locked --release --manifest-path "$legacy_manifest" \
    --no-default-features --features verify-only --lib
else
  echo "FAIL: legacy package has no verify-only feature" >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# Legacy bundle. The independent crate owns the extra archive config; the
# library's standard archives.json must not contain the fixed v1 entry.
# ---------------------------------------------------------------------------
echo "==> Native legacy prover archive bundle"
# The legacy Nim regression imports the umbrella helper modules (e.g. sha256,
# secp256k1), so this test bundle intentionally includes the standard full
# archive set plus the legacy extra config. The standard release bundle itself
# never contains the legacy entry.
legacy_target="$out_dir/target-legacy-prover"
CARGO_TARGET_DIR="$legacy_target" \
  cargo build --locked --release --manifest-path "$legacy_manifest" --lib
staging="$legacy_target/release/libplonky3_legacy_air.a"
test -s "$staging" || fail_missing "legacy staging staticlib not found: $staging"

# The current Nim legacy adapter still asks for archive id `plonky3`, while the
# independent crate's config names it `plonky3_legacy`. Normalise only the CI
# config id to the adapter's explicit id; no source is copied or patched.
nim_archive_id="plonky3_legacy"
nim_define="rustcryptoPlonky3Legacy"
nim_adapter=""
for candidate in "$repo_root/src/rustcrypto/algorithm/ffi/plonky3.nim" \
  "$legacy_dir/nim/ffi/plonky3.nim" \
  "$legacy_dir/nim/rustcrypto/algorithm/ffi/plonky3.nim"; do
  if [[ -f "$candidate" ]]; then
    nim_adapter="$candidate"
    break
  fi
done
if [[ -n "$nim_adapter" ]]; then
  if grep -q 'linkRustCryptoArchive("plonky3")' "$nim_adapter"; then
    nim_archive_id="plonky3"
  fi
  if grep -q 'defined(rustcryptoPlonky3Legacy)' "$nim_adapter"; then
    nim_define="rustcryptoPlonky3Legacy"
  elif grep -q 'defined(rustcryptoPlonky3)' "$nim_adapter"; then
    nim_define="rustcryptoPlonky3"
  fi
fi
bundle_config="$out_dir/legacy-archives.json"
python3 - "$legacy_config" "$bundle_config" "$nim_archive_id" <<'PY'
import json
import pathlib
import sys

source, target, archive_id = sys.argv[1:4]
source_path = pathlib.Path(source).resolve()
config = json.load(open(source, encoding="utf-8"))
# The generated config lives in the output directory, so make the legacy
# package root explicit. Relative baseDir would otherwise resolve against the
# generated config's directory.
config.setdefault("baseDir", str(source_path.parent.parent))
for algorithm in config.get("algorithms", []):
    algorithm["id"] = archive_id
with open(target, "w", encoding="utf-8") as handle:
    json.dump(config, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY

bundle="$repo_root/rustcrypto-ffi/dist/linux-x86_64/$legacy_profile"
rm -rf "$bundle"
python3 "$repo_root/rustcrypto-ffi/tools/build_archives.py" \
  --target linux-x86_64 \
  --profile release \
  --profile-label "$legacy_profile" \
  --staging "$staging" \
  --output "$bundle" \
  --extra-config "$bundle_config"
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$bundle" linux-x86_64 "" "$legacy_profile"
legacy_archive="$bundle/librust_crypto_ffi_${nim_archive_id}.a"
test -s "$legacy_archive"
nm -g --defined-only "$legacy_archive" \
  | grep -E 'rustcrypto_plonky3' | sort -u >"$out_dir/symbols-prover.txt"
for sym in rustcrypto_plonky3_prove rustcrypto_plonky3_verify \
  rustcrypto_plonky3_proof_validate rustcrypto_plonky3_public_values_validate \
  rustcrypto_plonky3_profile_id rustcrypto_plonky3_profile_revision \
  rustcrypto_plonky3_max_proof_len; do
  grep -q " T $sym\$" "$out_dir/symbols-prover.txt"
done

echo "==> Native legacy verify-only archive audit"
legacy_verify_target="$out_dir/target-legacy-verify-only"
CARGO_TARGET_DIR="$legacy_verify_target" \
  cargo build --locked --release --manifest-path "$legacy_manifest" \
    --no-default-features --features verify-only --lib
verify_staging="$legacy_verify_target/release/libplonky3_legacy_air.a"
test -s "$verify_staging"
nm -g --defined-only "$verify_staging" \
  | grep -E 'rustcrypto_plonky3' | sort -u >"$out_dir/symbols-verify-only.txt"
if grep -q ' T rustcrypto_plonky3_prove$' "$out_dir/symbols-verify-only.txt"; then
  echo "verify-only legacy archive unexpectedly exports rustcrypto_plonky3_prove" >&2
  exit 1
fi
for sym in rustcrypto_plonky3_verify rustcrypto_plonky3_proof_validate \
  rustcrypto_plonky3_public_values_validate rustcrypto_plonky3_profile_id \
  rustcrypto_plonky3_profile_revision rustcrypto_plonky3_max_proof_len; do
  grep -q " T $sym\$" "$out_dir/symbols-verify-only.txt"
done

# ---------------------------------------------------------------------------
# wasm32 targets and legacy examples
# ---------------------------------------------------------------------------
echo "==> wasm32 legacy builds"
CARGO_TARGET_DIR="$cargo_target" \
  cargo build --locked --release --manifest-path "$legacy_manifest" \
    --no-default-features --lib --target wasm32-unknown-unknown
CARGO_TARGET_DIR="$cargo_target" \
  cargo build --locked --release --manifest-path "$legacy_manifest" \
    --no-default-features --lib --target wasm32-wasip1
test -s "$cargo_target/wasm32-unknown-unknown/release/libplonky3_legacy_air.a"
test -s "$cargo_target/wasm32-wasip1/release/libplonky3_legacy_air.a"

echo "==> WASI verifier smoke"
CARGO_TARGET_DIR="$cargo_target" \
  cargo build --locked --release --manifest-path "$legacy_manifest" \
    --no-default-features --target wasm32-wasip1 --example plonky3_wasi
node "$repo_root/ci/plonky3_wasi_smoke.mjs" \
  "$cargo_target/wasm32-wasip1/release/examples/plonky3_wasi.wasm" \
  "$legacy_dir/tests/fixtures/plonky3_v1.hex" \
  | tee "$out_dir/wasi-smoke.txt"

echo "==> wasm32-unknown-unknown legacy adapter smoke"
if command -v wasm-bindgen >/dev/null 2>&1; then
  if [[ "$legacy_has_web" != "1" ]]; then
    fail_missing "legacy package has no web feature but plonky3_web example exists"
  fi
  CARGO_TARGET_DIR="$cargo_target" \
    cargo build --locked --release --manifest-path "$legacy_manifest" \
      --no-default-features --features web \
      --target wasm32-unknown-unknown --example plonky3_web
  wasm-bindgen --target nodejs --out-dir "$out_dir/web" \
    "$cargo_target/wasm32-unknown-unknown/release/examples/plonky3_web.wasm"
  node "$repo_root/ci/plonky3_web_smoke.cjs" "$out_dir/web" \
    "$legacy_dir/tests/fixtures/plonky3_v1.hex" \
    | tee "$out_dir/web-smoke.txt"
else
  echo "wasm-bindgen not installed; skipping the legacy wasm32 adapter smoke" \
    | tee "$out_dir/web-smoke.txt"
fi

if [[ "$run_benchmarks" == "1" ]]; then
  echo "==> Legacy native benchmark"
  CARGO_TARGET_DIR="$cargo_target" \
    cargo run --locked --release --manifest-path "$legacy_manifest" \
      --no-default-features --example plonky3_bench | tee "$out_dir/native-bench.csv"
  echo "==> Legacy FRI parameter sweep"
  CARGO_TARGET_DIR="$cargo_target" \
    cargo run --locked --release --manifest-path "$legacy_manifest" \
      --no-default-features --example plonky3_param_sweep | tee "$out_dir/param-sweep.csv"
else
  rm -f "$out_dir/native-bench.csv" "$out_dir/param-sweep.csv"
  echo "==> Skipping legacy benchmark and parameter sweep (PLONKY3_RUN_BENCHMARKS=0)"
fi

echo "==> Nim legacy wrapper"
nim_paths=(--path:"$repo_root/src")
if [[ -d "$legacy_dir/nim" ]]; then
  nim_paths+=(--path:"$legacy_dir/nim")
fi
cd "$repo_root"
nim c -r --hints:off --warnings:off "${nim_paths[@]}" \
  -d:"$nim_define" \
  -d:rustCryptoProfile="$legacy_profile" \
  -o:"$out_dir/test_plonky3" \
  "$nim_test" | tee "$out_dir/nim-test.txt"

echo "plonky3 legacy CI passed; reports in $out_dir"
