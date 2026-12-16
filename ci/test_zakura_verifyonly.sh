#!/usr/bin/env bash
# Verify-only Zakura archive closure check.
#
# Builds `full,zakura-verify-only`, which keeps the public `rustcrypto_zakura_*`
# roots (including `rustcrypto_zakura_prove`, which returns an explicit
# unsupported error) but compiles the keygen/prover code path out.  The staging
# staticlib is split into a *temporary* bundle and the resulting zakura archive
# is inspected for internal prover symbols.
#
# Symbol notes
# ------------
# Rust emits Itanium-mangled names, so `prover` appears in module paths (for
# example `halo2_proofs::plonk::lookup::prover`).  The check demangles with
# `rustfilt` when available and otherwise greps the raw mangled names.  It only
# inspects *defined global* symbols; undefined references are ignored.
#
# Set `ZAKURA_VERIFY_CARGO_TARGET_DIR` (or `CARGO_TARGET_DIR`) to build in an
# isolated staging target dir instead of the shared `rustcrypto-ffi/target`.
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

for tool in cargo rustc python3 nim; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "FAIL: required tool not found on PATH: $tool" >&2
    exit 1
  fi
done
# Honor an explicit target dir so CI can avoid clobbering the normal release
# staticlib.  Defaults to the normal crate target to reuse cached dependencies.
cargo_target_dir="${ZAKURA_VERIFY_CARGO_TARGET_DIR:-${CARGO_TARGET_DIR:-$crate_dir/target}}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target=linux-x86_64 ;;
  Darwin-arm64) native_target=macos-arm64 ;;
  *)
    echo "unsupported zakura verify-only host: $(uname -s) $(uname -m)" >&2
    exit 1
    ;;
esac

profile=release
staging="$cargo_target_dir/$profile/librust_crypto_ffi.a"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

tmp="$(mktemp -d "${TMPDIR:-/tmp}/zakura-verify-only.XXXXXX")"
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT

cd "$crate_dir"

echo "==> Rust verifier-only capability unit test"
cargo test --locked --release --no-default-features --features zakura-verify-only --lib \
  zakura::ffi::tests::verify_only_capabilities_and_prove_rejection

echo "==> Build full,zakura-verify-only staging staticlib ($native_target)"
cargo build --locked --release --lib --features full,zakura-verify-only
[[ -s "$staging" ]] || fail "staging staticlib missing: $staging"

echo "==> Split verify-only archives into a temporary output directory"
tmpdist="$tmp/dist"
python3 tools/build_archives.py \
  --target "$native_target" \
  --profile release \
  --profile-label zakura-verify-only \
  --staging "$staging" \
  --allow-missing-roots \
  --output "$tmpdist"

echo "==> Assert the zakura archive and manifest roots"
[[ -s "$tmpdist/librust_crypto_ffi_zakura.a" ]] || fail "librust_crypto_ffi_zakura.a missing"
python3 - "$tmpdist/manifest.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    manifest = json.load(handle)

if "zakura" not in manifest.get("archives", {}):
    raise SystemExit("manifest archives missing zakura")

symbols = set(manifest["archives"]["zakura"].get("symbols", []))
for required in (
    "rustcrypto_zakura_verify",
    "rustcrypto_zakura_prove",
    "rustcrypto_zakura_verify_pinned",
    "rustcrypto_zakura_params_digest",
    "rustcrypto_zakura_params_artifact",
    "rustcrypto_zakura_params_artifact_validate",
    "rustcrypto_zakura_params_artifact_load",
):
    if required not in symbols:
        raise SystemExit(f"manifest zakura roots missing {required}")

root_count = len([s for s in symbols if s.startswith("rustcrypto_zakura_")])
print(f"manifest ok: {root_count} zakura C ABI roots")
PY

echo "==> Assert the zakura archive defines no internal prover symbols"
nm_tool="$(command -v llvm-nm || command -v nm || true)"
[[ -n "$nm_tool" ]] || fail "nm/llvm-nm is required to inspect the archive"
python3 "$repo_root/ci/wasm/verify_only_policy.py" \
  --profile zakura-verify-only \
  --manifest "$tmpdist/manifest.json" \
  --nm "$nm_tool"
"$nm_tool" -g "$tmpdist/librust_crypto_ffi_zakura.a" > "$tmp/zakura.nm"

# Keep only defined symbols.  `nm` prints undefined references with a leading
# `U` field; archive member headers are single-field lines.
awk '$1 != "U" && NF >= 2 { print $NF }' "$tmp/zakura.nm" | sort -u > "$tmp/defined.syms"

if command -v rustfilt >/dev/null 2>&1; then
  if ! rustfilt < "$tmp/defined.syms" > "$tmp/defined.demangled"; then
    cp "$tmp/defined.syms" "$tmp/defined.demangled"
  fi
  demangle_note="rustfilt"
else
  cp "$tmp/defined.syms" "$tmp/defined.demangled"
  demangle_note="raw (rustfilt not installed)"
fi

hits="$(
  {
    grep -E 'create_proof|keygen_pk|Prover|prover' "$tmp/defined.syms" || true
    grep -E 'create_proof|keygen_pk|Prover|prover' "$tmp/defined.demangled" || true
  } | sort -u
)"

echo "nm demangling: $demangle_note"
if [[ -n "$hits" ]]; then
  echo "$hits" >&2
  fail "verify-only zakura archive still defines internal prover symbols"
fi
echo "nm ok: no defined global create_proof/keygen_pk/Prover/prover symbols"

# Record a short provenance line for CI logs.
echo "zakura archive: $(wc -c < "$tmpdist/librust_crypto_ffi_zakura.a") bytes, $(wc -l < "$tmp/defined.syms") defined global symbols"

echo "==> Build full,zakura-verify-only vendor bundle for Native suite ($native_target)"
bash "$repo_root/ci/build_test_archives.sh" \
  --target "$native_target" \
  --profile release \
  --features full,zakura-verify-only \
  --profile-label zakura-verify-only \
  --policy any

native_suite="$repo_root/tests/wasi/zakura_verifyonly_suite.nim"
[[ -f "$native_suite" ]] || fail "verify-only Native/WASI suite is missing: $native_suite"
native_log="$tmp/zakura_verifyonly_native.log"

echo "==> Run Native Zakura verify-only Nim suite"
cd "$repo_root"
if ! nim c -r --hints:off --warnings:off --path:src -d:release \
    -d:rustcryptoZakura \
    -d:rustCryptoProfile=zakura-verify-only \
    -d:rustcryptoTestProfile=zakura-verify-only \
    -d:rustcryptoTestEntrypoint=zakura_verifyonly_suite \
    "$native_suite" 2>&1 | tee "$native_log"; then
  fail "Native Zakura verify-only Nim suite failed"
fi
if ! python3 "$repo_root/ci/validate_test_cases.py" \
    --target native --profile zakura-verify-only \
    --entry zakura_verifyonly_suite --log "$native_log"; then
  fail "Native Zakura verify-only case inventory validation failed"
fi

if [[ "$native_only" == 0 ]]; then
  echo "==> Bare Wasm Zakura verify-only build/link closure"
  bash "$repo_root/ci/test_zakura_verifyonly_wasm.sh"

  echo "==> External verify-only consumer gate (Native/WASI runtime + Bare link-only)"
  ZAKURA_EXTERNAL_VERIFYONLY_TIMEOUT="${ZAKURA_EXTERNAL_VERIFYONLY_TIMEOUT:-600}" \
    bash "$repo_root/ci/test_zakura_external_verifyonly.sh"
else
  echo "==> S1 Native: external verify-only delegated to S2; core Bare closure delegated to S3"
fi

echo "==> Zakura verify-only closure passed ($native_target)"
