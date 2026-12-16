#!/usr/bin/env bash
# Vendored Halo2 lookup-argument probe for native and wasm32-wasip1 build.
#
# Builds `examples/halo2_lookup_probe.rs` for both targets and runs the native
# binary.  The wasm32-wasip1 build is build verification only; runtime execution
# belongs to the shared Nim WASI suite.
#
# The probe proves `value in {0,1,2,3}` with the vendored `halo2-axiom 0.5.3`
# lookup argument over the transparent IPA / BN254 / Blake2b profile.  The
# example itself exits non-zero unless every positive and negative result is
# correct (invalid value rejected, wrong instance/tampered proof rejected, and
# the disabled-selector control accepts the invalid value).
#
# Usage: bash ci/test_halo2_lookup_probe.sh [artifact-dir]
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifacts="${1:-$(mktemp -d)}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"
echo "Halo2 lookup probe artifacts: $artifacts"

run_timeout_seconds="${HALO2_LOOKUP_PROBE_TIMEOUT_SECONDS:-600}"

cd "$repo_root/rustcrypto-ffi"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$CARGO_TARGET_DIR"
CARGO_TARGET_DIR="$(cd "$CARGO_TARGET_DIR" && pwd)"
export CARGO_TARGET_DIR

if [[ "${HALO2_LOOKUP_PROBE_RUST_WASM_TARGETS_INSTALLED:-0}" != "1" ]]; then
  if ! rustup target list --installed | grep -qx "wasm32-wasip1"; then
    rustup target add wasm32-wasip1
  fi
fi

example="halo2_lookup_probe"
native_bin="$CARGO_TARGET_DIR/release/examples/$example"
wasm="$CARGO_TARGET_DIR/wasm32-wasip1/release/examples/${example}.wasm"
native_json="$artifacts/native.json"

echo "==> Build native release example"
cargo build --locked --release --features full,bn254-legacy --example "$example"

echo "==> Build wasm32-wasip1 release example"
cargo build --locked --release --features full,bn254-legacy \
  --example "$example" --target wasm32-wasip1

[[ -x "$native_bin" ]] || { echo "missing native example: $native_bin" >&2; exit 1; }
[[ -s "$wasm" ]] || { echo "missing wasm example: $wasm" >&2; exit 1; }
wasm_size="$(stat -c%s "$wasm")"
wasm_sha256="$(sha256sum "$wasm" | awk '{print $1}')"

echo "==> Native lookup probe"
native_start="$(date +%s%N)"
timeout "$run_timeout_seconds" "$native_bin" > "$native_json"
native_end="$(date +%s%N)"
native_wall_ms=$(( (native_end - native_start) / 1000000 ))

python3 - "$native_json" <<'PY'
import json
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8")
data = json.loads(text)
accepted = data.get("accepted", [])
invalid = data.get("invalid", {})
control = data.get("disabled_selector_control", {})
failures = []
if len(accepted) != 4:
    failures.append(f"expected 4 accepted values, found {len(accepted)}")
if invalid.get("mock_rejected") is not True:
    failures.append("invalid value was not rejected by MockProver")
if invalid.get("proof_rejected") is not True:
    failures.append("invalid value proof was not rejected")
if data.get("wrong_instance_rejected") is not True:
    failures.append("wrong instance was not rejected")
if data.get("tampered_proof_rejected") is not True:
    failures.append("tampered proof was not rejected")
if control.get("mock_accepted") is not True or control.get("proof_verified") is not True:
    failures.append("disabled-selector control did not accept invalid value")
if failures:
    print("\n".join(failures), file=sys.stderr)
    raise SystemExit(1)
print(f"native lookup probe: accepted={len(accepted)} invalid_rejected=ok control=ok")
PY

{
  printf '{\n'
  printf '  "schema": "branch88/halo2-lookup-probe-environment-v1",\n'
  printf '  "uname": "%s",\n' "$(uname -sm)"
  printf '  "rustc": "%s",\n' "$(rustc --version)"
  printf '  "cargo": "%s",\n' "$(cargo --version)"
  printf '  "wasm_path": "%s",\n' "$wasm"
  printf '  "wasm_bytes": %s,\n' "$wasm_size"
  printf '  "wasm_sha256": "%s",\n' "$wasm_sha256"
  printf '  "native_wall_ms": %s\n' "$native_wall_ms"
  printf '}\n'
} > "$artifacts/environment.json"

echo "Halo2 lookup probe native/wasm build checks passed"
