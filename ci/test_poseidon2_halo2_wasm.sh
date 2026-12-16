#!/usr/bin/env bash
# Poseidon2 Halo2 custom-gate / IPA native smoke and wasm build check.
#
# Builds the example for wasm32-wasip1 as build verification, runs it natively,
# and validates the native digest/report.  Runtime execution of the wasm module
# belongs to the shared Nim WASI suite.
#
# Usage: bash ci/test_poseidon2_halo2_wasm.sh [artifact-dir]
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifacts="${1:-$(mktemp -d)}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"
echo "Poseidon2 Halo2 wasm artifacts: $artifacts"

run_timeout_seconds="${POSEIDON2_HALO2_WASM_TIMEOUT_SECONDS:-1800}"
expected_digest="23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8"

cd "$repo_root/rustcrypto-ffi"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$CARGO_TARGET_DIR"
export CARGO_TARGET_DIR="$(cd "$CARGO_TARGET_DIR" && pwd)"

if [[ "${POSEIDON2_HALO2_RUST_WASM_TARGETS_INSTALLED:-0}" != "1" ]]; then
  if ! rustup target list --installed | grep -qx "wasm32-wasip1"; then
    rustup target add wasm32-wasip1
  fi
fi

example="poseidon2_halo2_wasm"
wasm="$CARGO_TARGET_DIR/wasm32-wasip1/release/examples/${example}.wasm"
native_stdout="$artifacts/native.json"

echo "==> Build wasm32-wasip1 example"
cargo build --locked --release --features full,bn254-legacy \
  --example "$example" --target wasm32-wasip1

echo "==> Native prove/verify smoke"
native_start="$(date +%s%N)"
timeout "$run_timeout_seconds" cargo run --locked --release --features full,bn254-legacy \
  --example "$example" \
  | tee "$native_stdout"
native_end="$(date +%s%N)"
native_wall_ms=$(( (native_end - native_start) / 1000000 ))

[[ -s "$wasm" ]] || { echo "missing wasm example: $wasm" >&2; exit 1; }
wasm_size="$(stat -c%s "$wasm")"

echo "==> Validate native report"
python3 - "$native_stdout" "$expected_digest" <<'PY'
import json
import sys
from pathlib import Path

lines = [
    line.strip()
    for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
    if line.strip().startswith("{") and line.strip().endswith("}")
]
if not lines:
    raise SystemExit("no JSON report in native output")
report = json.loads(lines[-1])
expected = sys.argv[2]
failures = []
if report.get("target") != "native":
    failures.append(f"target is {report.get('target')}, expected native")
if report.get("digest") != expected:
    failures.append(f"digest is {report.get('digest')}, expected {expected}")
for key in ["digest_ok", "verified", "wrong_rejected", "tampered_rejected"]:
    if report.get(key) is not True:
        failures.append(f"{key} is {report.get(key)}, expected true")
for key in ["k", "rows", "vk_bytes", "pk_bytes", "proof_bytes"]:
    value = report.get(key)
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        failures.append(f"{key} is not a positive integer: {value}")
if failures:
    print("\n".join(failures), file=sys.stderr)
    raise SystemExit(1)
print(
    f"native: {report['digest']} rows={report['rows']} "
    f"proof={report['proof_bytes']}B keygen={report['keygen_ms']}ms "
    f"prove={report['prove_ms']}ms verify={report['verify_ms']}ms"
)
PY

{
  uname -sm
  rustc --version
  cargo --version
  printf 'wasm_path %s\n' "$wasm"
  printf 'wasm_bytes %s\n' "$wasm_size"
  printf 'native_wall_ms %s\n' "$native_wall_ms"
  printf 'wasm_sha256 %s\n' "$(sha256sum "$wasm" | awk '{print $1}')"
} > "$artifacts/environment.txt"

echo "Poseidon2 Halo2 native/wasm build checks passed"
