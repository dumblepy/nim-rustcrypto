#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifacts="${1:-$(mktemp -d)}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"
echo "Bulletproofs R1CS PoC artifacts: $artifacts"

cd "$repo_root/rustcrypto-ffi"
# Use an isolated target directory by default. CI supplies the shared ZKP directory.
cargo_target_dir="${CARGO_TARGET_DIR:-$artifacts/target}"
mkdir -p "$cargo_target_dir"
export CARGO_TARGET_DIR="$(cd "$cargo_target_dir" && pwd)"
export CC_wasm32_unknown_unknown="${CC_wasm32_unknown_unknown:-clang}"
export CC_wasm32_wasip1="${CC_wasm32_wasip1:-clang}"
feature=bulletproofs-r1cs-poc
{
  uname -sm
  LC_ALL=C lscpu | awk '/^Model name:/'
  rustc --version
  nim --version
  node --version
  wasm-bindgen --version
  echo "native_warmup=1 native_iterations=10 wasm_warmup=0 wasm_iterations=1"
  echo "bp_r1cs_full_sweep=${BP_R1CS_FULL_SWEEP:-0}"
  echo "cargo_target_dir=$CARGO_TARGET_DIR"
} > "$artifacts/environment.txt"

# The default (non-experimental) build must stay free of the Bulletproofs
# dependency; the PoC is opt-in through the feature flag below.
cargo tree --locked --edges normal --prefix none > "$artifacts/default-dependencies.txt"
if grep -q '^bulletproofs v' "$artifacts/default-dependencies.txt"; then
  echo "Experimental dependency found in the default build" >&2
  exit 1
fi

if [[ "${ZKP_RUST_WASM_TARGETS_INSTALLED:-0}" != "1" ]]; then
  rustup target add wasm32-unknown-unknown wasm32-wasip1
fi

# Rust unit + integration tests. Malformed/property coverage lives in the Rust
# integration test (`byte_mutations_never_panic`, `proof_envelope_is_strict`,
# ...); the WASM smoke adds only a small, targeted malformed-input matrix
# instead of duplicating a fuzz loop in shell.
cargo test --locked --release --features "$feature" --lib bulletproofs_r1cs
cargo test --locked --release --features "$feature" --test bulletproofs_r1cs

cargo build --locked --release --features "$feature" --lib --example bulletproofs_r1cs_interop
native="$CARGO_TARGET_DIR/release/examples/bulletproofs_r1cs_interop"
"$native" fixture "$artifacts"

# Capacity sweep. The fast run is bounded to 2^11 by default; the larger
# 2^13..2^16 measurements are opt-in because they dominate CI wall time. The
# sweep example writes 2^11..=max_log2 rows to one stable CSV.
sweep_source="$repo_root/rustcrypto-ffi/examples/bulletproofs_r1cs_sweep.rs"
if [[ -f "$sweep_source" ]]; then
  cargo build --locked --release --features "$feature" --example bulletproofs_r1cs_sweep
  sweep="$CARGO_TARGET_DIR/release/examples/bulletproofs_r1cs_sweep"
  run_sweep() {
    local label="$1"
    local max_log2="$2"
    local output="$artifacts/sweep-$label.csv"
    echo "Sweep 2^11..2^$max_log2 -> $output"
    "$sweep" "$max_log2" > "$output"
  }
  run_sweep capacity-11 11
  if [[ "${BP_R1CS_FULL_SWEEP:-0}" == "1" ]]; then
    run_sweep capacity-16 16
  fi
else
  echo "Skipping capacity sweep: $sweep_source is not present yet" >&2
fi

cargo build --locked --release --features "$feature" --target wasm32-wasip1 --example bulletproofs_r1cs_interop
cargo build --locked --release --features bulletproofs-r1cs-web-poc --target wasm32-unknown-unknown --example bulletproofs_r1cs_web
wasm-bindgen "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/examples/bulletproofs_r1cs_web.wasm" \
  --target web --out-dir "$artifacts/pkg"
node "$repo_root/web/bulletproofs-r1cs/smoke.mjs" "$artifacts" \
  "$CARGO_TARGET_DIR/wasm32-wasip1/release/examples/bulletproofs_r1cs_interop.wasm"

# Nim は集約 staging archive ではなく、feature 有効 staging から切り出した
# bulletproofs_r1cs bundle を profile として解決する。
echo "==> Build bulletproofs_r1cs archive bundle"
(
  cd "$repo_root/rustcrypto-ffi"
  cargo build --locked --release --features "$feature" --lib
)
bulletproofs_bundle="$repo_root/rustcrypto-ffi/dist/linux-x86_64/bulletproofs_r1cs"
rm -rf "$bulletproofs_bundle"
python3 "$repo_root/rustcrypto-ffi/tools/build_archives.py" \
  --target linux-x86_64 \
  --profile release \
  --staging "$CARGO_TARGET_DIR/release/librust_crypto_ffi.a" \
  --output "$bulletproofs_bundle"
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$bulletproofs_bundle" linux-x86_64 "" release
test -s "$bulletproofs_bundle/librust_crypto_ffi_bulletproofs_r1cs.a"

cd "$repo_root"
nim c --path:src -d:rustcryptoBulletproofsR1csPoc \
  -d:rustCryptoProfile=bulletproofs_r1cs \
  "--out:$artifacts/nim-interop" tests/test_bulletproofs_r1cs.nim
"$artifacts/nim-interop" "$artifacts"
for proof in node.bin web.bin nim.bin; do
  "$native" verify "$artifacts" "$proof"
done
python3 - "$native" "$artifacts" <<'PYTHON'
import resource
import subprocess
import sys
from pathlib import Path

native, directory = sys.argv[1:]
artifacts = Path(directory)
with (artifacts / "native-measurements.csv").open("w") as output:
    subprocess.run([native, "bench"], stdout=output, check=True)
peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
(artifacts / "native-rss.txt").write_text(f"peak_rss_kib={peak}\n")
PYTHON
