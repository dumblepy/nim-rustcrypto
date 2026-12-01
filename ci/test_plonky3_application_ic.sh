#!/usr/bin/env bash
# Real Rust and Nim verify-only canisters on PocketIC.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output="${1:-$(mktemp -d)}"
mkdir -p "$output"
output="$(cd "$output" && pwd)"
target="wasm32-unknown-unknown"
profile="plonky3-app-verify-only"

cd "$repo_root"
test -x "web/groth16-prover/node_modules/@dfinity/pic/pocket-ic" || {
  echo "Install locked PocketIC dependencies with npm ci in web/groth16-prover." >&2
  exit 1
}
if [[ -n "${PLONKY3_IC_FIXTURES:-}" ]]; then
  fixtures="$(cd "$PLONKY3_IC_FIXTURES" && pwd)"
else
  fixtures="$output/fixtures"
  mkdir -p "$fixtures"
  (
    cd rustcrypto-ffi
    cargo run --locked --release --manifest-path ../examples/plonky3-external-air/Cargo.toml       --example fixtures -- "$fixtures"
  )
fi
bash ci/build_plonky3_application_bundle.sh "$target" verify-only

tools="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
rustc --edition=2024 --target "$target" --crate-type=lib --emit=obj   -C opt-level=3 -C panic=abort   -o "$output/canister-rust.o" examples/plonky3-external-air-ic-verifier/canister.rs

# Use Nim's POSIX configuration for the compile-time manifest resolver. Only
# the freestanding canister C unit is compiled; no Nim startup or host library
# is linked into the Wasm module.
nim c --compileOnly --os:linux --cpu:wasm32 --cc:clang --mm:none --threads:off   --noMain:on --panics:on -d:danger -d:rustCryptoProfile="$profile"   --path:"$repo_root/src" --nimcache:"$output/nimcache"   --passC:--target="$target" --passC:-ffreestanding   examples/plonky3-nim-ic-verifier/canister.nim
python3 examples/plonky3-nim-ic-verifier/link.py "$output/nimcache/canister.json"   "$tools/rust-lld" "$output/canister-rust.o" "$output"
"$tools/llvm-nm" -g --defined-only "$output/rust.wasm" "$output/nim.wasm" >"$output/symbols.txt"
if grep -E '(rustcrypto_plonky3[^ ]*_prove|wasm_bindgen|__wbindgen)' "$output/symbols.txt"; then
  echo "Prover or JavaScript symbol found in verify-only canister" >&2
  exit 1
fi

{
  rustc --version
  nim --version
  clang --version
  node --version
  web/groth16-prover/node_modules/@dfinity/pic/pocket-ic --version
} >"$output/environment.txt"
node web/plonky3-ic/smoke.cjs "$fixtures" "$output/rust.wasm" "$output/nim.wasm"   "$output/measurements.json"
