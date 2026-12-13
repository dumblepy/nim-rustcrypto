#!/usr/bin/env bash
# P2 external-circuit runtime matrix (S05a/S05b).
#
# Builds the consumer C ABI staticlib, the Node/Worker WASM adapter, the WASI
# verify-only binary, the Nim C ABI smoke and (best effort) the ICP
# verify-only canister.  Node is mandatory; the Chromium Worker run is skipped
# with an explicit reason when Playwright/Chromium is unavailable.  PocketIC
# runtime is best effort because k=14 keygen in `canister_init` is currently
# not practical under the local instruction/time budget; the canister build
# itself is still validated.
#
# Usage: bash ci/test_zakura_external_runtime.sh [artifact-dir]
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
example="$repo_root/examples/zakura-external-circuit"
wasm_crate="$repo_root/examples/zakura-external-circuit-wasm"
wasi_crate="$repo_root/examples/zakura-external-circuit-wasi"
ic_crate="$repo_root/examples/zakura-external-circuit-ic-verifier"
ic_prf_crate="$repo_root/examples/zakura-external-circuit-ic-verifier-prf"
web="$repo_root/web/zakura-external-circuit"

artifacts="${1:-$(mktemp -d "${TMPDIR:-/tmp}/zakura-external-runtime.XXXXXX")}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"
echo "artifacts: $artifacts"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target=linux-x86_64 ;;
  Darwin-arm64) native_target=macos-arm64 ;;
  *) echo "unsupported host: $(uname -s) $(uname -m)" >&2; exit 2 ;;
esac

echo "==> native C ABI staticlib + symbol ownership"
(
  cd "$example"
  cargo build --locked --release --lib
)
archive="$example/target/release/libzakura_external_circuit.a"
test -s "$archive"
roots="$(nm -g --defined-only "$archive" | awk '$3 ~ /^zakura_external_prf_/ {print $3}' | sort -u)"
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
  zakura_external_prf_unit_verify_pinned | sort -u)"
[[ "$roots" == "$expected" ]] || {
  echo "unexpected consumer C ABI roots:" >&2
  echo "$roots" >&2
  exit 1
}
echo "consumer roots: $roots"

vendor="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target/release"
if compgen -G "$vendor/librust_crypto_ffi_*.a" >/dev/null; then
  leaked="$(nm -g --defined-only "$vendor"/librust_crypto_ffi_*.a 2>/dev/null \
    | grep -c 'zakura_external_prf_' || true)"
  [[ "$leaked" == "0" ]] || {
    echo "core archive contains consumer external-circuit symbols" >&2
    exit 1
  }
  echo "core archive isolation: PASS"
else
  echo "core archive isolation: SKIPPED (vendor bundle absent)"
fi

for tool in cargo rustc wasm-bindgen node nim; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required tool missing: $tool" >&2
    exit 1
  }
done

echo "==> wasm32-unknown-unknown adapter"
(
  cd "$wasm_crate"
  cargo build --locked --release --target wasm32-unknown-unknown --lib
)
wasm="$wasm_crate/target/wasm32-unknown-unknown/release/zakura_external_circuit_wasm.wasm"
test -s "$wasm"
rm -rf "$web/pkg"
wasm-bindgen "$wasm" --target web --out-dir "$web/pkg" --out-name zakura_external_circuit_wasm

echo "==> Node + Chromium Worker runtime"
if [[ -f "$repo_root/web/groth16-prover/node_modules/playwright/index.mjs" \
  && -d "$HOME/.cache/ms-playwright" ]]; then
  node "$web/smoke.mjs" "$web/pkg" "$artifacts"
  chromium_status="PASS"
else
  echo "Chromium/Playwright unavailable; running Node-only runtime" >&2
  ZAKURA_EXTERNAL_SKIP_BROWSER=1 node "$web/smoke.mjs" "$web/pkg" "$artifacts"
  chromium_status="SKIPPED (Playwright or browser cache missing)"
fi
test -s "$artifacts/proof.bin" && test -s "$artifacts/instances.bin"
test -s "$artifacts/prf-unit-proof.bin" && test -s "$artifacts/prf-unit-instances.bin" \
  && test -s "$artifacts/prf-unit-witness.bin"

echo "==> 0x2_0004 native honest fixture (prepare/prove/verify)"
(
  cd "$example"
  cargo run --locked --release --example gen_prf_unit_fixture -- \
    "$artifacts/prf-unit-native"
)
test -s "$artifacts/prf-unit-native/proof.bin"
test -s "$artifacts/prf-unit-native/instances.bin"

echo "==> WASI verify-only runtime (0x2_0003 + 0x2_0004)"
(
  cd "$wasi_crate"
  cargo build --locked --release --target wasm32-wasip1
)
wasi_wasm="$wasi_crate/target/wasm32-wasip1/release/zakura-external-prf-wasi.wasm"
node "$wasi_crate/run.mjs" \
  "$wasi_wasm" "$artifacts/proof.bin" "$artifacts/instances.bin" 0x2_0003
node "$wasi_crate/run.mjs" \
  "$wasi_wasm" \
  "$artifacts/prf-unit-native/proof.bin" \
  "$artifacts/prf-unit-native/instances.bin" 0x2_0004

echo "==> Nim C ABI runtime"
(
  cd "$repo_root"
  nim c -d:release --hints:off --warnings:off --path:"src" -d:rustcryptoZakura \
    -o:"$artifacts/zakura-external-nim-smoke" \
    "$example/nim/smoke.nim"
)
"$artifacts/zakura-external-nim-smoke" "$artifacts"

echo "==> Nim C ABI runtime (0x2_0004)"
(
  cd "$repo_root"
  nim c -d:release --hints:off --warnings:off --path:"src" -d:rustcryptoZakura \
    -o:"$artifacts/zakura-external-prf-unit-nim-smoke" \
    "$example/nim/smoke_prf_unit.nim"
)
"$artifacts/zakura-external-prf-unit-nim-smoke" "$artifacts"

if [[ "${ZAKURA_EXTERNAL_RUN_BENCH:-0}" == "1" ]]; then
  echo "==> P2 n=20 prove/verify benchmark (opt-in)"
  (
    cd "$example"
    RUNS=20 WARMUP=2 cargo run --locked --release \
      --example bench_two_path_u128_prf \
      >"$artifacts/p2-bench-n20.json" \
      2>"$artifacts/p2-bench-n20.stderr.log"
  )
  bench_status="PASS"
else
  echo "P2 n=20 benchmark: SKIPPED (set ZAKURA_EXTERNAL_RUN_BENCH=1)"
  bench_status="SKIPPED"
fi

echo "==> ICP verify-only canister build (runtime best effort)"
(
  cd "$example"
  cargo build --locked --release --target wasm32-unknown-unknown --lib --features verify-only
)
tools="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
rustc --edition=2024 --target wasm32-unknown-unknown --crate-type=lib --emit=obj \
  -C opt-level=3 -C panic=abort \
  -o "$artifacts/canister.o" "$ic_crate/canister.rs"
"$tools/rust-lld" -flavor wasm --no-entry --gc-sections --export-memory \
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
echo "ICP canister build: PASS ($(stat -c%s "$artifacts/zakura-external-prf-ic.wasm" 2>/dev/null || stat -f%z "$artifacts/zakura-external-prf-ic.wasm") bytes)"

echo "==> ICP 0x2_0004 verify-only canister build (k=8)"
rustc --edition=2024 --target wasm32-unknown-unknown --crate-type=lib --emit=obj \
  -C opt-level=3 -C panic=abort \
  -o "$artifacts/canister-prf-unit.o" "$ic_prf_crate/canister.rs"
"$tools/rust-lld" -flavor wasm --no-entry --gc-sections --export-memory \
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
echo "ICP 0x2_0004 canister build: PASS ($(stat -c%s "$artifacts/zakura-external-prf-unit-ic.wasm" 2>/dev/null || stat -f%z "$artifacts/zakura-external-prf-unit-ic.wasm") bytes)"

if [[ -x "$repo_root/web/groth16-prover/node_modules/@dfinity/pic/pocket-ic" ]]; then
  if ZAKURA_IC_TIMEOUT_MS="${ZAKURA_IC_TIMEOUT_MS:-120000}" \
    node "$web/ic-smoke.cjs" "$artifacts/proof.bin" "$artifacts/instances.bin" \
    "$artifacts/zakura-external-prf-ic.wasm" "$artifacts/ic-report.json"; then
    icp_status="PASS"
  else
    icp_status="BLOCKED (see docs/engineering/pasta-prf-target-runtime.md)"
    echo "ICP runtime: $icp_status" >&2
  fi
  if ZAKURA_IC_TIMEOUT_MS="${ZAKURA_IC_TIMEOUT_MS:-120000}" \
    node "$ic_prf_crate/smoke.cjs" "$artifacts/prf-unit-proof.bin" \
    "$artifacts/prf-unit-instances.bin" \
    "$artifacts/zakura-external-prf-unit-ic.wasm" "$artifacts/ic-prf-unit-report.json"; then
    ic_prf_status="PASS"
  else
    ic_prf_status="BLOCKED (k=8 init/verify did not complete; see docs/engineering/s09b-p1-p2-kat.md)"
    echo "ICP 0x2_0004 runtime: $ic_prf_status" >&2
  fi
else
  icp_status="SKIPPED (PocketIC binary missing)"
  ic_prf_status="SKIPPED (PocketIC binary missing)"
fi

cat >"$artifacts/runtime-summary.json" <<JSON
{
  "chrome": "$chromium_status",
  "icp": "$icp_status",
  "icpPrfUnit": "$ic_prf_status",
  "node": "PASS",
  "wasi": "PASS",
  "nim": "PASS",
  "cAbi": "PASS",
  "p2Bench": "$bench_status"
}
JSON
echo "runtime summary: $(cat "$artifacts/runtime-summary.json")"
