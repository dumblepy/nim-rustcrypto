#!/usr/bin/env bash
# Real WASM execution gate for the independent fresh consumer AIR (F4).
#
# Usage: ci/test_plonky3_fresh_consumer_web.sh [output-dir]
#
# The gate builds examples/plonky3-fresh-consumer-wasm, runs a real headless
# Chromium page, generates a proof with Web Crypto entropy, verifies it with
# the native Rust verifier and the Nim verify-only adapter, verifies a native
# proof with the WASM verifier, and tests wrong public / wrong AIR / wrong
# revision / digest mismatch / tamper / entropy failure. It also audits the
# verify-only wasm artifact for a prove export and prover entropy imports.
#
# If wasm-bindgen, the wasm target, Playwright, or Chromium is unavailable, the
# script prints an explicit SKIP with the exact reason. It never reports the
# browser execution as passed when it did not run.
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
consumer_crate="$repo_root/examples/plonky3-fresh-consumer"
wasm_crate="$repo_root/examples/plonky3-fresh-consumer-wasm"
wasm_manifest="$wasm_crate/Cargo.toml"
web_smoke="$repo_root/web/plonky3-fresh-consumer/smoke.mjs"
library_src="$repo_root/rustcrypto-ffi/src"

usage() {
  echo "usage: $0 [output-dir]" >&2
}

if [[ $# -gt 1 ]]; then
  usage
  exit 2
fi
if [[ $# -eq 1 ]]; then
  out_dir="$1"
else
  out_dir="$(mktemp -d "${TMPDIR:-/tmp}/plonky3-fresh-web.XXXXXX")"
fi
mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd -P)"
report="$out_dir/fresh-consumer-web-report.txt"
: > "$report"

note() {
  echo "$*" | tee -a "$report"
}
fail() {
  echo "fresh consumer WASM gate FAILED: $*" | tee -a "$report" >&2
  exit 1
}
skip() {
  echo "SKIP: $*" | tee -a "$report"
  exit 0
}
require_tool() {
  command -v "$1" >/dev/null 2>&1 || return 1
}
hash_tree() {
  find "$1" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum |
    awk '{print $1}'
}

for tool in cargo rustc node python3 sha256sum; do
  require_tool "$tool" || skip "required tool not found: $tool"
done
[[ -f "$wasm_manifest" ]] || fail "missing wasm adapter manifest: $wasm_manifest"
[[ -f "$web_smoke" ]] || fail "missing browser smoke: $web_smoke"
[[ -f "$consumer_crate/Cargo.toml" ]] || fail "missing fresh consumer crate"

if ! require_tool wasm-bindgen; then
  skip "wasm-bindgen CLI is not installed; browser/WASM execution was not claimed"
fi
wasm_bindgen_version="$(wasm-bindgen --version 2>&1 | head -n 1)"
if [[ "$wasm_bindgen_version" != "wasm-bindgen 0.2.129" ]]; then
  fail "wasm-bindgen 0.2.129 is required, found: $wasm_bindgen_version"
fi
if [[ ! -d "$(rustc --print sysroot)/lib/rustlib/wasm32-unknown-unknown" ]]; then
  skip "wasm32-unknown-unknown standard library is not installed"
fi
if [[ ! -f "$repo_root/web/groth16-prover/node_modules/playwright/index.mjs" ]]; then
  skip "Playwright is not installed at web/groth16-prover/node_modules; headless Chromium was not run"
fi

library_hash_before="$(hash_tree "$library_src")"
note "plonky3 fresh consumer real WASM gate"
note "repo=$repo_root"
note "out=$out_dir"
note "wasm_bindgen=$wasm_bindgen_version"
note "node=$(node --version)"
note "library_src_sha256_before=$library_hash_before"

native_fixtures="$out_dir/native-fixtures"
browser_fixtures="$out_dir/browser-fixtures"
prover_pkg="$out_dir/prover-pkg"
verify_only_pkg="$out_dir/verify-only-pkg"
target_root="$out_dir/target"
mkdir -p "$native_fixtures" "$browser_fixtures" "$prover_pkg" "$verify_only_pkg"

note "==> native fixture (fresh.proof / fresh.public)"
if ! (
  cd "$repo_root/rustcrypto-ffi"
  CARGO_TARGET_DIR="$target_root/native-fixtures" \
    cargo run --locked --release --manifest-path "$consumer_crate/Cargo.toml" \
      --example fixtures -- "$native_fixtures"
) >"$out_dir/native-fixtures.log" 2>&1; then
  cat "$out_dir/native-fixtures.log" | tee -a "$report"
  fail "native fixture generation failed"
fi
for fixture in fresh.proof fresh.public; do
  [[ -s "$native_fixtures/$fixture" ]] || fail "missing native fixture $fixture"
done
(
  cd "$native_fixtures"
  sha256sum fresh.proof fresh.public
) >"$out_dir/native-fixtures-sha256.txt"

note "==> wasm32-unknown-unknown prover adapter"
if ! (
  cd "$repo_root/rustcrypto-ffi"
  CARGO_TARGET_DIR="$target_root/wasm-prover" \
    cargo build --locked --release --manifest-path "$wasm_manifest" \
      --target wasm32-unknown-unknown
) >"$out_dir/wasm-prover-build.log" 2>&1; then
  cat "$out_dir/wasm-prover-build.log" | tee -a "$report"
  fail "prover wasm build failed"
fi
prover_wasm="$target_root/wasm-prover/wasm32-unknown-unknown/release/plonky3_fresh_consumer_wasm.wasm"
[[ -s "$prover_wasm" ]] || fail "missing prover wasm: $prover_wasm"
wasm-bindgen --target web --out-dir "$prover_pkg" "$prover_wasm" \
  >"$out_dir/wasm-bindgen-prover.log" 2>&1
if grep -qE 'export function prove' "$prover_pkg/plonky3_fresh_consumer_wasm.d.ts"; then
  note "PASS prover-adapter-prove-export"
else
  fail "prover adapter does not export prove"
fi

note "==> headless Chromium: prove / verify / negative / entropy"
if ! node "$web_smoke" "$prover_pkg" "$native_fixtures" "$browser_fixtures" \
  >"$out_dir/browser.log" 2>&1; then
  cat "$out_dir/browser.log" | tee -a "$report"
  fail "headless Chromium fresh AIR execution failed"
fi
cat "$out_dir/browser.log" | tee -a "$report"
for marker in browser-prove browser-native-proof-verify browser-wrong-public \
  browser-wrong-air browser-wrong-revision browser-digest-mismatch \
  browser-tamper browser-entropy-fail-closed; do
  grep -q "PASS $marker" "$out_dir/browser.log" \
    || fail "browser smoke did not print PASS $marker"
done
[[ -s "$browser_fixtures/fresh.proof" ]] || fail "browser did not write fresh.proof"
[[ -s "$browser_fixtures/fresh.public" ]] || fail "browser did not write fresh.public"
(
  cd "$browser_fixtures"
  sha256sum fresh.proof fresh.public browser-report.json
) >"$out_dir/browser-fixtures-sha256.txt"

note "==> native Rust verifier verifies browser proof"
if ! (
  cd "$repo_root/rustcrypto-ffi"
  CARGO_TARGET_DIR="$target_root/native-verify" \
    cargo run --locked --release --manifest-path "$wasm_manifest" \
      --example verify -- "$browser_fixtures"
) >"$out_dir/native-verify.log" 2>&1; then
  cat "$out_dir/native-verify.log" | tee -a "$report"
  fail "native Rust verifier rejected the browser proof"
fi
grep -q 'PASS native-verifies-browser-proof' "$out_dir/native-verify.log" \
  || fail "native verifier did not print its PASS marker"
cat "$out_dir/native-verify.log" | tee -a "$report"

note "==> Nim verify-only verifies browser proof"
if ! require_tool nim; then
  note "SKIP nim-verify-only (nim not installed)"
  nim_status="skipped: nim not installed"
else
  nim_profile="plonky3-fresh-consumer-verify-only"
  if ! CARGO_TARGET_DIR="$target_root/nim-bundle" \
    bash "$repo_root/ci/build_plonky3_fresh_consumer_bundle.sh" \
      linux-x86_64 verify-only >"$out_dir/nim-bundle.log" 2>&1; then
    cat "$out_dir/nim-bundle.log" | tee -a "$report"
    fail "fresh consumer verify-only bundle build failed"
  fi
  nim_bundle="$(tail -n 1 "$out_dir/nim-bundle.log" | tr -d '\r')"
  [[ -d "$nim_bundle" ]] || fail "bundle script did not print a directory"
  if command -v nm >/dev/null 2>&1; then
    nm -g --defined-only "$nim_bundle/librust_crypto_ffi_plonky3_fresh_consumer.a" \
      | sort -u >"$out_dir/nim-verify-only-symbols.txt"
    if grep -q ' T rustcrypto_fresh_air_prove$' "$out_dir/nim-verify-only-symbols.txt"; then
      fail "Nim verify-only bundle exports rustcrypto_fresh_air_prove"
    fi
    grep -q ' T rustcrypto_fresh_air_verify$' "$out_dir/nim-verify-only-symbols.txt" \
      || fail "Nim verify-only bundle is missing rustcrypto_fresh_air_verify"
    note "PASS nim-verify-only-symbol-audit"
  fi
  nim_bin="$out_dir/nim-browser-verifier"
  if ! (
    cd "$repo_root"
    nim c -r --hints:off --warnings:off --path:src \
      --path:"$consumer_crate/nim" \
      -d:rustCryptoProfile="$nim_profile" \
      -o:"$nim_bin" \
      "$consumer_crate/nim/fresh_air_verification.nim" "$browser_fixtures"
  ) >"$out_dir/nim-verify.log" 2>&1; then
    cat "$out_dir/nim-verify.log" | tee -a "$report"
    fail "Nim verify-only rejected the browser proof"
  fi
  for marker in fresh-header fresh-profile-introspection fresh-inspect \
    fresh-verify fresh-tamper fresh-wrong-public fresh-unknown-air fresh-consumer; do
    grep -qx "PASS $marker" "$out_dir/nim-verify.log" \
      || fail "Nim verify-only did not print PASS $marker"
  done
  cat "$out_dir/nim-verify.log" | tee -a "$report"
  nim_status="ok (browser proof verified by manifest-resolved verify-only archive, no --passL)"
fi

note "==> wasm32-unknown-unknown verify-only artifact audit"
if ! (
  cd "$repo_root/rustcrypto-ffi"
  CARGO_TARGET_DIR="$target_root/wasm-verify-only" \
    cargo build --locked --release --manifest-path "$wasm_manifest" \
      --target wasm32-unknown-unknown --features verify-only
) >"$out_dir/wasm-verify-only-build.log" 2>&1; then
  cat "$out_dir/wasm-verify-only-build.log" | tee -a "$report"
  fail "verify-only wasm build failed"
fi
verify_only_wasm="$target_root/wasm-verify-only/wasm32-unknown-unknown/release/plonky3_fresh_consumer_wasm.wasm"
[[ -s "$verify_only_wasm" ]] || fail "missing verify-only wasm"
wasm-bindgen --target web --out-dir "$verify_only_pkg" "$verify_only_wasm" \
  >"$out_dir/wasm-bindgen-verify-only.log" 2>&1
if grep -qE 'export function prove' "$verify_only_pkg/plonky3_fresh_consumer_wasm.d.ts"; then
  fail "verify-only wasm adapter still exports prove"
fi
if grep -qE 'export function prove' "$verify_only_pkg/plonky3_fresh_consumer_wasm.js"; then
  fail "verify-only wasm JS still exports prove"
fi
if grep -qE 'getRandomValues|__wbg_getRandomValues' \
  "$verify_only_pkg/plonky3_fresh_consumer_wasm.js"; then
  fail "verify-only wasm JS still imports prover entropy"
fi
# Inspect the actual wasm import/export tables. This catches a prove export or
# getRandomValues import that wasm-bindgen's JS wrapper does not mention.
node --input-type=module - "$verify_only_wasm" >"$out_dir/verify-only-wasm-audit.json" 2>"$out_dir/verify-only-wasm-audit.log" <<'JS'
import { readFile } from "node:fs/promises";
const module = await WebAssembly.compile(await readFile(process.argv[2]));
const imports = WebAssembly.Module.imports(module).map((item) => `${item.module}.${item.name}`);
const exports = WebAssembly.Module.exports(module).map((item) => item.name);
if (exports.includes("prove")) {
  console.error("verify-only wasm exports prove");
  process.exit(1);
}
if (imports.some((name) => /getRandomValues/i.test(name))) {
  console.error("verify-only wasm imports prover entropy: " + imports.join(", "));
  process.exit(1);
}
console.log(JSON.stringify({ imports, exports }, null, 2));
JS
if [[ $? -ne 0 ]]; then
  cat "$out_dir/verify-only-wasm-audit.log" | tee -a "$report"
  fail "verify-only wasm import/export audit failed"
fi
cat "$out_dir/verify-only-wasm-audit.json" | tee -a "$report"
note "PASS verify-only-wasm-audit"

library_hash_after="$(hash_tree "$library_src")"
if [[ "$library_hash_before" != "$library_hash_after" ]]; then
  fail "rustcrypto-ffi/src changed during the fresh WASM gate"
fi
note "library_src_sha256_after=$library_hash_after"
note "nim_verify_only_status=$nim_status"
note "fresh consumer real WASM gate PASS"
