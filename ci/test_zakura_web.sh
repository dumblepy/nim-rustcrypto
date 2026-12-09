#!/usr/bin/env bash
# Minimal Node/WASM smoke for the opt-in Zakura namespace.
#
# This builds `examples/zakura_web.rs` for wasm32-unknown-unknown, converts it
# with `wasm-bindgen --target nodejs`, and drives
# prepare -> instances -> prove -> verify/verifyPinned in Node.
#
# This is a single-thread Node wasm smoke. It is NOT a Browser Worker,
# COOP/COEP, SharedArrayBuffer, threads, ICP, or browser-memory test.
#
# Usage: bash ci/test_zakura_web.sh
# Environment:
#   ZAKURA_WEB_CARGO_TARGET_DIR  Cargo target dir (default: rustcrypto-ffi/target)
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"

cargo_target_dir="${ZAKURA_WEB_CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
export CARGO_TARGET_DIR="$(cd "$cargo_target_dir" && pwd)"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/zakura-web.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
pkg_dir="$tmp/pkg"
mkdir -p "$pkg_dir"

if ! command -v wasm-bindgen >/dev/null 2>&1; then
  echo "wasm-bindgen CLI 0.2.129 is required (cargo install wasm-bindgen-cli --version 0.2.129)" >&2
  exit 1
fi
wasm_bindgen_version="$(wasm-bindgen --version | awk '{print $2}')"
if [[ "$wasm_bindgen_version" != "0.2.129" ]]; then
  echo "warning: wasm-bindgen CLI is $wasm_bindgen_version; this repository pins =0.2.129" >&2
fi

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js 24 is required for the Node/WASM smoke" >&2
  exit 1
fi
node_version="$(node --version)"
node_major="${node_version#v}"
node_major="${node_major%%.*}"
if [[ "$node_major" -lt 24 ]]; then
  echo "warning: Node.js $node_version found; Node 24 was the tested runtime" >&2
fi

# Best effort: the target is normally present in CI images that run this test.
rustup target add wasm32-unknown-unknown >/dev/null 2>&1 || true

echo "==> Build wasm32-unknown-unknown Zakura adapter"
cd "$crate_dir"
cargo build --locked --release --no-default-features --features zakura-web \
  --target wasm32-unknown-unknown --example zakura_web

wasm="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/examples/zakura_web.wasm"
if [[ ! -s "$wasm" ]]; then
  echo "missing wasm artifact: $wasm" >&2
  exit 1
fi

echo "==> wasm-bindgen --target nodejs"
if ! wasm-bindgen "$wasm" --target nodejs --out-dir "$pkg_dir" --out-name zakura_web; then
  echo "wasm-bindgen failed." >&2
  echo "A wasm-bindgen schema/version mismatch means the CLI must be 0.2.129" >&2
  echo "(the crate pins wasm-bindgen =0.2.129); CLI reported: $wasm_bindgen_version" >&2
  exit 1
fi

cat >"$tmp/zakura_web_smoke.cjs" <<'JS'
"use strict";

// Node/WASM smoke for the opt-in Zakura namespace.
//
// This is a single-thread Node run of the wasm-bindgen adapter. It is NOT a
// Browser Worker / COOP / COEP / SharedArrayBuffer / threads / ICP test.

const assert = require("node:assert/strict");
const path = require("node:path");

const pkgDir = process.argv[2];
if (!pkgDir) {
  console.error("usage: node zakura_web_smoke.cjs <pkg-dir>");
  process.exit(2);
}
const zakura = require(path.join(pkgDir, "zakura_web.js"));

const CAP_PREPARE = 1 << 0;
const CAP_PROVE = 1 << 1;
const CAP_VERIFY = 1 << 2;
const CAP_VERIFY_PINNED = 1 << 3;

// Canonical 32-byte big-endian Fp encoding for a small integer.
function fieldBe(value) {
  if (!Number.isInteger(value) || value < 0 || value > 255) {
    throw new Error(`fieldBe expects a small non-negative integer, got ${value}`);
  }
  const out = new Uint8Array(32);
  out[31] = value;
  return out;
}

// 1. Capabilities: prepare/prove/verify/verifyPinned == 15.
const capabilities = zakura.zakura_profile_capabilities();
assert.equal(typeof capabilities, "number", "capabilities must be a JS number (u32)");
assert.equal(capabilities, 15, `capabilities must be 15, got ${capabilities}`);
assert.equal(capabilities & CAP_PREPARE, CAP_PREPARE, "prepare capability bit");
assert.equal(capabilities & CAP_PROVE, CAP_PROVE, "prove capability bit");
assert.equal(capabilities & CAP_VERIFY, CAP_VERIFY, "verify capability bit");
assert.equal(
  capabilities & CAP_VERIFY_PINNED,
  CAP_VERIFY_PINNED,
  "verifyPinned capability bit",
);
console.log(
  `capabilities: ${capabilities} (prepare=${CAP_PREPARE}, prove=${CAP_PROVE}, verify=${CAP_VERIFY}, verifyPinned=${CAP_VERIFY_PINNED})`,
);

// 2. Prepare cubic at k=8; u64 maps to bigint.
const k = 8;
const handle = zakura.zakura_prepare_cubic(k);
assert.equal(typeof handle, "bigint", "u64 handle must map to JS bigint");
console.log(`prepared cubic handle: ${handle} (bigint, k=${k})`);

let released = false;
try {
  // 3. Canonical BE field encoding for x=3: 31 zero bytes + 0x03.
  const x3 = fieldBe(3);
  assert.equal(x3.length, 32, "field encoding must be 32 bytes");
  assert.equal(x3[31], 3, "x=3 must be the final big-endian byte");

  // 4. Instances -> prove -> verify -> verifyPinned.
  const instances = zakura.zakura_cubic_instances(k, x3);
  assert.ok(instances instanceof Uint8Array, "instances must be a Uint8Array");
  assert.ok(instances.length > 0, "instances envelope must not be empty");

  const vkDigest = zakura.zakura_vk_digest(handle);
  assert.ok(vkDigest instanceof Uint8Array, "vk digest must be a Uint8Array");
  assert.equal(vkDigest.length, 32, "vk digest must be 32 bytes");

  const proof = zakura.zakura_prove_cubic(handle, x3, instances);
  assert.ok(proof instanceof Uint8Array, "proof must be a Uint8Array");
  assert.ok(proof.length > 0, "proof envelope must not be empty");

  assert.equal(
    zakura.zakura_verify(handle, proof, instances),
    true,
    "honest proof must verify",
  );
  assert.equal(
    zakura.zakura_verify_pinned(handle, vkDigest, proof, instances),
    true,
    "honest proof must verify against the pinned vk digest",
  );

  // 5. Tamper the last proof byte -> verify false.
  const tampered = proof.slice();
  tampered[tampered.length - 1] ^= 1;
  assert.equal(
    zakura.zakura_verify(handle, tampered, instances),
    false,
    "tampered proof must not verify",
  );
  assert.equal(
    zakura.zakura_verify_pinned(handle, vkDigest, tampered, instances),
    false,
    "tampered proof must not verify against the pinned vk digest",
  );

  // 6. Wrong instance (the x=4 output) -> verify false.
  const wrongInstances = zakura.zakura_cubic_instances(k, fieldBe(4));
  assert.equal(
    zakura.zakura_verify(handle, proof, wrongInstances),
    false,
    "proof for x=3 must not verify against the x=4 instance",
  );

  // A wrong pin must fail closed with a registry error, not verify false.
  const wrongDigest = vkDigest.slice();
  wrongDigest[0] ^= 1;
  let pinRejected = false;
  try {
    zakura.zakura_verify_pinned(handle, wrongDigest, proof, instances);
  } catch (error) {
    pinRejected = true;
    assert.match(String(error), /VerifyingKeyMismatch/, "pin mismatch error name");
  }
  assert.equal(pinRejected, true, "wrong pinned vk digest must throw");

  console.log(
    `cubic smoke: proof=${proof.length} bytes, instances=${instances.length} bytes, vkDigest=${vkDigest.length} bytes`,
  );

  // 7. Release the handle, then confirm it is rejected.
  zakura.zakura_release(handle);
  released = true;

  let staleRejected = false;
  try {
    zakura.zakura_verify(handle, proof, instances);
  } catch (error) {
    staleRejected = true;
    assert.match(String(error), /InvalidHandle/, "released handle error name");
  }
  assert.equal(staleRejected, true, "released handle must be rejected");
} finally {
  if (!released) {
    try {
      zakura.zakura_release(handle);
    } catch {
      // Keep the original failure; cleanup is best effort.
    }
  }
}

console.log("Zakura Node/WASM smoke: PASS");
console.log(
  "note: this is a Node wasm smoke, not a Browser Worker / COOP / COEP / SharedArrayBuffer / threads / ICP test.",
);
JS

echo "==> Node/WASM smoke"
node "$tmp/zakura_web_smoke.cjs" "$pkg_dir"

echo "Zakura Node/WASM smoke passed (Node + wasm-bindgen; not a Browser Worker test)"
