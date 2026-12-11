# Groth16/BLS12-381 browser prover (experimental)

A profile-specific wasm-bindgen prover for the experimental canonical
Groth16/BLS12-381 profile. The only circuit IR is `RCCIRB2`, the proving key is
`RCG16B2K` and the proof envelope is `RCG16B2P` (profile id 2, codec version 2).
It is modeled on `web/groth16-prover` but does **not** modify or replace the
legacy Groth16/BN254 adapter.

> Status: experimental. Not production-ready. No ceremony, audit, or key
> provenance is claimed. BLS12-381 is a conditional classical-cryptography
> candidate, not a post-quantum guarantee. Never use the committed
> development fixture or the fixed-seed test key for real assets.

## Exported surface

`prove(circuit, key, public_inputs, witness) -> Uint8Array` returns a 276-byte
`RCG16B2P` envelope:

```text
magic RCG16B2P(8) || version u32 BE=2 || profile u32 BE=2 || circuit_digest 32
|| vk_digest 32 || body_len u32 BE=192 || A:G1 48 || B:G2 96 || C:G1 48
```

The `key` argument must be a complete canonical `RCG16B2K` envelope. Deleted
revision-1 data (`RCCIRB1`, `RCG16B1K`, `RCG16B1P`, `RCG16B1V`, codec version
1) is rejected fail-closed; there is no compatibility fallback or conversion.

The wasm build obtains fresh entropy from Web Crypto through `getrandom`'s `js`
backend. There is **no seed parameter, no deterministic fallback, and no
setup/keygen export**. The witness is zeroized inside this adapter and the
prover core, but JavaScript/WASM copies may outlive the call.

## Test-only fixture key

The committed fixture (`tests/fixtures/groth16_bls12381_v1.hex`, regenerated
with the canonical v2 envelopes and a
`PROFILE=groth16-bls12381-rccirb2-rcg16b2` line) intentionally contains no
proving key. `examples/fixture_keygen.rs` regenerates the development PK with
the same fixed seed as the fixture generator, asserts that the regenerated VK is
byte-identical to the committed VK, and writes smoke artifacts. That seed is
deliberately insecure and test-only.

## Smoke scripts

```sh
# node-prove.cjs: prove from the committed fixture via Node's wasm instance.
node node-prove.cjs <artifact-dir> <fixture.hex>

# node-smoke.cjs: prove, verify with the pinned WASI verifier, reject tamper.
node node-smoke.cjs <artifact-dir> <wasi-verifier.wasm> <fixture.hex>

# smoke.mjs: single-thread Browser Worker prove + WASI verify (Playwright).
node smoke.mjs <artifact-dir> <wasi-verifier.wasm> <report.json>
```

`smoke.mjs` serves a plain HTTP origin with **no COOP/COEP** headers and makes
no SharedArrayBuffer or multi-threaded-prover claim. If Playwright/Chromium is
unavailable, CI prints `NOT MEASURED` with the reason instead of claiming a
browser run.

## Build

```sh
cargo check --locked
cargo build --locked --release --target wasm32-unknown-unknown
wasm-bindgen target/wasm32-unknown-unknown/release/groth16_bls12381_browser.wasm \
  --target web --out-dir pkg
```
