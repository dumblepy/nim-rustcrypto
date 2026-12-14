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

## Prepared-key cache (v2 cache API)

Decoding a `RCG16B2K` envelope (point decompression, subgroup checks, VK
re-encode/parse) dominates `prove` for large circuits: about 16 s for the
21,212-constraint T10 composite. The adapter therefore exports an in-module
cache. It is **not** the deleted revision-1 prepared-key C ABI: handles are
`u32` (never `u64`), scoped to one WASM module instance, and never cross the C
ABI. The existing `prove` entry point is unchanged.

```js
import init, {
  prepare,
  prepared_prove,
  release_prepared,
  prepared_count,
  prepared_bytes,
  clear_prepared,
} from "./pkg/groth16_bls12381_browser.js";

await init();

const handle = prepare(circuit, key);        // checked decode once, u32 > 0
const proof1 = prepared_prove(handle, circuit, publicInputs, witness1);
const proof2 = prepared_prove(handle, circuit, publicInputs, witness2);
release_prepared(handle);                    // double release is an error
clear_prepared();                            // drops everything
prepared_count();                            // 0
prepared_bytes();                            // 0
```

- `MAX_BROWSER_PREPARED_KEYS = 2` and
  `MAX_BROWSER_PREPARED_BYTES = 16 MiB` (sum of canonical `RCG16B2K` bytes).
  Both caps are checked before the decode and again before insertion. The third
  concurrent `prepare` and any over-budget key are errors.
- `prepare` runs the same checked decode and failure modes as `prove`. It
  returns a non-zero handle; `0` is never valid and handles are not reused
  while cached.
- `prepared_prove` clones the internal `Arc`, releases the lock, then proves.
  A racing `release_prepared` cannot invalidate an in-flight proof. Unknown,
  released and cleared handles are errors.
- Every `prepared_prove` call obtains fresh Web Crypto entropy. There is no
  deterministic mode.
- The cache is per module instance. Terminating the Worker drops it; separate
  Workers have separate caches and nothing is shared. It is single-threaded
  (no `SharedArrayBuffer`, no COOP/COEP requirement).
- The witness is zeroized in the adapter, as before.

The cache is only useful when the same key signs more than one proof:
`prepare + 1 proof` costs roughly the same as one `prove`; from the second proof
on the decode is gone. See
[`docs/engineering/browser-pk-cache.md`](../../docs/engineering/browser-pk-cache.md)
for measured Node/Chromium numbers and the non-claims.


## Test-only fixture key

The committed fixture (`tests/fixtures/groth16_bls12381_v1.hex`, regenerated
with the canonical v2 envelopes and a
`PROFILE=groth16-bls12381-rccirb2-rcg16b2` line) intentionally contains no
proving key. `examples/fixture_keygen.rs` regenerates the development PK with
the same fixed seed as the fixture generator, asserts that the regenerated VK is
byte-identical to the committed VK, and writes smoke artifacts. That seed is
deliberately insecure and test-only.

`fixture_keygen` also writes `witness.bin`. It reads an optional `WITNESS=` line
from the fixture; when that line is absent (the older square fixture) it uses
the synthetic square witness `3`. `node-prove.cjs` and `page.mjs` read
`witness.bin` instead of hard-coding a witness, so the same scripts exercise
both the square fixture and the T10/H3 PRF composite.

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

## T10/H3 PRF fixture (cross-runtime)

`ci/test_groth16_bls12381_web.sh` accepts `BLS12381_FIXTURE` (default
`tests/fixtures/groth16_bls12381_v1.hex`) and `BLS12381_WEB_ARTIFACTS`. The PRF
CI script generates the fixed-seed T10 composite
(`PROFILE=rccirb2-h3-poseidon-keyed-sponge-prf`: 2 real Merkle32 memberships,
2 keyed-sponge PRF outputs, u128 range and 2-in/2-out conservation, 5 public
inputs) and runs the same pipeline against it:

```sh
bash ci/test_groth16_bls12381_prf_web.sh
```

This runs Node WASM prove + WASI verify, and, when Playwright/Chromium and
`@dfinity/pic` are available, the single-thread Chromium Worker prove and the
local PocketIC verify-only canister. The script writes
`h3-prf-web-evidence.json` with proof/VK/PK/WASM bytes, Node/WASI/Worker timings
and WASM linear memory, and PocketIC verifier instructions. Missing optional
runtimes are recorded as `NOT MEASURED` with a reason; their numbers are never
inferred from another target.

## Build

```sh
cargo check --locked
cargo build --locked --release --target wasm32-unknown-unknown
wasm-bindgen target/wasm32-unknown-unknown/release/groth16_bls12381_browser.wasm \
  --target web --out-dir pkg
```
