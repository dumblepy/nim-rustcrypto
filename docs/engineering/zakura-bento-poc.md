# Bento `Pod` embedding PoC (Udon values)

Status: **layout/embedding PoC only** (2026-12-08). This is not a VK/PK artifact
format, not a canonical key encoding, and not an integration of Bento into the
Zakura proof engine.

## What was checked

`examples/zakura_bento_poc.rs` (feature `zakura-bento-poc`, Udon 0.3.0 +
zakura-bento 0.1.0):

- Udon `Fp` implements `bento::Pod`; its stored representation is 32 bytes of
  little-endian limbs (not the canonical protocol encoding).
- `bytes_of(&value)` yields exactly 32 bytes for one field element and
  `bytes_of_slice` yields 64 bytes for two.
- The raw limbs can be reconstructed with
  `Fp::from_montgomery_limbs([u64;4])` and reduce to the original value.
- `AlignedBytes<32>::as_value::<Fp>()` provides an aligned static view of a
  zero field element, demonstrating the compile-time layout/alignment contract.
- `Pod::ASSERT_LAYOUT` is enforced by the `bytes_of`/`as_value` calls.

Command:

```bash
cd /application/rustcrypto-ffi
cargo run --locked --release --no-default-features \
  --features zakura-bento-poc --example zakura_bento_poc
```

Observed output:

```text
Bento Pod PoC: 32-byte stored Fp, aligned static embed, slice view OK
```

## Not proven / not implemented

- No public URS, prepared table, PK, VK, FFT/MSM table, or key artifact is
  embedded. Udon's `Pod` storage is not a proof-key format.
- No endianness/field-modulus/version/schema validation for an external artifact
  file; no unsafe byte-cast of untrusted input.
- No independent regeneration/digest comparison of an embedded artifact.
- No proof-engine, transcript, WASM, browser, ICP, or performance integration.
- Bento is not a dependency of the default build; it is only reachable through
  the opt-in PoC feature.

Any real artifact embedding needs an ADR, a canonical generator, independent
regeneration checks, alignment/target ABI review, and a migration path. Until
then, treat this as a feasibility check for Udon value storage only.
