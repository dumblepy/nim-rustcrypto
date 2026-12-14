# hmac-sha256-poc

Experimental H3 fallback profile: **HMAC-SHA-256 as a separate, byte-oriented,
typed PRF profile**.

> Status: isolated PoC / evidence only. This crate is **not** integrated into
> `RCCIRB1`, `rustcrypto-ffi`, the C ABI, Nim, WASM, or ICP. It makes no
> production-readiness or audit claim. The output is a 32-byte typed digest, not
> a BLS12-381 `Fr`, and must not be truncated to `Fr`.

## Profile

```text
key     = 32 bytes (secret; all-zero rejected)
domain  = 32 bytes (purpose label)
context = 0..=1024 bytes

message = b"RCCIRB1/H3/HMAC-SHA-256/v1\x00"
          || domain
          || u16_be(context.len())
          || context
digest  = HMAC-SHA-256(key, message)   // RFC 2104 / FIPS 198-1
```

The fixed prefix plus the explicit big-endian context length remove ambiguity
between `key`, `domain`, and `context`. The profile is unrelated to Poseidon and
does not reuse a BLS `Fr` digest.

## API

```rust
use hmac_sha256_poc::{HmacSha256Prf, SecretKey};

let key = SecretKey::from_bytes([0x11; 32])?;
let domain = [0x42; 32];
let digest = HmacSha256Prf::evaluate(&key, &domain, b"context")?;
assert_eq!(digest.as_bytes().len(), 32);
```

`hmac_sha256_raw` is available for RFC 4231 tests only. It has no domain
separation and must not be used as the H3 profile.

The `r1cs` module implements real HMAC-SHA-256 constraints with
`ark_crypto_primitives::crh::sha256::constraints::Sha256Gadget` over
`ConstraintSystem<ark_bls12_381::Fr>`:

```rust
use ark_bls12_381::Fr;
use ark_relations::r1cs::ConstraintSystem;
use hmac_sha256_poc::{HmacSha256Prf, SecretKey, r1cs};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = SecretKey::from_bytes([0x11; 32])?;
    let domain = [0x42; 32];
    let context: &[u8; 16] = b"fixed-length-ctx";
    let expected = HmacSha256Prf::evaluate(&key, &domain, context)?;

    let cs = ConstraintSystem::<Fr>::new_ref();
    let digest = r1cs::profile_digest_constrained::<16>(cs.clone(), &key, &domain, context)?;
    // The caller must bind the digest to a public input or expected constant.
    let _ = (digest, expected, cs);
    Ok(())
}
```

The R1CS API returns a constrained `DigestVar`; it does not enforce an expected
digest by itself. Tests show the caller-side equality constraint and negative
cases.

## Tests

```sh
cd /application/examples/hmac-sha256-poc
cargo test --locked
```

Coverage:

* RFC 4231 cases 1, 2, 3, and 6 (native raw HMAC-SHA-256).
* Deterministic profile output for identical key/domain/context.
* Different key/domain/context produce different output.
* Fixed prefix and context-length framing.
* All-zero key rejection, context length limit, typed-digest length.
* RFC 4231 case 2 enforced inside `ConstraintSystem<ark_bls12_381::Fr>`.
* Profile digest constrained by `Sha256Gadget` and matched to native.
* Wrong digest/domain/context/key produce an unsatisfied R1CS.

Measured on this workspace (`cargo test --locked`, optimized dev profile):

* Native tests: 14 passed, 0 failed.
* R1CS tests: 7 passed, 0 failed.
* RFC 4231 case 2 (4-byte key, 28-byte message): 158,040 constraints.
* Profile (32-byte key/domain, 16-byte context): 200,368 constraints,
  198,809 witness variables.

See `../../docs/engineering/h3-hmac-sha256-poc.md` for the evidence report,
credits/versions, limitations, and remaining H3 gates.
