# H3 fallback PoC: HMAC-SHA-256 as a separate typed PRF profile

- Date: 2026-12-10 (workspace date)
- Branch: `124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後`
- Status: **experimental PoC / separate profile / evidence only**
- Location: `examples/hmac-sha256-poc/`
- Related: [`h3-prf-construction-evaluation.md`](h3-prf-construction-evaluation.md),
  [`ADR-0115`](../adr/ADR-0115-bls12381-hash-profile-review.md),
  [`h0d-neptune-poc.md`](h0d-neptune-poc.md)

> **2026-12-11 policy update:** [ADR-0117 C](../adr/ADR-0117-h3-hmac-constraint-cap.md) selects field-native PRF for experimental H3 development. This HMAC PoC is retained solely as historical/comparative evidence; no automatic fallback or product integration is authorized. Its profile identifier, vectors and measurements remain unchanged.

## 1. Scope and non-claims

This PoC implements the H3 fallback allowed by the 2026-12-11 maintainer policy:
if no field-native keyed construction has adequate PRF grounding, use standard
HMAC-SHA-256 as a **separate byte-oriented profile/API** with a 32-byte typed
output.

Explicit non-claims:

- **Not integrated** into `RCCIRB1`, `rustcrypto-ffi`, the C ABI, Nim, WASM, or
  ICP. No existing file or ABI was modified.
- **Not a Poseidon PRF** and not a BLS12-381 `Fr` digest. There is no `Fr`
  conversion or truncation in the crate.
- **No production or audit claim.** The native primitive is standard, but this
  repository's use of it, the R1CS gadget, and the framing have not been
  independently reviewed.
- R1CS status is **satisfaction-level only**. No Groth16 setup/prove/verify was
  run, so this is not a proof-system integration claim.

## 2. Exact profile

```text
key     = 32 bytes (secret)
domain  = 32 bytes (public purpose label)
context = 0..=1024 bytes (caller context)

message = b"RCCIRB1/H3/HMAC-SHA-256/v1\x00"
          || domain
          || u16_be(context.len())
          || context
digest  = HMAC-SHA-256(key, message)          // RFC 2104 / FIPS 198-1
```

- `PROFILE_ID = "RCCIRB1/H3/HMAC-SHA-256/v1"`
- `PROFILE_REVISION = 1`
- `KEY_LEN = 32`, `DOMAIN_LEN = 32`, `DIGEST_LEN = 32`, `MAX_CONTEXT_LEN = 1024`
- The fixed prefix and the explicit big-endian length field make the
  `key`/`domain`/`context` boundary unambiguous. The prefix is not optional.
- The output is `PrfDigest([u8; 32])`; it is deliberately not an
  `ark_bls12_381::Fr`.

Purpose domains are caller-selected 32-byte labels in this PoC. A product
profile must bind each purpose (node hash, commitment, nullifier, key
derivation, etc.) to a fixed registry/IR capability; this PoC does not define
that registry.

## 3. Crates and versions

`examples/hmac-sha256-poc/Cargo.toml` pins:

| crate | version | role |
|---|---|---|
| `hmac` | `=0.12.1` | RFC 2104 HMAC (native) |
| `sha2` | `=0.10.9` | SHA-256 (native) |
| `zeroize` | `=1.8.2` | `SecretKey` zeroization on drop |
| `ark-crypto-primitives` | `=0.5.1` | `Sha256Gadget` / `UInt8` R1CS constraints (`features = ["crh", "r1cs"]`) |
| `ark-r1cs-std` | `=0.5.0` | R1CS `UInt8` allocation and equality |
| `ark-relations` | `=0.5.1` | `ConstraintSystem` |
| `ark-bls12-381` | `=0.5.0` | `Fr` constraint field |
| `ark-ff` | `=0.5.0` | field traits |

`ark-crypto-primitives` 0.5.1 is a non-yanked arkworks 0.5 release and its
`Sha256Gadget` API (`update`/`finalize`/`digest`, `DigestVar([UInt8; 32])`) was
verified against the pinned source. `Cargo.lock` is included and
`cargo test --locked` succeeds.

## 4. Native implementation

- `hmac_sha256_raw(key, message)` is raw RFC 2104 HMAC-SHA-256. It exists for
  RFC 4231 KATs and interoperability evidence and is **not** the H3 profile.
- `HmacSha256Prf::evaluate(&SecretKey, &[u8; 32], &[u8])` computes
  `HMAC-SHA-256(key, prefix || domain || u16_be(len) || context)`.
- `SecretKey` is exactly 32 bytes, is not `Clone`, redacts `Debug`, and zeroizes
  its buffer on drop (`Zeroize` + `Drop`).
- `SecretKey::from_bytes` rejects the all-zero key. **Entropy cannot be checked
  by this API**; callers MUST use a CSPRNG with at least 256 bits of entropy.
  No key generator is included.
- Contexts longer than 1024 bytes are rejected with
  `PrfError::ContextTooLong { len, max }`.
- `PrfDigest::try_from(&[u8])` rejects non-32-byte digests.
- The underlying `hmac`/`sha2` crates do not promise zeroization of their
  internal state. This is a documented residual risk, not a claim of complete
  memory hygiene.

## 5. R1CS implementation

The R1CS path is real, not a host-only SHA-256 precheck:

1. Allocate key and message bytes as private `UInt8<Fr>` witnesses.
2. Build the 64-byte `K' ^ ipad` and `K' ^ opad` blocks. For a 32-byte profile
   key, the remaining 32 bytes are the constant pad bytes; for shorter keys the
   missing bytes are zero before XOR (so the block contains `ipad`/`opad`).
3. Compute the inner `Sha256Gadget` digest over `ipad_block || message`.
4. Compute the outer `Sha256Gadget` digest over `opad_block || inner_digest`.
5. Return the outer `DigestVar`; the caller enforces equality against an
   expected constant/public input.

`profile_digest_constrained<const CONTEXT_LEN: usize>` builds the profile message
from separately allocated domain/context witnesses plus the constant prefix and
length bytes. The context length is a compile-time parameter because it changes
the circuit shape; a future product integration must fix the length per
circuit/setup and must not vary the synthesis shape with witness data.

The constrained helper accepts keys of at most 64 bytes. The profile uses 32
bytes; RFC 4231 cases 1-4 use at most 64 bytes. RFC 4231 case 6 (131-byte key)
is exercised native-only because HMAC hashes long keys before the block step.

### Measured constraints

Measured with `cargo test --locked -- --nocapture` on this workspace:

| statement | constraints | witness variables |
|---|---:|---:|
| RFC 4231 case 2 raw HMAC (4-byte key, 28-byte message) | 158,040 | 156,799 |
| Profile digest (32-byte key, 32-byte domain, 16-byte context) | 200,368 | 198,809 |

These are fixed-length observations, not a general cost model. Different
context/message lengths produce different circuit sizes.

## 6. Test results

Command:

```sh
cd /application/examples/hmac-sha256-poc
cargo test --locked
```

Result (final run, no compiler warnings):

- Native `tests/native_kat.rs`: **14 passed, 0 failed**
- R1CS `tests/r1cs_prf.rs`: **7 passed, 0 failed**
- Doc-tests: 0 tests
- `--locked` used the committed `Cargo.lock`

Native coverage:

- RFC 4231 cases 1, 2, 3, and 6 pass.
- Same key/domain/context is deterministic.
- Different key/domain/context change the output.
- Fixed prefix/context-length framing is asserted byte-for-byte.
- Profile output differs from unframed `HMAC(key, domain || context)`.
- All-zero key, oversized context, and wrong digest length are rejected.
- `SecretKey` debug output is redacted.

R1CS coverage (all on `ConstraintSystem<ark_bls12_381::Fr>`):

- RFC 4231 case 2 is satisfied when the digest is constrained to the expected
  value.
- A one-bit wrong digest is unsatisfied.
- The profile digest computed by the gadget equals native output and is
  satisfied against the expected constant.
- Wrong domain, wrong context, and wrong key are unsatisfied.
- A key longer than 64 bytes is rejected by the constrained helper.

The runtime message `Constraint trace requires enabling ConstraintLayer` from
arkworks is informational; it is not a test failure or compiler warning.

## 7. NOT MEASURED / limitations

- No Groth16 setup/prove/verify, proof size, proving time, or verifier time.
  R1CS satisfaction is not a proof-system end-to-end test.
- No `RCCIRB1` revision, IR opcode, capability bit, wire format, or circuit/PK/VK
  binding.
- No `rustcrypto-ffi` C ABI, Nim wrapper, WASM, Browser Worker, WASI, or ICP
  integration.
- No independent cryptographic review or audit mapping. No audit of the arkworks
  `Sha256Gadget` or of this HMAC framing was found/claimed.
- No CSPRNG/key generation API. Only obvious all-zero key rejection is
  implemented; entropy is the caller's responsibility.
- No guarantee that `hmac`/`sha2` internal state is zeroized.
- No constant-time/side-channel analysis, fuzzing, resource caps, or cross-target
  measurements.
- Domain/context are witnesses in the PoC's constrained helper; a product API
  must bind them to public inputs/IR and test that they cannot be swapped or
  left unconstrained.
- Long-key HMAC (> 64 bytes) is native-only.
- The profile is not a field-native PRF and does not make BLS12-381 Poseidon
  available. It is a separate profile.

## 8. Remaining H3 gate

The following are still required before H3 can be considered integrated or
production-usable:

1. **IR/API/wire integration**: a new profile/revision with a typed 32-byte
   digest, capability/opcode registry, circuit ID and PK/VK binding, and
   fail-closed rejection by hash-free readers.
2. **Nim/FFI/WASM**: C ABI (without changing existing roots), Nim typed API,
   browser/WASI/ICP paths, and archive/verify-only isolation.
3. **Independent review**: external review of the exact HMAC framing, key
   policy, zeroization contract, and arkworks SHA-256 gadget use; audit mapping
   to a pinned commit.
4. **Negative tests in the product API**: T07/T08/T10 equivalent tests for
   domain/key/context substitution, wrong outputs, cross-profile/cross-purpose
   use, and malformed encoding.
5. **Key and resource policy**: CSPRNG integration, entropy failure handling,
   fixed circuit shape/cost bounds, and proof-system resource measurements.
6. **Decision record**: whether HMAC-SHA-256 is accepted as the H3 fallback for
   a given capability, or whether a field-native construction is required.

Until those are complete, this remains an experimental PoC and must not be used
for production or real assets.
