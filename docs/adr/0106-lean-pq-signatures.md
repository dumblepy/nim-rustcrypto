# ADR-0106: leanSPHINCS, leanXMSS, and leanVM integration

- Status: Accepted (experimental, opt-in)
- Date: 2026-12-04
- Supersedes: none
- Related: ADR-0097 (per-algorithm FFI archives), ADR-0103 (Plonky3 upstream-first)

## Context

Ethereum's PQAI direction needs post-quantum signatures: leanSPHINCS for
stateless user signatures, leanXMSS for stateful consensus signatures, and
leanVM to aggregate both into one succinct proof. nim-rustcrypto already
exposes `Secp256k1` and `Bls` through a typedesc-based Nim API backed by a
single Rust staging staticlib split into per-algorithm archives.

The upstream project explicitly states that leanVM is not production-ready.
This ADR records how the wrappers are pinned, what they do and do not
guarantee, and how the opt-in build avoids changing existing profiles.

## Decision

### Upstream pin

| Item | Value |
|---|---|
| Repository | `https://github.com/leanEthereum/leanVM` |
| Tag | `bindings-v0.20.0` |
| Commit | `22bd46aead59bfc675d197624bd05dc44e4f3200` |
| Crates used | `lean_sphincs`, `lean_xmss`, `lean_vm` (stable prover) |
| License | MIT OR Apache-2.0 |
| Rust edition | 2024 (upstream workspace) |

Cargo git dependencies use the commit rev, and `Cargo.lock` records the
resolved graph. `main` and implicit profile changes are not followed.

### Protocol profile

- Hash: Keccak-256 truncated to `n = 16` bytes.
- leanSPHINCS: FORS 24 trees of height 10; WOTS+C `w = 2`, `v = 64`,
  digit sum `T = 128`; hypertree heights 8/8/10; lifetime at most `2^30`
  messages per key; signature 7740 bytes.
- leanXMSS: WOTS+C `w = 2`, `v = 58`, digit sum `T = 106`; two layers of
  height 16; lifetime `2^32` leaf indices; signature 2404 bytes with a
  little-endian `u32` leaf index prefix.
- leanVM: `PROTOCOL_VERSION` is read from the pinned crate; proofs and
  signatures interoperate only across the same pinned protocol version.
  The aggregate wire bytes are the upstream proof encoding; claims are a
  separate `(public key, message)` list.

These are the values exported by the pinned crates. Compile-time assertions
in Rust and fixture tests in Nim guard the constants; values are never shared
between profiles.

### API mapping

Nim follows the existing type-first style:

```nim
let sk = LeanSphincs.generateSecretKey()
let pk = LeanSphincs.publicKey(sk)
let sig = LeanSphincs.sign(root, sk)

var xsk = LeanXmss.generateSecretKey(store)
let xpk = LeanXmss.publicKey(xsk)
let xsig = LeanXmss.sign(root, xsk)

let proof = LeanVM.aggregate([], [LeanSphincsSignedMessage(...)])
doAssert LeanVM.verify(proof, [], [claim])
```

- leanSPHINCS is stateless: the secret key is a 32-byte seed and signing is
  deterministic. The message is exactly 32 bytes; no implicit SHA-256 or
  double hashing.
- leanXMSS signing requires a durable `LeanXmssStateStore`. A leaf index is
  reserved durably before the signature is produced and is never reused,
  even when signing fails. Sequential signing uses a `u64` high-water
  counter with `2^32` as the exhaustion sentinel; explicit signing uses a
  chunked used-index bitmap. Mixing the two modes for one key is rejected.
- leanVM takes raw signed messages and/or previously verified child
  aggregates. Claims are canonicalized (sorted by public key, then message;
  duplicates collapse). Verification returns `bool`; API misuse raises
  `ValueError`, matching existing schemes.

### FFI and archive layout

The C ABI follows existing conventions: `ptr uint8` + `csize_t` + `cint`
status, `bytesPtr`/`raiseRustCryptoStatus`, caller-owned fixed buffers, and
opaque Rust handles for expanded XMSS keys and proofs. Every `extern "C"`
entry is wrapped in `catch_unwind`. Status numbers keep their existing
values; `29..32` are appended for leaf reuse, exhaustion, state persistence,
and version mismatch.

New archives are optional: `lean_sphincs`, `lean_xmss`, `lean_vm`. The Nim
umbrella exposes them only with `-d:rustcryptoLean`; importing a scheme
module directly is also opt-in. ADR-0097's single staging build and object
provenance split is unchanged, so unused schemes do not leak into an
executable that does not import them.

Cargo features: `lean-sphincs`, `lean-xmss`, `lean-vm`, and
`lean-vm-verify-only` (currently the same graph; see limitations). `full`
does not enable them, preserving existing full/minimal/Plonky3 profiles and
wasm builds.

### Target matrix

| Target | leanSPHINCS | leanXMSS | leanVM |
|---|---|---|---|
| Linux x86_64 | supported | supported | supported |
| macOS arm64 | supported | supported | supported |
| wasm32-unknown-unknown | not supported | not supported | not supported |
| wasm32-wasip1 | not supported | not supported | not supported |

The pinned crates and the stable prover are evaluated on native targets first.
WASM support needs a separate no_std/entropy/state-storage evaluation and is
not claimed. Linux x86_64 is exercised by this branch's Rust and Nim tests.
macOS arm64 uses the same source and is part of the release build matrix, but
was not available in the development environment for runtime measurement.

### Security assumptions and limitations

- leanVM is experimental and not production-ready. This wrapper does not
  assert PQAI security, consensus compatibility, or Ethereum mainnet
  readiness.
- The leanXMSS public claim is `(public key, message)`; the leaf index is
  not part of the aggregate claim. A proof does not by itself prove an
  EIP-8530 leaf mapping or slashing policy. Callers that need leaf policy
  must carry it as a separate statement until upstream defines one.
- Sequential XMSS signing is not a consensus client. Protocol leaf mapping
  and slashing are out of scope.
- General file stores cannot detect restoration of an older backup. State
  loss fails closed and requires key rotation; it is not hidden behind
  automatic reinitialization.
- The prover pool is process-wide, one proof at a time; fork-after-setup is
  rejected. OOM/abort is not recoverable through `catch_unwind` and is
  documented as a process failure.
- `lean-vm-verify-only` is reserved. The pinned `lean_vm` crate currently
  pulls the prover graph, so no size reduction is claimed.
- Secret zeroization is best effort. Nim copies and GC are not guaranteed to
  erase key material; seed export is an explicit operation.

## Consequences

- Consumers must explicitly opt in by Cargo feature, archive bundle, and Nim
  import/define.
- Existing baselines and archives are unchanged.
- The wrappers must be revisited when upstream changes the protocol version,
  claim encoding, or claimed production readiness.
