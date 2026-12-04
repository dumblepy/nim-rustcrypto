# leanXMSS (stateful post-quantum signatures)

`rustcrypto/algorithm/lean_xmss` wraps the `lean_xmss` crate pinned at
leanEthereum/leanVM `bindings-v0.20.0`
(`22bd46aead59bfc675d197624bd05dc44e4f3200`). It is **experimental and
opt-in**.

## Profile

| Item | Value |
|---|---|
| Hash | Keccak-256 truncated to 16 bytes |
| One-time signature | WOTS+C, `w = 2`, `v = 58`, digit sum 106 |
| Trees | two XMSS layers of height 16 |
| Message | exactly 32 bytes |
| Public key | 32 bytes |
| Signature | 2404 bytes (little-endian leaf index first) |
| Lifetime | `2^32` leaf indices |

Each leaf index must sign at most one message. Signing two different messages
at the same index exposes chain values and allows forgery at that index.

## Durable state store

The high-level API refuses to sign without `LeanXmssStateStore`:

```nim
import rustcrypto/algorithm/lean_xmss

let store = openStateStore("/var/lib/my-node/lean-xmss")
var sk = LeanXmss.generateSecretKey(store)
let pk = LeanXmss.publicKey(sk)
let sig = LeanXmss.sign(root, sk)          # sequential mode
# or: let sig = LeanXmss.signAt(root, sk, protocolLeaf) # explicit mode
```

Guarantees:

- The leaf index is reserved durably (`fsync`) **before** the signature is
  produced. A crash after reservation never reuses the index.
- Sequential mode uses a `u64` high-water counter; `2^32` is the exhaustion
  sentinel and further signing raises `ValueError`.
- Explicit mode uses a chunked used-index bitmap (65536 bits per bucket) and
  rejects any reused index.
- The mode is fixed by the first signing call; mixing sequential and explicit
  signing for one key raises `ValueError`.
- `flock` serializes processes and threads sharing one store directory.
- The store key identity is the profile plus the canonical public key. A
  mismatched seed, missing/corrupt metadata, or a replaced store fails closed;
  it never reinitializes a key.
- `cacheToBytes` / `secretKeyFromCache` round-trip the upstream expanded-key
  tree cache. The cache is public data, not a signing history.

General file stores cannot detect restoring an older backup. If an older
snapshot is restored, indices may be reused. Treat loss of state as key
compromise: stop signing and rotate the key.

## API notes

- `LeanXmssSecretKey` is non-copyable and owns an opaque Rust handle. `close`
  and the destructor are idempotent.
- `leafIndex(signature)` exposes the encoded index.
- `verify` checks cryptographic validity; `verifyAt` additionally checks the
  expected leaf index.
- `secretKeyToSeed` is an explicit, documented export. There is no automatic
  `$`/logging of secret material.

## Scope

EIP-8530 protocol leaf mapping and slashing policy are the caller's
responsibility. A generic sequential signer is not a consensus client.
