# leanVM (recursive signature aggregation)

`rustcrypto/algorithm/lean_vm` wraps the `lean_vm` crate pinned at
leanEthereum/leanVM `bindings-v0.20.0`
(`22bd46aead59bfc675d197624bd05dc44e4f3200`). It is **experimental and
opt-in**, and upstream does not consider it production-ready.

## What it does

An aggregate proves that each listed public key signed its 32-byte message.
The encoded aggregate is the proof **alone**; claims travel separately:

- `claim = (public key, message)`
- `LeanXmssSignedMessage = (claim, signature)` for raw XMSS inputs
- `LeanSphincsSignedMessage = (claim, signature)` for raw SPHINCS inputs
- child aggregates can be merged, up to 16 children
- claims are canonicalized: sorted by public key then message, duplicates
  collapse to one

```nim
import rustcrypto/algorithm/lean_vm

LeanVM.setup(0) # once per process; 0 = one thread per core
let proof = LeanVM.aggregate([], [LeanSphincsSignedMessage(claim: claim, signature: sig)])
doAssert LeanVM.verify(proof, [], [claim])
let verified = LeanVM.verifyAggregate(proof, [], [claim])
let merged = LeanVM.merge([verified])
let bytes = merged.toBytes() # proof bytes, no claims
let received = LeanVM.fromBytes(bytes, [], [claim]) # verifies before returning
```

## Proof format

The bytes are the upstream leanVM proof encoding. The wrapper does not add an
Ethereum envelope and does not use serde/bincode as a public format. Decoding
rejects truncated input, trailing bytes, wrong claim counts, and proofs larger
than 64 MiB. Protocol version compatibility is reported by
`LeanVM.protocolVersion()`; proofs from another pinned profile must not be
mixed.

## Resource limits

- At most 16 child aggregates.
- At most `2^20` claims per proof.
- Proof bytes at most 64 MiB.
- Proving is process-wide and serialized; `setup` fixes the thread count.
- Fork after setup is rejected. OOM/abort is a process failure, not a
  recoverable `ValueError`.

Proving is expensive (setup plus tens of seconds for a single signature on a
small machine). The stable prover is the correctness baseline.

## Security notes

- The aggregate claim is `(public key, message)`. It does not bind the XMSS
  leaf index, so it does not prove an EIP-8530 leaf policy. Do not claim leaf
  policy is proven until a statement for it exists.
- Validator weight, signer sets, and consensus rules are application logic.
- `lean-vm-verify-only` is reserved; the pinned crate currently links the
  prover graph, so no verifier-only size reduction is claimed.
- Native Linux x86_64 and macOS arm64 are the initial targets. WASM is not
  claimed for leanVM.
