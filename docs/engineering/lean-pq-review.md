# leanPQ internal review (branch 106)

This is an internal review of the opt-in leanEthereum surface. It is **not** a
third-party audit and must not be presented as one.

## Scope reviewed

- `rustcrypto-ffi/src/lean_sphincs.rs`
- `rustcrypto-ffi/src/lean_xmss.rs`
- `rustcrypto-ffi/src/lean_vm/{mod,ffi}.rs`
- `src/rustcrypto/algorithm/{lean_sphincs,lean_xmss,lean_vm}.nim`
- `src/rustcrypto/algorithm/ffi/{lean_sphincs,lean_xmss,lean_vm}.nim`
- `tools/archives.json`, Cargo features, resolver/link registration
- tests, CI, release staging, docs and ADR-0106

## Checklist

| Requirement | Evidence |
|---|---|
| Upstream pin, license, profile, wire format recorded | ADR-0106, `Cargo.lock` |
| No custom crypto/proof system | Thin wrappers over `lean_sphincs`, `lean_xmss`, `lean_vm` |
| C ABI only (pointers/lengths/int/opaque handles) | `*_Raw` declarations, no Rust types in Nim |
| Panics do not cross FFI | `catch_unwind` on every extern entry; malformed-input tests |
| Caller owns fixed buffers | `output_buffer`/`fixed_input`; no Rust allocation handed to Nim |
| Opaque handles + idempotent destroy | Global live-handle registry in both XMSS and VM |
| Exact lengths and NULL checks | Rust unit tests for wrong length/null/short output |
| Message is exactly 32 bytes, no implicit hash | FFI length check, Nim strict decoders, KAT |
| XMSS leaf reserved before signing | `reserveAuto`/`reserveExplicit` write+fsync before `sign` |
| No leaf reuse / exhaustion | explicit bitmap, u64 counter, sentinel `2^32`, tests |
| Cross-process exclusion | `flock`; fork-based reservation tests |
| Crash before signing still consumes | `reserveLeafForTest` test |
| Cache import checks root | upstream `from_cache_bytes` + public-key check |
| Claims canonicalized and separate from proof bytes | sorted/deduped Rust claims; `toBytes` proof-only |
| Untrusted proof cannot become verified silently | `fromBytes`/`verifyAggregate` verify first |
| Empty aggregate rejected, child bound enforced | Rust/Nim tests |
| Unused schemes do not reach final binaries | `nm` on SHA-256-only and SPHINCS-only binaries |
| Default profiles unchanged | default Rust 314 tests; default bundle 31 algorithms; default wasm builds |
| Docs/examples/benchmarks | `docs/lean-*.md`, `examples/lean-pq/`, engineering record |

## Findings

1. **Snapshot rollback is not detectable** by a general filesystem store. The
   module documents this; a test pins the behavior. Operators must rotate the
   key after restoring an old backup. The store only fails closed on missing or
   corrupt state.
2. **leanVM claim does not bind the XMSS leaf index.** EIP-8530 leaf policy is
   outside the current upstream claim. The wrapper does not claim otherwise.
3. **Verifier-only is not smaller yet.** `lean-vm-verify-only` keeps the pinned
   prover dependency graph; no size claim is made.
4. **WASM is unsupported for leanPQ.** Default wasm builds are unchanged, and
   lean is gated to native targets. Attempting to link a lean module on wasm
   fails at manifest resolution rather than silently succeeding.
5. **No external audit.** Upstream marks leanVM as not production-ready.

## Verdict

The wrapper meets the branch's functional and state-safety requirements. It
remains experimental and must not be described as production-ready or as a
complete anti-rollback solution.

## Environment caveat

Linux x86_64 was exercised end-to-end. macOS arm64 is configured in the release
workflow and uses the same source, but was not available in this development
environment for runtime verification. WASM is deliberately unsupported.
