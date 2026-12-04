//! leanVM recursive signature aggregation facade.
//!
//! This module wraps the pinned upstream `lean_vm` crate (leanEthereum/leanVM
//! rev `22bd46aead59bfc675d197624bd05dc44e4f3200`, the `bindings-v0.20.0`
//! comparison baseline). The opt-in `lean-vm` feature keeps it out of the
//! default build; it is native-only in this release.
//!
//! An aggregate is a proof over the claims it covers: `(public key, message)`
//! pairs for leanXMSS and leanSPHINCS. The proof travels without its claims, so
//! a verifier must supply the claims it expects. Proofs and claims are
//! serialized separately:
//!
//! - proof bytes are exactly the upstream `AggregateProof` wire format;
//! - claims are 64-byte `public_key || message` records.
//!
//! ## Profile and version checks
//!
//! Upstream proof bytes do **not** carry a profile, protocol version, scheme
//! tag or claim list. The pinned `PROTOCOL_VERSION` (and the pinned crate rev
//! plus the frozen record layouts in `lib.rs`) define the only supported
//! profile. A verifier therefore cannot detect a proof made under a different
//! upstream profile/version from the bytes alone: callers must keep the pinned
//! profile, and a future incompatible upstream revision must be introduced as a
//! new Rust archive/API rather than mixed into this one. What *is* enforced
//! here: canonical claim lists, exact proof length bounds, strict decoding
//! (truncated/oversized/trailing-byte proofs are rejected) and verification
//! against the supplied claims.
//!
//! `ffi.rs` owns every `#[no_mangle]` C ABI root.

pub mod ffi;
