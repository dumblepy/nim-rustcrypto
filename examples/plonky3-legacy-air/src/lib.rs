//! Fixed v1 Plonky3 compatibility package.
//!
//! This crate preserves the former `plonky3-legacy` feature as an independent,
//! unpublished Cargo package. It owns the fixed v1 AIRs, registry, envelopes,
//! fixtures, examples and C ABI symbols. The normal `rustcrypto-ffi` library
//! contains only the generic AIR framework and does not depend on this crate.
//!
//! The v1 wire format (`0x5033_0001` revision 1) is intentionally distinct
//! from the application profile r1 wire (`0x5033_0003` revision 1,
//! `RCP3PRF2` / `RCP3PUB2`). The two are never mixed.

pub mod air;
pub mod chain;
pub mod composite;
pub mod ffi;
#[doc(hidden)]
pub mod fixtures;
pub mod gadget;
pub mod hash;
pub mod legacy_codec;
pub mod merkle;
pub mod merkle1;
pub mod profile;
pub mod registry;
pub mod uint;

#[cfg(all(test, not(feature = "verify-only")))]
mod codec_fixture_tests;
#[cfg(test)]
mod codec_fuzz_tests;
#[cfg(test)]
mod constraint_tests;
#[cfg(test)]
mod e2e_tests;
#[cfg(test)]
mod upstream_refactor_tests;

// The library owns the generic engine, codec, error type, configuration and
// reusable integer/sponge gadgets. These aliases keep the moved v1 modules on
// the public library API without copying generic code.
pub use rust_crypto_ffi::plonky3::{
    application_hash, application_uint, codec, config, engine, error, security,
};

pub(crate) use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT, RUSTCRYPTO_ERR_INVALID_LENGTH,
    RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
    RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT, RUSTCRYPTO_ERR_INVALID_WITNESS,
    RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA, RUSTCRYPTO_ERR_NULL_OUTPUT,
    RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_PANIC, RUSTCRYPTO_ERR_RANDOM_FAILED,
    RUSTCRYPTO_ERR_RESOURCE_LIMIT, RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
    RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_OK,
};

pub use profile::*;
