//! Plonky3 transparent STARK profile (Phase 0 selected configuration).
//!
//! This module is gated behind the `plonky3` Cargo feature. It exposes a
//! deliberately small, fixed profile: Goldilocks base field, quintic binomial
//! extension challenge field, Poseidon2 width 12, and the Plonky3 hiding FRI
//! PCS.
//!
//! The normal build contains the generic AIR framework: the typed engine,
//! descriptor application frontend, bounded body codec, reusable gadgets and
//! the profile constants. The fixed v1 AIR registry, legacy envelopes, legacy
//! C ABI and fixtures are opt-in behind `plonky3-legacy` so library consumers
//! do not compile or link sample statements.
//!
//! The profile is **experimental**. It has not been independently audited and
//! must not be enabled for mainnet asset custody.

#[cfg(feature = "plonky3-legacy")]
pub mod air;
pub mod application;
pub mod application_ffi;
pub mod application_hash;
pub mod application_merkle;
pub mod application_uint;
#[cfg(feature = "plonky3-legacy")]
pub mod chain;
pub mod codec;
#[cfg(feature = "plonky3-legacy")]
#[cfg(test)]
mod codec_fuzz_tests;
#[cfg(feature = "plonky3-legacy")]
pub mod composite;
pub mod config;
#[cfg(feature = "plonky3-legacy")]
#[cfg(test)]
mod constraint_tests;
pub mod descriptor;
#[cfg(feature = "plonky3-legacy")]
#[cfg(test)]
mod e2e_tests;
pub mod engine;
pub mod error;
#[cfg(feature = "plonky3-legacy")]
pub mod ffi;
#[cfg(feature = "plonky3-legacy")]
#[doc(hidden)]
pub mod fixtures;
#[cfg(feature = "plonky3-legacy")]
pub mod gadget;
pub mod hash;
#[cfg(feature = "plonky3-legacy")]
pub mod legacy_codec;
#[cfg(feature = "plonky3-legacy")]
pub mod merkle;
#[cfg(feature = "plonky3-legacy")]
pub mod merkle1;
pub mod profile;
#[cfg(feature = "plonky3-legacy")]
pub mod registry;
pub mod security;
#[cfg(feature = "plonky3-legacy")]
pub mod uint;
#[cfg(feature = "plonky3-legacy")]
#[cfg(test)]
mod upstream_refactor_tests;

pub use profile::*;
