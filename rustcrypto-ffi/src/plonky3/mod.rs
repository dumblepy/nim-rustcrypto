//! Plonky3 transparent STARK profile (Phase 0 selected configuration).
//!
//! This module is gated behind the `plonky3` Cargo feature. It exposes a
//! deliberately small, fixed profile: Goldilocks base field, quintic binomial
//! extension challenge field, Poseidon2 width 12, and the Plonky3 hiding FRI
//! PCS. The verifier only accepts the compile-time registered AIRs below.
//!
//! The profile is **experimental**. It has not been independently audited and
//! must not be enabled for mainnet asset custody.

pub mod air;
pub mod application;
pub mod application_ffi;
pub mod application_hash;
pub mod application_merkle;
pub mod application_uint;
pub mod descriptor;
pub mod chain;
pub mod codec;
pub mod composite;
pub mod config;
pub mod engine;
#[cfg(test)]
mod codec_fuzz_tests;
#[cfg(test)]
mod constraint_tests;
#[cfg(test)]
mod e2e_tests;
#[cfg(test)]
mod upstream_refactor_tests;
pub mod ffi;
#[doc(hidden)]
pub mod fixtures;
pub mod gadget;
pub mod hash;
pub mod merkle;
pub mod merkle1;
pub mod profile;
pub mod registry;
pub mod security;
pub mod uint;

pub use profile::*;
