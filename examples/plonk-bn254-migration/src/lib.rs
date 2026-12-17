//! Experimental consumer example migrating the three legacy PLONK/BN254
//! statements to the Pasta `Fp`/Vesta IPA Zakura profile.
//!
//! Only the logical relations of the legacy statements are restated over the
//! Pasta `Fp` field with fresh values, keys, and proofs. Legacy BN254 `Fr`
//! bytes, KZG SRS, verifying keys, proofs, and public inputs are never
//! converted, reduced, or reinterpreted.
//!
//! - [`add::AddCircuit`] (`0x2_2001` version 1): private `a`, `b`; public
//!   `c = a + b`, with an explicit copy constraint reusing `a` in a second
//!   gate.
//! - [`mul_add::MulAddCircuit`] (`0x2_2002` version 1): private `a`, `b`;
//!   public `c = a * b + a`, with copy constraints reusing `a` and the product
//!   `m` in a second gate.
//! - [`u128_conservation::U128ConservationCircuit`] (`0x2_2003` version 1):
//!   private four little-endian u128 amounts `in0 || in1 || out0 || out1`;
//!   public `[total_in, total_out]` in one two-value instance column; 16-bit
//!   limb decomposition/range checks, checked 8-limb addition with boolean
//!   carries and zero overflow carry, plus `total_in == total_out` conservation.
//!
//! The C ABI roots are emitted by [`ffi`]. This crate is a consumer only and
//! does not modify `rustcrypto-ffi`.

pub mod add;
pub mod ffi;
pub mod mul_add;
pub mod u128_conservation;
