//! Experimental consumer example migrating the two legacy Halo2 KZG/BN254
//! fixtures to the Pasta `Fp`/Vesta IPA Zakura profile.
//!
//! Only the logical relations of the legacy statements are restated over the
//! Pasta `Fp` field with fresh values/keys/proofs.  Legacy `Fr` bytes, SRS,
//! verifying keys, proofs and instances are never converted or reinterpreted.
//!
//! - [`single::SingleInstanceCircuit`] (`0x2_1001`): one witness value `x`
//!   constrained to one public instance value.
//! - [`multi::MultiInstanceCircuit`] (`0x2_1002`): 256 rows over two advice
//!   columns with `advice0[r] = start + r`, `advice1[r] = 2 * advice0[r]`,
//!   a next-row arithmetic-progression gate, and two instance columns of two
//!   values each binding rows 0 and 1.
//!
//! The C ABI roots are emitted by [`ffi`].  This crate is a consumer only and
//! does not modify `rustcrypto-ffi`.

pub mod ffi;
pub mod multi;
pub mod single;
