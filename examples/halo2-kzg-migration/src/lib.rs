//! Experimental consumer example migrating the two legacy Halo2 KZG/BN254
//! fixtures to the Pasta `Fp`/Vesta IPA Zakura profile.
//!
//! Only the logical relations of the legacy statements are restated over the
//! Pasta `Fp` field with fresh values/keys/proofs.  Legacy `Fr` bytes, SRS,
//! verifying keys, proofs and instances are never converted or reinterpreted.
//!
//! - [`single::SingleInstanceCircuit`] (`0x2_1001`): one witness value `x`
//!   constrained to one public instance value.
//! - [`multi::MultiInstanceCircuit`] (`0x2_1002` version 2): the shared
//!   256-row common multi statement over Pasta `Fp` with `b[r] = 2 * a[r]`,
//!   `a[r+1] = a[r] + 1` on rows `0..254` (no row-255 wraparound), in-circuit
//!   16-bit unsigned range on `a[r]` via 16 boolean bits plus recomposition,
//!   and two instance columns of two values each binding rows 0 and 1.
//!
//! The C ABI roots are emitted by [`ffi`].  This crate is a consumer only and
//! does not modify `rustcrypto-ffi`.

pub mod ffi;
pub mod multi;
pub mod single;
