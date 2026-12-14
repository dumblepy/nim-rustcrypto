//! Experimental external Pasta circuit for the Zakura namespace.
//!
//! This crate is a consumer example only.  It does **not** modify
//! `rustcrypto-ffi` and registers its circuit at compile time through
//! [`rust_crypto_ffi::zakura::external::ApprovedCircuit`], so no circuit code is
//! ever loaded from bytes.
//!
//! The demonstration circuit is `y = x^2` over the Pasta base field `Fp`:
//!
//! - one private witness `x` (canonical 32-byte big-endian `Fp`),
//! - one public instance `y`,
//! - one selector gate `s * (x * x - y)` binding the advice rows,
//! - `without_witnesses()` returns the same deterministic layout.
//!
//! Upstream `zakura-halo2-proofs` 4.0.0 has no public VK/PK serialization, so
//! the adapter keeps prepared keys in a bounded in-process handle table.  This
//! example therefore has no persistent key artifacts.

pub mod ffi;
pub mod prf;
pub mod two_path_u128;
pub mod two_path_u128_prf;

use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::pasta::Fp;
use halo2_proofs::plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Instance, Selector};
use halo2_proofs::poly::Rotation;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::decode_field;
use rust_crypto_ffi::zakura::external::{ApprovedCircuit, ExternalCircuitProfile};
use rust_crypto_ffi::zakura::profile::{DIGEST_LEN, FIELD_LEN};

/// Application-owned external circuit id.  Must be `>= 0x1_0000` so it can
/// never shadow a built-in circuit.
pub const CIRCUIT_ID: u32 = 0x2_0001;

/// Application-owned circuit version.  The external adapter currently accepts
/// exactly `1`.
pub const CIRCUIT_VERSION: u32 = 1;

/// Smallest accepted `k`.  The circuit uses two advice rows, so `k = 8` leaves
/// ample room for blinding rows.
pub const MIN_K: u32 = 8;

/// Largest accepted `k` for this example.
pub const MAX_K: u32 = 10;

/// Exact witness length: one canonical big-endian `Fp`.
pub const WITNESS_LEN: usize = FIELD_LEN;

/// One public column with one value (`y`).
pub const INSTANCE_COLUMNS: &[usize] = &[1];

/// App-owned digest binding this circuit id/version/layout.  It is not part of
/// the wire envelope; pin it out of band in a real deployment.
pub const CIRCUIT_DIGEST: [u8; DIGEST_LEN] = [0x5a; DIGEST_LEN];

/// `y = x^2` over `Fp`.
#[derive(Clone, Debug, Default)]
pub struct SquareCircuit {
    x: Value<Fp>,
}

impl SquareCircuit {
    /// Builds a witnessed instance from a decoded field element.
    pub fn new(x: Fp) -> Self {
        Self { x: Value::known(x) }
    }
}

/// Deterministic layout for [`SquareCircuit`].
#[derive(Clone, Debug)]
pub struct SquareConfig {
    value: Column<Advice>,
    instance: Column<Instance>,
    s_square: Selector,
}

impl Circuit<Fp> for SquareCircuit {
    type Config = SquareConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let value = meta.advice_column();
        let instance = meta.instance_column();
        meta.enable_equality(value);
        meta.enable_equality(instance);
        let s_square = meta.selector();
        meta.create_gate("square", |meta| {
            let s = meta.query_selector(s_square);
            let x = meta.query_advice(value, Rotation::cur());
            let y = meta.query_advice(value, Rotation::next());
            vec![s * (x.clone() * x - y)]
        });
        Self::Config {
            value,
            instance,
            s_square,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let out_cell = layouter.assign_region(
            || "square",
            |mut region| {
                config.s_square.enable(&mut region, 0)?;
                region.assign_advice(|| "x", config.value, 0, || self.x)?;
                region.assign_advice(|| "y", config.value, 1, || self.x.map(|x| x * x))
            },
        )?;
        layouter.constrain_instance(out_cell.cell(), config.instance, 0)
    }
}

impl ApprovedCircuit for SquareCircuit {
    const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
        CIRCUIT_ID,
        CIRCUIT_VERSION,
        "square-fp",
        MIN_K,
        MAX_K,
        INSTANCE_COLUMNS,
        WITNESS_LEN,
        CIRCUIT_DIGEST,
    );

    fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError> {
        if witness.len() != WITNESS_LEN {
            return Err(ZakuraError::InvalidLength);
        }
        // Rejects noncanonical values at or above the `Fp` modulus.
        let x = decode_field(witness)?;
        Ok(Self::new(x))
    }
}
