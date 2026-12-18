//! Single-instance migration of the retired Halo2 KZG/BN254 single fixture
//! (preserved only as an inert rejection vector under `tests/inert_negative/`).
//!
//! Legacy statement (over BN254 `Fr`): one advice cell assigned the witness
//! value `x` with equality enabled and constrained to instance column 0 value
//! 0.  This circuit restates the same logical relation over Pasta `Fp`:
//!
//! - witness: one canonical 32-byte big-endian `Fp` value `x`,
//! - public instances: instance column 0 with one value `[x]`,
//! - constraint: advice cell row 0 assigned `x` and constrained to instance 0.
//!
//! The layout is deterministic (`without_witnesses()` returns `Self::default()`).

use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::pasta::Fp;
use halo2_proofs::plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Instance};
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::decode_field;
use rust_crypto_ffi::zakura::external::{ApprovedCircuit, ExternalCircuitProfile};
use rust_crypto_ffi::zakura::profile::{DIGEST_LEN, FIELD_LEN};

/// Application-owned external circuit id.
pub const CIRCUIT_ID: u32 = 0x2_1001;

/// Application-owned circuit version.  The single statement stays at revision 1.
pub const CIRCUIT_VERSION: u32 = 1;

/// Circuit name recorded in the profile.
pub const NAME: &str = "halo2-kzg-single-ipa-migration";

/// Smallest accepted `k`.
pub const MIN_K: u32 = 8;

/// Largest accepted `k`.
pub const MAX_K: u32 = 10;

/// Exact witness length: one canonical big-endian `Fp`.
pub const WITNESS_LEN: usize = FIELD_LEN;

/// One public column with one value.
pub const INSTANCE_COLUMNS: &[usize] = &[1];

/// App-owned digest binding this circuit id/version/layout.
pub const CIRCUIT_DIGEST: [u8; DIGEST_LEN] = [0xA1; DIGEST_LEN];

/// Single advice value constrained to one public instance value.
#[derive(Clone, Debug, Default)]
pub struct SingleInstanceCircuit {
    x: Value<Fp>,
}

impl SingleInstanceCircuit {
    /// Builds a witnessed instance from a decoded field element.
    pub fn new(x: Fp) -> Self {
        Self { x: Value::known(x) }
    }
}

/// Deterministic layout for [`SingleInstanceCircuit`].
#[derive(Clone, Debug)]
pub struct SingleConfig {
    advice: Column<Advice>,
    instance: Column<Instance>,
}

impl Circuit<Fp> for SingleInstanceCircuit {
    type Config = SingleConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let advice = meta.advice_column();
        let instance = meta.instance_column();
        meta.enable_equality(advice);
        meta.enable_equality(instance);
        Self::Config { advice, instance }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let cell = layouter.assign_region(
            || "single value",
            |mut region| region.assign_advice(|| "x", config.advice, 0, || self.x),
        )?;
        layouter.constrain_instance(cell.cell(), config.instance, 0)
    }
}

impl ApprovedCircuit for SingleInstanceCircuit {
    const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
        CIRCUIT_ID,
        CIRCUIT_VERSION,
        NAME,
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
