//! Migration of the legacy PLONK/BN254 addition statement to Pasta `Fp`/Vesta
//! IPA (`0x2_2001`, version 1).
//!
//! Legacy source relation (over BN254 `Fr`, genshi 4-wire PLONKish): public
//! input `c = 8` with witness `a = 3`, `b = 5` satisfying `a + b = c`.
//! This circuit restates the same logical relation over Pasta `Fp`:
//!
//! - witness (64 bytes): canonical 32-byte big-endian `a` || canonical
//!   32-byte big-endian `b` via [`decode_field`]; wrong length or noncanonical
//!   values are rejected.
//! - public instances: one column `[1]` with one value `c`.
//! - row 0 gate: `a + b - c = 0`.
//! - row 1 copies `a`, `b`, and `c` from row 0 (`constrain_equal` via
//!   `copy_advice`) and enables a second reuse gate `a_copy + b_copy - c_copy
//!   = 0`, so `a` is genuinely reused in another gate.
//!
//! The layout is deterministic (`without_witnesses()` returns
//! `Self::default()`). The honest fixture is `a = 3`, `b = 5`, `c = 8`.

use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::pasta::Fp;
use halo2_proofs::plonk::{
    Advice, Circuit, Column, ConstraintSystem, Error, Instance, Selector,
};
use halo2_proofs::poly::Rotation;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::decode_field;
use rust_crypto_ffi::zakura::external::{ApprovedCircuit, ExternalCircuitProfile};
use rust_crypto_ffi::zakura::profile::{DIGEST_LEN, FIELD_LEN};

/// Application-owned external circuit id.
pub const CIRCUIT_ID: u32 = 0x2_2001;

/// Application-owned circuit version.
pub const CIRCUIT_VERSION: u32 = 1;

/// Circuit name recorded in the profile.
pub const NAME: &str = "plonk-bn254-add-ipa-migration";

/// Smallest accepted `k`.
pub const MIN_K: u32 = 8;

/// Largest accepted `k`.
pub const MAX_K: u32 = 10;

/// Exact witness length: two canonical big-endian `Fp` values.
pub const WITNESS_LEN: usize = 2 * FIELD_LEN;

/// One public column with one value `c`.
pub const INSTANCE_COLUMNS: &[usize] = &[1];

/// Exact canonical framing bytes hashed for [`CIRCUIT_DIGEST`]. Contains NUL
/// (`\0`) separators and no trailing newline.
pub const DIGEST_FRAMING: &str = "rustcrypto-zakura-external-circuit-v2\0plonk-bn254-add-ipa-migration\0id=0x2_2001\0version=1\0scheme=zakura-vesta-ipa\0curve=vesta\0field=pasta-fp\0transcript=blake2b-challenge255\0k=8..=10\0witness=canonical-fp-be32-a||canonical-fp-be32-b\0instance-columns=1\0constraints=row0-add-gate-a+b-c=0;copy-a-row0-to-row1;row1-reuse-add-gate-copied-a+b-c=0;public-c";

/// App-owned digest binding this circuit id/version/layout/constraints.
/// SHA-256 of [`DIGEST_FRAMING`] (verified in tests).
pub const CIRCUIT_DIGEST: [u8; DIGEST_LEN] = [
    0x09, 0xe7, 0x86, 0xb5, 0x62, 0xd8, 0xf9, 0x32, 0xac, 0xaa, 0x54, 0xac, 0x31, 0xaa, 0xab, 0x7e,
    0x25, 0x69, 0x9c, 0x53, 0x85, 0xa1, 0x39, 0xe2, 0x08, 0x0c, 0xa6, 0x0b, 0x91, 0x54, 0x9e, 0x50,
];

/// Witnessed addition circuit `c = a + b` with a copy-constraint reuse gate.
#[derive(Clone, Debug, Default)]
pub struct AddCircuit {
    a: Value<Fp>,
    b: Value<Fp>,
}

impl AddCircuit {
    /// Builds a witnessed instance from decoded field elements `a` and `b`.
    pub fn new(a: Fp, b: Fp) -> Self {
        Self {
            a: Value::known(a),
            b: Value::known(b),
        }
    }
}

/// Deterministic layout for [`AddCircuit`]. Fields are public so
/// constraint-level tests can reuse the exact same constraint system with
/// adversarial traces.
#[derive(Clone, Debug)]
pub struct AddConfig {
    pub advice_a: Column<Advice>,
    pub advice_b: Column<Advice>,
    pub advice_c: Column<Advice>,
    pub instance: Column<Instance>,
    pub s_add: Selector,
    pub s_reuse: Selector,
}

impl Circuit<Fp> for AddCircuit {
    type Config = AddConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let advice_a = meta.advice_column();
        let advice_b = meta.advice_column();
        let advice_c = meta.advice_column();
        let instance = meta.instance_column();
        for column in [advice_a, advice_b, advice_c] {
            meta.enable_equality(column);
        }
        meta.enable_equality(instance);
        let s_add = meta.selector();
        let s_reuse = meta.selector();

        meta.create_gate("addition a + b = c", |meta| {
            let s = meta.query_selector(s_add);
            let a = meta.query_advice(advice_a, Rotation::cur());
            let b = meta.query_advice(advice_b, Rotation::cur());
            let c = meta.query_advice(advice_c, Rotation::cur());
            vec![s * (a + b - c)]
        });
        meta.create_gate("reuse copied a in second addition gate", |meta| {
            let s = meta.query_selector(s_reuse);
            let a = meta.query_advice(advice_a, Rotation::cur());
            let b = meta.query_advice(advice_b, Rotation::cur());
            let c = meta.query_advice(advice_c, Rotation::cur());
            vec![s * (a + b - c)]
        });
        Self::Config {
            advice_a,
            advice_b,
            advice_c,
            instance,
            s_add,
            s_reuse,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let a_value = self.a;
        let b_value = self.b;
        let c_value = a_value
            .zip(b_value)
            .map(|(a, b)| a + b);

        let (c0, _a1, _b1, _c1) = layouter.assign_region(
            || "add witness and copy reuse",
            |mut region| {
                config.s_add.enable(&mut region, 0)?;
                let a0 = region.assign_advice(|| "a", config.advice_a, 0, || a_value)?;
                let b0 = region.assign_advice(|| "b", config.advice_b, 0, || b_value)?;
                let c0 = region.assign_advice(|| "c", config.advice_c, 0, || c_value)?;

                config.s_reuse.enable(&mut region, 1)?;
                let a1 = a0.copy_advice(|| "a copy", &mut region, config.advice_a, 1)?;
                let b1 = b0.copy_advice(|| "b copy", &mut region, config.advice_b, 1)?;
                let c1 = c0.copy_advice(|| "c copy", &mut region, config.advice_c, 1)?;
                Ok((c0, a1, b1, c1))
            },
        )?;
        let _ = (_a1, _b1, _c1);
        layouter.constrain_instance(c0.cell(), config.instance, 0)
    }
}

impl ApprovedCircuit for AddCircuit {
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
        let a = decode_field(&witness[..FIELD_LEN])?;
        let b = decode_field(&witness[FIELD_LEN..])?;
        Ok(Self::new(a, b))
    }
}
