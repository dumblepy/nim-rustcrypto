//! Migration of the legacy PLONKish mul-add statement to Pasta `Fp`/Vesta IPA
//! (`0x2_2002`, version 1).
//!
//! Legacy source relation (over BN254 `Fr`): private `a`, `b`; public
//! `c = a * b + a` with the copy constraint reusing `a` in a following gate.
//! This circuit restates the same logical relation over Pasta `Fp`:
//!
//! - witness (64 bytes): canonical 32-byte big-endian `a` || canonical
//!   32-byte big-endian `b` via [`decode_field`].
//! - public instances: one column `[1]` with one value `c`.
//! - row 0 gate: `a * b = m`.
//! - row 1 copies `a` to `a_copy` and `m` to `m_copy`, assigns `c`, and
//!   enables gate `m_copy + a_copy - c = 0`; `c` is constrained to instance 0.
//!
//! The layout is deterministic (`without_witnesses()` returns
//! `Self::default()`). The honest fixture is `a = 3`, `b = 5`, `c = 18`.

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
pub const CIRCUIT_ID: u32 = 0x2_2002;

/// Application-owned circuit version.
pub const CIRCUIT_VERSION: u32 = 1;

/// Circuit name recorded in the profile.
pub const NAME: &str = "plonk-bn254-muladd-ipa-migration";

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
pub const DIGEST_FRAMING: &str = "rustcrypto-zakura-external-circuit-v2\0plonk-bn254-muladd-ipa-migration\0id=0x2_2002\0version=1\0scheme=zakura-vesta-ipa\0curve=vesta\0field=pasta-fp\0transcript=blake2b-challenge255\0k=8..=10\0witness=canonical-fp-be32-a||canonical-fp-be32-b\0instance-columns=1\0constraints=row0-mul-gate-a*b-m=0;copy-a-m-to-row1;row1-add-gate-m_copy+a_copy-c=0;public-c";

/// App-owned digest binding this circuit id/version/layout/constraints.
/// SHA-256 of [`DIGEST_FRAMING`] (verified in tests).
pub const CIRCUIT_DIGEST: [u8; DIGEST_LEN] = [
    0x31, 0xd9, 0x38, 0x86, 0x5a, 0xd1, 0x6d, 0x1a, 0x86, 0xa8, 0xfd, 0x81, 0x68, 0x65, 0xa5, 0xe2,
    0xa2, 0x71, 0x38, 0x6c, 0x39, 0x12, 0x7e, 0x82, 0x88, 0xc9, 0x56, 0x8f, 0x80, 0x6c, 0x60, 0xc8,
];

/// Witnessed mul-add circuit `c = a * b + a` with copy-constraint reuse.
#[derive(Clone, Debug, Default)]
pub struct MulAddCircuit {
    a: Value<Fp>,
    b: Value<Fp>,
}

impl MulAddCircuit {
    /// Builds a witnessed instance from decoded field elements `a` and `b`.
    pub fn new(a: Fp, b: Fp) -> Self {
        Self {
            a: Value::known(a),
            b: Value::known(b),
        }
    }
}

/// Deterministic layout for [`MulAddCircuit`].
#[derive(Clone, Debug)]
pub struct MulAddConfig {
    pub advice_a: Column<Advice>,
    pub advice_b: Column<Advice>,
    pub advice_m: Column<Advice>,
    pub advice_c: Column<Advice>,
    pub instance: Column<Instance>,
    pub s_mul: Selector,
    pub s_add: Selector,
}

impl Circuit<Fp> for MulAddCircuit {
    type Config = MulAddConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let advice_a = meta.advice_column();
        let advice_b = meta.advice_column();
        let advice_m = meta.advice_column();
        let advice_c = meta.advice_column();
        let instance = meta.instance_column();
        for column in [advice_a, advice_b, advice_m, advice_c] {
            meta.enable_equality(column);
        }
        meta.enable_equality(instance);
        let s_mul = meta.selector();
        let s_add = meta.selector();

        meta.create_gate("product gate a * b = m", |meta| {
            let s = meta.query_selector(s_mul);
            let a = meta.query_advice(advice_a, Rotation::cur());
            let b = meta.query_advice(advice_b, Rotation::cur());
            let m = meta.query_advice(advice_m, Rotation::cur());
            vec![s * (a * b - m)]
        });
        meta.create_gate("mul-add gate m_copy + a_copy = c", |meta| {
            let s = meta.query_selector(s_add);
            let a = meta.query_advice(advice_a, Rotation::cur());
            let m = meta.query_advice(advice_m, Rotation::cur());
            let c = meta.query_advice(advice_c, Rotation::cur());
            vec![s * (m + a - c)]
        });
        Self::Config {
            advice_a,
            advice_b,
            advice_m,
            advice_c,
            instance,
            s_mul,
            s_add,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let a_value = self.a;
        let b_value = self.b;
        let m_value = a_value.zip(b_value).map(|(a, b)| a * b);
        let c_value = a_value.zip(b_value).map(|(a, b)| a * b + a);

        let c1 = layouter.assign_region(
            || "mul-add witness and copy reuse",
            |mut region| {
                config.s_mul.enable(&mut region, 0)?;
                let a0 = region.assign_advice(|| "a", config.advice_a, 0, || a_value)?;
                let _b0 = region.assign_advice(|| "b", config.advice_b, 0, || b_value)?;
                let m0 = region.assign_advice(|| "m", config.advice_m, 0, || m_value)?;

                config.s_add.enable(&mut region, 1)?;
                let _a1 = a0.copy_advice(|| "a copy", &mut region, config.advice_a, 1)?;
                let _m1 = m0.copy_advice(|| "m copy", &mut region, config.advice_m, 1)?;
                let c1 = region.assign_advice(|| "c", config.advice_c, 1, || c_value)?;
                Ok(c1)
            },
        )?;
        layouter.constrain_instance(c1.cell(), config.instance, 0)
    }
}

impl ApprovedCircuit for MulAddCircuit {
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
