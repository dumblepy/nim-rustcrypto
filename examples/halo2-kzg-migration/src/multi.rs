//! Multi-instance migration of `tests/fixtures/halo2_kzg_bn254_multi_v1.hex`.
//!
//! Legacy statement (over BN254 `Fr`): 256 rows over two advice columns and
//! two instance columns.  Advice column 0 held `1, 2, ...` (arithmetic
//! progression), advice column 1 held `2, 4, ...` (`advice1 = 2 * advice0`),
//! and rows 0/1 of both advice columns were constrained to the two public
//! values per instance column.  This circuit restates the same logical
//! relations over Pasta `Fp` with a witness `start`:
//!
//! - advice0 row `r = start + r` for `r = 0..255`,
//! - advice1 row `r = 2 * advice0 row r`,
//! - a selector gate enforces `advice1 = 2 * advice0` on all rows,
//! - a selector gate with next-row rotation enforces
//!   `advice0[r + 1] = advice0[r] + 1` on rows `0..=254`,
//! - advice0 rows 0/1 are constrained to instance column 0 values 0/1,
//! - advice1 rows 0/1 are constrained to instance column 1 values 0/1.
//!
//! For the fixture statement `start = 1`, instance column 0 is `[1, 2]` and
//! instance column 1 is `[2, 4]`.  The layout is independent of the witness
//! value and fits `k = 10` (1024 rows) including blinding rows.

use halo2_proofs::arithmetic::Field;
use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::pasta::Fp;
use halo2_proofs::plonk::{
    Advice, Circuit, Column, ConstraintSystem, Error, Expression, Instance, Selector,
};
use halo2_proofs::poly::Rotation;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::decode_field;
use rust_crypto_ffi::zakura::external::{ApprovedCircuit, ExternalCircuitProfile};
use rust_crypto_ffi::zakura::profile::{DIGEST_LEN, FIELD_LEN};

/// Application-owned external circuit id.
pub const CIRCUIT_ID: u32 = 0x2_1002;

/// Application-owned circuit version.  The external adapter accepts only `1`.
pub const CIRCUIT_VERSION: u32 = 1;

/// Circuit name recorded in the profile.
pub const NAME: &str = "halo2-kzg-multi-ipa-migration";

/// Smallest accepted `k` (256 constrained rows fit `2^10 = 1024` rows).
pub const MIN_K: u32 = 10;

/// Largest accepted `k`.
pub const MAX_K: u32 = 12;

/// Exact witness length: one canonical big-endian `Fp`.
pub const WITNESS_LEN: usize = FIELD_LEN;

/// Two public columns with two values each.
pub const INSTANCE_COLUMNS: &[usize] = &[2, 2];

/// Number of constrained rows.
pub const ROWS: usize = 256;

/// App-owned digest binding this circuit id/version/layout.
pub const CIRCUIT_DIGEST: [u8; DIGEST_LEN] = [0xB2; DIGEST_LEN];

/// Two advice columns over 256 rows with two two-value instance columns.
#[derive(Clone, Debug, Default)]
pub struct MultiInstanceCircuit {
    start: Value<Fp>,
}

impl MultiInstanceCircuit {
    /// Builds a witnessed instance from a decoded field element.
    pub fn new(start: Fp) -> Self {
        Self {
            start: Value::known(start),
        }
    }
}

/// Deterministic layout for [`MultiInstanceCircuit`].
#[derive(Clone, Debug)]
pub struct MultiConfig {
    advice0: Column<Advice>,
    advice1: Column<Advice>,
    instance0: Column<Instance>,
    instance1: Column<Instance>,
    s_relation: Selector,
    s_step: Selector,
}

impl Circuit<Fp> for MultiInstanceCircuit {
    type Config = MultiConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let advice0 = meta.advice_column();
        let advice1 = meta.advice_column();
        let instance0 = meta.instance_column();
        let instance1 = meta.instance_column();
        let s_relation = meta.selector();
        let s_step = meta.selector();

        for column in [advice0, advice1] {
            meta.enable_equality(column);
        }
        for column in [instance0, instance1] {
            meta.enable_equality(column);
        }

        meta.create_gate("advice1 is twice advice0", |meta| {
            let s = meta.query_selector(s_relation);
            let a = meta.query_advice(advice0, Rotation::cur());
            let b = meta.query_advice(advice1, Rotation::cur());
            vec![s * (b - a.clone() - a)]
        });

        meta.create_gate("advice0 arithmetic progression", |meta| {
            let s = meta.query_selector(s_step);
            let current = meta.query_advice(advice0, Rotation::cur());
            let next = meta.query_advice(advice0, Rotation::next());
            vec![s * (next - current - Expression::Constant(Fp::ONE))]
        });

        Self::Config {
            advice0,
            advice1,
            instance0,
            instance1,
            s_relation,
            s_step,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let start = self.start;
        let mut first = None;
        let mut second = None;

        layouter.assign_region(
            || "multi witness",
            |mut region| {
                for row in 0..ROWS {
                    let offset = Fp::from(row as u64);
                    let value0 = start.map(|start| start + offset);
                    let value1 = value0.map(|value| value + value);
                    let cell0 =
                        region.assign_advice(|| "advice0", config.advice0, row, || value0)?;
                    let cell1 =
                        region.assign_advice(|| "advice1", config.advice1, row, || value1)?;
                    match row {
                        0 => first = Some((cell0.cell(), cell1.cell())),
                        1 => second = Some((cell0.cell(), cell1.cell())),
                        _ => {}
                    }
                    config.s_relation.enable(&mut region, row)?;
                    if row + 1 < ROWS {
                        config.s_step.enable(&mut region, row)?;
                    }
                }
                Ok(())
            },
        )?;

        let (a0, b0) = first.expect("row 0 assigned");
        let (a1, b1) = second.expect("row 1 assigned");
        layouter.constrain_instance(a0, config.instance0, 0)?;
        layouter.constrain_instance(a1, config.instance0, 1)?;
        layouter.constrain_instance(b0, config.instance1, 0)?;
        layouter.constrain_instance(b1, config.instance1, 1)
    }
}

impl ApprovedCircuit for MultiInstanceCircuit {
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
        let start = decode_field(witness)?;
        Ok(Self::new(start))
    }
}
