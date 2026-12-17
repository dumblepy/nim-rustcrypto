//! Multi-instance Pasta/IPA migration circuit, revision 2.
//!
//! Circuit `0x2_1002` version 2 is the new common multi statement shared with
//! the FRI external AIR:
//!
//! - witness `s` is a canonical 32-byte big-endian `Fp` value (any canonical
//!   field element is accepted by [`ApprovedCircuit::from_witness`]; range and
//!   boundary enforcement happen in-circuit),
//! - 256 logical rows over two advice columns `a`/`b`,
//! - copy: `a[0] = instance0[0]`, `a[1] = instance0[1]`,
//!   `b[0] = instance1[0]`, `b[1] = instance1[1]`,
//! - gate all rows `r = 0..255`: `b[r] = 2 * a[r]`,
//! - transition for `r = 0..254`: `a[r + 1] = a[r] + 1` (no row-255
//!   wraparound constraint),
//! - range for all rows: `a[r]` is a 16-bit unsigned integer enforced by 16
//!   boolean advice bit columns and an explicit recomposition gate
//!   `sum(bit_i * 2^i) = a[r]`.  No lookup table is used.  `b[r] = 2 * a[r]`
//!   therefore ranges over the integers `0..=131070`; `b` is not itself
//!   range-limited to 16 bits.  The field modulus is much larger than 131070,
//!   so no modular reduction can be hidden inside the range relation.
//!
//! The fixture statement is `s = 1`, public columns `[1, 2]` and `[2, 4]`.
//! Boundary statements `s = 0` and `s = 65280` are valid; `s = 65281` is
//! rejected by the in-circuit range/transition constraints (row 255 becomes
//! 65536).
//!
//! The layout is deterministic and independent of the witness
//! (`without_witnesses()` returns `Self::default()`).  It fits `k = 10`
//! (1024 domain rows, 256 assigned rows plus blinding rows).
//!
//! Legacy v1 multi proofs/instances have header version 1 and are rejected by
//! this version-2 profile.  The v1 source relation only had the `b = 2a`
//! gate, progression enforced by witness generation, and no range constraint;
//! it is preserved only as a historical fixture.

use halo2_proofs::arithmetic::Field;
use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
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

/// Application-owned circuit version.  Revision 2 adds the explicit 16-bit
/// range decomposition and is distinct from historical revision 1.
pub const CIRCUIT_VERSION: u32 = 2;

/// Circuit name recorded in the profile.
pub const NAME: &str = "halo2-kzg-multi-ipa-migration-v2";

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

/// Number of boolean range bits for `a[r]`.
pub const RANGE_BITS: usize = 16;

/// Largest accepted integer value of the witness `s` (`2^16 - 1 - (ROWS - 1)`).
pub const MAX_START: u64 = 65_280;

/// Exact canonical framing bytes hashed for [`CIRCUIT_DIGEST`].  Contains NUL
/// (`\0`) separators and no trailing newline.
pub const DIGEST_FRAMING: &str = "rustcrypto-zakura-external-circuit-v2\0halo2-kzg-multi-ipa-migration\0id=0x2_1002\0version=2\0scheme=zakura-vesta-ipa\0curve=vesta\0field=pasta-fp\0transcript=blake2b-challenge255\0k=10..=12\0witness=canonical-fp-32\0instance-columns=2,2\0rows=256\0constraints=copy-row0-row1;gate-b=2a-all-rows;transition-a[r+1]=a[r]+1-r0..254;range-a-16bit-boolean-recompose-all-rows";

/// App-owned digest binding this circuit id/version/layout/constraints.
/// SHA-256 of [`DIGEST_FRAMING`] (verified in tests).
pub const CIRCUIT_DIGEST: [u8; DIGEST_LEN] = [
    0x99, 0x72, 0xb5, 0x6b, 0x2a, 0x99, 0x39, 0xf1, 0xb8, 0x84, 0x74, 0x83, 0xa6, 0x82, 0x45,
    0x0a, 0x03, 0xb5, 0x0b, 0xad, 0xd6, 0x3c, 0x8d, 0x4f, 0x10, 0xfe, 0x2b, 0x01, 0xdb, 0xca,
    0x8e, 0xb2,
];

/// Two advice columns (`a`, `b`), 16 boolean range bit columns, two two-value
/// instance columns, and the relation/transition/boolean/recomposition
/// selectors over 256 rows.
#[derive(Clone, Debug, Default)]
pub struct MultiInstanceCircuit {
    start: Value<Fp>,
}

impl MultiInstanceCircuit {
    /// Builds a witnessed instance from a decoded field element.  Range and
    /// boundary checks are enforced by the circuit constraints, not here.
    pub fn new(start: Fp) -> Self {
        Self {
            start: Value::known(start),
        }
    }
}

/// Deterministic layout for [`MultiInstanceCircuit`].  Fields are public so
/// constraint-level tests can reuse the exact same constraint system with
/// adversarial traces.
#[derive(Clone, Debug)]
pub struct MultiConfig {
    pub advice0: Column<Advice>,
    pub advice1: Column<Advice>,
    pub bit_columns: [Column<Advice>; RANGE_BITS],
    pub instance0: Column<Instance>,
    pub instance1: Column<Instance>,
    pub s_relation: Selector,
    pub s_step: Selector,
    pub s_bool: Selector,
    pub s_recompose: Selector,
}

/// Extract the low 16 bits of a field element's canonical representation.
pub fn low16_bits(value: Fp) -> [Fp; RANGE_BITS] {
    let repr = value.to_repr();
    let bytes = repr.as_ref();
    let mut bits = [Fp::ZERO; RANGE_BITS];
    for (index, bit) in bits.iter_mut().enumerate() {
        if ((bytes[index / 8] >> (index % 8)) & 1) == 1 {
            *bit = Fp::ONE;
        }
    }
    bits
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
        let bit_columns: [Column<Advice>; RANGE_BITS] =
            core::array::from_fn(|_| meta.advice_column());
        let instance0 = meta.instance_column();
        let instance1 = meta.instance_column();
        let s_relation = meta.selector();
        let s_step = meta.selector();
        let s_bool = meta.selector();
        let s_recompose = meta.selector();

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

        for &column in &bit_columns {
            meta.create_gate("range bit is boolean", |meta| {
                let s = meta.query_selector(s_bool);
                let bit = meta.query_advice(column, Rotation::cur());
                vec![s * bit.clone() * (bit - Expression::Constant(Fp::ONE))]
            });
        }

        meta.create_gate("range recomposition", |meta| {
            let s = meta.query_selector(s_recompose);
            let mut sum = Expression::Constant(Fp::ZERO);
            for (index, &column) in bit_columns.iter().enumerate() {
                let bit = meta.query_advice(column, Rotation::cur());
                let weight = Expression::Constant(Fp::from(1u64 << index));
                sum = sum + bit * weight;
            }
            let a = meta.query_advice(advice0, Rotation::cur());
            vec![s * (sum - a)]
        });

        Self::Config {
            advice0,
            advice1,
            bit_columns,
            instance0,
            instance1,
            s_relation,
            s_step,
            s_bool,
            s_recompose,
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
                    let bits = value0.map(low16_bits);
                    let cell0 =
                        region.assign_advice(|| "advice0", config.advice0, row, || value0)?;
                    let cell1 =
                        region.assign_advice(|| "advice1", config.advice1, row, || value1)?;
                    for (index, &column) in config.bit_columns.iter().enumerate() {
                        region.assign_advice(
                            || "range bit",
                            column,
                            row,
                            || bits.map(|bits| bits[index]),
                        )?;
                    }
                    match row {
                        0 => first = Some((cell0.cell(), cell1.cell())),
                        1 => second = Some((cell0.cell(), cell1.cell())),
                        _ => {}
                    }
                    config.s_relation.enable(&mut region, row)?;
                    if row + 1 < ROWS {
                        config.s_step.enable(&mut region, row)?;
                    }
                    config.s_bool.enable(&mut region, row)?;
                    config.s_recompose.enable(&mut region, row)?;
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
        // Rejects noncanonical values at or above the `Fp` modulus.  Any
        // canonical element is accepted here; the circuit constraints enforce
        // the 16-bit range and boundaries.
        let start = decode_field(witness)?;
        Ok(Self::new(start))
    }
}
