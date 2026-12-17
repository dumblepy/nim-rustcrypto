//! Migration of the legacy PLONKish 2-in/2-out u128 value conservation
//! statement to Pasta `Fp`/Vesta IPA (`0x2_2003`, version 1).
//!
//! Statement over Pasta `Fp` (whose modulus is much larger than `2^128`):
//!
//! - witness (64 bytes): four canonical little-endian `u128` values
//!   `in0 || in1 || out0 || out1` (16 bytes each).
//! - public instances: one column `[2]` with two values
//!   `[total_in, total_out]`.
//! - each of the four amounts and both totals is decomposed into eight
//!   16-bit limbs (`LIMBS * 16 = 128` bits); every limb is range-checked by
//!   16 boolean advice bit columns and an explicit recomposition gate
//!   `limb = sum(bit_i * 2^i)`. No lookup table is used.
//! - two checked 8-limb additions enforce `in0 + in1 = total_in` and
//!   `out0 + out1 = total_out`: on every limb row,
//!   `a_j + b_j + carry_j = c_j + 2^16 * carry_{j+1}`, where every carry cell
//!   is boolean (`carry * (carry - 1) = 0`), `carry_0 = 0`, and `carry_8 = 0`.
//!   `carry_8 != 0` therefore rejects u128 addition overflow (`total` is the
//!   exact mathematical sum, which must fit in 128 bits).
//! - the assembled total value cells are constrained to public instances 0
//!   and 1 and to each other (`total_in == total_out`), so the full 2-in/2-out
//!   conservation statement is enforced over exact integers below `2^128`.
//!
//! The honest fixture is `in0 = 7`, `in1 = 11`, `out0 = 5`, `out1 = 13` with
//! public `[18, 18]`. The layout is deterministic (`without_witnesses()`
//! returns `Self::default()`). No lookup tables are used.

use halo2_proofs::arithmetic::Field;
use halo2_proofs::circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
use halo2_proofs::plonk::{
    Advice, Circuit, Column, ConstraintSystem, Error, Expression, Instance, Selector,
};
use halo2_proofs::poly::Rotation;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::external::{ApprovedCircuit, ExternalCircuitProfile};
use rust_crypto_ffi::zakura::profile::DIGEST_LEN;

/// Application-owned external circuit id.
pub const CIRCUIT_ID: u32 = 0x2_2003;

/// Application-owned circuit version.
pub const CIRCUIT_VERSION: u32 = 1;

/// Circuit name recorded in the profile.
pub const NAME: &str = "plonk-bn254-u128-conservation-ipa-migration";

/// Smallest accepted `k`.
pub const MIN_K: u32 = 9;

/// Largest accepted `k`.
pub const MAX_K: u32 = 11;

/// Exact witness length: four little-endian `u128` values.
pub const WITNESS_LEN: usize = 4 * 16;

/// One public column with two values `[total_in, total_out]`.
pub const INSTANCE_COLUMNS: &[usize] = &[2];

/// Bits per range-checked limb.
pub const LIMB_BITS: usize = 16;

/// Number of limbs per `u128` value.
pub const LIMBS: usize = 8;

/// Number of decomposed values: four amounts plus two totals.
pub const RANGE_VALUES: usize = 6;

/// Number of rows used by the range-decomposition region.
pub const RANGE_ROWS: usize = RANGE_VALUES * LIMBS;

/// Exact canonical framing bytes hashed for [`CIRCUIT_DIGEST`]. Contains NUL
/// (`\0`) separators and no trailing newline.
pub const DIGEST_FRAMING: &str = "rustcrypto-zakura-external-circuit-v2\0plonk-bn254-u128-conservation-ipa-migration\0id=0x2_2003\0version=1\0scheme=zakura-vesta-ipa\0curve=vesta\0field=pasta-fp\0transcript=blake2b-challenge255\0k=9..=11\0witness=le128-in0||le128-in1||le128-out0||le128-out1\0instance-columns=2\0public=total_in,total_out\0constraints=4-amounts-and-2-totals-8x16bit-boolean-limb-range-recompose;checked-8-limb-add-carry0=0-carry8=0-in0+in1=total_in-out0+out1=total_out;total_in=total_out;public-totals";

/// App-owned digest binding this circuit id/version/layout/constraints.
/// SHA-256 of [`DIGEST_FRAMING`] (verified in tests).
pub const CIRCUIT_DIGEST: [u8; DIGEST_LEN] = [
    0xb4, 0xa2, 0x2e, 0xef, 0x54, 0xfc, 0x6f, 0x66, 0x73, 0x0c, 0xfb, 0xf3, 0x00, 0xc4, 0x69, 0xac,
    0xd0, 0x69, 0x7d, 0x33, 0x2c, 0x94, 0xf2, 0x2d, 0x5b, 0x11, 0xc2, 0xda, 0x6e, 0x81, 0x28, 0x79,
];

/// Decomposes a `u128` into eight little-endian 16-bit limbs.
pub fn decompose_u128(value: u128) -> [u16; LIMBS] {
    core::array::from_fn(|limb| ((value >> (LIMB_BITS * limb)) & 0xffff) as u16)
}

/// Witnessed 2-in/2-out u128 conservation circuit.
#[derive(Clone, Debug, Default)]
pub struct U128ConservationCircuit {
    /// `[in0, in1, out0, out1]`.
    pub values: Value<[u128; 4]>,
}

impl U128ConservationCircuit {
    /// Builds a witnessed instance from four decoded `u128` values.
    pub fn new(values: [u128; 4]) -> Self {
        Self {
            values: Value::known(values),
        }
    }
}

/// Deterministic layout for [`U128ConservationCircuit`]. Fields are public so
/// constraint-level tests can reuse the exact same constraint system with
/// adversarial traces.
#[derive(Clone, Debug)]
pub struct U128ConservationConfig {
    pub bit_columns: [Column<Advice>; LIMB_BITS],
    pub limb: Column<Advice>,
    pub part_columns: [Column<Advice>; LIMBS],
    pub value: Column<Advice>,
    pub add_a: Column<Advice>,
    pub add_b: Column<Advice>,
    pub add_c: Column<Advice>,
    pub carry: Column<Advice>,
    pub instance: Column<Instance>,
    pub s_bool: Selector,
    pub s_recompose: Selector,
    pub s_assemble: Selector,
    pub s_add: Selector,
    pub s_carry_bool: Selector,
    pub s_carry_zero: Selector,
}

impl Circuit<Fp> for U128ConservationCircuit {
    type Config = U128ConservationConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let bit_columns: [Column<Advice>; LIMB_BITS] =
            core::array::from_fn(|_| meta.advice_column());
        let limb = meta.advice_column();
        let part_columns: [Column<Advice>; LIMBS] =
            core::array::from_fn(|_| meta.advice_column());
        let value = meta.advice_column();
        let add_a = meta.advice_column();
        let add_b = meta.advice_column();
        let add_c = meta.advice_column();
        let carry = meta.advice_column();
        let instance = meta.instance_column();

        for column in bit_columns {
            meta.enable_equality(column);
        }
        for column in [
            limb,
            value,
            add_a,
            add_b,
            add_c,
            carry,
        ] {
            meta.enable_equality(column);
        }
        for column in part_columns {
            meta.enable_equality(column);
        }
        meta.enable_equality(instance);

        let s_bool = meta.selector();
        let s_recompose = meta.selector();
        let s_assemble = meta.selector();
        let s_add = meta.selector();
        let s_carry_bool = meta.selector();
        let s_carry_zero = meta.selector();

        meta.create_gate("every range bit is boolean", |meta| {
            let s = meta.query_selector(s_bool);
            let constraints: Vec<Expression<Fp>> = bit_columns
                .iter()
                .map(|&column| {
                    let bit = meta.query_advice(column, Rotation::cur());
                    s.clone() * bit.clone() * (bit - Expression::Constant(Fp::ONE))
                })
                .collect();
            constraints
        });

        meta.create_gate("range limb recomposition from 16 bits", |meta| {
            let s = meta.query_selector(s_recompose);
            let limb = meta.query_advice(limb, Rotation::cur());
            let mut sum = Expression::Constant(Fp::ZERO);
            for (bit_index, &column) in bit_columns.iter().enumerate() {
                let bit = meta.query_advice(column, Rotation::cur());
                let weight = Expression::Constant(Fp::from(1u64 << bit_index));
                sum = sum + bit * weight;
            }
            vec![s * (sum - limb)]
        });

        meta.create_gate("assemble 8 limbs into one u128 field value", |meta| {
            let s = meta.query_selector(s_assemble);
            let value = meta.query_advice(value, Rotation::cur());
            let mut sum = Expression::Constant(Fp::ZERO);
            for (limb_index, &column) in part_columns.iter().enumerate() {
                let part = meta.query_advice(column, Rotation::cur());
                let weight = Expression::Constant(Fp::from_u128(1u128 << (LIMB_BITS * limb_index)));
                sum = sum + part * weight;
            }
            vec![s * (sum - value)]
        });

        meta.create_gate("checked 8-limb addition with carries", |meta| {
            let s = meta.query_selector(s_add);
            let a = meta.query_advice(add_a, Rotation::cur());
            let b = meta.query_advice(add_b, Rotation::cur());
            let c = meta.query_advice(add_c, Rotation::cur());
            let carry_in = meta.query_advice(carry, Rotation::cur());
            let carry_out = meta.query_advice(carry, Rotation::next());
            let base = Expression::Constant(Fp::from(LIMB_BASE));
            vec![s * (a + b + carry_in - c - base * carry_out)]
        });

        meta.create_gate("carry is boolean", |meta| {
            let s = meta.query_selector(s_carry_bool);
            let carry = meta.query_advice(carry, Rotation::cur());
            vec![s * carry.clone() * (carry - Expression::Constant(Fp::ONE))]
        });

        meta.create_gate("carry boundary is zero", |meta| {
            let s = meta.query_selector(s_carry_zero);
            let carry = meta.query_advice(carry, Rotation::cur());
            vec![s * carry]
        });

        Self::Config {
            bit_columns,
            limb,
            part_columns,
            value,
            add_a,
            add_b,
            add_c,
            carry,
            instance,
            s_bool,
            s_recompose,
            s_assemble,
            s_add,
            s_carry_bool,
            s_carry_zero,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let values = self.values;
        let amounts: Value<[u128; RANGE_VALUES]> = values.map(|values| {
            [
                values[0],
                values[1],
                values[2],
                values[3],
                values[0].wrapping_add(values[1]),
                values[2].wrapping_add(values[3]),
            ]
        });

        // Decompose all four amounts and both computed totals into 8 x 16-bit
        // limbs and range-check every limb with 16 boolean columns.
        let limb_cells: Vec<AssignedCell<Fp, Fp>> = layouter.assign_region(
            || "u128 range limbs",
            |mut region| {
                let mut limb_cells = Vec::with_capacity(RANGE_ROWS);
                for value_index in 0..RANGE_VALUES {
                    for limb_index in 0..LIMBS {
                        let row = value_index * LIMBS + limb_index;
                        let limb_u64 = amounts.map(|amounts| {
                            ((amounts[value_index] >> (LIMB_BITS * limb_index)) & 0xffff) as u64
                        });
                        let limb_fp = limb_u64.map(Fp::from);
                        let limb_cell =
                            region.assign_advice(|| "limb", config.limb, row, || limb_fp)?;
                        for (bit_index, &column) in config.bit_columns.iter().enumerate() {
                            let bit_fp = limb_u64.map(|limb| {
                                if ((limb >> bit_index) & 1) == 1 {
                                    Fp::ONE
                                } else {
                                    Fp::ZERO
                                }
                            });
                            region.assign_advice(|| "range bit", column, row, || bit_fp)?;
                        }
                        config.s_bool.enable(&mut region, row)?;
                        config.s_recompose.enable(&mut region, row)?;
                        limb_cells.push(limb_cell);
                    }
                }
                Ok(limb_cells)
            },
        )?;

        // Assemble each 8-limb group into a field value and range-bind the
        // full value below 2^128 through the limb range checks.
        let value_cells: Vec<AssignedCell<Fp, Fp>> = layouter.assign_region(
            || "u128 assemble limbs",
            |mut region| {
                let mut value_cells = Vec::with_capacity(RANGE_VALUES);
                for value_index in 0..RANGE_VALUES {
                    let row = value_index;
                    for limb_index in 0..LIMBS {
                        limb_cells[value_index * LIMBS + limb_index].copy_advice(
                            || "assembled limb",
                            &mut region,
                            config.part_columns[limb_index],
                            row,
                        )?;
                    }
                    let value_fp = amounts.map(|amounts| Fp::from_u128(amounts[value_index]));
                    let cell = region.assign_advice(
                        || "assembled value",
                        config.value,
                        row,
                        || value_fp,
                    )?;
                    config.s_assemble.enable(&mut region, row)?;
                    value_cells.push(cell);
                }
                Ok(value_cells)
            },
        )?;

        // Two checked 8-limb additions: inputs -> total_in (index 4) and
        // outputs -> total_out (index 5). carry[0] and carry[8] are constrained
        // to zero, and each intermediate carry is boolean.
        for (a_index, b_index, c_index) in [(0usize, 1usize, 4usize), (2usize, 3usize, 5usize)] {
            let a_value = amounts.map(|amounts| amounts[a_index]);
            let b_value = amounts.map(|amounts| amounts[b_index]);
            let carry_values: Value<[u64; LIMBS + 1]> = a_value.zip(b_value).map(|(a, b)| {
                let mut carries = [0u64; LIMBS + 1];
                let mut carry = 0u64;
                for limb_index in 0..LIMBS {
                    let limb_a = ((a >> (LIMB_BITS * limb_index)) & 0xffff) as u64;
                    let limb_b = ((b >> (LIMB_BITS * limb_index)) & 0xffff) as u64;
                    let sum = limb_a + limb_b + carry;
                    carry = sum >> LIMB_BITS;
                    carries[limb_index + 1] = carry;
                }
                carries
            });
            layouter.assign_region(
                || "u128 checked addition",
                |mut region| {
                    for row in 0..=LIMBS {
                        let carry_fp = carry_values.map(|carries| Fp::from(carries[row]));
                        region.assign_advice(|| "carry", config.carry, row, || carry_fp)?;
                        config.s_carry_bool.enable(&mut region, row)?;
                        if row < LIMBS {
                            limb_cells[a_index * LIMBS + row].copy_advice(
                                || "add a limb",
                                &mut region,
                                config.add_a,
                                row,
                            )?;
                            limb_cells[b_index * LIMBS + row].copy_advice(
                                || "add b limb",
                                &mut region,
                                config.add_b,
                                row,
                            )?;
                            limb_cells[c_index * LIMBS + row].copy_advice(
                                || "add c limb",
                                &mut region,
                                config.add_c,
                                row,
                            )?;
                            config.s_add.enable(&mut region, row)?;
                        }
                    }
                    config.s_carry_zero.enable(&mut region, 0)?;
                    config.s_carry_zero.enable(&mut region, LIMBS)?;
                    Ok(())
                },
            )?;
        }

        let total_in = value_cells[4].clone();
        let total_out = value_cells[5].clone();
        layouter.assign_region(
            || "u128 conservation total equality",
            |mut region| region.constrain_equal(total_in.cell(), total_out.cell()),
        )?;
        layouter.constrain_instance(total_in.cell(), config.instance, 0)?;
        layouter.constrain_instance(total_out.cell(), config.instance, 1)
    }
}

const LIMB_BASE: u64 = 1 << LIMB_BITS;

impl ApprovedCircuit for U128ConservationCircuit {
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
        let mut values = [0u128; 4];
        for (index, chunk) in witness.chunks_exact(16).enumerate() {
            let bytes: [u8; 16] = chunk
                .try_into()
                .map_err(|_| ZakuraError::InvalidLength)?;
            values[index] = u128::from_le_bytes(bytes);
        }
        Ok(Self::new(values))
    }
}
