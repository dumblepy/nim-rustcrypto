//! Compile-time Pasta/Zakura external circuit combining two Merkle32
//! membership paths, a shared public root, u128 amounts and 2-in/2-out value
//! conservation.
//!
//! The circuit is a consumer example: it is registered through
//! [`ApprovedCircuit`] exactly like [`crate::SquareCircuit`], but it composes
//! the existing upstream Poseidon chip (`P128Pow5T3`, width 3, rate 2) and
//! does not add a circuit to `rustcrypto-ffi`.
//!
//! # Statement
//!
//! Public instances (one column, four values):
//!
//! ```text
//! [root, total_in, total_out, fee]
//! ```
//!
//! Private witness:
//!
//! - two leaves, each with 32 Merkle siblings and 32 direction bits,
//! - four u128 amounts `[in0, in1, out0, out1]`,
//! - 2 x 8 carry bytes for the two limb-wise additions.
//!
//! Constraints:
//!
//! - both Merkle paths end at the same public `root`,
//! - every direction is boolean (and used to order `left`/`right`),
//! - each u128 amount is decomposed into 8 x 16-bit limbs that are
//!   range-checked and bound to the u128 value,
//! - `in0 + in1` and `out0 + out1 + fee` are computed with carries, both
//!   additions are checked to fit in u128, and their 128-bit results are
//!   equal,
//! - `total_in` is the limb sum of `in0 + in1`, `total_out` is the limb sum
//!   of `out0 + out1`, both are bound to the public instance, and `fee` is
//!   bound to the public instance and range-checked through the same limb
//!   decomposition.
//!
//! The leaves are intentionally *not* note commitments: this example proves
//! membership plus value conservation, and an application is responsible for
//! binding leaf preimages to its own note semantics.

use halo2_gadgets::poseidon::{
    Hash, Pow5Chip, Pow5Config,
    primitives::{ConstantLength, P128Pow5T3},
};
use halo2_proofs::arithmetic::Field;
use halo2_proofs::circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
use halo2_proofs::plonk::{
    Advice, Circuit, Column, ConstraintSystem, Error, Expression, Fixed, Instance, Selector,
};
use halo2_proofs::poly::Rotation;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::decode_field;
use rust_crypto_ffi::zakura::external::{ApprovedCircuit, ExternalCircuitProfile};
use rust_crypto_ffi::zakura::profile::{DIGEST_LEN, FIELD_LEN};

/// Application-owned external circuit id (`>= EXTERNAL_CIRCUIT_ID_BASE`).
pub const CIRCUIT_ID: u32 = 0x2_0002;

/// Application-owned circuit version.  The external adapter accepts only `1`.
pub const CIRCUIT_VERSION: u32 = 1;

/// Fixed Merkle depth of both paths.
pub const MERKLE_DEPTH: usize = 32;

/// Poseidon width used by the upstream Pasta chip.
pub const POSEIDON_WIDTH: usize = 3;

/// Poseidon rate used by the upstream Pasta chip.
pub const POSEIDON_RATE: usize = 2;

/// Number of 16-bit limbs in a u128.
pub const LIMBS: usize = 8;

/// Number of bits in one limb.
pub const LIMB_BITS: usize = 16;

// Row layout of the single limb region.  Each block is eight rows.
const IN0_ROW: usize = 0;
const IN1_ROW: usize = LIMBS;
const OUT0_ROW: usize = 2 * LIMBS;
const OUT1_ROW: usize = 3 * LIMBS;
const FEE_ROW: usize = 4 * LIMBS;
const RESULT_IN_ROW: usize = 5 * LIMBS;
const RESULT_OUT_ROW: usize = 6 * LIMBS;

const fn rotation(from: usize, to: usize) -> i32 {
    to as i32 - from as i32
}

/// Encoded field length (canonical big-endian `Fp`).
const PATH_LEN: usize = FIELD_LEN + MERKLE_DEPTH * FIELD_LEN + MERKLE_DEPTH;

/// Encoded length of one little-endian u128 amount.
pub const AMOUNT_LEN: usize = 16;

/// Encoded length of the carry witness (`sum_in[8] || sum_out[8]`).
pub const CARRY_LEN: usize = 2 * LIMBS;

/// Exact witness length:
/// `path0 || path1 || in0 || in1 || out0 || out1 || carries`.
pub const WITNESS_LEN: usize = 2 * PATH_LEN + 4 * AMOUNT_LEN + CARRY_LEN;

/// Smallest `k`: 64 Poseidon permutations plus the limb region need more than
/// `2^13` rows, so `k = 14` is the minimum supported size.
pub const MIN_K: u32 = 14;

/// Largest accepted `k` for this example.
pub const MAX_K: u32 = 15;

/// One instance column with `[root, total_in, total_out, fee]`.
pub const INSTANCE_COLUMNS: &[usize] = &[4];

/// App-owned digest binding this circuit id/version/layout.
pub const CIRCUIT_DIGEST: [u8; DIGEST_LEN] = [0x7c; DIGEST_LEN];

/// Public instance index of the shared Merkle root.
pub const ROOT_INDEX: usize = 0;
/// Public instance index of `total_in`.
pub const TOTAL_IN_INDEX: usize = 1;
/// Public instance index of `total_out`.
pub const TOTAL_OUT_INDEX: usize = 2;
/// Public instance index of `fee`.
pub const FEE_INDEX: usize = 3;

/// Converts a u128 into an `Fp` value (the modulus is much larger than 2^128).
pub fn fp_from_u128(value: u128) -> Fp {
    Fp::from_u128(value)
}

/// Two Merkle32 membership paths with u128 2-in/2-out value conservation.
#[derive(Clone, Debug, Default)]
pub struct TwoPathU128Circuit {
    /// Two private leaves.
    pub leaves: Value<[Fp; 2]>,
    /// Two private sibling paths.
    pub siblings: Value<[[Fp; MERKLE_DEPTH]; 2]>,
    /// Two private direction paths (`0`/`1` as field elements).
    pub directions: Value<[[Fp; MERKLE_DEPTH]; 2]>,
    /// `[in0, in1, out0, out1]` as u128.
    pub amounts: Value<[u128; 4]>,
    /// Carry bytes for `in0 + in1` and `out0 + out1 + fee`.
    pub carries: Value<[[u8; LIMBS]; 2]>,
}

impl TwoPathU128Circuit {
    /// Builds a witnessed instance from already-decoded values.
    pub fn new(
        leaves: [Fp; 2],
        siblings: [[Fp; MERKLE_DEPTH]; 2],
        directions: [[Fp; MERKLE_DEPTH]; 2],
        amounts: [u128; 4],
        carries: [[u8; LIMBS]; 2],
    ) -> Self {
        Self {
            leaves: Value::known(leaves),
            siblings: Value::known(siblings),
            directions: Value::known(directions),
            amounts: Value::known(amounts),
            carries: Value::known(carries),
        }
    }
}

/// Deterministic layout for [`TwoPathU128Circuit`].
#[derive(Clone, Debug)]
pub struct TwoPathU128Config {
    poseidon: Pow5Config<Fp, POSEIDON_WIDTH, POSEIDON_RATE>,
    current: Column<Advice>,
    sibling: Column<Advice>,
    left: Column<Advice>,
    right: Column<Advice>,
    direction: Column<Advice>,
    limb: Column<Advice>,
    bits: [Column<Advice>; LIMB_BITS],
    amount: Column<Advice>,
    carry_in: Column<Advice>,
    carry_out: Column<Advice>,
    total: Column<Advice>,
    instance: Column<Instance>,
    s_merkle: Selector,
    s_range: Selector,
    s_amount: Selector,
    s_carry_in_start: Selector,
    s_carry_in_step: Selector,
    s_carry_out_start: Selector,
    s_carry_out_step: Selector,
    s_carry_in_bool: Selector,
    s_carry_out_range: Selector,
    s_last_carry: Selector,
    s_conserve: Selector,
    s_total_in: Selector,
    s_total_out: Selector,
}

fn limb_weight(index: usize) -> Fp {
    Fp::from_u128(1u128 << (LIMB_BITS * index))
}

fn bit_weight(index: usize) -> Fp {
    Fp::from(1u64 << index)
}

fn u128_limb(value: u128, index: usize) -> u64 {
    ((value >> (LIMB_BITS * index)) & 0xffff) as u64
}

fn fp_to_u128_limb(value: Fp, index: usize) -> u64 {
    let repr = value.to_repr();
    let bytes: &[u8] = repr.as_ref();
    let start = 2 * index;
    u64::from(bytes[start]) | (u64::from(bytes[start + 1]) << 8)
}

impl Circuit<Fp> for TwoPathU128Circuit {
    type Config = TwoPathU128Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let state: [Column<Advice>; POSEIDON_WIDTH] =
            core::array::from_fn(|_| meta.advice_column());
        let partial_sbox = meta.advice_column();
        let rc_a: [Column<Fixed>; POSEIDON_WIDTH] = core::array::from_fn(|_| meta.fixed_column());
        let rc_b: [Column<Fixed>; POSEIDON_WIDTH] = core::array::from_fn(|_| meta.fixed_column());
        meta.enable_constant(rc_b[0]);
        let poseidon = Pow5Chip::configure::<P128Pow5T3>(meta, state, partial_sbox, rc_a, rc_b);

        let current = meta.advice_column();
        let sibling = meta.advice_column();
        let left = meta.advice_column();
        let right = meta.advice_column();
        let direction = meta.advice_column();
        let limb = meta.advice_column();
        let bits: [Column<Advice>; LIMB_BITS] = core::array::from_fn(|_| meta.advice_column());
        let amount = meta.advice_column();
        let carry_in = meta.advice_column();
        let carry_out = meta.advice_column();
        let total = meta.advice_column();
        for column in [
            current, sibling, left, right, direction, limb, amount, carry_in, carry_out, total,
        ] {
            meta.enable_equality(column);
        }
        for column in bits {
            meta.enable_equality(column);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);

        let s_merkle = meta.selector();
        let s_range = meta.selector();
        let s_amount = meta.selector();
        let s_carry_in_start = meta.selector();
        let s_carry_in_step = meta.selector();
        let s_carry_out_start = meta.selector();
        let s_carry_out_step = meta.selector();
        let s_carry_in_bool = meta.selector();
        let s_carry_out_range = meta.selector();
        let s_last_carry = meta.selector();
        let s_conserve = meta.selector();
        let s_total_in = meta.selector();
        let s_total_out = meta.selector();

        meta.create_gate("two-path merkle ordered pair", |meta| {
            let current = meta.query_advice(current, Rotation::cur());
            let sibling = meta.query_advice(sibling, Rotation::cur());
            let left = meta.query_advice(left, Rotation::cur());
            let right = meta.query_advice(right, Rotation::cur());
            let bit = meta.query_advice(direction, Rotation::cur());
            let s = meta.query_selector(s_merkle);
            let one = Expression::Constant(Fp::ONE);
            vec![
                s.clone()
                    * (left - current.clone() - bit.clone() * (sibling.clone() - current.clone())),
                s.clone()
                    * (right - sibling.clone() - bit.clone() * (current.clone() - sibling.clone())),
                s * (bit.clone() * (one - bit)),
            ]
        });

        meta.create_gate("16-bit limb", |meta| {
            let limb = meta.query_advice(limb, Rotation::cur());
            let s = meta.query_selector(s_range);
            let one = Expression::Constant(Fp::ONE);
            let mut sum = Expression::Constant(Fp::ZERO);
            let mut constraints = Vec::with_capacity(LIMB_BITS + 1);
            for (index, column) in bits.iter().enumerate() {
                let bit = meta.query_advice(*column, Rotation::cur());
                constraints.push(s.clone() * (bit.clone() * (one.clone() - bit.clone())));
                sum = sum + bit * Expression::Constant(bit_weight(index));
            }
            constraints.push(s * (limb - sum));
            constraints
        });

        meta.create_gate("u128 amount binding", |meta| {
            let amount = meta.query_advice(amount, Rotation::cur());
            let s = meta.query_selector(s_amount);
            let mut sum = Expression::Constant(Fp::ZERO);
            for index in 0..LIMBS {
                let limb = meta.query_advice(limb, Rotation(index as i32));
                sum = sum + limb * Expression::Constant(limb_weight(index));
            }
            vec![s * (amount - sum)]
        });

        meta.create_gate("carry in start", |meta| {
            let in0 = meta.query_advice(limb, Rotation(rotation(RESULT_IN_ROW, IN0_ROW)));
            let in1 = meta.query_advice(limb, Rotation(rotation(RESULT_IN_ROW, IN1_ROW)));
            let result = meta.query_advice(limb, Rotation::cur());
            let carry = meta.query_advice(carry_in, Rotation(rotation(RESULT_IN_ROW, IN0_ROW)));
            let s = meta.query_selector(s_carry_in_start);
            vec![s * (in0 + in1 - result - Expression::Constant(Fp::from(1u64 << 16)) * carry)]
        });

        meta.create_gate("carry in step", |meta| {
            let in0 = meta.query_advice(limb, Rotation(rotation(RESULT_IN_ROW, IN0_ROW)));
            let in1 = meta.query_advice(limb, Rotation(rotation(RESULT_IN_ROW, IN1_ROW)));
            let result = meta.query_advice(limb, Rotation::cur());
            let carry = meta.query_advice(carry_in, Rotation(rotation(RESULT_IN_ROW, IN0_ROW)));
            let previous =
                meta.query_advice(carry_in, Rotation(rotation(RESULT_IN_ROW, IN0_ROW) - 1));
            let s = meta.query_selector(s_carry_in_step);
            vec![
                s * (in0 + in1 + previous
                    - result
                    - Expression::Constant(Fp::from(1u64 << 16)) * carry),
            ]
        });

        meta.create_gate("carry out start", |meta| {
            let out0 = meta.query_advice(limb, Rotation(rotation(RESULT_IN_ROW, OUT0_ROW)));
            let out1 = meta.query_advice(limb, Rotation(rotation(RESULT_IN_ROW, OUT1_ROW)));
            let fee = meta.query_advice(limb, Rotation(rotation(RESULT_IN_ROW, FEE_ROW)));
            let result = meta.query_advice(limb, Rotation(rotation(RESULT_IN_ROW, RESULT_OUT_ROW)));
            let carry = meta.query_advice(carry_out, Rotation(rotation(RESULT_IN_ROW, 0)));
            let s = meta.query_selector(s_carry_out_start);
            vec![
                s * (out0 + out1 + fee
                    - result
                    - Expression::Constant(Fp::from(1u64 << 16)) * carry),
            ]
        });

        meta.create_gate("carry out step", |meta| {
            let out0 = meta.query_advice(limb, Rotation(rotation(RESULT_IN_ROW, OUT0_ROW)));
            let out1 = meta.query_advice(limb, Rotation(rotation(RESULT_IN_ROW, OUT1_ROW)));
            let fee = meta.query_advice(limb, Rotation(rotation(RESULT_IN_ROW, FEE_ROW)));
            let result = meta.query_advice(limb, Rotation(rotation(RESULT_IN_ROW, RESULT_OUT_ROW)));
            let carry = meta.query_advice(carry_out, Rotation(rotation(RESULT_IN_ROW, 0)));
            let previous = meta.query_advice(carry_out, Rotation(rotation(RESULT_IN_ROW, 0) - 1));
            let s = meta.query_selector(s_carry_out_step);
            vec![
                s * (out0 + out1 + fee + previous
                    - result
                    - Expression::Constant(Fp::from(1u64 << 16)) * carry),
            ]
        });

        meta.create_gate("carry in boolean", |meta| {
            let carry = meta.query_advice(carry_in, Rotation::cur());
            let s = meta.query_selector(s_carry_in_bool);
            let one = Expression::Constant(Fp::ONE);
            vec![s * (carry.clone() * (one - carry))]
        });

        meta.create_gate("carry out 0..=2", |meta| {
            let carry = meta.query_advice(carry_out, Rotation::cur());
            let s = meta.query_selector(s_carry_out_range);
            let one = Expression::Constant(Fp::ONE);
            let two = Expression::Constant(Fp::from(2));
            vec![s * (carry.clone() * (carry.clone() - one) * (carry - two))]
        });

        meta.create_gate("final carries vanish", |meta| {
            let carry_in = meta.query_advice(carry_in, Rotation::cur());
            let carry_out = meta.query_advice(carry_out, Rotation::cur());
            let s = meta.query_selector(s_last_carry);
            vec![s * (carry_in + carry_out)]
        });

        meta.create_gate("value conservation limbs", |meta| {
            let in_result = meta.query_advice(limb, Rotation::cur());
            let out_result =
                meta.query_advice(limb, Rotation(rotation(RESULT_IN_ROW, RESULT_OUT_ROW)));
            let s = meta.query_selector(s_conserve);
            vec![s * (in_result - out_result)]
        });

        meta.create_gate("total in from result limbs", |meta| {
            let total = meta.query_advice(total, Rotation::cur());
            let s = meta.query_selector(s_total_in);
            let mut sum = Expression::Constant(Fp::ZERO);
            for index in 0..LIMBS {
                let limb = meta.query_advice(limb, Rotation(index as i32));
                sum = sum + limb * Expression::Constant(limb_weight(index));
            }
            vec![s * (total - sum)]
        });

        meta.create_gate("total out from amount limbs", |meta| {
            let total = meta.query_advice(total, Rotation::cur());
            let s = meta.query_selector(s_total_out);
            let mut sum = Expression::Constant(Fp::ZERO);
            for index in 0..LIMBS {
                let out0 = meta.query_advice(
                    limb,
                    Rotation(rotation(RESULT_OUT_ROW, OUT0_ROW) + index as i32),
                );
                let out1 = meta.query_advice(
                    limb,
                    Rotation(rotation(RESULT_OUT_ROW, OUT1_ROW) + index as i32),
                );
                let weight = Expression::Constant(limb_weight(index));
                sum = sum + (out0 + out1) * weight;
            }
            vec![s * (total - sum)]
        });

        Self::Config {
            poseidon,
            current,
            sibling,
            left,
            right,
            direction,
            limb,
            bits,
            amount,
            carry_in,
            carry_out,
            total,
            instance,
            s_merkle,
            s_range,
            s_amount,
            s_carry_in_start,
            s_carry_in_step,
            s_carry_out_start,
            s_carry_out_step,
            s_carry_in_bool,
            s_carry_out_range,
            s_last_carry,
            s_conserve,
            s_total_in,
            s_total_out,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let root0 = merkle_path(
            &mut layouter,
            &config,
            0,
            self.leaves.map(|leaves| leaves[0]),
            self.siblings.map(|siblings| siblings[0]),
            self.directions.map(|directions| directions[0]),
        )?;
        let root1 = merkle_path(
            &mut layouter,
            &config,
            1,
            self.leaves.map(|leaves| leaves[1]),
            self.siblings.map(|siblings| siblings[1]),
            self.directions.map(|directions| directions[1]),
        )?;

        // Both paths must finish at the same public root.
        layouter.constrain_instance(root0.cell(), config.instance, ROOT_INDEX)?;
        layouter.constrain_instance(root1.cell(), config.instance, ROOT_INDEX)?;

        let (total_in_cell, total_out_cell) =
            layouter.assign_region(
                || "u128 limbs and value conservation",
                |mut region| {
                    let amounts = self.amounts;
                    let carries = self.carries;

                    for block in 0..4 {
                        let start = block * LIMBS;
                        config.s_amount.enable(&mut region, start)?;
                        let value = amounts.map(|values| fp_from_u128(values[block]));
                        region.assign_advice(
                            || format!("amount {block}"),
                            config.amount,
                            start,
                            || value,
                        )?;
                        for index in 0..LIMBS {
                            let row = start + index;
                            let value = amounts.map(|values| u128_limb(values[block], index));
                            assign_limb(&mut region, &config, row, value)?;
                        }
                    }

                    // The fee limb block is bound to the public fee instance.
                    config.s_amount.enable(&mut region, FEE_ROW)?;
                    let fee_cell = region.assign_advice_from_instance(
                        || "fee",
                        config.instance,
                        FEE_INDEX,
                        config.amount,
                        FEE_ROW,
                    )?;
                    let fee_value = fee_cell.value().cloned();
                    for index in 0..LIMBS {
                        assign_limb(
                            &mut region,
                            &config,
                            FEE_ROW + index,
                            fee_value.map(|value| fp_to_u128_limb(value, index)),
                        )?;
                    }

                    for index in 0..LIMBS {
                        let result_in = amounts.zip(carries).map(move |(values, carry)| {
                            let previous = if index == 0 {
                                0u128
                            } else {
                                u128::from(carry[0][index - 1])
                            };
                            let t = u128::from(u128_limb(values[0], index))
                                + u128::from(u128_limb(values[1], index))
                                + previous;
                            (t & 0xffff) as u64
                        });
                        assign_limb(&mut region, &config, RESULT_IN_ROW + index, result_in)?;

                        let result_out = amounts.zip(carries).zip(fee_value).map(
                            move |((values, carry), fee)| {
                                let previous = if index == 0 {
                                    0u128
                                } else {
                                    u128::from(carry[1][index - 1])
                                };
                                let t = u128::from(u128_limb(values[2], index))
                                    + u128::from(u128_limb(values[3], index))
                                    + u128::from(fp_to_u128_limb(fee, index))
                                    + previous;
                                (t & 0xffff) as u64
                            },
                        );
                        assign_limb(&mut region, &config, RESULT_OUT_ROW + index, result_out)?;

                        region.assign_advice(
                            || format!("carry in {index}"),
                            config.carry_in,
                            index,
                            || carries.map(|carry| Fp::from(u64::from(carry[0][index]))),
                        )?;
                        region.assign_advice(
                            || format!("carry out {index}"),
                            config.carry_out,
                            index,
                            || carries.map(|carry| Fp::from(u64::from(carry[1][index]))),
                        )?;
                    }

                    // Carry and conservation gates are enabled on the result rows.
                    for index in 0..LIMBS {
                        let row = RESULT_IN_ROW + index;
                        if index == 0 {
                            config.s_carry_in_start.enable(&mut region, row)?;
                            config.s_carry_out_start.enable(&mut region, row)?;
                        } else {
                            config.s_carry_in_step.enable(&mut region, row)?;
                            config.s_carry_out_step.enable(&mut region, row)?;
                        }
                        config.s_conserve.enable(&mut region, row)?;
                    }
                    for index in 0..LIMBS {
                        config.s_carry_in_bool.enable(&mut region, index)?;
                        config.s_carry_out_range.enable(&mut region, index)?;
                    }
                    config.s_last_carry.enable(&mut region, LIMBS - 1)?;

                    let total_in_value =
                        amounts.map(|values| fp_from_u128(values[0].wrapping_add(values[1])));
                    let total_out_value =
                        amounts.map(|values| fp_from_u128(values[2].wrapping_add(values[3])));
                    config.s_total_in.enable(&mut region, RESULT_IN_ROW)?;
                    let total_in_cell = region.assign_advice(
                        || "total in",
                        config.total,
                        RESULT_IN_ROW,
                        || total_in_value,
                    )?;
                    config.s_total_out.enable(&mut region, RESULT_OUT_ROW)?;
                    let total_out_cell = region.assign_advice(
                        || "total out",
                        config.total,
                        RESULT_OUT_ROW,
                        || total_out_value,
                    )?;

                    Ok((total_in_cell, total_out_cell))
                },
            )?;

        layouter.constrain_instance(total_in_cell.cell(), config.instance, TOTAL_IN_INDEX)?;
        layouter.constrain_instance(total_out_cell.cell(), config.instance, TOTAL_OUT_INDEX)
    }
}

fn assign_limb(
    region: &mut halo2_proofs::circuit::Region<'_, Fp>,
    config: &TwoPathU128Config,
    row: usize,
    value: Value<u64>,
) -> Result<(), Error> {
    region.assign_advice(
        || format!("limb {row}"),
        config.limb,
        row,
        || value.map(Fp::from),
    )?;
    config.s_range.enable(region, row)?;
    for index in 0..LIMB_BITS {
        let bit = value.map(|value| Fp::from((value >> index) & 1));
        region.assign_advice(
            || format!("limb {row} bit {index}"),
            config.bits[index],
            row,
            || bit,
        )?;
    }
    Ok(())
}

fn merkle_path(
    layouter: &mut impl Layouter<Fp>,
    config: &TwoPathU128Config,
    path: usize,
    leaf: Value<Fp>,
    siblings: Value<[Fp; MERKLE_DEPTH]>,
    directions: Value<[Fp; MERKLE_DEPTH]>,
) -> Result<AssignedCell<Fp, Fp>, Error> {
    let mut current = layouter.assign_region(
        || format!("path {path} leaf"),
        |mut region| region.assign_advice(|| "leaf", config.current, 0, || leaf),
    )?;

    for level in 0..MERKLE_DEPTH {
        let (left_cell, right_cell) = layouter.assign_region(
            || format!("path {path} merkle level {level}"),
            |mut region| {
                config.s_merkle.enable(&mut region, 0)?;
                current.copy_advice(|| "current", &mut region, config.current, 0)?;
                let sibling_value = siblings.map(|siblings| siblings[level]);
                region.assign_advice(|| "sibling", config.sibling, 0, || sibling_value)?;
                let direction_value = directions.map(|directions| directions[level]);
                region.assign_advice(|| "direction", config.direction, 0, || direction_value)?;

                let current_value = current.value().cloned();
                let pair = current_value.zip(sibling_value).zip(direction_value);
                let left_value = pair.map(
                    |((current, sibling), bit)| {
                        if bit == Fp::ONE { sibling } else { current }
                    },
                );
                let right_value = pair.map(
                    |((current, sibling), bit)| {
                        if bit == Fp::ONE { current } else { sibling }
                    },
                );
                let left_cell = region.assign_advice(|| "left", config.left, 0, || left_value)?;
                let right_cell =
                    region.assign_advice(|| "right", config.right, 0, || right_value)?;
                Ok((left_cell, right_cell))
            },
        )?;

        let chip =
            Pow5Chip::<Fp, POSEIDON_WIDTH, POSEIDON_RATE>::construct(config.poseidon.clone());
        let hasher =
            Hash::<_, _, P128Pow5T3, ConstantLength<2>, POSEIDON_WIDTH, POSEIDON_RATE>::init(
                chip,
                layouter.namespace(|| format!("path {path} merkle hash init {level}")),
            )?;
        current = hasher.hash(
            layouter.namespace(|| format!("path {path} merkle hash {level}")),
            [left_cell, right_cell],
        )?;
    }

    Ok(current)
}

/// Decodes the fixed witness layout.
///
/// `path0 || path1 || in0 || in1 || out0 || out1 || sum_in_carries ||
/// sum_out_carries` where each path is `leaf[32] || sibling[32][32] ||
/// direction[32]`, amounts are little-endian u128, and carries are 8 bytes
/// each (`sum_in` in `0..=1`, `sum_out` in `0..=2`).
pub fn decode_two_path_u128(witness: &[u8]) -> Result<TwoPathU128Circuit, ZakuraError> {
    if witness.len() != WITNESS_LEN {
        return Err(ZakuraError::InvalidLength);
    }

    let mut leaves = [Fp::ZERO; 2];
    let mut siblings = [[Fp::ZERO; MERKLE_DEPTH]; 2];
    let mut directions = [[Fp::ZERO; MERKLE_DEPTH]; 2];

    for path in 0..2 {
        let base = path * PATH_LEN;
        leaves[path] = decode_field(&witness[base..base + FIELD_LEN])?;
        let siblings_start = base + FIELD_LEN;
        for level in 0..MERKLE_DEPTH {
            let start = siblings_start + level * FIELD_LEN;
            siblings[path][level] = decode_field(&witness[start..start + FIELD_LEN])?;
        }
        let directions_start = siblings_start + MERKLE_DEPTH * FIELD_LEN;
        for level in 0..MERKLE_DEPTH {
            directions[path][level] = match witness[directions_start + level] {
                0 => Fp::ZERO,
                1 => Fp::ONE,
                _ => return Err(ZakuraError::InvalidWitness),
            };
        }
    }

    let amounts_start = 2 * PATH_LEN;
    let mut amounts = [0u128; 4];
    for (index, amount) in amounts.iter_mut().enumerate() {
        let start = amounts_start + index * AMOUNT_LEN;
        let mut bytes = [0u8; AMOUNT_LEN];
        bytes.copy_from_slice(&witness[start..start + AMOUNT_LEN]);
        *amount = u128::from_le_bytes(bytes);
    }

    let carries_start = amounts_start + 4 * AMOUNT_LEN;
    let mut carries = [[0u8; LIMBS]; 2];
    for index in 0..LIMBS {
        let carry = witness[carries_start + index];
        if carry > 1 {
            return Err(ZakuraError::InvalidWitness);
        }
        carries[0][index] = carry;
    }
    for index in 0..LIMBS {
        let carry = witness[carries_start + LIMBS + index];
        if carry > 2 {
            return Err(ZakuraError::InvalidWitness);
        }
        carries[1][index] = carry;
    }

    Ok(TwoPathU128Circuit::new(
        leaves, siblings, directions, amounts, carries,
    ))
}

impl ApprovedCircuit for TwoPathU128Circuit {
    const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
        CIRCUIT_ID,
        CIRCUIT_VERSION,
        "two-path-u128",
        MIN_K,
        MAX_K,
        INSTANCE_COLUMNS,
        WITNESS_LEN,
        CIRCUIT_DIGEST,
    );

    fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError> {
        decode_two_path_u128(witness)
    }
}
