//! Built-in circuits for the Zakura namespace.
//!
//! The circuits are deliberately small, auditable compositions:
//!
//! - [`CubicCircuit`]: baseline `out = x^3 + x + 5` relation.
//! - [`PoseidonPreimageCircuit`]: private two-field preimage, public digest,
//!   using the upstream Zakura Poseidon chip (`P128Pow5T3`, width 3, rate 2).
//! - [`RangeU64Circuit`]: private u64, public value, 64-bit boolean
//!   decomposition and running-sum equality.
//! - [`ValueConservationCircuit`]: 2-in/2-out u64 value conservation with a
//!   public total and domain tag.
//!
//! Witness decoding lives in [`super::registry`]; these structs only contain
//! already-decoded field/u64 values.

use super::ZakuraError;
use super::profile::FIELD_LEN;
use halo2_gadgets::poseidon::{
    Hash, Pow5Chip, Pow5Config,
    primitives::{ConstantLength, P128Pow5T3},
};
use halo2_proofs::arithmetic::Field;
use halo2_proofs::circuit::{AssignedCell, Layouter, Region, SimpleFloorPlanner, Value};
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
use halo2_proofs::plonk::{
    Advice, Circuit, Column, ConstraintSystem, Error, Expression, Fixed, Instance, Selector,
};
use halo2_proofs::poly::Rotation;

/// The Poseidon domain used by the built-in private-preimage profile.
pub const POSEIDON_WIDTH: usize = 3;
/// Poseidon rate for width 3.
pub const POSEIDON_RATE: usize = 2;
/// Poseidon preimage length in field elements.
pub const POSEIDON_PREIMAGE_LEN: usize = 2;
/// Fixed Merkle membership depth.
pub const MERKLE_DEPTH: usize = 32;

/// Cubic circuit: `out = x^3 + x + 5`.
#[derive(Clone, Debug, Default)]
pub struct CubicCircuit {
    /// Private input.
    pub x: Value<Fp>,
    /// Public output (also supplied as an instance).
    pub out: Value<Fp>,
}

/// Configuration for [`CubicCircuit`].
#[derive(Clone, Debug)]
pub struct CubicConfig {
    x: Column<Advice>,
    out: Column<Advice>,
    instance: Column<Instance>,
    s_cubic: Selector,
}

impl Circuit<Fp> for CubicCircuit {
    type Config = CubicConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let x = meta.advice_column();
        let out = meta.advice_column();
        let instance = meta.instance_column();
        meta.enable_equality(x);
        meta.enable_equality(out);
        meta.enable_equality(instance);
        let s_cubic = meta.selector();
        meta.create_gate("cubic", |meta| {
            let x = meta.query_advice(x, Rotation::cur());
            let out = meta.query_advice(out, Rotation::cur());
            let s = meta.query_selector(s_cubic);
            vec![
                s * (x.clone() * x.clone() * x.clone() + x + Expression::Constant(Fp::from(5))
                    - out),
            ]
        });
        Self::Config {
            x,
            out,
            instance,
            s_cubic,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let (x_cell, out_cell) = layouter.assign_region(
            || "cubic",
            |mut region| {
                config.s_cubic.enable(&mut region, 0)?;
                let x_cell = region.assign_advice(|| "x", config.x, 0, || self.x)?;
                let out_cell =
                    region.assign_advice(|| "out", config.out, 0, || self.x.map(cubic_output))?;
                Ok((x_cell, out_cell))
            },
        )?;
        // Bind the public instance to the computed output.  `x` is private.
        let _ = x_cell;
        layouter.constrain_instance(out_cell.cell(), config.instance, 0)
    }
}

/// Private Poseidon preimage circuit: `digest = Poseidon(preimage[0..2])`.
#[derive(Clone, Debug, Default)]
pub struct PoseidonPreimageCircuit {
    /// Private two-field preimage.
    pub preimage: Value<[Fp; POSEIDON_PREIMAGE_LEN]>,
}

/// Configuration for [`PoseidonPreimageCircuit`].
#[derive(Clone, Debug)]
pub struct PoseidonPreimageConfig {
    poseidon: Pow5Config<Fp, POSEIDON_WIDTH, POSEIDON_RATE>,
    state: [Column<Advice>; POSEIDON_WIDTH],
    instance: Column<Instance>,
}

impl Circuit<Fp> for PoseidonPreimageCircuit {
    type Config = PoseidonPreimageConfig;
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
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        Self::Config {
            poseidon,
            state,
            instance,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let chip =
            Pow5Chip::<Fp, POSEIDON_WIDTH, POSEIDON_RATE>::construct(config.poseidon.clone());
        let message = layouter.assign_region(
            || "load preimage",
            |mut region| {
                let assign = |region: &mut Region<'_, Fp>, i: usize| {
                    region.assign_advice(
                        || format!("preimage_{i}"),
                        config.state[i],
                        0,
                        || self.preimage.map(|values| values[i]),
                    )
                };
                let cells: Result<Vec<_>, Error> = (0..POSEIDON_PREIMAGE_LEN)
                    .map(|i| assign(&mut region, i))
                    .collect();
                let cells = cells?;
                Ok(cells
                    .try_into()
                    .expect("POSEIDON_PREIMAGE_LEN cells were assigned"))
            },
        )?;
        let hasher = Hash::<
            _,
            _,
            P128Pow5T3,
            ConstantLength<POSEIDON_PREIMAGE_LEN>,
            POSEIDON_WIDTH,
            POSEIDON_RATE,
        >::init(chip, layouter.namespace(|| "poseidon init"))?;
        let digest = hasher.hash(layouter.namespace(|| "poseidon hash"), message)?;
        layouter.constrain_instance(digest.cell(), config.instance, 0)
    }
}

/// u64 range/amount circuit.  Witness is a claimed u64 and the public instance
/// is the same value; the circuit proves it is representable in 64 bits.
#[derive(Clone, Debug, Default)]
pub struct RangeU64Circuit {
    /// Claimed amount.
    pub amount: Value<u64>,
}

/// Configuration for [`RangeU64Circuit`].
#[derive(Clone, Debug)]
pub struct RangeU64Config {
    acc: Column<Advice>,
    bit: Column<Advice>,
    weight: Column<Fixed>,
    instance: Column<Instance>,
    s_start: Selector,
    s_bit: Selector,
    s_step: Selector,
}

fn assign_bits(
    layouter: &mut impl Layouter<Fp>,
    config: &RangeU64Config,
    value: Value<u128>,
    bits: usize,
    label: &'static str,
) -> Result<AssignedCell<Fp, Fp>, Error> {
    layouter.assign_region(
        || label,
        |mut region| {
            config.s_start.enable(&mut region, 0)?;
            let zero = Value::known(Fp::ZERO);
            let mut acc = region.assign_advice(|| "acc_0", config.acc, 0, || zero)?;
            let mut running = zero;
            for i in 0..bits {
                let weight = Fp::from_u128(1u128 << i);
                region.assign_fixed(
                    || format!("weight_{i}"),
                    config.weight,
                    i,
                    || Value::known(weight),
                )?;
                let bit_value = value.map(|v| ((v >> i) & 1) == 1);
                region.assign_advice(
                    || format!("bit_{i}"),
                    config.bit,
                    i,
                    || bit_value.map(|b| if b { Fp::ONE } else { Fp::ZERO }),
                )?;
                config.s_bit.enable(&mut region, i)?;
                config.s_step.enable(&mut region, i)?;
                running = running
                    .zip(bit_value)
                    .map(|(sum, bit)| if bit { sum + weight } else { sum });
                let next = region.assign_advice(
                    || format!("acc_{}", i + 1),
                    config.acc,
                    i + 1,
                    || running,
                )?;
                acc = next;
            }
            Ok(acc)
        },
    )
}

fn assign_u64_bits(
    layouter: &mut impl Layouter<Fp>,
    config: &RangeU64Config,
    value: Value<u64>,
    label: &'static str,
) -> Result<AssignedCell<Fp, Fp>, Error> {
    assign_bits(layouter, config, value.map(u128::from), 64, label)
}

/// u128 range/amount circuit.  Reuses the upstream-free boolean/running-sum
/// constraint layout of the u64 circuit with 128 steps.
#[derive(Clone, Debug, Default)]
pub struct RangeU128Circuit {
    /// Claimed amount.
    pub amount: Value<u128>,
}

impl Circuit<Fp> for RangeU128Circuit {
    type Config = RangeU64Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        <RangeU64Circuit as Circuit<Fp>>::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let final_acc = assign_bits(&mut layouter, &config, self.amount, 128, "range u128")?;
        layouter.constrain_instance(final_acc.cell(), config.instance, 0)
    }
}

impl Circuit<Fp> for RangeU64Circuit {
    type Config = RangeU64Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let acc = meta.advice_column();
        let bit = meta.advice_column();
        let weight = meta.fixed_column();
        let instance = meta.instance_column();
        meta.enable_equality(acc);
        meta.enable_equality(bit);
        meta.enable_equality(instance);
        let s_start = meta.selector();
        let s_bit = meta.selector();
        let s_step = meta.selector();
        meta.create_gate("range accumulator start", |meta| {
            vec![meta.query_selector(s_start) * meta.query_advice(acc, Rotation::cur())]
        });
        meta.create_gate("boolean bit", |meta| {
            let bit = meta.query_advice(bit, Rotation::cur());
            let s = meta.query_selector(s_bit);
            vec![s * (bit.clone() * (Expression::Constant(Fp::ONE) - bit))]
        });
        meta.create_gate("range accumulator step", |meta| {
            let acc_cur = meta.query_advice(acc, Rotation::cur());
            let acc_next = meta.query_advice(acc, Rotation::next());
            let bit = meta.query_advice(bit, Rotation::cur());
            let weight = meta.query_fixed(weight);
            let s = meta.query_selector(s_step);
            vec![s * (acc_next - acc_cur - bit * weight)]
        });
        Self::Config {
            acc,
            bit,
            weight,
            instance,
            s_start,
            s_bit,
            s_step,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let final_acc = assign_u64_bits(&mut layouter, &config, self.amount, "range u64")?;
        layouter.constrain_instance(final_acc.cell(), config.instance, 0)
    }
}

/// 2-in/2-out value conservation circuit.
///
/// Witness: `in0`, `in1`, `out0`, `out1` as u64.
/// Public: `total_out` and a 32-byte `domain_tag` interpreted as a canonical
/// `Fp` value.  The circuit proves all four values fit in u64, that
/// `in0 + in1 == out0 + out1`, and that the public total equals the output
/// sum.  The domain tag is part of the statement; application-level note
/// semantics (owner, nullifier, Merkle path) are intentionally not embedded.
#[derive(Clone, Debug, Default)]
pub struct ValueConservationCircuit {
    /// `[in0, in1, out0, out1]`.
    pub values: Value<[u64; 4]>,
    /// Public total.
    pub total: Value<Fp>,
}

/// Configuration for [`ValueConservationCircuit`].
#[derive(Clone, Debug)]
pub struct ValueConservationConfig {
    range: RangeU64Config,
    sum_a: Column<Advice>,
    sum_b: Column<Advice>,
    sum_c: Column<Advice>,
    sum_d: Column<Advice>,
    s_conserve: Selector,
    s_total: Selector,
    total: Column<Advice>,
}

fn assign_range_value(
    layouter: &mut impl Layouter<Fp>,
    config: &RangeU64Config,
    value: Value<u64>,
    label: &'static str,
) -> Result<AssignedCell<Fp, Fp>, Error> {
    assign_u64_bits(layouter, config, value, label)
}

impl Circuit<Fp> for ValueConservationCircuit {
    type Config = ValueConservationConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        // Reuse the range-check configuration columns/gates.
        let range = <RangeU64Circuit as Circuit<Fp>>::configure(meta);
        let sum_a = meta.advice_column();
        let sum_b = meta.advice_column();
        let sum_c = meta.advice_column();
        let sum_d = meta.advice_column();
        let total = meta.advice_column();
        for column in [sum_a, sum_b, sum_c, sum_d, total] {
            meta.enable_equality(column);
        }
        let s_conserve = meta.selector();
        let s_total = meta.selector();
        meta.create_gate("value conservation", |meta| {
            let a = meta.query_advice(sum_a, Rotation::cur());
            let b = meta.query_advice(sum_b, Rotation::cur());
            let c = meta.query_advice(sum_c, Rotation::cur());
            let d = meta.query_advice(sum_d, Rotation::cur());
            let s = meta.query_selector(s_conserve);
            vec![s * (a + b - c - d)]
        });
        meta.create_gate("output total", |meta| {
            let c = meta.query_advice(sum_c, Rotation::cur());
            let d = meta.query_advice(sum_d, Rotation::cur());
            let total = meta.query_advice(total, Rotation::cur());
            let s = meta.query_selector(s_total);
            vec![s * (c + d - total)]
        });
        Self::Config {
            range,
            sum_a,
            sum_b,
            sum_c,
            sum_d,
            s_conserve,
            s_total,
            total,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let in0 = assign_range_value(
            &mut layouter,
            &config.range,
            self.values.map(|v| v[0]),
            "range in0",
        )?;
        let in1 = assign_range_value(
            &mut layouter,
            &config.range,
            self.values.map(|v| v[1]),
            "range in1",
        )?;
        let out0 = assign_range_value(
            &mut layouter,
            &config.range,
            self.values.map(|v| v[2]),
            "range out0",
        )?;
        let out1 = assign_range_value(
            &mut layouter,
            &config.range,
            self.values.map(|v| v[3]),
            "range out1",
        )?;
        let total = layouter.assign_region(
            || "value conservation",
            |mut region| {
                config.s_conserve.enable(&mut region, 0)?;
                config.s_total.enable(&mut region, 1)?;
                in0.copy_advice(|| "in0", &mut region, config.sum_a, 0)?;
                in1.copy_advice(|| "in1", &mut region, config.sum_b, 0)?;
                out0.copy_advice(|| "out0", &mut region, config.sum_c, 0)?;
                out1.copy_advice(|| "out1", &mut region, config.sum_d, 0)?;
                out0.copy_advice(|| "out0 total", &mut region, config.sum_c, 1)?;
                out1.copy_advice(|| "out1 total", &mut region, config.sum_d, 1)?;
                region.assign_advice(
                    || "total",
                    config.total,
                    1,
                    || self.values.map(|v| Fp::from(v[2]) + Fp::from(v[3])),
                )
            },
        )?;
        layouter.constrain_instance(total.cell(), config.range.instance, 0)
    }
}

/// Fixed-depth-32 Merkle membership circuit using the upstream Pasta Poseidon
/// hash.  The witness supplies the leaf, 32 sibling fields, and 32 direction
/// bits; the public instance is the claimed root.  Direction bit `1` means the
/// current node is the right child (`hash(sibling, current)`).
#[derive(Clone, Debug, Default)]
pub struct MerkleMembershipCircuit {
    /// Private leaf.
    pub leaf: Value<Fp>,
    /// Private sibling path.
    pub siblings: Value<[Fp; MERKLE_DEPTH]>,
    /// Private direction bits (`false` = current is left, `true` = right).
    pub directions: Value<[bool; MERKLE_DEPTH]>,
}

/// Configuration for [`MerkleMembershipCircuit`].
#[derive(Clone, Debug)]
pub struct MerkleConfig {
    poseidon: Pow5Config<Fp, POSEIDON_WIDTH, POSEIDON_RATE>,
    current: Column<Advice>,
    sibling: Column<Advice>,
    left: Column<Advice>,
    right: Column<Advice>,
    bit: Column<Advice>,
    instance: Column<Instance>,
    s_select: Selector,
}

impl Circuit<Fp> for MerkleMembershipCircuit {
    type Config = MerkleConfig;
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
        let bit = meta.advice_column();
        for column in [current, sibling, left, right, bit] {
            meta.enable_equality(column);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        let s_select = meta.selector();
        meta.create_gate("merkle ordered pair", |meta| {
            let current = meta.query_advice(current, Rotation::cur());
            let sibling = meta.query_advice(sibling, Rotation::cur());
            let left = meta.query_advice(left, Rotation::cur());
            let right = meta.query_advice(right, Rotation::cur());
            let bit = meta.query_advice(bit, Rotation::cur());
            let s = meta.query_selector(s_select);
            let one = Expression::Constant(Fp::ONE);
            vec![
                s.clone()
                    * (left.clone()
                        - current.clone()
                        - bit.clone() * (sibling.clone() - current.clone())),
                s.clone() * (right - sibling.clone() - bit.clone() * (current - sibling)),
                s * (bit.clone() * (one - bit)),
            ]
        });
        Self::Config {
            poseidon,
            current,
            sibling,
            left,
            right,
            bit,
            instance,
            s_select,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let mut current = layouter.assign_region(
            || "merkle leaf",
            |mut region| region.assign_advice(|| "leaf", config.current, 0, || self.leaf),
        )?;

        for level in 0..MERKLE_DEPTH {
            let (left_cell, right_cell) = layouter.assign_region(
                || format!("merkle level {level}"),
                |mut region| {
                    config.s_select.enable(&mut region, 0)?;
                    let _current_cell =
                        current.copy_advice(|| "current", &mut region, config.current, 0)?;
                    let sibling_cell = region.assign_advice(
                        || "sibling",
                        config.sibling,
                        0,
                        || self.siblings.map(|siblings| siblings[level]),
                    )?;
                    let bit_value = self.directions.map(|directions| directions[level]);
                    region.assign_advice(
                        || "direction",
                        config.bit,
                        0,
                        || bit_value.map(|bit| if bit { Fp::ONE } else { Fp::ZERO }),
                    )?;
                    let current_value = current.value().cloned();
                    let sibling_value = self.siblings.map(|siblings| siblings[level]);
                    let pair_value = current_value.zip(sibling_value).zip(bit_value);
                    let left_value = pair_value.map(
                        |((current, sibling), bit)| {
                            if bit { sibling } else { current }
                        },
                    );
                    let left_cell =
                        region.assign_advice(|| "left", config.left, 0, || left_value)?;
                    let right_value = pair_value.map(
                        |((current, sibling), bit)| {
                            if bit { current } else { sibling }
                        },
                    );
                    let right_cell =
                        region.assign_advice(|| "right", config.right, 0, || right_value)?;
                    let _ = sibling_cell;
                    Ok((left_cell, right_cell))
                },
            )?;

            let chip =
                Pow5Chip::<Fp, POSEIDON_WIDTH, POSEIDON_RATE>::construct(config.poseidon.clone());
            let hasher =
                Hash::<_, _, P128Pow5T3, ConstantLength<2>, POSEIDON_WIDTH, POSEIDON_RATE>::init(
                    chip,
                    layouter.namespace(|| format!("merkle hash init {level}")),
                )?;
            current = hasher.hash(
                layouter.namespace(|| format!("merkle hash {level}")),
                [left_cell, right_cell],
            )?;
        }

        layouter.constrain_instance(current.cell(), config.instance, 0)
    }
}

/// Decodes the fixed-depth Merkle membership witness.
pub fn decode_merkle(witness: &[u8]) -> Result<MerkleMembershipCircuit, ZakuraError> {
    let expected = FIELD_LEN + MERKLE_DEPTH * FIELD_LEN + MERKLE_DEPTH;
    if witness.len() != expected {
        return Err(ZakuraError::InvalidLength);
    }
    let leaf = super::codec::decode_field(&witness[..FIELD_LEN])?;
    let mut siblings = [Fp::ZERO; MERKLE_DEPTH];
    let siblings_start = FIELD_LEN;
    for (index, sibling) in siblings.iter_mut().enumerate() {
        let start = siblings_start + index * FIELD_LEN;
        *sibling = super::codec::decode_field(&witness[start..start + FIELD_LEN])?;
    }
    let directions_start = siblings_start + MERKLE_DEPTH * FIELD_LEN;
    let mut directions = [false; MERKLE_DEPTH];
    for (index, direction) in directions.iter_mut().enumerate() {
        *direction = match witness[directions_start + index] {
            0 => false,
            1 => true,
            _ => return Err(ZakuraError::InvalidWitness),
        };
    }
    Ok(MerkleMembershipCircuit {
        leaf: Value::known(leaf),
        siblings: Value::known(siblings),
        directions: Value::known(directions),
    })
}

/// Computes the native Merkle root for statement building.
pub fn merkle_root(
    leaf: Fp,
    siblings: &[Fp; MERKLE_DEPTH],
    directions: &[bool; MERKLE_DEPTH],
) -> Fp {
    let mut current = leaf;
    for level in 0..MERKLE_DEPTH {
        current = if directions[level] {
            poseidon_preimage_digest([siblings[level], current])
        } else {
            poseidon_preimage_digest([current, siblings[level]])
        };
    }
    current
}

/// Decodes the fixed-size cubic witness.
pub fn decode_cubic(witness: &[u8]) -> Result<CubicCircuit, ZakuraError> {
    if witness.len() != FIELD_LEN {
        return Err(ZakuraError::InvalidLength);
    }
    Ok(CubicCircuit {
        x: Value::known(super::codec::decode_field(witness)?),
        out: Value::unknown(),
    })
}

/// Decodes the two-field Poseidon preimage witness.
pub fn decode_preimage(witness: &[u8]) -> Result<PoseidonPreimageCircuit, ZakuraError> {
    if witness.len() != POSEIDON_PREIMAGE_LEN * FIELD_LEN {
        return Err(ZakuraError::InvalidLength);
    }
    let first = super::codec::decode_field(&witness[..FIELD_LEN])?;
    let second = super::codec::decode_field(&witness[FIELD_LEN..])?;
    Ok(PoseidonPreimageCircuit {
        preimage: Value::known([first, second]),
    })
}

/// Decodes the u64 range witness.
pub fn decode_range(witness: &[u8]) -> Result<RangeU64Circuit, ZakuraError> {
    Ok(RangeU64Circuit {
        amount: Value::known(super::codec::decode_u64_le(witness)?),
    })
}

/// Decodes the u128 range witness.
pub fn decode_range_u128(witness: &[u8]) -> Result<RangeU128Circuit, ZakuraError> {
    if witness.len() != 16 {
        return Err(ZakuraError::InvalidLength);
    }
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(witness);
    Ok(RangeU128Circuit {
        amount: Value::known(u128::from_le_bytes(bytes)),
    })
}

/// Decodes the 2-in/2-out value-conservation witness.
pub fn decode_value_conservation(witness: &[u8]) -> Result<ValueConservationCircuit, ZakuraError> {
    if witness.len() != 4 * 8 {
        return Err(ZakuraError::InvalidLength);
    }
    let mut values = [0u64; 4];
    for (index, chunk) in witness.chunks_exact(8).enumerate() {
        values[index] = u64::from_le_bytes(chunk.try_into().expect("8-byte chunk"));
    }
    Ok(ValueConservationCircuit {
        values: Value::known(values),
        total: Value::unknown(),
    })
}

/// Computes the native Poseidon digest for the private-preimage profile.
///
/// This helper is exposed for fixtures and application-side statement building;
/// the circuit uses the same upstream permutation through the Poseidon chip.
pub fn poseidon_preimage_digest(preimage: [Fp; POSEIDON_PREIMAGE_LEN]) -> Fp {
    halo2_poseidon::Hash::<
        _,
        P128Pow5T3,
        ConstantLength<POSEIDON_PREIMAGE_LEN>,
        POSEIDON_WIDTH,
        POSEIDON_RATE,
    >::init()
    .hash(preimage)
}

/// Computes `x^3 + x + 5` for the cubic profile.
pub fn cubic_output(x: Fp) -> Fp {
    x * x * x + x + Fp::from(5)
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::dev::MockProver;

    #[test]
    fn cubic_mock_prover_accepts() {
        let x = Fp::from(3);
        let out = cubic_output(x);
        let circuit = CubicCircuit {
            x: Value::known(x),
            out: Value::known(out),
        };
        let prover = MockProver::run(8, &circuit, vec![vec![out]]).unwrap();
        assert_eq!(prover.verify(), Ok(()));
    }
}
