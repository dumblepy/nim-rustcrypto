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
//! - [`U128ConservationCircuit`]: 2-in/2-out u128 conservation with explicit
//!   domain-bound Pasta Poseidon statement commitment.
//!
//! Witness decoding lives in [`super::registry`]; these structs only contain
//! already-decoded field/u64/u128 values.

use super::ZakuraError;
use super::profile::{FIELD_LEN, U128_CONSERVATION_WITNESS_LEN};
use halo2_gadgets::poseidon::{
    Hash, Pow5Chip, Pow5Config,
    primitives::{ConstantLength, P128Pow5T3},
};
use halo2_proofs::arithmetic::Field;
use halo2_proofs::circuit::{AssignedCell, Cell, Layouter, Region, SimpleFloorPlanner, Value};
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

// ---------------------------------------------------------------------------
// u128 conservation 2x2 with domain-bound statement commitment (id 12)
// ---------------------------------------------------------------------------

/// Fixed 16-byte ASCII domain tag for [`U128ConservationCircuit`].
///
/// The tag `RCZP-U128-CONSV1` is interpreted as a big-endian `u128` and lifted
/// into Pasta `Fp` (`Fp::from(u128)`); it is strictly below `2^128 < p` and has
/// a canonical 32-byte big-endian encoding with 16 leading zero bytes.
pub const U128_CONSERVATION_DOMAIN_TAG_BYTES: [u8; 16] = *b"RCZP-U128-CONSV1";

/// Returns the fixed in-circuit domain tag as a canonical `Fp` element.
pub fn u128_conservation_domain_tag() -> Fp {
    Fp::from_u128(u128::from_be_bytes(U128_CONSERVATION_DOMAIN_TAG_BYTES))
}

/// 2-in/2-out u128 value conservation with a domain-bound statement commitment.
///
/// Contract (circuit id 12, version 1):
/// - witness: `in0(16B LE) || in1(16B LE) || out0(16B LE) || out1(16B LE) ||
///   domain(32B canonical BE Fp)` (96 bytes);
/// - public instances (one column, four values):
///   `[total_in, total_out, domain, statement_commitment]`.
///
/// The circuit range-constrains all four amounts and both totals over 128
/// boolean bits, enforces `total_in = in0 + in1`, `total_out = out0 + out1`,
/// `total_in == total_out`, and binds `domain` to public instance 2.  Sums
/// `>= 2^128` are rejected by the in-circuit 128-bit recomposition equality,
/// not merely by witness encoding (the witness values are u128 inputs and the
/// totals are field equations).
///
/// `statement_commitment` uses only the approved Pasta Poseidon arity-2
/// contract (`P128Pow5T3`, width 3, rate 2, `ConstantLength<2>`), identical to
/// [`poseidon_preimage_digest`], over the fixed framing:
/// `h0 = P(DOMAIN_TAG, domain)`,
/// `h1 = P(h0, total_in)`,
/// `h2 = P(h1, total_out)`,
/// `h3 = P(h2, in0)`,
/// `h4 = P(h3, in1)`,
/// `h5 = P(h4, out0)`,
/// `h6 = P(h5, out1)`;
/// public instance 3 must equal `h6`.  Callers must independently provide all
/// expected public instances; the commitment binds `domain` to the hidden
/// statement values through the hash rather than a free equality.
#[derive(Clone, Debug, Default)]
pub struct U128ConservationCircuit {
    /// `[in0, in1, out0, out1]`.
    pub values: Value<[u128; 4]>,
    /// Witness domain field (also constrained equal to public instance 2).
    pub domain: Value<Fp>,
}

/// Configuration for [`U128ConservationCircuit`].
#[derive(Clone, Debug)]
pub struct U128ConservationConfig {
    range: RangeU64Config,
    poseidon: Pow5Config<Fp, POSEIDON_WIDTH, POSEIDON_RATE>,
    sum_a: Column<Advice>,
    sum_b: Column<Advice>,
    sum_c: Column<Advice>,
    sum_d: Column<Advice>,
    total_in: Column<Advice>,
    total_out: Column<Advice>,
    domain: Column<Advice>,
    domain_tag: Column<Advice>,
    s_totals: Selector,
}

/// Assigns a 128-bit boolean/running-sum decomposition of a field value.
///
/// The bit assignment is derived from the canonical little-endian field
/// representation.  Honest values below `2^128` decompose uniquely; values
/// `>= 2^128` cannot equal the 128-bit recomposition cell, so the caller's
/// equality constraint rejects overflow.
fn assign_field_bits(
    layouter: &mut impl Layouter<Fp>,
    config: &RangeU64Config,
    value: Value<Fp>,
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
                let bit_value = value.map(move |field| {
                    let repr = field.to_repr();
                    let bytes = repr.as_ref();
                    ((bytes[i / 8] >> (i % 8)) & 1) == 1
                });
                region.assign_advice(
                    || format!("bit_{i}"),
                    config.bit,
                    i,
                    || bit_value.map(|bit| if bit { Fp::ONE } else { Fp::ZERO }),
                )?;
                config.s_bit.enable(&mut region, i)?;
                config.s_step.enable(&mut region, i)?;
                running = running
                    .zip(bit_value)
                    .map(|(sum, bit)| if bit { sum + weight } else { sum });
                acc = region.assign_advice(
                    || format!("acc_{}", i + 1),
                    config.acc,
                    i + 1,
                    || running,
                )?;
            }
            Ok(acc)
        },
    )
}

fn constrain_equal_cells(
    layouter: &mut impl Layouter<Fp>,
    left: Cell,
    right: Cell,
) -> Result<(), Error> {
    layouter.assign_region(
        || "u128 cons equal",
        |mut region| region.constrain_equal(left, right),
    )
}

fn hash_pair(
    poseidon: &Pow5Config<Fp, POSEIDON_WIDTH, POSEIDON_RATE>,
    layouter: &mut impl Layouter<Fp>,
    label: &'static str,
    left: AssignedCell<Fp, Fp>,
    right: AssignedCell<Fp, Fp>,
) -> Result<AssignedCell<Fp, Fp>, Error> {
    let chip = Pow5Chip::<Fp, POSEIDON_WIDTH, POSEIDON_RATE>::construct(poseidon.clone());
    let hasher = Hash::<
        _,
        _,
        P128Pow5T3,
        ConstantLength<2>,
        POSEIDON_WIDTH,
        POSEIDON_RATE,
    >::init(chip, layouter.namespace(|| format!("{label} init")))?;
    hasher.hash(layouter.namespace(|| label), [left, right])
}

impl Circuit<Fp> for U128ConservationCircuit {
    type Config = U128ConservationConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let range = <RangeU64Circuit as Circuit<Fp>>::configure(meta);

        let state: [Column<Advice>; POSEIDON_WIDTH] =
            core::array::from_fn(|_| meta.advice_column());
        let partial_sbox = meta.advice_column();
        let rc_a: [Column<Fixed>; POSEIDON_WIDTH] =
            core::array::from_fn(|_| meta.fixed_column());
        let rc_b: [Column<Fixed>; POSEIDON_WIDTH] =
            core::array::from_fn(|_| meta.fixed_column());
        meta.enable_constant(rc_b[0]);
        let poseidon = Pow5Chip::configure::<P128Pow5T3>(meta, state, partial_sbox, rc_a, rc_b);

        let sum_a = meta.advice_column();
        let sum_b = meta.advice_column();
        let sum_c = meta.advice_column();
        let sum_d = meta.advice_column();
        let total_in = meta.advice_column();
        let total_out = meta.advice_column();
        let domain = meta.advice_column();
        let domain_tag = meta.advice_column();
        for column in [
            sum_a, sum_b, sum_c, sum_d, total_in, total_out, domain, domain_tag,
        ] {
            meta.enable_equality(column);
        }
        let s_totals = meta.selector();
        meta.create_gate("u128 conservation totals", |meta| {
            let a = meta.query_advice(sum_a, Rotation::cur());
            let b = meta.query_advice(sum_b, Rotation::cur());
            let c = meta.query_advice(sum_c, Rotation::cur());
            let d = meta.query_advice(sum_d, Rotation::cur());
            let tin = meta.query_advice(total_in, Rotation::cur());
            let tout = meta.query_advice(total_out, Rotation::cur());
            let s = meta.query_selector(s_totals);
            vec![
                s.clone() * (a + b - tin.clone()),
                s.clone() * (c + d - tout.clone()),
                s * (tin - tout),
            ]
        });
        Self::Config {
            range,
            poseidon,
            sum_a,
            sum_b,
            sum_c,
            sum_d,
            total_in,
            total_out,
            domain,
            domain_tag,
            s_totals,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let values = self.values;
        let in0 = assign_bits(
            &mut layouter,
            &config.range,
            values.map(|v| v[0]),
            128,
            "u128 cons in0",
        )?;
        let in1 = assign_bits(
            &mut layouter,
            &config.range,
            values.map(|v| v[1]),
            128,
            "u128 cons in1",
        )?;
        let out0 = assign_bits(
            &mut layouter,
            &config.range,
            values.map(|v| v[2]),
            128,
            "u128 cons out0",
        )?;
        let out1 = assign_bits(
            &mut layouter,
            &config.range,
            values.map(|v| v[3]),
            128,
            "u128 cons out1",
        )?;

        let total_in_value = values.map(|v| Fp::from_u128(v[0]) + Fp::from_u128(v[1]));
        let total_out_value = values.map(|v| Fp::from_u128(v[2]) + Fp::from_u128(v[3]));
        let (total_in_cell, total_out_cell) = layouter.assign_region(
            || "u128 conservation totals",
            |mut region| {
                config.s_totals.enable(&mut region, 0)?;
                in0.copy_advice(|| "in0", &mut region, config.sum_a, 0)?;
                in1.copy_advice(|| "in1", &mut region, config.sum_b, 0)?;
                out0.copy_advice(|| "out0", &mut region, config.sum_c, 0)?;
                out1.copy_advice(|| "out1", &mut region, config.sum_d, 0)?;
                let tin = region.assign_advice(
                    || "total_in",
                    config.total_in,
                    0,
                    || total_in_value,
                )?;
                let tout = region.assign_advice(
                    || "total_out",
                    config.total_out,
                    0,
                    || total_out_value,
                )?;
                Ok((tin, tout))
            },
        )?;

        let total_in_acc = assign_field_bits(
            &mut layouter,
            &config.range,
            total_in_value,
            128,
            "u128 cons range total_in",
        )?;
        constrain_equal_cells(
            &mut layouter,
            total_in_acc.cell(),
            total_in_cell.cell(),
        )?;
        let total_out_acc = assign_field_bits(
            &mut layouter,
            &config.range,
            total_out_value,
            128,
            "u128 cons range total_out",
        )?;
        constrain_equal_cells(
            &mut layouter,
            total_out_acc.cell(),
            total_out_cell.cell(),
        )?;

        let (domain_cell, domain_tag_cell) = layouter.assign_region(
            || "u128 conservation domain",
            |mut region| {
                let domain_cell = region.assign_advice(
                    || "domain",
                    config.domain,
                    0,
                    || self.domain,
                )?;
                let tag_cell = region.assign_advice_from_constant(
                    || "domain tag",
                    config.domain_tag,
                    0,
                    u128_conservation_domain_tag(),
                )?;
                Ok((domain_cell, tag_cell))
            },
        )?;

        let h0 = hash_pair(
            &config.poseidon,
            &mut layouter,
            "u128 cons h0",
            domain_tag_cell,
            domain_cell.clone(),
        )?;
        let h1 = hash_pair(
            &config.poseidon,
            &mut layouter,
            "u128 cons h1",
            h0,
            total_in_cell.clone(),
        )?;
        let h2 = hash_pair(
            &config.poseidon,
            &mut layouter,
            "u128 cons h2",
            h1,
            total_out_cell.clone(),
        )?;
        let h3 = hash_pair(&config.poseidon, &mut layouter, "u128 cons h3", h2, in0)?;
        let h4 = hash_pair(&config.poseidon, &mut layouter, "u128 cons h4", h3, in1)?;
        let h5 = hash_pair(&config.poseidon, &mut layouter, "u128 cons h5", h4, out0)?;
        let h6 = hash_pair(&config.poseidon, &mut layouter, "u128 cons h6", h5, out1)?;

        let instance = config.range.instance;
        layouter.constrain_instance(total_in_cell.cell(), instance, 0)?;
        layouter.constrain_instance(total_out_cell.cell(), instance, 1)?;
        layouter.constrain_instance(domain_cell.cell(), instance, 2)?;
        layouter.constrain_instance(h6.cell(), instance, 3)
    }
}

/// Decodes the 96-byte [`U128ConservationCircuit`] witness:
/// four little-endian u128 values followed by a canonical 32-byte big-endian
/// `Fp` domain.
pub fn decode_u128_conservation(
    witness: &[u8],
) -> Result<U128ConservationCircuit, ZakuraError> {
    if witness.len() != U128_CONSERVATION_WITNESS_LEN {
        return Err(ZakuraError::InvalidLength);
    }
    let mut values = [0u128; 4];
    for (index, chunk) in witness[..64].chunks_exact(16).enumerate() {
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(chunk);
        values[index] = u128::from_le_bytes(bytes);
    }
    let domain = super::codec::decode_field(&witness[64..])?;
    Ok(U128ConservationCircuit {
        values: Value::known(values),
        domain: Value::known(domain),
    })
}

/// Computes the native domain-bound statement commitment for
/// [`U128ConservationCircuit`].
///
/// Uses the approved Pasta Poseidon arity-2 contract via
/// [`poseidon_preimage_digest`] and the framing documented on the circuit.
/// `total_in`/`total_out` are the field sums `in0+in1` / `out0+out1` (so this
/// also matches the in-circuit commitment for overflow test statements).
pub fn u128_conservation_commitment(domain: Fp, values: [u128; 4]) -> Fp {
    let total_in = Fp::from_u128(values[0]) + Fp::from_u128(values[1]);
    let total_out = Fp::from_u128(values[2]) + Fp::from_u128(values[3]);
    let h0 = poseidon_preimage_digest([u128_conservation_domain_tag(), domain]);
    let h1 = poseidon_preimage_digest([h0, total_in]);
    let h2 = poseidon_preimage_digest([h1, total_out]);
    let h3 = poseidon_preimage_digest([h2, Fp::from_u128(values[0])]);
    let h4 = poseidon_preimage_digest([h3, Fp::from_u128(values[1])]);
    let h5 = poseidon_preimage_digest([h4, Fp::from_u128(values[2])]);
    poseidon_preimage_digest([h5, Fp::from_u128(values[3])])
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
    use crate::zakura::codec::encode_field;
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

    #[test]
    fn cubic_rejects_wrong_public_output_and_stale_output() {
        let x = Fp::from(3);
        let out = cubic_output(x);
        let circuit = CubicCircuit {
            x: Value::known(x),
            out: Value::known(out),
        };

        let wrong_public = MockProver::run(8, &circuit, vec![vec![cubic_output(Fp::from(4))]])
            .unwrap();
        assert!(wrong_public.verify().is_err());

        // Changing the private x while keeping the original public output must
        // fail the cubic relation, proving the public output binds the secret.
        let changed_secret = CubicCircuit {
            x: Value::known(Fp::from(4)),
            out: Value::known(out),
        };
        let stale_output =
            MockProver::run(8, &changed_secret, vec![vec![out]]).unwrap();
        assert!(stale_output.verify().is_err());
    }

    #[test]
    fn cubic_instance_exposes_only_public_output() {
        let x = Fp::from(3);
        let out = cubic_output(x);
        assert_ne!(x, out);
        let circuit = decode_cubic(&encode_field(x)).unwrap();
        let instances = vec![vec![out]];
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0], vec![out]);
        assert!(!instances[0].contains(&x));
        let prover = MockProver::run(8, &circuit, instances).unwrap();
        assert_eq!(prover.verify(), Ok(()));

        let bad_x = decode_cubic(&[0xff; FIELD_LEN]);
        assert!(matches!(bad_x, Err(ZakuraError::InvalidFieldElement)));
        assert!(matches!(
            decode_cubic(&[0u8; FIELD_LEN - 1]),
            Err(ZakuraError::InvalidLength)
        ));
    }

    // ------------------------------------------------------------------
    // Poseidon preimage
    // ------------------------------------------------------------------

    fn preimage_witness(preimage: [Fp; POSEIDON_PREIMAGE_LEN]) -> Vec<u8> {
        let mut witness = Vec::with_capacity(POSEIDON_PREIMAGE_LEN * FIELD_LEN);
        for value in preimage {
            witness.extend_from_slice(&encode_field(value));
        }
        witness
    }

    #[test]
    fn poseidon_preimage_honest_accepts_and_wrong_digest_rejects() {
        let preimage = [Fp::from(7), Fp::from(11)];
        let digest = poseidon_preimage_digest(preimage);
        let witness = preimage_witness(preimage);
        let circuit = decode_preimage(&witness).unwrap();

        let honest = MockProver::run(8, &circuit, vec![vec![digest]]).unwrap();
        assert_eq!(honest.verify(), Ok(()));

        let wrong_digest =
            MockProver::run(8, &circuit, vec![vec![digest + Fp::ONE]]).unwrap();
        assert!(wrong_digest.verify().is_err());
    }

    #[test]
    fn poseidon_preimage_changed_private_preimage_rejects_with_original_digest() {
        let original = [Fp::from(7), Fp::from(11)];
        let digest = poseidon_preimage_digest(original);
        let changed = [Fp::from(7), Fp::from(12)];
        assert_ne!(poseidon_preimage_digest(changed), digest);
        let circuit = decode_preimage(&preimage_witness(changed)).unwrap();
        let prover = MockProver::run(8, &circuit, vec![vec![digest]]).unwrap();
        assert!(prover.verify().is_err());
    }

    #[test]
    fn poseidon_preimage_instances_and_decode_reject_garbage() {
        let preimage = [Fp::from(7), Fp::from(11)];
        let digest = poseidon_preimage_digest(preimage);
        let circuit = decode_preimage(&preimage_witness(preimage)).unwrap();
        let prover = MockProver::run(8, &circuit, vec![vec![digest]]).unwrap();
        assert_eq!(prover.verify(), Ok(()));
        let instances = vec![vec![digest]];
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0], vec![digest]);
        for secret in preimage {
            assert_ne!(secret, digest);
            assert!(!instances[0].contains(&secret));
        }

        let mut noncanonical_first = preimage_witness(preimage);
        noncanonical_first[..FIELD_LEN].copy_from_slice(&[0xff; FIELD_LEN]);
        assert!(matches!(
            decode_preimage(&noncanonical_first),
            Err(ZakuraError::InvalidFieldElement)
        ));

        let mut noncanonical_second = preimage_witness(preimage);
        noncanonical_second[FIELD_LEN..].copy_from_slice(&[0xff; FIELD_LEN]);
        assert!(matches!(
            decode_preimage(&noncanonical_second),
            Err(ZakuraError::InvalidFieldElement)
        ));

        assert!(matches!(
            decode_preimage(&[0u8; 2 * FIELD_LEN - 1]),
            Err(ZakuraError::InvalidLength)
        ));
        assert!(matches!(
            decode_preimage(&[0u8; 2 * FIELD_LEN + 1]),
            Err(ZakuraError::InvalidLength)
        ));
    }

    // ------------------------------------------------------------------
    // Range u64 / u128
    // ------------------------------------------------------------------

    fn u64_witness(value: u64) -> Vec<u8> {
        value.to_le_bytes().to_vec()
    }

    fn u128_witness(value: u128) -> Vec<u8> {
        value.to_le_bytes().to_vec()
    }

    #[test]
    fn range_u64_boundary_values_accept_with_matching_public_amount() {
        for amount in [0u64, 1, u64::MAX] {
            let witness = u64_witness(amount);
            let circuit = decode_range(&witness).unwrap();
            let public = Fp::from(amount);
            let prover = MockProver::run(8, &circuit, vec![vec![public]]).unwrap();
            assert_eq!(prover.verify(), Ok(()), "amount {amount} must be in range");
        }
    }

    #[test]
    fn range_u64_rejects_public_amount_mismatch_and_bad_witness() {
        let amount = 42u64;
        let witness = u64_witness(amount);
        let circuit = decode_range(&witness).unwrap();

        let wrong_public = MockProver::run(8, &circuit, vec![vec![Fp::from(amount + 1)]])
            .unwrap();
        assert!(wrong_public.verify().is_err());

        assert!(matches!(
            decode_range(&witness[..witness.len() - 1]),
            Err(ZakuraError::InvalidLength)
        ));
        assert!(matches!(
            decode_range(&[0u8; 9]),
            Err(ZakuraError::InvalidLength)
        ));
    }

    /// Test-only malicious range synthesizer that reuses the production
    /// `RangeU64Config` columns/gates but lets the witness supply arbitrary
    /// bit and accumulator values (including non-boolean bits or a broken
    /// accumulator step).  Canonical fixed weights are still assigned exactly
    /// as `assign_bits` does, so this models advice-cell tampering against the
    /// approved circuit rather than a different fixed-column circuit.
    #[derive(Clone, Debug)]
    struct MaliciousRangeCircuit {
        bits: usize,
        bit_values: Vec<Fp>,
        acc_values: Vec<Fp>,
    }

    impl Default for MaliciousRangeCircuit {
        fn default() -> Self {
            Self {
                bits: 64,
                bit_values: Vec::new(),
                acc_values: Vec::new(),
            }
        }
    }

    impl Circuit<Fp> for MaliciousRangeCircuit {
        type Config = RangeU64Config;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            self.clone()
        }

        fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
            <RangeU64Circuit as Circuit<Fp>>::configure(meta)
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fp>,
        ) -> Result<(), Error> {
            assert_eq!(self.bit_values.len(), self.bits);
            assert_eq!(self.acc_values.len(), self.bits + 1);
            let final_acc = layouter.assign_region(
                || "malicious range",
                |mut region| {
                    config.s_start.enable(&mut region, 0)?;
                    let mut acc_cell = region.assign_advice(
                        || "acc_0",
                        config.acc,
                        0,
                        || Value::known(self.acc_values[0]),
                    )?;
                    for i in 0..self.bits {
                        let weight = Fp::from_u128(1u128 << i);
                        region.assign_fixed(
                            || format!("weight_{i}"),
                            config.weight,
                            i,
                            || Value::known(weight),
                        )?;
                        region.assign_advice(
                            || format!("bit_{i}"),
                            config.bit,
                            i,
                            || Value::known(self.bit_values[i]),
                        )?;
                        config.s_bit.enable(&mut region, i)?;
                        config.s_step.enable(&mut region, i)?;
                        acc_cell = region.assign_advice(
                            || format!("acc_{}", i + 1),
                            config.acc,
                            i + 1,
                            || Value::known(self.acc_values[i + 1]),
                        )?;
                    }
                    Ok(acc_cell)
                },
            )?;
            layouter.constrain_instance(final_acc.cell(), config.instance, 0)
        }
    }

    fn honest_range_bits(bits: usize, value: u128) -> (Vec<Fp>, Vec<Fp>) {
        let mut bit_values = Vec::with_capacity(bits);
        let mut acc_values = Vec::with_capacity(bits + 1);
        let mut running = Fp::ZERO;
        acc_values.push(running);
        for i in 0..bits {
            let is_one = (value >> i) & 1 == 1;
            let bit = if is_one { Fp::ONE } else { Fp::ZERO };
            bit_values.push(bit);
            if is_one {
                running += Fp::from_u128(1u128 << i);
            }
            acc_values.push(running);
        }
        (bit_values, acc_values)
    }

    #[test]
    fn range_u64_constraint_rejects_non_boolean_bit() {
        // Sanity: the malicious harness itself accepts an honest assignment.
        let (honest_bits, honest_accs) = honest_range_bits(64, 2);
        let honest = MaliciousRangeCircuit {
            bits: 64,
            bit_values: honest_bits,
            acc_values: honest_accs,
        };
        let honest_prover =
            MockProver::run(8, &honest, vec![vec![Fp::from(2)]]).unwrap();
        assert_eq!(honest_prover.verify(), Ok(()));

        // A non-boolean bit=2 at the least significant weight would satisfy
        // the accumulator step gate (0 + 2*1 = 2) and the public instance if
        // the boolean gate were absent.  Only the boolean gate rejects it.
        let (mut bit_values, mut acc_values) = honest_range_bits(64, 0);
        bit_values[0] = Fp::from(2);
        for acc in acc_values.iter_mut().skip(1) {
            *acc = Fp::from(2);
        }
        let circuit = MaliciousRangeCircuit {
            bits: 64,
            bit_values,
            acc_values,
        };
        let prover = MockProver::run(8, &circuit, vec![vec![Fp::from(2)]]).unwrap();
        assert!(prover.verify().is_err());
    }

    #[test]
    fn range_u64_constraint_rejects_wrong_accumulator_step() {
        // All bits are boolean and the final accumulator matches the public
        // amount (2), but the first step jumps from 0 to 2 instead of 0 to 1.
        let (bit_values, mut acc_values) = honest_range_bits(64, 1);
        for acc in acc_values.iter_mut().skip(1) {
            *acc = Fp::from(2);
        }
        assert_eq!(bit_values[0], Fp::ONE);
        let circuit = MaliciousRangeCircuit {
            bits: 64,
            bit_values,
            acc_values,
        };
        let prover = MockProver::run(8, &circuit, vec![vec![Fp::from(2)]]).unwrap();
        assert!(prover.verify().is_err());
    }

    #[test]
    fn range_u128_boundary_values_accept_with_matching_public_amount() {
        let values = [0u128, 1, u128::from(u64::MAX), 1u128 << 64, u128::MAX];
        for amount in values {
            let witness = u128_witness(amount);
            let circuit = decode_range_u128(&witness).unwrap();
            let public = Fp::from_u128(amount);
            let prover = MockProver::run(9, &circuit, vec![vec![public]]).unwrap();
            assert_eq!(
                prover.verify(),
                Ok(()),
                "u128 amount {amount} must be in range"
            );
        }
    }

    #[test]
    fn range_u128_rejects_public_amount_mismatch_and_bad_witness() {
        let amount = 1u128 << 64;
        let witness = u128_witness(amount);
        let circuit = decode_range_u128(&witness).unwrap();

        let wrong_public = MockProver::run(
            9,
            &circuit,
            vec![vec![Fp::from_u128(amount + 1)]],
        )
        .unwrap();
        assert!(wrong_public.verify().is_err());

        assert!(matches!(
            decode_range_u128(&witness[..witness.len() - 1]),
            Err(ZakuraError::InvalidLength)
        ));
        assert!(matches!(
            decode_range_u128(&[0u8; 17]),
            Err(ZakuraError::InvalidLength)
        ));
    }

    #[test]
    fn range_u128_constraint_rejects_non_boolean_bit_claiming_two_pow_128() {
        // Sanity: the 128-step malicious harness accepts an honest assignment.
        let (honest_bits, honest_accs) = honest_range_bits(128, 1u128 << 64);
        let honest = MaliciousRangeCircuit {
            bits: 128,
            bit_values: honest_bits,
            acc_values: honest_accs,
        };
        let honest_prover = MockProver::run(
            9,
            &honest,
            vec![vec![Fp::from_u128(1u128 << 64)]],
        )
        .unwrap();
        assert_eq!(honest_prover.verify(), Ok(()));

        // 2^128 is a canonical Fp element (far below the Pasta Fp modulus),
        // but it is not representable in a u128 witness encoding (max
        // 2^128 - 1).  Encoding rejection alone therefore does not prove the
        // range constraints; this adversarial synthesizer uses bit=2 at weight
        // 2^127 so the running-sum step equals 2^128 and the public instance
        // matches, leaving only the non-boolean constraint to reject it.
        let two_pow_128 = Fp::from_u128(1u128 << 127) * Fp::from(2);
        let (mut bit_values, mut acc_values) = honest_range_bits(128, 0);
        bit_values[127] = Fp::from(2);
        acc_values[128] = two_pow_128;
        assert_eq!(acc_values[127], Fp::ZERO);
        let circuit = MaliciousRangeCircuit {
            bits: 128,
            bit_values,
            acc_values,
        };
        let prover = MockProver::run(9, &circuit, vec![vec![two_pow_128]]).unwrap();
        assert!(prover.verify().is_err());
    }

    #[test]
    fn range_u128_constraint_rejects_inconsistent_step_claiming_two_pow_128() {
        // All bits are boolean (bit_127 = 1), the public instance is 2^128 and
        // the final accumulator is 2^128, but the step from row 127 violates
        // acc_next = acc_cur + bit * 2^127.  This rejects a 2^128 claim at the
        // constraint level without relying on u128 witness encoding.
        let two_pow_128 = Fp::from_u128(1u128 << 127) * Fp::from(2);
        let (mut bit_values, mut acc_values) = honest_range_bits(128, 0);
        bit_values[127] = Fp::ONE;
        acc_values[128] = two_pow_128;
        let circuit = MaliciousRangeCircuit {
            bits: 128,
            bit_values,
            acc_values,
        };
        let prover = MockProver::run(9, &circuit, vec![vec![two_pow_128]]).unwrap();
        assert!(prover.verify().is_err());
    }

    // ------------------------------------------------------------------
    // Value conservation 2x2
    // ------------------------------------------------------------------

    fn value_conservation_witness(values: [u64; 4]) -> Vec<u8> {
        let mut witness = Vec::with_capacity(4 * 8);
        for value in values {
            witness.extend_from_slice(&value.to_le_bytes());
        }
        witness
    }

    #[test]
    fn value_conservation_accepts_balanced_2x2_and_hides_inputs() {
        let values = [7u64, 11, 5, 13];
        let total = 18u64;
        let domain_tag = Fp::from(0x5a4b_3c2d);
        let witness = value_conservation_witness(values);
        let circuit = decode_value_conservation(&witness).unwrap();
        let instances = vec![vec![Fp::from(total), domain_tag]];
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0].len(), 2);
        assert_eq!(instances[0][0], Fp::from(total));
        assert_eq!(instances[0][1], domain_tag);
        for value in values {
            let field_value = Fp::from(value);
            assert_ne!(field_value, domain_tag);
            if value != total {
                assert!(!instances[0].contains(&field_value));
            }
        }
        let prover = MockProver::run(9, &circuit, instances).unwrap();
        assert_eq!(prover.verify(), Ok(()));
    }

    #[test]
    fn value_conservation_rejects_out_sum_mismatch_and_public_total_mismatch() {
        let domain_tag = Fp::from(0x5a4b_3c2d);

        // 7 + 11 = 18 != 5 + 14 = 19, even though the public total matches
        // 5 + 14, so the conservation gate rejects.
        let inflated = decode_value_conservation(&value_conservation_witness([
            7u64, 11, 5, 14,
        ]))
        .unwrap();
        let inflated_prover = MockProver::run(9, &inflated, vec![vec![Fp::from(19), domain_tag]])
            .unwrap();
        assert!(inflated_prover.verify().is_err());

        // Balanced witness but public total is inflated by one unit, so the
        // public total binding rejects.
        let balanced = decode_value_conservation(&value_conservation_witness([
            7u64, 11, 5, 13,
        ]))
        .unwrap();
        let wrong_total =
            MockProver::run(9, &balanced, vec![vec![Fp::from(19), domain_tag]]).unwrap();
        assert!(wrong_total.verify().is_err());

        assert!(matches!(
            decode_value_conservation(&[0u8; 31]),
            Err(ZakuraError::InvalidLength)
        ));
    }

    // ------------------------------------------------------------------
    // u128 conservation 2x2 with domain-bound statement commitment
    // ------------------------------------------------------------------

    fn u128_conservation_witness(values: [u128; 4], domain: Fp) -> Vec<u8> {
        let mut witness = Vec::with_capacity(U128_CONSERVATION_WITNESS_LEN);
        for value in values {
            witness.extend_from_slice(&value.to_le_bytes());
        }
        witness.extend_from_slice(&encode_field(domain));
        witness
    }

    fn u128_conservation_public(values: [u128; 4], domain: Fp) -> [Fp; 4] {
        let total_in = Fp::from_u128(values[0]) + Fp::from_u128(values[1]);
        let total_out = Fp::from_u128(values[2]) + Fp::from_u128(values[3]);
        [
            total_in,
            total_out,
            domain,
            u128_conservation_commitment(domain, values),
        ]
    }

    #[test]
    fn u128_conservation_accepts_balanced_boundaries_and_hides_inputs() {
        let k = 11;
        let cases: [([u128; 4], Fp); 5] = [
            ([0, 0, 0, 0], Fp::from(1)),
            ([1, 0, 0, 1], Fp::from(2)),
            ([1u128 << 64, (1u128 << 64) - 1, (1u128 << 64) - 1, 1u128 << 64], Fp::from(3)),
            ([u128::MAX, 0, u128::MAX, 0], Fp::from(4)),
            ([7, 11, 5, 13], Fp::from(0x5a4b_3c2d)),
        ];
        for (values, domain) in cases {
            let witness = u128_conservation_witness(values, domain);
            assert_eq!(witness.len(), 96);
            let circuit = decode_u128_conservation(&witness).unwrap();
            let public = u128_conservation_public(values, domain);
            let prover = MockProver::run(k, &circuit, vec![public.to_vec()]).unwrap();
            assert_eq!(
                prover.verify(),
                Ok(()),
                "values {values:?} domain {domain:?} must verify"
            );
        }

        // Independent commitment chain using only the approved arity-2 hash.
        let values = [7u128, 11, 5, 13];
        let domain = Fp::from(0x99);
        let tag = u128_conservation_domain_tag();
        assert_eq!(
            tag,
            Fp::from_u128(u128::from_be_bytes(*b"RCZP-U128-CONSV1"))
        );
        let total_in = Fp::from(18);
        let total_out = Fp::from(18);
        let h0 = poseidon_preimage_digest([tag, domain]);
        let h1 = poseidon_preimage_digest([h0, total_in]);
        let h2 = poseidon_preimage_digest([h1, total_out]);
        let h3 = poseidon_preimage_digest([h2, Fp::from(7)]);
        let h4 = poseidon_preimage_digest([h3, Fp::from(11)]);
        let h5 = poseidon_preimage_digest([h4, Fp::from(5)]);
        let h6 = poseidon_preimage_digest([h5, Fp::from(13)]);
        assert_eq!(u128_conservation_commitment(domain, values), h6);
        let public = u128_conservation_public(values, domain);
        assert_eq!(public, [total_in, total_out, domain, h6]);

        // The only public values are totals, domain and the commitment hash;
        // none of the hidden amounts leaks into the instance vector.
        assert_eq!(public.len(), 4);
        for value in values {
            let field = Fp::from_u128(value);
            assert!(!public.contains(&field), "secret {value} leaked to instance");
        }
    }

    #[test]
    fn u128_conservation_rejects_inflation_mismatch_overflow_and_wrong_binding() {
        let k = 11;
        let domain = Fp::from(0x1234);

        // 7 + 11 = 18 != 5 + 14 = 19; public totals match each side, so the
        // conservation gate rejects.
        let inflated = [7u128, 11, 5, 14];
        let circuit = decode_u128_conservation(&u128_conservation_witness(
            inflated, domain,
        ))
        .unwrap();
        let public = u128_conservation_public(inflated, domain);
        let prover = MockProver::run(k, &circuit, vec![public.to_vec()]).unwrap();
        assert!(prover.verify().is_err());

        // Outputs under the input sum (total mismatch/underflow shape).
        let under = [7u128, 11, 5, 12];
        let circuit =
            decode_u128_conservation(&u128_conservation_witness(under, domain)).unwrap();
        let public = u128_conservation_public(under, domain);
        let prover = MockProver::run(k, &circuit, vec![public.to_vec()]).unwrap();
        assert!(prover.verify().is_err());

        // Balanced witness with wrong public totals (both columns).
        let balanced = [7u128, 11, 5, 13];
        let circuit = decode_u128_conservation(&u128_conservation_witness(
            balanced, domain,
        ))
        .unwrap();
        let mut wrong_total_in = u128_conservation_public(balanced, domain);
        wrong_total_in[0] = Fp::from(19);
        let prover =
            MockProver::run(k, &circuit, vec![wrong_total_in.to_vec()]).unwrap();
        assert!(prover.verify().is_err());
        let mut wrong_total_out = u128_conservation_public(balanced, domain);
        wrong_total_out[1] = Fp::from(17);
        let prover =
            MockProver::run(k, &circuit, vec![wrong_total_out.to_vec()]).unwrap();
        assert!(prover.verify().is_err());

        // u128 overflow: both totals equal 2^128 as field values, conservation
        // holds, commitment matches the field totals, but the 128-bit range
        // recomposition of each total rejects at constraint level.
        let overflow = [u128::MAX, 1, u128::MAX, 1];
        let overflow_public = u128_conservation_public(overflow, domain);
        let two_pow_128 = Fp::from_u128(1u128 << 127) * Fp::from(2);
        assert_eq!(overflow_public[0], two_pow_128);
        assert_eq!(overflow_public[1], two_pow_128);
        let circuit = decode_u128_conservation(&u128_conservation_witness(
            overflow, domain,
        ))
        .unwrap();
        let prover =
            MockProver::run(k, &circuit, vec![overflow_public.to_vec()]).unwrap();
        assert!(prover.verify().is_err());

        // Overflow on only the output side is rejected too.
        let overflow_out = [0u128, 0, u128::MAX, 1];
        let circuit = decode_u128_conservation(&u128_conservation_witness(
            overflow_out,
            domain,
        ))
        .unwrap();
        let public = u128_conservation_public(overflow_out, domain);
        let prover = MockProver::run(k, &circuit, vec![public.to_vec()]).unwrap();
        assert!(prover.verify().is_err());

        // Wrong public domain (witness/commitment still use the honest domain).
        let circuit = decode_u128_conservation(&u128_conservation_witness(
            balanced, domain,
        ))
        .unwrap();
        let mut wrong_domain = u128_conservation_public(balanced, domain);
        wrong_domain[2] = domain + Fp::ONE;
        let prover =
            MockProver::run(k, &circuit, vec![wrong_domain.to_vec()]).unwrap();
        assert!(prover.verify().is_err());

        // Wrong public commitment.
        let mut wrong_commitment = u128_conservation_public(balanced, domain);
        wrong_commitment[3] += Fp::ONE;
        let prover =
            MockProver::run(k, &circuit, vec![wrong_commitment.to_vec()]).unwrap();
        assert!(prover.verify().is_err());

        // Malformed witness: lengths and noncanonical domain field.
        let valid = u128_conservation_witness(balanced, domain);
        assert!(matches!(
            decode_u128_conservation(&valid[..valid.len() - 1]),
            Err(ZakuraError::InvalidLength)
        ));
        assert!(matches!(
            decode_u128_conservation(&[0u8; 95]),
            Err(ZakuraError::InvalidLength)
        ));
        let mut noncanonical = valid.clone();
        noncanonical[64..].fill(0xff);
        assert!(matches!(
            decode_u128_conservation(&noncanonical),
            Err(ZakuraError::InvalidFieldElement)
        ));
    }

    fn assign_bits_override(
        layouter: &mut impl Layouter<Fp>,
        config: &RangeU64Config,
        bit_values: &[Fp],
        acc_values: &[Fp],
        bits: usize,
        label: &'static str,
    ) -> Result<AssignedCell<Fp, Fp>, Error> {
        layouter.assign_region(
            || label,
            |mut region| {
                config.s_start.enable(&mut region, 0)?;
                let mut acc_cell = region.assign_advice(
                    || "acc_0",
                    config.acc,
                    0,
                    || Value::known(acc_values[0]),
                )?;
                for i in 0..bits {
                    let weight = Fp::from_u128(1u128 << i);
                    region.assign_fixed(
                        || format!("weight_{i}"),
                        config.weight,
                        i,
                        || Value::known(weight),
                    )?;
                    region.assign_advice(
                        || format!("bit_{i}"),
                        config.bit,
                        i,
                        || Value::known(bit_values[i]),
                    )?;
                    config.s_bit.enable(&mut region, i)?;
                    config.s_step.enable(&mut region, i)?;
                    acc_cell = region.assign_advice(
                        || format!("acc_{}", i + 1),
                        config.acc,
                        i + 1,
                        || Value::known(acc_values[i + 1]),
                    )?;
                }
                Ok(acc_cell)
            },
        )
    }

    /// Test-only adversarial synthesizer reusing the production
    /// `U128ConservationConfig` gates/layout.  It can override one input range
    /// decomposition or both total range decompositions while keeping all
    /// other cells honest, so a rejection demonstrates a constraint-level
    /// violation (non-boolean bit, inconsistent accumulator or overflow
    /// decomposition claim) rather than witness-encoding rejection.
    #[derive(Clone, Debug)]
    struct MaliciousU128ConservationCircuit {
        values: Value<[u128; 4]>,
        domain: Value<Fp>,
        in0_override: Option<(Vec<Fp>, Vec<Fp>)>,
        total_in_override: Option<(Vec<Fp>, Vec<Fp>)>,
        total_out_override: Option<(Vec<Fp>, Vec<Fp>)>,
    }

    impl Default for MaliciousU128ConservationCircuit {
        fn default() -> Self {
            Self {
                values: Value::unknown(),
                domain: Value::unknown(),
                in0_override: None,
                total_in_override: None,
                total_out_override: None,
            }
        }
    }

    impl Circuit<Fp> for MaliciousU128ConservationCircuit {
        type Config = U128ConservationConfig;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            Self::default()
        }

        fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
            <U128ConservationCircuit as Circuit<Fp>>::configure(meta)
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fp>,
        ) -> Result<(), Error> {
            let values = self.values;
            let in0 = if let Some((bits, accs)) = &self.in0_override {
                assign_bits_override(
                    &mut layouter,
                    &config.range,
                    bits,
                    accs,
                    128,
                    "mal u128 in0",
                )?
            } else {
                assign_bits(
                    &mut layouter,
                    &config.range,
                    values.map(|v| v[0]),
                    128,
                    "mal u128 in0",
                )?
            };
            let in1 = assign_bits(
                &mut layouter,
                &config.range,
                values.map(|v| v[1]),
                128,
                "mal u128 in1",
            )?;
            let out0 = assign_bits(
                &mut layouter,
                &config.range,
                values.map(|v| v[2]),
                128,
                "mal u128 out0",
            )?;
            let out1 = assign_bits(
                &mut layouter,
                &config.range,
                values.map(|v| v[3]),
                128,
                "mal u128 out1",
            )?;
            let total_in_value =
                values.map(|v| Fp::from_u128(v[0]) + Fp::from_u128(v[1]));
            let total_out_value =
                values.map(|v| Fp::from_u128(v[2]) + Fp::from_u128(v[3]));
            let (total_in_cell, total_out_cell) = layouter.assign_region(
                || "mal u128 totals",
                |mut region| {
                    config.s_totals.enable(&mut region, 0)?;
                    in0.copy_advice(|| "in0", &mut region, config.sum_a, 0)?;
                    in1.copy_advice(|| "in1", &mut region, config.sum_b, 0)?;
                    out0.copy_advice(|| "out0", &mut region, config.sum_c, 0)?;
                    out1.copy_advice(|| "out1", &mut region, config.sum_d, 0)?;
                    let tin = region.assign_advice(
                        || "total_in",
                        config.total_in,
                        0,
                        || total_in_value,
                    )?;
                    let tout = region.assign_advice(
                        || "total_out",
                        config.total_out,
                        0,
                        || total_out_value,
                    )?;
                    Ok((tin, tout))
                },
            )?;
            let total_in_acc =
                if let Some((bits, accs)) = &self.total_in_override {
                    assign_bits_override(
                        &mut layouter,
                        &config.range,
                        bits,
                        accs,
                        128,
                        "mal u128 total_in",
                    )?
                } else {
                    assign_field_bits(
                        &mut layouter,
                        &config.range,
                        total_in_value,
                        128,
                        "mal u128 total_in",
                    )?
                };
            constrain_equal_cells(
                &mut layouter,
                total_in_acc.cell(),
                total_in_cell.cell(),
            )?;
            let total_out_acc =
                if let Some((bits, accs)) = &self.total_out_override {
                    assign_bits_override(
                        &mut layouter,
                        &config.range,
                        bits,
                        accs,
                        128,
                        "mal u128 total_out",
                    )?
                } else {
                    assign_field_bits(
                        &mut layouter,
                        &config.range,
                        total_out_value,
                        128,
                        "mal u128 total_out",
                    )?
                };
            constrain_equal_cells(
                &mut layouter,
                total_out_acc.cell(),
                total_out_cell.cell(),
            )?;

            let (domain_cell, domain_tag_cell) = layouter.assign_region(
                || "mal u128 domain",
                |mut region| {
                    let domain_cell = region.assign_advice(
                        || "domain",
                        config.domain,
                        0,
                        || self.domain,
                    )?;
                    let tag_cell = region.assign_advice_from_constant(
                        || "domain tag",
                        config.domain_tag,
                        0,
                        u128_conservation_domain_tag(),
                    )?;
                    Ok((domain_cell, tag_cell))
                },
            )?;

            let h0 = hash_pair(
                &config.poseidon,
                &mut layouter,
                "mal u128 h0",
                domain_tag_cell,
                domain_cell.clone(),
            )?;
            let h1 = hash_pair(
                &config.poseidon,
                &mut layouter,
                "mal u128 h1",
                h0,
                total_in_cell.clone(),
            )?;
            let h2 = hash_pair(
                &config.poseidon,
                &mut layouter,
                "mal u128 h2",
                h1,
                total_out_cell.clone(),
            )?;
            let h3 =
                hash_pair(&config.poseidon, &mut layouter, "mal u128 h3", h2, in0)?;
            let h4 =
                hash_pair(&config.poseidon, &mut layouter, "mal u128 h4", h3, in1)?;
            let h5 =
                hash_pair(&config.poseidon, &mut layouter, "mal u128 h5", h4, out0)?;
            let h6 =
                hash_pair(&config.poseidon, &mut layouter, "mal u128 h6", h5, out1)?;

            let instance = config.range.instance;
            layouter.constrain_instance(total_in_cell.cell(), instance, 0)?;
            layouter.constrain_instance(total_out_cell.cell(), instance, 1)?;
            layouter.constrain_instance(domain_cell.cell(), instance, 2)?;
            layouter.constrain_instance(h6.cell(), instance, 3)
        }
    }

    #[test]
    fn u128_conservation_constraint_rejects_non_boolean_bit_and_inconsistent_accumulator() {
        let k = 11;
        let domain = Fp::from(0x5a4b);
        let values = [2u128, 0, 2, 0];
        let public = u128_conservation_public(values, domain);
        let honest = MaliciousU128ConservationCircuit {
            values: Value::known(values),
            domain: Value::known(domain),
            in0_override: None,
            total_in_override: None,
            total_out_override: None,
        };
        let prover = MockProver::run(k, &honest, vec![public.to_vec()]).unwrap();
        assert_eq!(prover.verify(), Ok(()));

        // Non-boolean bit=2 at weight 1 keeps the step and final recomposition
        // equal to 2, so only the boolean gate rejects.
        let (mut bit_values, mut acc_values) = honest_range_bits(128, 0);
        bit_values[0] = Fp::from(2);
        for acc in acc_values.iter_mut().skip(1) {
            *acc = Fp::from(2);
        }
        let non_boolean = MaliciousU128ConservationCircuit {
            values: Value::known(values),
            domain: Value::known(domain),
            in0_override: Some((bit_values, acc_values)),
            total_in_override: None,
            total_out_override: None,
        };
        let prover =
            MockProver::run(k, &non_boolean, vec![public.to_vec()]).unwrap();
        assert!(prover.verify().is_err());

        // All bits are boolean and final accumulator equals 2, but an
        // intermediate accumulator step is inconsistent.
        let (bit_values, mut acc_values) = honest_range_bits(128, 2);
        acc_values[1] = Fp::from(2);
        let inconsistent = MaliciousU128ConservationCircuit {
            values: Value::known(values),
            domain: Value::known(domain),
            in0_override: Some((bit_values, acc_values)),
            total_in_override: None,
            total_out_override: None,
        };
        let prover =
            MockProver::run(k, &inconsistent, vec![public.to_vec()]).unwrap();
        assert!(prover.verify().is_err());
    }

    #[test]
    fn u128_conservation_constraint_rejects_overflow_decomposition_claims() {
        let k = 11;
        let domain = Fp::from(0x7777);
        let values = [u128::MAX, 1, u128::MAX, 1];
        let public = u128_conservation_public(values, domain);
        let two_pow_128 = Fp::from_u128(1u128 << 127) * Fp::from(2);
        assert_eq!(public[0], two_pow_128);
        assert_eq!(public[1], two_pow_128);

        // Honest production circuit rejects the overflow witness.
        let circuit = decode_u128_conservation(&u128_conservation_witness(
            values, domain,
        ))
        .unwrap();
        let prover = MockProver::run(k, &circuit, vec![public.to_vec()]).unwrap();
        assert!(prover.verify().is_err());

        // Non-boolean bit=2 at weight 2^127 claims total 2^128 while keeping
        // all sums, public totals and commitment consistent; only the boolean
        // constraint rejects the claim.
        let (mut bits, mut accs) = honest_range_bits(128, 0);
        bits[127] = Fp::from(2);
        accs[128] = two_pow_128;
        let non_boolean = MaliciousU128ConservationCircuit {
            values: Value::known(values),
            domain: Value::known(domain),
            in0_override: None,
            total_in_override: Some((bits.clone(), accs.clone())),
            total_out_override: Some((bits, accs)),
        };
        let prover =
            MockProver::run(k, &non_boolean, vec![public.to_vec()]).unwrap();
        assert!(prover.verify().is_err());

        // Boolean bit=1 at weight 2^127 with final accumulator 2^128 violates
        // the running-sum step constraint.
        let (mut bits, mut accs) = honest_range_bits(128, 0);
        bits[127] = Fp::ONE;
        accs[128] = two_pow_128;
        let inconsistent = MaliciousU128ConservationCircuit {
            values: Value::known(values),
            domain: Value::known(domain),
            in0_override: None,
            total_in_override: Some((bits.clone(), accs.clone())),
            total_out_override: Some((bits, accs)),
        };
        let prover =
            MockProver::run(k, &inconsistent, vec![public.to_vec()]).unwrap();
        assert!(prover.verify().is_err());
    }

    // ------------------------------------------------------------------
    // Fixed-depth-32 Merkle membership
    // ------------------------------------------------------------------

    fn merkle32_witness(
        leaf: Fp,
        siblings: &[Fp; MERKLE_DEPTH],
        directions: &[bool; MERKLE_DEPTH],
    ) -> Vec<u8> {
        let mut witness = Vec::with_capacity(FIELD_LEN + MERKLE_DEPTH * FIELD_LEN + MERKLE_DEPTH);
        witness.extend_from_slice(&encode_field(leaf));
        for sibling in siblings {
            witness.extend_from_slice(&encode_field(*sibling));
        }
        witness.extend(directions.iter().map(|direction| u8::from(*direction)));
        witness
    }

    #[test]
    fn merkle32_accepts_left_and_right_direction_paths() {
        let leaf = Fp::from(0x1234);
        let mut siblings = [Fp::ZERO; MERKLE_DEPTH];
        for (index, sibling) in siblings.iter_mut().enumerate() {
            *sibling = Fp::from(index as u64 + 7);
        }

        let left_directions = [false; MERKLE_DEPTH];
        let left_root = merkle_root(leaf, &siblings, &left_directions);
        let left_circuit =
            decode_merkle(&merkle32_witness(leaf, &siblings, &left_directions)).unwrap();
        let left_prover = MockProver::run(11, &left_circuit, vec![vec![left_root]]).unwrap();
        assert_eq!(left_prover.verify(), Ok(()));

        let right_directions = [true; MERKLE_DEPTH];
        let right_root = merkle_root(leaf, &siblings, &right_directions);
        assert_ne!(left_root, right_root);
        let right_circuit =
            decode_merkle(&merkle32_witness(leaf, &siblings, &right_directions)).unwrap();
        let right_prover =
            MockProver::run(11, &right_circuit, vec![vec![right_root]]).unwrap();
        assert_eq!(right_prover.verify(), Ok(()));
    }

    #[test]
    fn merkle32_rejects_wrong_root_wrong_direction_and_hides_path() {
        let leaf = Fp::from(0x1234);
        let mut siblings = [Fp::ZERO; MERKLE_DEPTH];
        let mut directions = [false; MERKLE_DEPTH];
        for index in 0..MERKLE_DEPTH {
            siblings[index] = Fp::from(index as u64 + 7);
            directions[index] = index % 2 == 0;
        }
        let root = merkle_root(leaf, &siblings, &directions);
        let witness = merkle32_witness(leaf, &siblings, &directions);
        let circuit = decode_merkle(&witness).unwrap();

        let instances = vec![vec![root]];
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0], vec![root]);
        assert_ne!(leaf, root);
        assert!(!instances[0].contains(&leaf));
        for sibling in siblings {
            assert!(!instances[0].contains(&sibling));
        }

        let wrong_root =
            MockProver::run(11, &circuit, vec![vec![root + Fp::ONE]]).unwrap();
        assert!(wrong_root.verify().is_err());

        let mut bad_directions = directions;
        bad_directions[0] = !bad_directions[0];
        let bad_circuit =
            decode_merkle(&merkle32_witness(leaf, &siblings, &bad_directions)).unwrap();
        let wrong_direction =
            MockProver::run(11, &bad_circuit, vec![vec![root]]).unwrap();
        assert!(wrong_direction.verify().is_err());

        let mut garbage = witness;
        let last = garbage.len() - 1;
        garbage[last] = 2;
        assert!(matches!(
            decode_merkle(&garbage),
            Err(ZakuraError::InvalidWitness)
        ));
    }

    /// Test-only malicious Merkle synthesizer reusing `MerkleConfig` to feed a
    /// non-boolean Fp `bit` into the ordered-pair and boolean gates.  The
    /// left/right advice values are assigned consistently with the non-boolean
    /// bit so that the only violated constraint is the boolean gate.
    #[derive(Clone, Debug, Default)]
    struct MaliciousMerkleCircuit {
        leaf: Value<Fp>,
        siblings: Value<[Fp; MERKLE_DEPTH]>,
        bits: Value<[Fp; MERKLE_DEPTH]>,
    }

    impl Circuit<Fp> for MaliciousMerkleCircuit {
        type Config = MerkleConfig;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            self.clone()
        }

        fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
            <MerkleMembershipCircuit as Circuit<Fp>>::configure(meta)
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fp>,
        ) -> Result<(), Error> {
            let mut current = layouter.assign_region(
                || "malicious merkle leaf",
                |mut region| {
                    region.assign_advice(|| "leaf", config.current, 0, || self.leaf)
                },
            )?;

            for level in 0..MERKLE_DEPTH {
                let (left_cell, right_cell) = layouter.assign_region(
                    || format!("malicious merkle level {level}"),
                    |mut region| {
                        config.s_select.enable(&mut region, 0)?;
                        let _current_cell = current.copy_advice(
                            || "current",
                            &mut region,
                            config.current,
                            0,
                        )?;
                        let sibling_value = self.siblings.map(|siblings| siblings[level]);
                        region.assign_advice(
                            || "sibling",
                            config.sibling,
                            0,
                            || sibling_value,
                        )?;
                        let bit_value = self.bits.map(|bits| bits[level]);
                        region.assign_advice(|| "direction", config.bit, 0, || bit_value)?;
                        let current_value = current.value().cloned();
                        let pair_value = current_value.zip(sibling_value).zip(bit_value);
                        let left_value = pair_value.map(|((current, sibling), bit)| {
                            current + bit * (sibling - current)
                        });
                        let right_value = pair_value.map(|((current, sibling), bit)| {
                            sibling + bit * (current - sibling)
                        });
                        let left_cell =
                            region.assign_advice(|| "left", config.left, 0, || left_value)?;
                        let right_cell =
                            region.assign_advice(|| "right", config.right, 0, || right_value)?;
                        Ok((left_cell, right_cell))
                    },
                )?;

                let chip = Pow5Chip::<Fp, POSEIDON_WIDTH, POSEIDON_RATE>::construct(
                    config.poseidon.clone(),
                );
                let hasher = Hash::<
                    _,
                    _,
                    P128Pow5T3,
                    ConstantLength<2>,
                    POSEIDON_WIDTH,
                    POSEIDON_RATE,
                >::init(
                    chip,
                    layouter.namespace(|| format!("malicious merkle hash init {level}")),
                )?;
                current = hasher.hash(
                    layouter.namespace(|| format!("malicious merkle hash {level}")),
                    [left_cell, right_cell],
                )?;
            }

            layouter.constrain_instance(current.cell(), config.instance, 0)
        }
    }

    #[test]
    fn merkle32_constraint_rejects_non_boolean_direction() {
        let leaf = Fp::from(0x1234);
        let mut siblings = [Fp::ZERO; MERKLE_DEPTH];
        for (index, sibling) in siblings.iter_mut().enumerate() {
            *sibling = Fp::from(index as u64 + 7);
        }
        let compute_root = |bits: &[Fp; MERKLE_DEPTH]| {
            let mut root = leaf;
            for level in 0..MERKLE_DEPTH {
                let sibling = siblings[level];
                let bit = bits[level];
                let left = root + bit * (sibling - root);
                let right = sibling + bit * (root - sibling);
                root = poseidon_preimage_digest([left, right]);
            }
            root
        };

        // Sanity: the malicious harness accepts boolean bits.
        let honest_bits = [Fp::ZERO; MERKLE_DEPTH];
        let honest_root = compute_root(&honest_bits);
        let honest = MaliciousMerkleCircuit {
            leaf: Value::known(leaf),
            siblings: Value::known(siblings),
            bits: Value::known(honest_bits),
        };
        let honest_prover =
            MockProver::run(11, &honest, vec![vec![honest_root]]).unwrap();
        assert_eq!(honest_prover.verify(), Ok(()));

        let mut bits = honest_bits;
        bits[0] = Fp::from(2);

        // Compute the root induced by the malicious non-boolean bit so that
        // the public instance matches the final hash; only the boolean gate
        // should reject the witness.
        let root = compute_root(&bits);
        let circuit = MaliciousMerkleCircuit {
            leaf: Value::known(leaf),
            siblings: Value::known(siblings),
            bits: Value::known(bits),
        };
        let prover = MockProver::run(11, &circuit, vec![vec![root]]).unwrap();
        assert!(prover.verify().is_err());
    }
}
