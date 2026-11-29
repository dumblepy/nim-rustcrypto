//! Small-field integer gadgets: 16-bit limb range checks, u128 checked
//! addition, u128 select, a full-width non-zero check and canonical u64
//! binding.
//!
//! The selected field is 64-bit Goldilocks, so a u128 is represented as 8
//! limbs. Every limb is decomposed into 16 bits; the bit columns are
//! constrained boolean and recomposed to the limb. The addition carry chain is
//! constrained with `c0 = 0` and `c8 = 0`, so the sum is an exact 128-bit
//! checked addition rather than a wrapping field sum.
//!
//! The registered statement is:
//!
//! ```text
//! x = select(s, u, v)          (public x, private s, u, v)
//! out = x + b                  (public out, private b, no overflow)
//! b != 0                       (integer, not field-element, non-zero)
//! x_lo, x_hi, out_lo, out_hi < p  (canonical u64 binding)
//! ```

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;

use super::config::Val;
use super::profile::*;

const LIMBS: usize = 8;
const LIMB_BITS: usize = 16;

pub const GADGET_X: usize = 0;
pub const GADGET_XBITS: usize = GADGET_X + LIMBS;
pub const GADGET_B: usize = GADGET_XBITS + LIMBS * LIMB_BITS;
pub const GADGET_BBITS: usize = GADGET_B + LIMBS;
pub const GADGET_OUT: usize = GADGET_BBITS + LIMBS * LIMB_BITS;
pub const GADGET_OBITS: usize = GADGET_OUT + LIMBS;
pub const GADGET_CARRY: usize = GADGET_OBITS + LIMBS * LIMB_BITS;
pub const GADGET_U: usize = GADGET_CARRY + LIMBS;
pub const GADGET_V: usize = GADGET_U + LIMBS;
pub const GADGET_UBITS: usize = GADGET_V + LIMBS;
pub const GADGET_VBITS: usize = GADGET_UBITS + LIMBS * LIMB_BITS;
pub const GADGET_S: usize = GADGET_VBITS + LIMBS * LIMB_BITS;
/// One boolean "limb is non-zero" flag per B limb.
pub const GADGET_NZ: usize = GADGET_S + 1;
/// Inverse of each non-zero B limb (0 for a zero limb).
pub const GADGET_NZINV: usize = GADGET_NZ + LIMBS;
/// Inverse of the sum of the non-zero flags.
pub const GADGET_SUMINV: usize = GADGET_NZINV + LIMBS;
/// Two auxiliary witnesses per canonical u64 value: `is_high32_max` and
/// `inverse(high32 - 0xffffffff)`.
pub const GADGET_CANON: usize = GADGET_SUMINV + 1;
pub const GADGET_WIDTH: usize = GADGET_CANON + 4 * 2;

const TWO_16: u64 = 1 << 16;
const HIGH32_MAX: u64 = 0xffff_ffff;

fn field(value: u64) -> Val {
    Val::new(value)
}

fn inverse(value: Val) -> Val {
    value.exp_u64(Val::ORDER_U64 - 2)
}

fn recompose64<AB: AirBuilder>(
    _builder: &mut AB,
    local: &[AB::Var],
    base: usize,
    first: usize,
) -> AB::Expr
where
    AB::F: Field,
{
    let mut acc: AB::Expr = AB::Expr::ZERO;
    let mut scale: u64 = 1;
    for i in 0..4 {
        let limb: AB::Expr = local[base + first + i].into();
        let scaled: AB::Expr = limb * AB::F::from_u64(scale);
        acc = acc + scaled;
        scale = scale.wrapping_mul(TWO_16);
    }
    acc
}

fn eval_limb_bits<AB: AirBuilder>(
    builder: &mut AB,
    local: &[AB::Var],
    limb_base: usize,
    bit_base: usize,
) where
    AB::F: Field,
{
    for i in 0..LIMBS {
        let mut acc = AB::Expr::ZERO;
        let mut scale: AB::F = AB::F::ONE;
        for j in 0..LIMB_BITS {
            let bit: AB::Expr = local[bit_base + i * LIMB_BITS + j].into();
            builder.assert_zero(bit.clone() * (bit.clone() - AB::F::ONE));
            acc += bit * scale;
            scale *= AB::F::from_u64(2);
        }
        builder.assert_eq(local[limb_base + i], acc);
    }
}

fn eval_select<AB: AirBuilder>(builder: &mut AB, local: &[AB::Var])
where
    AB::F: Field,
{
    builder.assert_bool(local[GADGET_S]);
    let s: AB::Expr = local[GADGET_S].into();
    for i in 0..LIMBS {
        let u: AB::Expr = local[GADGET_U + i].into();
        let v: AB::Expr = local[GADGET_V + i].into();
        let expected = u.clone() + s.clone() * (v - u);
        builder.assert_eq(local[GADGET_X + i], expected);
    }
}

fn eval_addition<AB: AirBuilder>(builder: &mut AB, local: &[AB::Var])
where
    AB::F: Field,
{
    for i in 0..LIMBS {
        builder.assert_bool(local[GADGET_CARRY + i]);
    }
    let base = AB::F::from_u64(1 << LIMB_BITS);
    builder.assert_eq(local[GADGET_CARRY], AB::F::ZERO);
    for i in 0..LIMBS {
        let x: AB::Expr = local[GADGET_X + i].into();
        let b: AB::Expr = local[GADGET_B + i].into();
        let out: AB::Expr = local[GADGET_OUT + i].into();
        let carry_in: AB::Expr = local[GADGET_CARRY + i].into();
        let next_carry: AB::Expr = if i + 1 < LIMBS {
            local[GADGET_CARRY + i + 1].into()
        } else {
            AB::Expr::ZERO
        };
        let lhs = x + b + carry_in;
        let rhs = out + next_carry * base.clone();
        builder.assert_eq(lhs, rhs);
    }
}

/// Proves that at least one B limb is non-zero. The check is over the limb
/// values, so `b = p` is still a non-zero integer and has a valid witness.
fn eval_nonzero<AB: AirBuilder>(builder: &mut AB, local: &[AB::Var])
where
    AB::F: Field,
{
    let mut sum: AB::Expr = AB::Expr::ZERO;
    for i in 0..LIMBS {
        let nz: AB::Expr = local[GADGET_NZ + i].into();
        let inv: AB::Expr = local[GADGET_NZINV + i].into();
        let limb: AB::Expr = local[GADGET_B + i].into();
        builder.assert_bool(local[GADGET_NZ + i]);
        // limb * inv = nz and limb * (1 - nz) = 0. For a non-zero limb this
        // forces nz = 1; for zero it forces nz = 0.
        builder.assert_eq(limb.clone() * inv, nz.clone());
        builder.assert_eq(limb * (AB::Expr::ONE - nz.clone()), AB::F::ZERO);
        sum += nz;
    }
    let sum_inv: AB::Expr = local[GADGET_SUMINV].into();
    builder.assert_eq(sum * sum_inv, AB::F::ONE);
}

/// Enforces a u64 value `< p` and therefore a unique canonical binding to the
/// public field element. The only excluded non-negative u64 is the interval
/// `[2^64 - 2^32 + 1, 2^64 - 1]`; the boundary value `p - 1` is accepted.
fn eval_u64_canonical<AB: AirBuilder>(
    builder: &mut AB,
    local: &[AB::Var],
    limb_base: usize,
    first: usize,
    aux_base: usize,
) where
    AB::F: Field,
{
    let low32: AB::Expr = {
        let lo: AB::Expr = local[limb_base + first].into();
        let hi: AB::Expr = local[limb_base + first + 1].into();
        lo + hi * AB::F::from_u64(TWO_16)
    };
    let high32: AB::Expr = {
        let lo: AB::Expr = local[limb_base + first + 2].into();
        let hi: AB::Expr = local[limb_base + first + 3].into();
        lo + hi * AB::F::from_u64(TWO_16)
    };
    let is_max: AB::Expr = local[aux_base].into();
    let inv: AB::Expr = local[aux_base + 1].into();
    builder.assert_bool(local[aux_base]);
    let diff: AB::Expr = high32 - AB::F::from_u64(HIGH32_MAX);
    let not_max: AB::Expr = AB::Expr::ONE - is_max.clone();
    builder.assert_eq(diff.clone() * inv, not_max);
    builder.assert_eq(diff * is_max.clone(), AB::F::ZERO);
    builder.assert_eq(is_max * low32, AB::F::ZERO);
}

fn eval_public<AB: AirBuilder>(builder: &mut AB, local: &[AB::Var], public_offset: usize)
where
    AB::F: Field,
{
    let x_lo = recompose64(builder, local, GADGET_X, 0);
    let x_hi = recompose64(builder, local, GADGET_X, 4);
    let out_lo = recompose64(builder, local, GADGET_OUT, 0);
    let out_hi = recompose64(builder, local, GADGET_OUT, 4);
    let public = builder.public_values().to_vec();
    let mut first = builder.when_first_row();
    first.assert_eq(x_lo, public[public_offset]);
    first.assert_eq(x_hi, public[public_offset + 1]);
    first.assert_eq(out_lo, public[public_offset + 2]);
    first.assert_eq(out_hi, public[public_offset + 3]);
}

/// Evaluate all gadget constraints at `offset`. Public values are read from
/// `public_offset..public_offset + 4` and bound on the first row.
pub fn eval_gadget<AB: AirBuilder>(
    builder: &mut AB,
    local: &[AB::Var],
    offset: usize,
    public_offset: usize,
) where
    AB::F: Field,
{
    let cols: [AB::Var; GADGET_WIDTH] = core::array::from_fn(|i| local[offset + i]);
    eval_limb_bits(builder, &cols, GADGET_X, GADGET_XBITS);
    eval_limb_bits(builder, &cols, GADGET_B, GADGET_BBITS);
    eval_limb_bits(builder, &cols, GADGET_OUT, GADGET_OBITS);
    eval_limb_bits(builder, &cols, GADGET_U, GADGET_UBITS);
    eval_limb_bits(builder, &cols, GADGET_V, GADGET_VBITS);
    eval_select(builder, &cols);
    eval_addition(builder, &cols);
    eval_nonzero(builder, &cols);
    for (i, (base, first)) in [
        (GADGET_X, 0),
        (GADGET_X, 4),
        (GADGET_OUT, 0),
        (GADGET_OUT, 4),
    ]
    .into_iter()
    .enumerate()
    {
        eval_u64_canonical(builder, &cols, base, first, GADGET_CANON + i * 2);
    }
    eval_public(builder, &cols, public_offset);
}

/// Standalone AIR for the P1 statement.
#[derive(Clone, Copy, Debug, Default)]
pub struct U128GadgetAir;

impl<F: Field> BaseAir<F> for U128GadgetAir {
    fn width(&self) -> usize {
        GADGET_WIDTH
    }

    fn num_public_values(&self) -> usize {
        4
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }
}

impl<AB: AirBuilder> Air<AB> for U128GadgetAir
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let local: [AB::Var; GADGET_WIDTH] = {
            let main = builder.main();
            let slice = main.current_slice();
            core::array::from_fn(|i| slice[i])
        };
        eval_gadget(builder, &local, 0, 0);
    }
}

pub fn u128_to_limbs(value: u128) -> [u64; LIMBS] {
    core::array::from_fn(|i| ((value >> (i * LIMB_BITS)) & 0xffff) as u64)
}

pub fn limbs_to_u128(limbs: &[u64; LIMBS]) -> u128 {
    let mut out = 0u128;
    for i in 0..LIMBS {
        out |= (limbs[i] as u128) << (i * LIMB_BITS);
    }
    out
}

fn write_bits(trace: &mut RowMajorMatrix<Val>, row: usize, bit_base: usize, limbs: &[u64; LIMBS]) {
    let width = trace.width();
    for i in 0..LIMBS {
        for j in 0..LIMB_BITS {
            let bit = (limbs[i] >> j) & 1;
            trace.values[row * width + bit_base + i * LIMB_BITS + j] = Val::new(bit);
        }
    }
}

fn write_limbs(trace: &mut RowMajorMatrix<Val>, row: usize, base: usize, limbs: &[u64; LIMBS]) {
    let width = trace.width();
    for i in 0..LIMBS {
        trace.values[row * width + base + i] = Val::new(limbs[i]);
    }
}

/// Returns the two canonical-binding witnesses for a u64, or `None` when the
/// value falls in the excluded interval `[p, 2^64)`.
fn canonical_aux(value: u64) -> Option<(u64, u64)> {
    let low32 = value & 0xffff_ffff;
    let high32 = value >> 32;
    if high32 == HIGH32_MAX {
        if low32 != 0 {
            return None;
        }
        Some((1, 0))
    } else {
        let diff = field(high32) - field(HIGH32_MAX);
        Some((0, inverse(diff).as_canonical_u64()))
    }
}

pub fn write_gadget_row(
    trace: &mut RowMajorMatrix<Val>,
    row: usize,
    x: u128,
    b: u128,
    out: u128,
    u: u128,
    v: u128,
    s: bool,
) -> Option<()> {
    let xl = u128_to_limbs(x);
    let bl = u128_to_limbs(b);
    let ol = u128_to_limbs(out);
    let ul = u128_to_limbs(u);
    let vl = u128_to_limbs(v);
    let width = trace.width();
    write_limbs(trace, row, GADGET_X, &xl);
    write_limbs(trace, row, GADGET_B, &bl);
    write_limbs(trace, row, GADGET_OUT, &ol);
    write_limbs(trace, row, GADGET_U, &ul);
    write_limbs(trace, row, GADGET_V, &vl);
    write_bits(trace, row, GADGET_XBITS, &xl);
    write_bits(trace, row, GADGET_BBITS, &bl);
    write_bits(trace, row, GADGET_OBITS, &ol);
    write_bits(trace, row, GADGET_UBITS, &ul);
    write_bits(trace, row, GADGET_VBITS, &vl);
    trace.values[row * width + GADGET_S] = if s { Val::new(1) } else { Val::new(0) };

    // Full-u128 non-zero: one flag and inverse per limb, then an inverse of
    // the flag sum.
    let mut nz_count = 0u64;
    for i in 0..LIMBS {
        let nz = bl[i] != 0;
        trace.values[row * width + GADGET_NZ + i] = if nz { Val::new(1) } else { Val::new(0) };
        trace.values[row * width + GADGET_NZINV + i] = if nz {
            field(inverse(field(bl[i])).as_canonical_u64())
        } else {
            Val::new(0)
        };
        nz_count += u64::from(nz);
    }
    if nz_count == 0 {
        return None;
    }
    trace.values[row * width + GADGET_SUMINV] = field(inverse(field(nz_count)).as_canonical_u64());

    // Canonical u64 binding for x_lo, x_hi, out_lo, out_hi.
    let low = |v: u128| (v & 0xffff_ffff_ffff_ffff) as u64;
    let high = |v: u128| (v >> 64) as u64;
    let values = [low(x), high(x), low(out), high(out)];
    for (i, value) in values.iter().enumerate() {
        let (is_max, inv) = canonical_aux(*value)?;
        trace.values[row * width + GADGET_CANON + i * 2] = Val::new(is_max);
        trace.values[row * width + GADGET_CANON + i * 2 + 1] = Val::new(inv);
    }

    // Carries.
    let mut carry = 0u64;
    for i in 0..LIMBS {
        trace.values[row * width + GADGET_CARRY + i] = Val::new(carry);
        let sum = xl[i] + bl[i] + carry;
        carry = sum >> LIMB_BITS;
    }
    Some(())
}

/// Witness for the P1 statement.
#[derive(Clone, Copy, Debug)]
pub struct U128Witness {
    pub u: u128,
    pub v: u128,
    pub select: bool,
    pub b: u128,
}

impl U128Witness {
    pub fn x(&self) -> u128 {
        if self.select { self.v } else { self.u }
    }

    pub fn out(&self) -> Option<u128> {
        self.x().checked_add(self.b)
    }
}

/// Build the P1 trace. Returns `None` for a wrapping sum, zero `b`, or a
/// public u64 in the excluded non-canonical interval.
pub fn u128_trace(witness: &U128Witness) -> Option<RowMajorMatrix<Val>> {
    let x = witness.x();
    let out = witness.out()?;
    if witness.b == 0 {
        return None;
    }
    let rows = PADDED_TRACE_ROWS;
    let mut trace = RowMajorMatrix::new(Val::zero_vec(rows * GADGET_WIDTH), GADGET_WIDTH);
    write_gadget_row(
        &mut trace,
        0,
        x,
        witness.b,
        out,
        witness.u,
        witness.v,
        witness.select,
    )?;
    for row in 1..rows {
        // A valid dummy statement for padding rows.
        write_gadget_row(&mut trace, row, 0, 1, 1, 0, 0, false)?;
    }
    Some(trace)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limbs_roundtrip() {
        for value in [
            0u128,
            1,
            0xffff,
            1 << 64,
            u128::MAX,
            0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
        ] {
            assert_eq!(limbs_to_u128(&u128_to_limbs(value)), value);
        }
    }

    #[test]
    fn trace_rejects_wrapping_sum_and_zero_b() {
        let overflow = U128Witness {
            u: u128::MAX,
            v: 0,
            select: false,
            b: 1,
        };
        assert!(u128_trace(&overflow).is_none());
        let zero_b = U128Witness {
            u: 1,
            v: 2,
            select: true,
            b: 0,
        };
        assert!(u128_trace(&zero_b).is_none());
    }

    #[test]
    fn high_limb_nonzero_is_supported() {
        // b = 2^64 has b_lo = 0 but is a valid non-zero u128.
        let witness = U128Witness {
            u: 1,
            v: 0,
            select: false,
            b: 1 << 64,
        };
        assert!(u128_trace(&witness).is_some());
    }

    #[test]
    fn field_modulus_boundary_is_handled_without_panicking() {
        // b_lo = p is a non-zero integer and a valid 64-bit limb value. The
        // sum out = x + b is >= p, so its public u64 cannot be bound
        // canonically; the builder must reject it instead of panicking.
        let p = 0xffff_ffff_0000_0001u128;
        let witness = U128Witness {
            u: 1,
            v: 0,
            select: false,
            b: p,
        };
        assert!(u128_trace(&witness).is_none());
        // The excluded interval [p, 2^64) cannot be bound canonically.
        let excluded = U128Witness {
            u: 0xffff_ffff_0000_0002,
            v: 0,
            select: false,
            b: 1,
        };
        assert!(u128_trace(&excluded).is_none());
    }

    #[test]
    fn u64_and_u80_boundaries_fit_the_limb_scheme() {
        // The largest canonical u64 public value is p - 1, and the largest
        // u80 value whose low u64 is canonical.
        let p_minus_two = 0xffff_fffe_ffff_ffffu128;
        let u80 = (1u128 << 80) - (1u128 << 32) - 1;
        for x in [0u128, p_minus_two, u80] {
            let witness = U128Witness {
                u: x,
                v: 0,
                select: false,
                b: 1,
            };
            let trace = u128_trace(&witness).expect("valid");
            let limbs = u128_to_limbs(witness.x());
            for i in 0..LIMBS {
                assert_eq!(trace.values[GADGET_X + i].as_canonical_u64(), limbs[i]);
            }
        }
    }

    #[test]
    fn trace_recomposes_public_values() {
        let witness = U128Witness {
            u: 0x1111_2222_3333_4444_5555_6666_7777_8888,
            v: 0x9999_aaaa_bbbb_cccc_dddd_eeee_ffff_0000,
            select: true,
            b: 0x0000_0001_0000_0002,
        };
        let trace = u128_trace(&witness).expect("valid");
        let x = witness.x();
        let out = witness.out().unwrap();
        let width = trace.width();
        for i in 0..LIMBS {
            assert_eq!(
                trace.values[GADGET_X + i].as_canonical_u64(),
                ((x >> (i * 16)) & 0xffff) as u64
            );
            assert_eq!(
                trace.values[GADGET_OUT + i].as_canonical_u64(),
                ((out >> (i * 16)) & 0xffff) as u64
            );
        }
        assert_eq!(width, GADGET_WIDTH);
    }
}
