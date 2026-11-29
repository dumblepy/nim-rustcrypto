//! Dedicated small-integer AIRs for u64 / u80 checked arithmetic.
//!
//! The selected field is 64-bit Goldilocks, so every integer is represented as
//! 16-bit limbs: u64 has four limbs and u80 has five. Each limb is decomposed
//! into 16 boolean columns and recomposed, so a limb can never exceed 16 bits.
//! Addition is constrained with an explicit carry chain (`c0 = 0`, final carry
//! `= 0`), which makes it an exact checked integer addition instead of a
//! wrapping field operation. Subtraction uses the symmetric borrow chain and
//! rejects a final non-zero borrow, i.e. underflow.
//!
//! The registered statements are:
//!
//! ```text
//! U64Air:     out = x + b, b != 0             (public x_lo, x_hi=0, out_lo, out_hi=0)
//! U80Air:     out = x + b, b != 0, < 2^80     (public x_lo, x_hi, out_lo, out_hi)
//! U64SubAir:  out = a - b, no underflow       (public a_lo, a_hi=0, out_lo, out_hi=0)
//! ```
//!
//! Public u64 halves are canonical (`< p`), so a public value cannot alias a
//! different integer through the field modulus. The helper encoders in this
//! module apply the same rule to raw bytes.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;

use super::config::Val;
use super::profile::*;

const LIMB_BITS: usize = 16;
const TWO_16: u64 = 1 << LIMB_BITS;
const HIGH32_MAX: u64 = 0xffff_ffff;
/// Goldilocks modulus `2^64 - 2^32 + 1`.
const MODULUS: u64 = 0xffff_ffff_0000_0001;

const U64_LIMBS: usize = 4;
const U80_LIMBS: usize = 5;

// ---------------------------------------------------------------------------
// u64 layout
// ---------------------------------------------------------------------------

pub const U64_X: usize = 0;
pub const U64_XBITS: usize = U64_X + U64_LIMBS;
pub const U64_B: usize = U64_XBITS + U64_LIMBS * LIMB_BITS;
pub const U64_BBITS: usize = U64_B + U64_LIMBS;
pub const U64_OUT: usize = U64_BBITS + U64_LIMBS * LIMB_BITS;
pub const U64_OBITS: usize = U64_OUT + U64_LIMBS;
pub const U64_CARRY: usize = U64_OBITS + U64_LIMBS * LIMB_BITS;
pub const U64_NZ: usize = U64_CARRY + U64_LIMBS;
pub const U64_NZINV: usize = U64_NZ + U64_LIMBS;
pub const U64_SUMINV: usize = U64_NZINV + U64_LIMBS;
/// Two aux witnesses per canonical u64 value (`is_high32_max`, inverse).
pub const U64_CANON: usize = U64_SUMINV + 1;
pub const U64_WIDTH: usize = U64_CANON + 2 * 2;

// The subtraction AIR reuses the u64 limb layout: `A` occupies the `X` block
// and the borrow chain occupies the carry block.
const SUB_A: usize = U64_X;
const SUB_B: usize = U64_B;
const SUB_OUT: usize = U64_OUT;
const SUB_BORROW: usize = U64_CARRY;
const SUB_CANON: usize = U64_CANON;
pub const U64_SUB_WIDTH: usize = U64_WIDTH;

// ---------------------------------------------------------------------------
// u80 layout
// ---------------------------------------------------------------------------

pub const U80_X: usize = 0;
pub const U80_XBITS: usize = U80_X + U80_LIMBS;
pub const U80_B: usize = U80_XBITS + U80_LIMBS * LIMB_BITS;
pub const U80_BBITS: usize = U80_B + U80_LIMBS;
pub const U80_OUT: usize = U80_BBITS + U80_LIMBS * LIMB_BITS;
pub const U80_OBITS: usize = U80_OUT + U80_LIMBS;
pub const U80_CARRY: usize = U80_OBITS + U80_LIMBS * LIMB_BITS;
pub const U80_NZ: usize = U80_CARRY + U80_LIMBS;
pub const U80_NZINV: usize = U80_NZ + U80_LIMBS;
pub const U80_SUMINV: usize = U80_NZINV + U80_LIMBS;
/// Canonical aux for `x_lo` and `out_lo` only; the top 16-bit limbs are
/// range-checked by their own bit decomposition.
pub const U80_CANON: usize = U80_SUMINV + 1;
pub const U80_WIDTH: usize = U80_CANON + 2 * 2;

fn field(value: u64) -> Val {
    Val::new(value)
}

fn inverse(value: Val) -> Val {
    value.exp_u64(Val::ORDER_U64 - 2)
}

fn to_limbs<const N: usize>(value: u128) -> [u64; N] {
    core::array::from_fn(|i| ((value >> (i * LIMB_BITS)) & 0xffff) as u64)
}

#[cfg(test)]
fn from_limbs<const N: usize>(limbs: &[u64; N]) -> u128 {
    let mut out = 0u128;
    for (i, limb) in limbs.iter().enumerate() {
        out |= (*limb as u128) << (i * LIMB_BITS);
    }
    out
}

fn recompose64<AB: AirBuilder>(local: &[AB::Var], base: usize, first: usize) -> AB::Expr
where
    AB::F: Field,
{
    let mut acc: AB::Expr = AB::Expr::ZERO;
    let mut scale: u64 = 1;
    for i in 0..4 {
        let limb: AB::Expr = local[base + first + i].into();
        acc = acc + limb * AB::F::from_u64(scale);
        scale = scale.wrapping_mul(TWO_16);
    }
    acc
}

fn eval_limb_bits_at<AB: AirBuilder>(
    builder: &mut AB,
    local: &[AB::Var],
    limb_base: usize,
    bit_base: usize,
    limbs: usize,
) where
    AB::F: Field,
{
    for i in 0..limbs {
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

fn eval_addition_at<AB: AirBuilder>(
    builder: &mut AB,
    local: &[AB::Var],
    x_base: usize,
    b_base: usize,
    out_base: usize,
    carry_base: usize,
    limbs: usize,
) where
    AB::F: Field,
{
    for i in 0..limbs {
        builder.assert_bool(local[carry_base + i]);
    }
    let base = AB::F::from_u64(TWO_16);
    builder.assert_eq(local[carry_base], AB::F::ZERO);
    for i in 0..limbs {
        let x: AB::Expr = local[x_base + i].into();
        let b: AB::Expr = local[b_base + i].into();
        let out: AB::Expr = local[out_base + i].into();
        let carry_in: AB::Expr = local[carry_base + i].into();
        let next_carry: AB::Expr = if i + 1 < limbs {
            local[carry_base + i + 1].into()
        } else {
            AB::Expr::ZERO
        };
        builder.assert_eq(x + b + carry_in, out + next_carry * base.clone());
    }
}

fn eval_subtraction_at<AB: AirBuilder>(
    builder: &mut AB,
    local: &[AB::Var],
    a_base: usize,
    b_base: usize,
    out_base: usize,
    borrow_base: usize,
    limbs: usize,
) where
    AB::F: Field,
{
    for i in 0..limbs {
        builder.assert_bool(local[borrow_base + i]);
    }
    let base = AB::F::from_u64(TWO_16);
    builder.assert_eq(local[borrow_base], AB::F::ZERO);
    for i in 0..limbs {
        let a: AB::Expr = local[a_base + i].into();
        let b: AB::Expr = local[b_base + i].into();
        let out: AB::Expr = local[out_base + i].into();
        let borrow_in: AB::Expr = local[borrow_base + i].into();
        let borrow_out: AB::Expr = if i + 1 < limbs {
            local[borrow_base + i + 1].into()
        } else {
            AB::Expr::ZERO
        };
        // a + borrow_out * 2^16 = b + out + borrow_in
        builder.assert_eq(a + borrow_out * base.clone(), b + out + borrow_in);
    }
}

/// Proves that at least one `b` limb is non-zero. The check is over integer
/// limbs, so `b = p` is still a non-zero integer with a valid witness.
fn eval_nonzero_at<AB: AirBuilder>(
    builder: &mut AB,
    local: &[AB::Var],
    b_base: usize,
    nz_base: usize,
    nz_inv_base: usize,
    sum_inv: usize,
    limbs: usize,
) where
    AB::F: Field,
{
    let mut sum: AB::Expr = AB::Expr::ZERO;
    for i in 0..limbs {
        let nz: AB::Expr = local[nz_base + i].into();
        let inv: AB::Expr = local[nz_inv_base + i].into();
        let limb: AB::Expr = local[b_base + i].into();
        builder.assert_bool(local[nz_base + i]);
        builder.assert_eq(limb.clone() * inv, nz.clone());
        builder.assert_eq(limb * (AB::Expr::ONE - nz.clone()), AB::F::ZERO);
        sum += nz;
    }
    let sum_inv: AB::Expr = local[sum_inv].into();
    builder.assert_eq(sum * sum_inv, AB::F::ONE);
}

/// Enforces a u64 value `< p`, i.e. a unique canonical binding to the public
/// field element. `p - 1` is accepted; `[p, 2^64)` is rejected.
fn eval_u64_canonical_at<AB: AirBuilder>(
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

/// Returns the canonical-binding aux witnesses for a u64, or `None` when the
/// value is in the excluded interval `[p, 2^64)`.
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

fn write_limbs(trace: &mut RowMajorMatrix<Val>, row: usize, base: usize, limbs: &[u64]) {
    let width = trace.width();
    for (i, limb) in limbs.iter().enumerate() {
        trace.values[row * width + base + i] = field(*limb);
    }
}

fn write_bits(trace: &mut RowMajorMatrix<Val>, row: usize, bit_base: usize, limbs: &[u64]) {
    let width = trace.width();
    for (i, limb) in limbs.iter().enumerate() {
        for j in 0..LIMB_BITS {
            let bit = (*limb >> j) & 1;
            trace.values[row * width + bit_base + i * LIMB_BITS + j] = field(bit);
        }
    }
}

fn write_nonzero(
    trace: &mut RowMajorMatrix<Val>,
    row: usize,
    nz_base: usize,
    nz_inv_base: usize,
    sum_inv: usize,
    limbs: &[u64],
) -> Option<()> {
    let width = trace.width();
    let mut nz_count = 0u64;
    for (i, limb) in limbs.iter().enumerate() {
        let nz = *limb != 0;
        trace.values[row * width + nz_base + i] = if nz { field(1) } else { field(0) };
        trace.values[row * width + nz_inv_base + i] = if nz {
            field(inverse(field(*limb)).as_canonical_u64())
        } else {
            field(0)
        };
        nz_count += u64::from(nz);
    }
    if nz_count == 0 {
        return None;
    }
    trace.values[row * width + sum_inv] = field(inverse(field(nz_count)).as_canonical_u64());
    Some(())
}

fn write_canonical(
    trace: &mut RowMajorMatrix<Val>,
    row: usize,
    value: u64,
    aux_base: usize,
) -> Option<()> {
    let (is_max, inv) = canonical_aux(value)?;
    let width = trace.width();
    trace.values[row * width + aux_base] = field(is_max);
    trace.values[row * width + aux_base + 1] = field(inv);
    Some(())
}

fn write_u64_row(
    trace: &mut RowMajorMatrix<Val>,
    row: usize,
    x: u64,
    b: u64,
    out: u64,
) -> Option<()> {
    let xl = to_limbs::<U64_LIMBS>(x as u128);
    let bl = to_limbs::<U64_LIMBS>(b as u128);
    let ol = to_limbs::<U64_LIMBS>(out as u128);
    write_limbs(trace, row, U64_X, &xl);
    write_limbs(trace, row, U64_B, &bl);
    write_limbs(trace, row, U64_OUT, &ol);
    write_bits(trace, row, U64_XBITS, &xl);
    write_bits(trace, row, U64_BBITS, &bl);
    write_bits(trace, row, U64_OBITS, &ol);
    write_nonzero(trace, row, U64_NZ, U64_NZINV, U64_SUMINV, &bl)?;
    write_canonical(trace, row, x, U64_CANON)?;
    write_canonical(trace, row, out, U64_CANON + 2)?;

    let width = trace.width();
    let mut carry = 0u64;
    for i in 0..U64_LIMBS {
        trace.values[row * width + U64_CARRY + i] = field(carry);
        carry = (xl[i] + bl[i] + carry) >> LIMB_BITS;
    }
    if carry != 0 {
        return None;
    }
    Some(())
}

fn write_u80_row(
    trace: &mut RowMajorMatrix<Val>,
    row: usize,
    x: u128,
    b: u128,
    out: u128,
) -> Option<()> {
    let xl = to_limbs::<U80_LIMBS>(x);
    let bl = to_limbs::<U80_LIMBS>(b);
    let ol = to_limbs::<U80_LIMBS>(out);
    write_limbs(trace, row, U80_X, &xl);
    write_limbs(trace, row, U80_B, &bl);
    write_limbs(trace, row, U80_OUT, &ol);
    write_bits(trace, row, U80_XBITS, &xl);
    write_bits(trace, row, U80_BBITS, &bl);
    write_bits(trace, row, U80_OBITS, &ol);
    write_nonzero(trace, row, U80_NZ, U80_NZINV, U80_SUMINV, &bl)?;
    // Only the low 64 bits participate in the canonical u64 binding.
    write_canonical(trace, row, x as u64, U80_CANON)?;
    write_canonical(trace, row, out as u64, U80_CANON + 2)?;

    let width = trace.width();
    let mut carry = 0u64;
    for i in 0..U80_LIMBS {
        trace.values[row * width + U80_CARRY + i] = field(carry);
        carry = (xl[i] + bl[i] + carry) >> LIMB_BITS;
    }
    if carry != 0 {
        return None;
    }
    Some(())
}

fn write_u64_sub_row(
    trace: &mut RowMajorMatrix<Val>,
    row: usize,
    a: u64,
    b: u64,
    out: u64,
) -> Option<()> {
    let al = to_limbs::<U64_LIMBS>(a as u128);
    let bl = to_limbs::<U64_LIMBS>(b as u128);
    let ol = to_limbs::<U64_LIMBS>(out as u128);
    write_limbs(trace, row, SUB_A, &al);
    write_limbs(trace, row, SUB_B, &bl);
    write_limbs(trace, row, SUB_OUT, &ol);
    write_bits(trace, row, U64_XBITS, &al);
    write_bits(trace, row, U64_BBITS, &bl);
    write_bits(trace, row, U64_OBITS, &ol);
    write_canonical(trace, row, a, SUB_CANON)?;
    write_canonical(trace, row, out, SUB_CANON + 2)?;

    let width = trace.width();
    let mut borrow = 0u64;
    for i in 0..U64_LIMBS {
        trace.values[row * width + SUB_BORROW + i] = field(borrow);
        let rhs = bl[i] + ol[i] + borrow;
        let next = rhs >> LIMB_BITS;
        if al[i] + next * TWO_16 != rhs {
            return None;
        }
        borrow = next;
    }
    if borrow != 0 {
        return None;
    }
    Some(())
}

// ---------------------------------------------------------------------------
// Witnesses and public values
// ---------------------------------------------------------------------------

/// Witness for the u64 checked-addition statement.
#[derive(Clone, Copy, Debug)]
pub struct U64Witness {
    pub x: u64,
    pub b: u64,
}

/// Witness for the u80 checked-addition statement. Both values must be
/// `< 2^80`; the trace builder rejects anything wider.
#[derive(Clone, Copy, Debug)]
pub struct U80Witness {
    pub x: u128,
    pub b: u128,
}

/// Witness for the u64 checked-subtraction (underflow) statement.
#[derive(Clone, Copy, Debug)]
pub struct U64SubWitness {
    pub a: u64,
    pub b: u64,
}

/// A small reusable equality witness: integer equality plus the field
/// difference inverse used by a boolean zero flag. Only canonical values
/// (`< p`) have a meaningful difference inverse.
#[derive(Clone, Copy, Debug)]
pub struct EqualityWitness {
    pub a: u64,
    pub b: u64,
    pub equal: bool,
    pub diff_inverse: Val,
}

pub fn u64_equal(a: u64, b: u64) -> bool {
    a == b
}

pub fn equality_witness(a: u64, b: u64) -> Option<EqualityWitness> {
    if a >= MODULUS || b >= MODULUS {
        return None;
    }
    let equal = u64_equal(a, b);
    let diff = field(a) - field(b);
    let diff_inverse = if equal { field(0) } else { inverse(diff) };
    Some(EqualityWitness {
        a,
        b,
        equal,
        diff_inverse,
    })
}

pub fn equality_public(w: &EqualityWitness) -> [Val; 2] {
    [field(w.a), field(w.b)]
}

pub fn u64_public(w: &U64Witness) -> Option<[Val; 4]> {
    let out = w.x.checked_add(w.b)?;
    if w.b == 0 || w.x >= MODULUS || out >= MODULUS {
        return None;
    }
    Some([field(w.x), field(0), field(out), field(0)])
}

pub fn u80_public(w: &U80Witness) -> Option<[Val; 4]> {
    if (w.x >> 80) != 0 || (w.b >> 80) != 0 || w.b == 0 {
        return None;
    }
    let out = w.x.checked_add(w.b)?;
    if (out >> 80) != 0 {
        return None;
    }
    let x_lo = w.x as u64;
    let out_lo = out as u64;
    if x_lo >= MODULUS || out_lo >= MODULUS {
        return None;
    }
    Some([
        field(x_lo),
        field((w.x >> 64) as u64),
        field(out_lo),
        field((out >> 64) as u64),
    ])
}

pub fn u64_sub_public(w: &U64SubWitness) -> Option<[Val; 4]> {
    let out = w.a.checked_sub(w.b)?;
    if w.a >= MODULUS || out >= MODULUS {
        return None;
    }
    Some([field(w.a), field(0), field(out), field(0)])
}

// ---------------------------------------------------------------------------
// Canonical byte encoders
// ---------------------------------------------------------------------------

pub fn encode_u64_canonical(value: u64) -> Option<[u8; 8]> {
    if value >= MODULUS {
        return None;
    }
    Some(value.to_le_bytes())
}

pub fn decode_u64_canonical(bytes: &[u8; 8]) -> Option<u64> {
    let value = u64::from_le_bytes(*bytes);
    if value >= MODULUS {
        return None;
    }
    Some(value)
}

pub fn encode_u80_canonical(value: u128) -> Option<[u8; 10]> {
    if (value >> 80) != 0 {
        return None;
    }
    if (value as u64) >= MODULUS {
        return None;
    }
    let mut out = [0u8; 10];
    out.copy_from_slice(&value.to_le_bytes()[..10]);
    Some(out)
}

pub fn decode_u80_canonical(bytes: &[u8; 10]) -> Option<u128> {
    let mut buf = [0u8; 16];
    buf[..10].copy_from_slice(bytes);
    let value = u128::from_le_bytes(buf);
    if (value as u64) >= MODULUS {
        return None;
    }
    Some(value)
}

// ---------------------------------------------------------------------------
// Traces
// ---------------------------------------------------------------------------

/// Build the u64 checked-addition trace.
///
/// Returns `None` for a wrapping sum, zero `b`, or a non-canonical public u64
/// in `[p, 2^64)`.
pub fn u64_trace(w: &U64Witness) -> Option<RowMajorMatrix<Val>> {
    let out = w.x.checked_add(w.b)?;
    if w.b == 0 {
        return None;
    }
    let rows = PADDED_TRACE_ROWS;
    let mut trace = RowMajorMatrix::new(Val::zero_vec(rows * U64_WIDTH), U64_WIDTH);
    write_u64_row(&mut trace, 0, w.x, w.b, out)?;
    for row in 1..rows {
        // A valid dummy statement for padding rows.
        write_u64_row(&mut trace, row, 0, 1, 1)?;
    }
    Some(trace)
}

/// Build the u80 checked-addition trace.
///
/// Returns `None` for a value at least `2^80`, a sum at least `2^80`, zero
/// `b`, or a non-canonical low u64 half.
pub fn u80_trace(w: &U80Witness) -> Option<RowMajorMatrix<Val>> {
    if (w.x >> 80) != 0 || (w.b >> 80) != 0 || w.b == 0 {
        return None;
    }
    let out = w.x.checked_add(w.b)?;
    if (out >> 80) != 0 {
        return None;
    }
    let rows = PADDED_TRACE_ROWS;
    let mut trace = RowMajorMatrix::new(Val::zero_vec(rows * U80_WIDTH), U80_WIDTH);
    write_u80_row(&mut trace, 0, w.x, w.b, out)?;
    for row in 1..rows {
        write_u80_row(&mut trace, row, 0, 1, 1)?;
    }
    Some(trace)
}

/// Build the u64 checked-subtraction trace.
///
/// Returns `None` on underflow or a non-canonical public u64.
pub fn u64_sub_trace(w: &U64SubWitness) -> Option<RowMajorMatrix<Val>> {
    let out = w.a.checked_sub(w.b)?;
    let rows = PADDED_TRACE_ROWS;
    let mut trace = RowMajorMatrix::new(Val::zero_vec(rows * U64_SUB_WIDTH), U64_SUB_WIDTH);
    write_u64_sub_row(&mut trace, 0, w.a, w.b, out)?;
    for row in 1..rows {
        write_u64_sub_row(&mut trace, row, 0, 0, 0)?;
    }
    Some(trace)
}

// ---------------------------------------------------------------------------
// AIRs
// ---------------------------------------------------------------------------

/// Standalone AIR for the u64 checked-addition statement.
#[derive(Clone, Copy, Debug, Default)]
pub struct U64Air;

impl<F: Field> BaseAir<F> for U64Air {
    fn width(&self) -> usize {
        U64_WIDTH
    }

    fn num_public_values(&self) -> usize {
        4
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }
}

impl<AB: AirBuilder> Air<AB> for U64Air
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let local: [AB::Var; U64_WIDTH] = {
            let main = builder.main();
            let slice = main.current_slice();
            core::array::from_fn(|i| slice[i])
        };
        eval_limb_bits_at(builder, &local, U64_X, U64_XBITS, U64_LIMBS);
        eval_limb_bits_at(builder, &local, U64_B, U64_BBITS, U64_LIMBS);
        eval_limb_bits_at(builder, &local, U64_OUT, U64_OBITS, U64_LIMBS);
        eval_addition_at(builder, &local, U64_X, U64_B, U64_OUT, U64_CARRY, U64_LIMBS);
        eval_nonzero_at(
            builder, &local, U64_B, U64_NZ, U64_NZINV, U64_SUMINV, U64_LIMBS,
        );
        eval_u64_canonical_at(builder, &local, U64_X, 0, U64_CANON);
        eval_u64_canonical_at(builder, &local, U64_OUT, 0, U64_CANON + 2);

        let x = recompose64::<AB>(&local, U64_X, 0);
        let out = recompose64::<AB>(&local, U64_OUT, 0);
        let public = builder.public_values().to_vec();
        let mut first = builder.when_first_row();
        first.assert_eq(x, public[0]);
        first.assert_eq(public[1], AB::F::ZERO);
        first.assert_eq(out, public[2]);
        first.assert_eq(public[3], AB::F::ZERO);
    }
}

/// Standalone AIR for the u80 checked-addition statement.
#[derive(Clone, Copy, Debug, Default)]
pub struct U80Air;

impl<F: Field> BaseAir<F> for U80Air {
    fn width(&self) -> usize {
        U80_WIDTH
    }

    fn num_public_values(&self) -> usize {
        4
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }
}

impl<AB: AirBuilder> Air<AB> for U80Air
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let local: [AB::Var; U80_WIDTH] = {
            let main = builder.main();
            let slice = main.current_slice();
            core::array::from_fn(|i| slice[i])
        };
        eval_limb_bits_at(builder, &local, U80_X, U80_XBITS, U80_LIMBS);
        eval_limb_bits_at(builder, &local, U80_B, U80_BBITS, U80_LIMBS);
        eval_limb_bits_at(builder, &local, U80_OUT, U80_OBITS, U80_LIMBS);
        eval_addition_at(builder, &local, U80_X, U80_B, U80_OUT, U80_CARRY, U80_LIMBS);
        eval_nonzero_at(
            builder, &local, U80_B, U80_NZ, U80_NZINV, U80_SUMINV, U80_LIMBS,
        );
        eval_u64_canonical_at(builder, &local, U80_X, 0, U80_CANON);
        eval_u64_canonical_at(builder, &local, U80_OUT, 0, U80_CANON + 2);

        let x_lo = recompose64::<AB>(&local, U80_X, 0);
        let x_hi: AB::Expr = local[U80_X + 4].into();
        let out_lo = recompose64::<AB>(&local, U80_OUT, 0);
        let out_hi: AB::Expr = local[U80_OUT + 4].into();
        let public = builder.public_values().to_vec();
        let mut first = builder.when_first_row();
        first.assert_eq(x_lo, public[0]);
        first.assert_eq(x_hi, public[1]);
        first.assert_eq(out_lo, public[2]);
        first.assert_eq(out_hi, public[3]);
    }
}

/// Standalone AIR for the u64 checked-subtraction (underflow) statement.
#[derive(Clone, Copy, Debug, Default)]
pub struct U64SubAir;

impl<F: Field> BaseAir<F> for U64SubAir {
    fn width(&self) -> usize {
        U64_SUB_WIDTH
    }

    fn num_public_values(&self) -> usize {
        4
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }
}

impl<AB: AirBuilder> Air<AB> for U64SubAir
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let local: [AB::Var; U64_SUB_WIDTH] = {
            let main = builder.main();
            let slice = main.current_slice();
            core::array::from_fn(|i| slice[i])
        };
        eval_limb_bits_at(builder, &local, SUB_A, U64_XBITS, U64_LIMBS);
        eval_limb_bits_at(builder, &local, SUB_B, U64_BBITS, U64_LIMBS);
        eval_limb_bits_at(builder, &local, SUB_OUT, U64_OBITS, U64_LIMBS);
        eval_subtraction_at(
            builder, &local, SUB_A, SUB_B, SUB_OUT, SUB_BORROW, U64_LIMBS,
        );
        eval_u64_canonical_at(builder, &local, SUB_A, 0, SUB_CANON);
        eval_u64_canonical_at(builder, &local, SUB_OUT, 0, SUB_CANON + 2);

        let a = recompose64::<AB>(&local, SUB_A, 0);
        let out = recompose64::<AB>(&local, SUB_OUT, 0);
        let public = builder.public_values().to_vec();
        let mut first = builder.when_first_row();
        first.assert_eq(a, public[0]);
        first.assert_eq(public[1], AB::F::ZERO);
        first.assert_eq(out, public[2]);
        first.assert_eq(public[3], AB::F::ZERO);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plonky3::config::config_with_seed;
    use p3_uni_stark::{prove, verify};

    const MAX_CANONICAL_U80: u128 = (1u128 << 80) - (1u128 << 32);

    #[test]
    fn limb_roundtrip_and_boundaries() {
        for value in [0u64, 1, 0xffff, 1 << 32, u64::MAX - 1, MODULUS - 1] {
            let limbs = to_limbs::<U64_LIMBS>(value as u128);
            assert!(limbs.iter().all(|limb| *limb < TWO_16));
            assert_eq!(from_limbs(&limbs), value as u128);
        }
        for value in [
            0u128,
            1,
            0xffff,
            1u128 << 64,
            MAX_CANONICAL_U80,
            (1u128 << 80) - 1,
        ] {
            let limbs = to_limbs::<U80_LIMBS>(value);
            assert!(limbs.iter().all(|limb| *limb < TWO_16));
            assert_eq!(from_limbs(&limbs), value);
        }
        assert_eq!(MODULUS, Val::ORDER_U64);
    }

    #[test]
    fn u64_trace_rejects_invalid_inputs() {
        // Wrapping checked addition.
        assert!(u64_trace(&U64Witness { x: u64::MAX, b: 1 }).is_none());
        // Zero b.
        assert!(u64_trace(&U64Witness { x: 7, b: 0 }).is_none());
        // Non-canonical x = p.
        assert!(u64_trace(&U64Witness { x: MODULUS, b: 1 }).is_none());
        // Canonical x but non-canonical out = p.
        assert!(
            u64_trace(&U64Witness {
                x: MODULUS - 1,
                b: 1
            })
            .is_none()
        );
        // u64::MAX - 1 is inside the excluded interval [p, 2^64).
        assert!(
            u64_trace(&U64Witness {
                x: u64::MAX - 1,
                b: 1
            })
            .is_none()
        );
        // p - 1 is the largest canonical u64; out = p - 1 with b = 0 is not
        // allowed, but (p - 2) + 1 = p - 1 is.
        assert!(
            u64_trace(&U64Witness {
                x: MODULUS - 2,
                b: 1
            })
            .is_some()
        );
        assert_eq!(
            u64_public(&U64Witness {
                x: MODULUS - 2,
                b: 1
            }),
            Some([field(MODULUS - 2), field(0), field(MODULUS - 1), field(0)])
        );
    }

    #[test]
    fn u80_trace_rejects_invalid_inputs() {
        // x / b must fit in 80 bits.
        assert!(
            u80_trace(&U80Witness {
                x: 1u128 << 80,
                b: 1
            })
            .is_none()
        );
        assert!(
            u80_trace(&U80Witness {
                x: 1,
                b: 1u128 << 80
            })
            .is_none()
        );
        // Sum overflow beyond 80 bits.
        assert!(
            u80_trace(&U80Witness {
                x: (1u128 << 80) - 1,
                b: 1
            })
            .is_none()
        );
        // Zero b.
        assert!(u80_trace(&U80Witness { x: 7, b: 0 }).is_none());
        // Non-canonical low u64 of x (= p).
        assert!(
            u80_trace(&U80Witness {
                x: MODULUS as u128,
                b: 1
            })
            .is_none()
        );
        // Non-canonical low u64 of out.
        assert!(
            u80_trace(&U80Witness {
                x: (MODULUS - 1) as u128,
                b: 1
            })
            .is_none()
        );
        // Largest canonical u80 boundary: 2^80 - 2^32.
        assert_eq!(MAX_CANONICAL_U80 as u64, MODULUS - 1);
        assert_eq!(MAX_CANONICAL_U80 >> 64, 0xffff);
        assert!(
            u80_trace(&U80Witness {
                x: MAX_CANONICAL_U80 - 1,
                b: 1
            })
            .is_some()
        );
        assert!(
            u80_trace(&U80Witness {
                x: MAX_CANONICAL_U80,
                b: 1
            })
            .is_none()
        );
        assert_eq!(
            u80_public(&U80Witness {
                x: MAX_CANONICAL_U80 - 1,
                b: 1
            }),
            Some([
                field(MODULUS - 2),
                field(0xffff),
                field(MODULUS - 1),
                field(0xffff),
            ])
        );
    }

    #[test]
    fn u64_sub_trace_rejects_underflow_and_noncanonical() {
        assert!(u64_sub_trace(&U64SubWitness { a: 0, b: 1 }).is_none());
        assert!(u64_sub_trace(&U64SubWitness { a: MODULUS, b: 0 }).is_none());
        assert_eq!(
            u64_sub_public(&U64SubWitness {
                a: MODULUS - 1,
                b: 1
            }),
            Some([field(MODULUS - 1), field(0), field(MODULUS - 2), field(0)])
        );
        assert!(
            u64_sub_trace(&U64SubWitness {
                a: MODULUS - 1,
                b: 1
            })
            .is_some()
        );
        // b = 0 is allowed for subtraction.
        assert!(u64_sub_trace(&U64SubWitness { a: 5, b: 0 }).is_some());
    }

    #[test]
    fn equality_and_canonical_encoding() {
        assert!(u64_equal(7, 7));
        assert!(!u64_equal(7, 8));
        assert!(u64_equal(u64::MAX, u64::MAX));

        let equal = equality_witness(7, 7).expect("canonical");
        assert!(equal.equal);
        assert_eq!(equal.diff_inverse, field(0));
        assert_eq!(equality_public(&equal), [field(7), field(7)]);

        let unequal = equality_witness(7, 8).expect("canonical");
        assert!(!unequal.equal);
        let diff = field(7) - field(8);
        assert_eq!(unequal.diff_inverse * diff, field(1));
        assert!(equality_witness(MODULUS, 0).is_none());

        let bytes = encode_u64_canonical(MODULUS - 1).expect("canonical");
        assert_eq!(decode_u64_canonical(&bytes), Some(MODULUS - 1));
        assert!(encode_u64_canonical(MODULUS).is_none());
        assert!(encode_u64_canonical(u64::MAX - 1).is_none());
        assert!(decode_u64_canonical(&MODULUS.to_le_bytes()).is_none());
        assert!(decode_u64_canonical(&(u64::MAX - 1).to_le_bytes()).is_none());

        let bytes = encode_u80_canonical(MAX_CANONICAL_U80).expect("canonical");
        assert_eq!(decode_u80_canonical(&bytes), Some(MAX_CANONICAL_U80));
        assert!(encode_u80_canonical(MAX_CANONICAL_U80 + 1).is_none());
        assert!(encode_u80_canonical(1u128 << 80).is_none());
        let mut noncanonical = [0u8; 10];
        noncanonical[..8].copy_from_slice(&MODULUS.to_le_bytes());
        assert!(decode_u80_canonical(&noncanonical).is_none());
    }

    #[test]
    fn u64_air_prove_verify_roundtrip() {
        let witness = U64Witness {
            x: 0x1111_2222_3333_4444,
            b: 0x0000_0000_0000_0001,
        };
        let trace = u64_trace(&witness).expect("trace");
        let public = u64_public(&witness).expect("public");
        let cfg = config_with_seed(101);
        let proof = prove(&cfg, &U64Air, trace, &public).expect("prove");
        verify(&cfg, &U64Air, &proof, &public).expect("verify");

        let mut wrong = public;
        wrong[0] = field(wrong[0].as_canonical_u64() + 1);
        assert!(verify(&cfg, &U64Air, &proof, &wrong).is_err());
    }

    #[test]
    fn u80_air_prove_verify_roundtrip() {
        let witness = U80Witness {
            x: MAX_CANONICAL_U80 - 1,
            b: 1,
        };
        let trace = u80_trace(&witness).expect("trace");
        let public = u80_public(&witness).expect("public");
        let cfg = config_with_seed(102);
        let proof = prove(&cfg, &U80Air, trace, &public).expect("prove");
        verify(&cfg, &U80Air, &proof, &public).expect("verify");

        let mut wrong = public;
        wrong[1] = field(0);
        assert!(verify(&cfg, &U80Air, &proof, &wrong).is_err());
    }

    #[test]
    fn u64_sub_air_prove_verify_roundtrip() {
        let witness = U64SubWitness {
            a: MODULUS - 1,
            b: 1,
        };
        let trace = u64_sub_trace(&witness).expect("trace");
        let public = u64_sub_public(&witness).expect("public");
        let cfg = config_with_seed(103);
        let proof = prove(&cfg, &U64SubAir, trace, &public).expect("prove");
        verify(&cfg, &U64SubAir, &proof, &public).expect("verify");

        let mut wrong = public;
        wrong[2] = field(0);
        assert!(verify(&cfg, &U64SubAir, &proof, &wrong).is_err());
    }
}
