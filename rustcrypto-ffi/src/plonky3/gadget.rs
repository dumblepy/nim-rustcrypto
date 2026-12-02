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
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;

use super::application_uint::{
    LIMB_BITS, eval_add_chain, eval_canonical_u64, eval_limb_bits, eval_nonzero_limbs, from_limbs,
    recompose_limbs, to_limbs, write_bits, write_canonical, write_limbs, write_nonzero,
};
use super::config::Val;
use super::profile::*;

const LIMBS: usize = 8;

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
    eval_add_chain(
        builder,
        local,
        GADGET_X,
        GADGET_B,
        GADGET_OUT,
        GADGET_CARRY,
        LIMBS,
    );
}

/// Proves that at least one B limb is non-zero. The check is over the limb
/// values, so `b = p` is still a non-zero integer and has a valid witness.
fn eval_nonzero<AB: AirBuilder>(builder: &mut AB, local: &[AB::Var])
where
    AB::F: Field,
{
    eval_nonzero_limbs(
        builder,
        local,
        GADGET_B,
        GADGET_NZ,
        GADGET_NZINV,
        GADGET_SUMINV,
        LIMBS,
    );
}

fn eval_public<AB: AirBuilder>(builder: &mut AB, local: &[AB::Var], public_offset: usize)
where
    AB::F: Field,
{
    let x_lo = recompose_limbs::<AB>(local, GADGET_X, 0, 4);
    let x_hi = recompose_limbs::<AB>(local, GADGET_X, 4, 4);
    let out_lo = recompose_limbs::<AB>(local, GADGET_OUT, 0, 4);
    let out_hi = recompose_limbs::<AB>(local, GADGET_OUT, 4, 4);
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
    eval_limb_bits(builder, &cols, GADGET_X, GADGET_XBITS, LIMBS);
    eval_limb_bits(builder, &cols, GADGET_B, GADGET_BBITS, LIMBS);
    eval_limb_bits(builder, &cols, GADGET_OUT, GADGET_OBITS, LIMBS);
    eval_limb_bits(builder, &cols, GADGET_U, GADGET_UBITS, LIMBS);
    eval_limb_bits(builder, &cols, GADGET_V, GADGET_VBITS, LIMBS);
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
        eval_canonical_u64(builder, &cols, base, first, GADGET_CANON + i * 2);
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
    to_limbs::<LIMBS>(value)
}

pub fn limbs_to_u128(limbs: &[u64; LIMBS]) -> u128 {
    from_limbs(limbs)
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
    write_nonzero(trace, row, GADGET_NZ, GADGET_NZINV, GADGET_SUMINV, &bl)?;

    // Canonical u64 binding for x_lo, x_hi, out_lo, out_hi.
    let low = |v: u128| (v & 0xffff_ffff_ffff_ffff) as u64;
    let high = |v: u128| (v >> 64) as u64;
    let values = [low(x), high(x), low(out), high(out)];
    for (i, value) in values.iter().enumerate() {
        write_canonical(trace, row, *value, GADGET_CANON + i * 2)?;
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
    use p3_field::PrimeField64;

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
