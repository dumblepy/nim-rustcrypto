//! Composable Goldilocks AIR constraints for fixed-width integers and byte arrays.
//!
//! A limb is a 16-bit unsigned integer. Limbs are in increasing order of
//! significance; for byte arrays the first byte of each pair is the low byte.
//! All checked arithmetic constrains the limbs and both ends of the carry or
//! borrow chain. No composed integer is reduced into a Goldilocks element.

use p3_air::AirBuilder;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;

use super::config::Val;

/// Bits per limb. Both integer AIR families use a 16-bit limb.
pub const LIMB_BITS: usize = 16;
const LIMB_BASE: u64 = 1 << LIMB_BITS;
/// Goldilocks `2^32 - 1`, the boundary that distinguishes the excluded
/// non-canonical u64 interval `[p, 2^64)`.
const HIGH32_MAX: u64 = 0xffff_ffff;

/// The bit columns are contiguous, limb-major, with least significant bit first.
#[derive(Clone)]
pub struct UIntColumns<'a, E> {
    pub limbs: &'a [E],
    pub bits: &'a [E],
}

pub fn decode_limbs<const N: usize>(bytes: &[u8]) -> Option<[u16; N]> {
    if bytes.len() != N.checked_mul(2)? {
        return None;
    }
    let mut limbs = [0; N];
    for (limb, pair) in limbs.iter_mut().zip(bytes.chunks_exact(2)) {
        *limb = u16::from_le_bytes([pair[0], pair[1]]);
    }
    Some(limbs)
}

pub fn encode_limbs(limbs: &[u16], out: &mut [u8]) -> Option<()> {
    if out.len() != limbs.len().checked_mul(2)? {
        return None;
    }
    for (limb, pair) in limbs.iter().zip(out.chunks_exact_mut(2)) {
        pair.copy_from_slice(&limb.to_le_bytes());
    }
    Some(())
}

/// Convert a `u64` into a base-field element.
pub fn field(value: u64) -> Val {
    Val::new(value)
}

/// Multiplicative inverse in the base field; zero maps to zero.
pub fn inverse(value: Val) -> Val {
    value.exp_u64(Val::ORDER_U64 - 2)
}

/// Write `limbs` into the trace row starting at `base`.
pub fn write_limbs(trace: &mut RowMajorMatrix<Val>, row: usize, base: usize, limbs: &[u64]) {
    let width = trace.width();
    for (i, limb) in limbs.iter().enumerate() {
        trace.values[row * width + base + i] = Val::new(*limb);
    }
}

/// Write the little-endian 16-bit bit decomposition of `limbs`, starting at
/// `bit_base`.
pub fn write_bits(trace: &mut RowMajorMatrix<Val>, row: usize, bit_base: usize, limbs: &[u64]) {
    let width = trace.width();
    for (i, limb) in limbs.iter().enumerate() {
        for j in 0..LIMB_BITS {
            let bit = (*limb >> j) & 1;
            trace.values[row * width + bit_base + i * LIMB_BITS + j] = Val::new(bit);
        }
    }
}

/// Constrain `limbs` boolean bit columns and their recomposition into the limb
/// columns. This only proves each limb is in `[0, 2^16)`; the caller's
/// carry/borrow relation binds the arithmetic.
pub fn eval_limb_bits<AB: AirBuilder>(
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

/// Recompose `limbs` local limb columns starting at `base + first` into a field
/// expression using 16-bit little-endian weights.
pub fn recompose_limbs<AB: AirBuilder>(
    local: &[AB::Var],
    base: usize,
    first: usize,
    limbs: usize,
) -> AB::Expr
where
    AB::F: Field,
{
    let mut acc: AB::Expr = AB::Expr::ZERO;
    let mut scale: u64 = 1;
    for i in 0..limbs {
        let limb: AB::Expr = local[base + first + i].into();
        acc += limb * AB::F::from_u64(scale);
        scale = scale.wrapping_mul(LIMB_BASE);
    }
    acc
}

/// Split a value into `N` little-endian 16-bit limbs.
pub fn to_limbs<const N: usize>(value: u128) -> [u64; N] {
    core::array::from_fn(|i| ((value >> (i * LIMB_BITS)) & 0xffff) as u64)
}

/// Recompose little-endian 16-bit limbs into a value.
pub fn from_limbs<const N: usize>(limbs: &[u64; N]) -> u128 {
    let mut out = 0u128;
    for (i, limb) in limbs.iter().enumerate() {
        out |= (*limb as u128) << (i * LIMB_BITS);
    }
    out
}

/// Constrain a checked-addition carry chain. The first carry is zero and the
/// final carry is implicitly zero (the top limb has no next carry), so the sum
/// cannot wrap.
pub fn eval_add_chain<AB: AirBuilder>(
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
    let base = AB::F::from_u64(LIMB_BASE);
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

/// Proves that at least one limb at `b_base` is non-zero. The check is over
/// integer limbs, so `b = p` is still a non-zero integer with a valid witness.
pub fn eval_nonzero_limbs<AB: AirBuilder>(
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
pub fn eval_canonical_u64<AB: AirBuilder>(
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
        lo + hi * AB::F::from_u64(LIMB_BASE)
    };
    let high32: AB::Expr = {
        let lo: AB::Expr = local[limb_base + first + 2].into();
        let hi: AB::Expr = local[limb_base + first + 3].into();
        lo + hi * AB::F::from_u64(LIMB_BASE)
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
pub fn canonical_aux(value: u64) -> Option<(u64, u64)> {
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

/// Write canonical-binding aux witnesses for `value` at `aux_base`.
pub fn write_canonical(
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

/// Write non-zero flags, per-limb inverses and the inverse of the flag count
/// for `limbs`. Returns `None` when every limb is zero.
pub fn write_nonzero(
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

pub fn fill_range_bits(limbs: &[u16], bits: &mut [Val]) {
    assert_eq!(bits.len(), LIMB_BITS * limbs.len());
    for (&limb, limb_bits) in limbs.iter().zip(bits.chunks_exact_mut(LIMB_BITS)) {
        for (index, bit) in limb_bits.iter_mut().enumerate() {
            *bit = Val::new(u64::from((limb >> index) & 1));
        }
    }
}

fn fill_checked<const N: usize>(
    a: &[u16; N],
    b: &[u16; N],
    chain: &mut [Val],
    limb_op: impl Fn(u16, u16, bool) -> (u16, bool),
) -> Option<[u16; N]> {
    assert_eq!(chain.len(), N + 1);
    let mut out = [0; N];
    let mut flag = false;
    chain[0] = Val::ZERO;
    for (i, result) in out.iter_mut().enumerate() {
        (*result, flag) = limb_op(a[i], b[i], flag);
        chain[i + 1] = Val::new(u64::from(flag));
    }
    (!flag).then_some(out)
}

/// Returns the exact sum and fills carry columns. Returns None on overflow.
pub fn fill_checked_add<const N: usize>(
    a: &[u16; N],
    b: &[u16; N],
    carries: &mut [Val],
) -> Option<[u16; N]> {
    fill_checked(a, b, carries, |a, b, carry| a.carrying_add(b, carry))
}

/// Returns the exact difference and fills borrow columns. Returns None on underflow.
pub fn fill_checked_sub<const N: usize>(
    a: &[u16; N],
    b: &[u16; N],
    borrows: &mut [Val],
) -> Option<[u16; N]> {
    fill_checked(a, b, borrows, |a, b, borrow| a.borrowing_sub(b, borrow))
}

pub fn assert_range_16<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    limbs: &[AB::Expr],
    bits: &[AB::Expr],
) {
    assert_eq!(bits.len(), LIMB_BITS * limbs.len());
    for (limb, limb_bits) in limbs.iter().zip(bits.chunks_exact(LIMB_BITS)) {
        let mut represented = AB::Expr::ZERO;
        for (index, bit) in limb_bits.iter().enumerate() {
            builder.assert_bool(bit.clone());
            represented += bit.clone() * AB::F::from_u64(1 << index);
        }
        builder.assert_eq(limb.clone(), represented);
    }
}

fn assert_checked<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    a: UIntColumns<'_, AB::Expr>,
    b: UIntColumns<'_, AB::Expr>,
    out: UIntColumns<'_, AB::Expr>,
    chain: &[AB::Expr],
    subtract: bool,
) {
    let n = a.limbs.len();
    assert_eq!(n, b.limbs.len());
    assert_eq!(n, out.limbs.len());
    assert_eq!(chain.len(), n + 1);
    for operand in [&a, &b, &out] {
        assert_range_16(builder, operand.limbs, operand.bits);
    }
    builder.assert_zero(chain[0].clone());
    builder.assert_zero(chain[n].clone());
    for i in 0..n {
        let a = a.limbs[i].clone();
        let b = b.limbs[i].clone();
        let out = out.limbs[i].clone();
        let previous = chain[i].clone();
        let next = chain[i + 1].clone();
        builder.assert_bool(next.clone());
        let next_scaled = next * AB::F::from_u64(LIMB_BASE);
        // Both sides lie in [0, 2*65536 - 1], strictly below Goldilocks p.
        if subtract {
            builder.assert_eq(a + next_scaled, b + out + previous);
        } else {
            builder.assert_eq(a + b + previous, out + next_scaled);
        }
    }
}

/// Constrains `a + b = out` without overflow. For a longer sum, use a
/// range-constrained intermediate result as the next addition's operand.
pub fn assert_checked_add<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    a: UIntColumns<'_, AB::Expr>,
    b: UIntColumns<'_, AB::Expr>,
    out: UIntColumns<'_, AB::Expr>,
    carries: &[AB::Expr],
) {
    assert_checked(builder, a, b, out, carries, false);
}

/// Constrains `a - b = out` without underflow.
pub fn assert_checked_sub<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    a: UIntColumns<'_, AB::Expr>,
    b: UIntColumns<'_, AB::Expr>,
    out: UIntColumns<'_, AB::Expr>,
    borrows: &[AB::Expr],
) {
    assert_checked(builder, a, b, out, borrows, true);
}

pub fn assert_equal<AB: AirBuilder>(builder: &mut AB, left: &[AB::Expr], right: &[AB::Expr]) {
    assert_eq!(left.len(), right.len());
    for (left, right) in left.iter().zip(right) {
        builder.assert_eq(left.clone(), right.clone());
    }
}

pub fn assert_equal_if<AB: AirBuilder>(
    builder: &mut AB,
    flag: AB::Expr,
    left: &[AB::Expr],
    right: &[AB::Expr],
) {
    assert_eq!(left.len(), right.len());
    builder.assert_bool(flag.clone());
    for (left, right) in left.iter().zip(right) {
        builder.assert_zero(flag.clone() * (left.clone() - right.clone()));
    }
}

/// A false flag selects the left value and a true flag selects the right value.
pub fn assert_select<AB: AirBuilder>(
    builder: &mut AB,
    flag: AB::Expr,
    left: &[AB::Expr],
    right: &[AB::Expr],
    out: &[AB::Expr],
) {
    assert_eq!(left.len(), right.len());
    assert_eq!(left.len(), out.len());
    builder.assert_bool(flag.clone());
    for ((left, right), out) in left.iter().zip(right).zip(out) {
        let selected = left.clone() + flag.clone() * (right.clone() - left.clone());
        builder.assert_eq(out.clone(), selected);
    }
}

/// Constrains a zero test and forces a zero inverse for a zero value.
pub fn assert_zero_test<AB: AirBuilder>(
    builder: &mut AB,
    value: AB::Expr,
    zero_flag: AB::Expr,
    inverse: AB::Expr,
) {
    builder.assert_bool(zero_flag.clone());
    builder.assert_zero(value.clone() * zero_flag.clone());
    builder.assert_eq(value * inverse.clone(), AB::Expr::ONE - zero_flag.clone());
    builder.assert_zero(zero_flag * inverse);
}

/// Fills zero flags, canonical inverse witnesses, and prefix-AND columns.
pub fn fill_all_zero(
    values: &[Val],
    flags: &mut [Val],
    inverses: &mut [Val],
    prefixes: &mut [Val],
) {
    assert_eq!(values.len(), flags.len());
    assert_eq!(values.len(), inverses.len());
    assert_eq!(values.len() + 1, prefixes.len());
    prefixes[0] = Val::ONE;
    for (i, value) in values.iter().enumerate() {
        let inverse = value.try_inverse();
        flags[i] = Val::new(u64::from(inverse.is_none()));
        inverses[i] = inverse.unwrap_or(Val::ZERO);
        prefixes[i + 1] = prefixes[i] * flags[i];
    }
}

/// Returns a constrained flag that is one iff all values are zero.
/// To require nonzero, constrain the result to zero. For equality/distinct,
/// pass the per-limb differences in place of values. Prefixes keep degree
/// independent of input width and avoid cancellation of nonzero limbs.
pub fn assert_all_zero<AB: AirBuilder>(
    builder: &mut AB,
    values: &[AB::Expr],
    flags: &[AB::Expr],
    inverses: &[AB::Expr],
    prefixes: &[AB::Expr],
) -> AB::Expr {
    let n = values.len();
    assert_eq!(flags.len(), n);
    assert_eq!(inverses.len(), n);
    assert_eq!(prefixes.len(), n + 1);
    builder.assert_eq(prefixes[0].clone(), AB::Expr::ONE);
    for i in 0..n {
        assert_zero_test(
            builder,
            values[i].clone(),
            flags[i].clone(),
            inverses[i].clone(),
        );
        builder.assert_eq(
            prefixes[i + 1].clone(),
            prefixes[i].clone() * flags[i].clone(),
        );
    }
    prefixes[n].clone()
}

#[cfg(test)]
mod tests {
    use p3_air::{Air, BaseAir, WindowAccess, check_all_constraints};
    use p3_field::PrimeField64;
    use p3_matrix::dense::RowMajorMatrix;

    use super::*;
    use crate::plonky3::profile::PADDED_TRACE_ROWS;

    const fn operand_width(n: usize) -> usize {
        n * (1 + LIMB_BITS)
    }

    fn operand<E>(row: &[E], n: usize, offset: usize) -> UIntColumns<'_, E> {
        UIntColumns {
            limbs: &row[offset..offset + n],
            bits: &row[offset + n..offset + operand_width(n)],
        }
    }

    fn write_operand<const N: usize>(row: &mut [Val], offset: usize, limbs: &[u16; N]) {
        let (output, bits) = row[offset..offset + operand_width(N)].split_at_mut(N);
        for (column, &limb) in output.iter_mut().zip(limbs) {
            *column = Val::new(u64::from(limb));
        }
        fill_range_bits(limbs, bits);
    }

    struct ArithmeticAir<const N: usize>;

    impl<const N: usize> BaseAir<Val> for ArithmeticAir<N> {
        fn width(&self) -> usize {
            5 * operand_width(N) + 3 * (N + 1)
        }

        fn num_public_values(&self) -> usize {
            N
        }

        fn main_next_row_columns(&self) -> Vec<usize> {
            Vec::new()
        }
    }

    impl<AB: AirBuilder<F = Val>, const N: usize> Air<AB> for ArithmeticAir<N> {
        fn eval(&self, builder: &mut AB) {
            let main = builder.main();
            let row: Vec<AB::Expr> = main
                .current_slice()
                .iter()
                .map(|value| (*value).into())
                .collect();
            let width = operand_width(N);
            let chain_start = 5 * width;
            let a = operand(&row, N, 0);
            let b = operand(&row, N, width);
            let c = operand(&row, N, 2 * width);
            let partial = operand(&row, N, 3 * width);
            let sum = operand(&row, N, 4 * width);
            let chains: Vec<_> = row[chain_start..].chunks_exact(N + 1).collect();
            assert_checked_add(builder, a, b, partial.clone(), chains[0]);
            assert_checked_add(builder, partial.clone(), c.clone(), sum.clone(), chains[1]);
            assert_checked_sub(builder, sum.clone(), c, partial, chains[2]);

            let public: Vec<AB::Expr> = builder
                .public_values()
                .iter()
                .map(|value| (*value).into())
                .collect();
            assert_equal(builder, sum.limbs, &public);
        }
    }

    fn arithmetic_row<const N: usize>(
        a: [u16; N],
        b: [u16; N],
        c: [u16; N],
    ) -> (Vec<Val>, Vec<Val>) {
        let chain_start = 5 * operand_width(N);
        let mut row = vec![Val::ZERO; ArithmeticAir::<N>.width()];
        let (operands, chains) = row.split_at_mut(chain_start);
        let (first, chains) = chains.split_at_mut(N + 1);
        let (second, third) = chains.split_at_mut(N + 1);
        let partial = fill_checked_add(&a, &b, first).expect("first sum");
        let sum = fill_checked_add(&partial, &c, second).expect("second sum");
        assert_eq!(fill_checked_sub(&sum, &c, third), Some(partial));
        for (i, limbs) in [a, b, c, partial, sum].iter().enumerate() {
            write_operand(operands, i * operand_width(N), limbs);
        }
        (row, sum.map(|limb| Val::new(u64::from(limb))).to_vec())
    }

    fn trace(row: &[Val], rows: usize) -> RowMajorMatrix<Val> {
        RowMajorMatrix::new(row.repeat(rows), row.len())
    }

    fn passes<const N: usize>(row: &[Val], public: &[Val]) -> bool {
        check_all_constraints(&ArithmeticAir::<N>, &trace(row, 1), public, Some(1)).is_ok()
    }

    fn check_integer_width<const N: usize>() {
        let mut a = [u16::MAX; N];
        a[N - 1] = 0;
        let mut one = [0; N];
        one[0] = 1;
        let (row, output) = arithmetic_row(a, one, [0; N]);
        assert!(passes::<N>(&row, &output));
        assert_eq!(output[N - 1], Val::ONE);
        assert!(output[..N - 1].iter().all(|limb| *limb == Val::ZERO));

        let (max_row, max) = arithmetic_row([u16::MAX; N], [0; N], [0; N]);
        assert!(passes::<N>(&max_row, &max));
        let mut chain = vec![Val::ZERO; N + 1];
        assert_eq!(fill_checked_add(&[u16::MAX; N], &one, &mut chain), None);
        assert_eq!(chain[N], Val::ONE);
        assert_eq!(fill_checked_sub(&[0; N], &one, &mut chain), None);
        assert_eq!(chain[N], Val::ONE);
    }

    #[test]
    fn canonical_byte_and_full_integer_boundaries() {
        for number in [
            0,
            1,
            65_535,
            65_536,
            Val::ORDER_U64 - 1,
            Val::ORDER_U64,
            u64::MAX,
        ] {
            let bytes = number.to_le_bytes();
            let limbs = decode_limbs::<4>(&bytes).unwrap();
            let mut encoded = [0; 8];
            assert_eq!(encode_limbs(&limbs, &mut encoded), Some(()));
            assert_eq!(encoded, bytes);
            let (row, public) = arithmetic_row(limbs, [0; 4], [0; 4]);
            assert!(passes::<4>(&row, &public));
        }
        check_integer_width::<4>();
        check_integer_width::<5>();
        check_integer_width::<8>();
        check_integer_width::<10>();
        let bytes = core::array::from_fn::<_, 32, _>(|i| 255 - i as u8);
        let limbs = decode_limbs::<16>(&bytes).unwrap();
        assert_eq!(limbs[0], 0xfeff);
        assert_eq!(limbs[15], 0xe0e1);
        let mut encoded = [0; 32];
        encode_limbs(&limbs, &mut encoded).unwrap();
        assert_eq!(encoded, bytes);
        assert_eq!(decode_limbs::<16>(&bytes[..31]), None);
    }

    #[test]
    fn altered_range_carry_borrow_and_public_limbs_are_rejected() {
        const N: usize = 4;
        let (row, public) = arithmetic_row([65535, 0, 0, 0], [1, 0, 0, 0], [65535, 0, 0, 0]);
        assert!(passes::<N>(&row, &public));
        let chain_start = 5 * operand_width(N);
        for (offset, invalid) in [
            (N, 2),
            (chain_start + 1, 0),
            (chain_start + N, 1),
            (chain_start + 2 * (N + 1) + 1, 1),
            (chain_start + 3 * (N + 1) - 1, 1),
        ] {
            let mut bad = row.clone();
            bad[offset] = Val::new(invalid);
            assert!(
                !passes::<N>(&bad, &public),
                "accepted mutated column {offset}"
            );
        }
        for i in 0..N {
            let mut bad = public.clone();
            bad[i] += Val::ONE;
            assert!(!passes::<N>(&row, &bad));
        }

        // This is a different integer with the same reduction modulo p.
        let modulus = decode_limbs::<4>(&Val::ORDER_U64.to_le_bytes()).unwrap();
        let (zero_row, zero) = arithmetic_row([0; N], [0; N], [0; N]);
        let aliased = modulus.map(|limb| Val::new(u64::from(limb)));
        assert!(passes::<N>(&zero_row, &zero));
        assert!(!passes::<N>(&zero_row, &aliased));
    }

    #[test]
    fn native_limb_arithmetic_agrees_with_checked_u128() {
        let mut state = 0xb9bb_d14c_744d_a730_88ec_f0b1_520a_8ec5u128;
        let mut next = || {
            state ^= state << 23;
            state ^= state >> 17;
            state ^= state << 26;
            state
        };
        let as_number = |limbs: [u16; 8]| {
            let mut out = [0; 16];
            encode_limbs(&limbs, &mut out).unwrap();
            u128::from_le_bytes(out)
        };
        let mut chain = [Val::ZERO; 9];
        for _ in 0..512 {
            let a = next();
            let b = next();
            let a_limbs = decode_limbs::<8>(&a.to_le_bytes()).unwrap();
            let b_limbs = decode_limbs::<8>(&b.to_le_bytes()).unwrap();
            assert_eq!(
                fill_checked_add(&a_limbs, &b_limbs, &mut chain).map(as_number),
                a.checked_add(b)
            );
            assert_eq!(
                fill_checked_sub(&a_limbs, &b_limbs, &mut chain).map(as_number),
                a.checked_sub(b)
            );
        }
    }

    struct SingleOperationAir<const N: usize> {
        subtract: bool,
    }

    impl<const N: usize> BaseAir<Val> for SingleOperationAir<N> {
        fn width(&self) -> usize {
            3 * operand_width(N) + N + 1
        }
    }

    impl<AB: AirBuilder<F = Val>, const N: usize> Air<AB> for SingleOperationAir<N> {
        fn eval(&self, builder: &mut AB) {
            let main = builder.main();
            let row: Vec<AB::Expr> = main
                .current_slice()
                .iter()
                .map(|value| (*value).into())
                .collect();
            let width = operand_width(N);
            let a = operand(&row, N, 0);
            let b = operand(&row, N, width);
            let out = operand(&row, N, 2 * width);
            assert_checked(builder, a, b, out, &row[3 * width..], self.subtract);
        }
    }

    fn check_wrapping_trace<const N: usize>() {
        let mut one = [0; N];
        one[0] = 1;
        for (a, out, subtract) in [
            ([u16::MAX; N], [0; N], false),
            ([0; N], [u16::MAX; N], true),
        ] {
            let air = SingleOperationAir::<N> { subtract };
            let mut row = vec![Val::ONE; air.width()];
            let width = operand_width(N);
            write_operand(&mut row, 0, &a);
            write_operand(&mut row, width, &one);
            write_operand(&mut row, 2 * width, &out);
            row[3 * width] = Val::ZERO;
            let report = check_all_constraints(&air, &trace(&row, 1), &[], None);
            assert_eq!(report.failures.len(), 1);
        }
    }

    #[test]
    fn recomputed_wrapping_traces_violate_only_terminal_flag() {
        check_wrapping_trace::<4>();
        check_wrapping_trace::<5>();
        check_wrapping_trace::<8>();
        check_wrapping_trace::<10>();
    }

    struct SelectAndDistinctAir;

    impl BaseAir<Val> for SelectAndDistinctAir {
        fn width(&self) -> usize {
            14
        }
    }

    impl<AB: AirBuilder<F = Val>> Air<AB> for SelectAndDistinctAir {
        fn eval(&self, builder: &mut AB) {
            let main = builder.main();
            let row: Vec<AB::Expr> = main
                .current_slice()
                .iter()
                .map(|value| (*value).into())
                .collect();
            let left = &row[0..2];
            let right = &row[2..4];
            let out = &row[4..6];
            let differences = [
                left[0].clone() - right[0].clone(),
                left[1].clone() - right[1].clone(),
            ];
            let flag = row[6].clone();
            assert_select(builder, flag.clone(), left, right, out);
            assert_equal_if(builder, flag, right, out);
            let equal =
                assert_all_zero(builder, &differences, &row[7..9], &row[9..11], &row[11..14]);
            builder.assert_zero(equal);
        }
    }

    fn selection_row(left: [Val; 2], right: [Val; 2], select: bool) -> Vec<Val> {
        let out = if select { right } else { left };
        let mut row = [
            left.as_slice(),
            &right,
            &out,
            &[Val::new(u64::from(select))],
            &[Val::ZERO; 7],
        ]
        .concat();
        let (flags, rest) = row[7..].split_at_mut(2);
        let (inverses, prefixes) = rest.split_at_mut(2);
        fill_all_zero(
            &[left[0] - right[0], left[1] - right[1]],
            flags,
            inverses,
            prefixes,
        );
        row
    }

    #[test]
    fn select_and_distinct_constrain_flags_inverses_and_all_outputs() {
        let check = |row: &[Val]| {
            check_all_constraints(&SelectAndDistinctAir, &trace(row, 1), &[], Some(1)).is_ok()
        };
        let zero = [Val::ZERO; 2];
        let cancelled = [Val::ONE, -Val::ONE];
        assert!(check(&selection_row(zero, cancelled, false)));
        let honest = selection_row(zero, cancelled, true);
        assert!(check(&honest));
        assert!(!check(&selection_row(zero, zero, true)));

        for column in [4, 5, 6, 7, 8, 9, 10, 11, 12, 13] {
            let mut bad = honest.clone();
            bad[column] += Val::ONE;
            assert!(!check(&bad), "accepted mutated column {column}");
        }
        let mut noncanonical_inverse = selection_row(zero, [Val::ZERO, Val::ONE], false);
        assert!(check(&noncanonical_inverse));
        noncanonical_inverse[9] = Val::ONE;
        assert!(!check(&noncanonical_inverse));
    }

    #[test]
    fn p_boundary_proof_uses_full_width_public_limbs() {
        let p_minus_one = decode_limbs::<4>(&(Val::ORDER_U64 - 1).to_le_bytes()).unwrap();
        let (row, public) = arithmetic_row(p_minus_one, [1, 0, 0, 0], [0; 4]);
        let matrix = trace(&row, PADDED_TRACE_ROWS);
        let cfg = crate::plonky3::config::config_with_seed(18);
        let air = ArithmeticAir::<4>;
        let proof = p3_uni_stark::prove(&cfg, &air, matrix, &public).unwrap();
        p3_uni_stark::verify(&cfg, &air, &proof, &public).unwrap();
        assert!(p3_uni_stark::verify(&cfg, &air, &proof, &[Val::ZERO; 4]).is_err());
    }

    #[test]
    fn limb_helpers_roundtrip_all_boundaries() {
        for value in [0u128, 1, (1 << LIMB_BITS) - 1, 1 << LIMB_BITS] {
            let limbs = to_limbs::<4>(value);
            assert!(limbs.iter().all(|limb| *limb < LIMB_BASE));
            assert_eq!(from_limbs(&limbs), value);
        }
        // Little-endian limb order is exact at the 16-bit boundary.
        assert_eq!(to_limbs::<2>(1 << LIMB_BITS), [0, 1]);

        let max = u128::MAX;
        let limbs = to_limbs::<8>(max);
        assert!(limbs.iter().all(|limb| *limb == u64::from(u16::MAX)));
        assert_eq!(from_limbs(&limbs), max);
    }

    struct LimbBitsAir<const N: usize>;

    impl<const N: usize> BaseAir<Val> for LimbBitsAir<N> {
        fn width(&self) -> usize {
            N + N * LIMB_BITS
        }

        fn main_next_row_columns(&self) -> Vec<usize> {
            Vec::new()
        }
    }

    impl<AB: AirBuilder<F = Val>, const N: usize> Air<AB> for LimbBitsAir<N> {
        fn eval(&self, builder: &mut AB) {
            let local: Vec<AB::Var> = builder.main().current_slice().to_vec();
            eval_limb_bits(builder, &local, 0, N, N);
        }
    }

    fn limb_bits_trace<const N: usize>(limbs: &[u64; N]) -> RowMajorMatrix<Val> {
        let width = <LimbBitsAir<N> as BaseAir<Val>>::width(&LimbBitsAir::<N>);
        let mut trace = RowMajorMatrix::new(Val::zero_vec(width), width);
        write_limbs(&mut trace, 0, 0, limbs);
        write_bits(&mut trace, 0, N, limbs);
        trace
    }

    #[test]
    fn limb_bits_accept_boolean_bits_and_reject_corruption() {
        const N: usize = 4;
        let limbs = [0x1234u64, 0xffff, 0, 1];
        let honest = limb_bits_trace::<N>(&limbs);
        assert!(check_all_constraints(&LimbBitsAir::<N>, &honest, &[], Some(1)).is_ok());

        let mut non_boolean = limb_bits_trace::<N>(&limbs);
        non_boolean.values[N] = Val::new(2);
        assert!(!check_all_constraints(&LimbBitsAir::<N>, &non_boolean, &[], Some(1)).is_ok());

        let mut wrong_recomposition = limb_bits_trace::<N>(&limbs);
        // Flip a boolean bit without changing the limb column.
        wrong_recomposition.values[N + 1] = Val::ONE;
        assert!(
            !check_all_constraints(&LimbBitsAir::<N>, &wrong_recomposition, &[], Some(1)).is_ok()
        );
    }
}
