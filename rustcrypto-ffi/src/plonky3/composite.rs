//! Composite P5 AIR: two-path Merkle membership plus the u128 integer
//! gadgets in a single AIR.
//!
//! The lane-0 leaf is the four public gadget values:
//!
//! ```text
//! leaf0 = [x_lo, x_hi, out_lo, out_hi]
//! ```
//!
//! where `x = select(s, u, v)` and `out = x + b` are checked by the gadget
//! columns, and the Merkle root binds that leaf. Lane 1 is a second leaf of
//! the same tree, so the two paths must share the public root.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

use super::config::Val;
use super::gadget::{GADGET_WIDTH, U128Witness, eval_gadget};
use super::merkle::{
    CUR, LANE0_AUX, MERKLE2_WIDTH, Merkle2Witness, eval_merkle2, lane_aux_base, merkle_periodic,
};
use super::profile::*;

pub const COMPOSITE_WIDTH: usize = MERKLE2_WIDTH + GADGET_WIDTH;
pub const COMPOSITE_PUBLIC_VALUES: usize = DIGEST_ELEMS + 4;

pub struct CompositeWitness {
    pub gadget: U128Witness,
    pub leaf1: [Val; DIGEST_ELEMS],
    /// Siblings for levels 1..=31 of both paths (level 0 is the other leaf).
    pub path_upper: [[Val; DIGEST_ELEMS]; MERKLE_DEPTH - 1],
    pub direction_upper: [bool; MERKLE_DEPTH - 1],
}

impl CompositeWitness {
    pub fn gadget_values(&self) -> Option<([Val; DIGEST_ELEMS], u128, u128)> {
        let x = self.gadget.x();
        let out = self.gadget.out()?;
        if self.gadget.b == 0 {
            return None;
        }
        let low = |v: u128| Val::new((v & 0xffff_ffff_ffff_ffff) as u64);
        let high = |v: u128| Val::new((v >> 64) as u64);
        Some(([low(x), high(x), low(out), high(out)], x, out))
    }

    /// Expand into the two-path Merkle witness described in the module docs.
    pub fn merkle_witness(&self) -> Option<Merkle2Witness> {
        let (leaf0, _, _) = self.gadget_values()?;
        let mut path = [[[Val::new(0); DIGEST_ELEMS]; MERKLE_DEPTH]; 2];
        let mut direction = [[false; MERKLE_DEPTH]; 2];
        path[0][0] = self.leaf1;
        path[1][0] = leaf0;
        direction[0][0] = false;
        direction[1][0] = true;
        for level in 1..MERKLE_DEPTH {
            path[0][level] = self.path_upper[level - 1];
            path[1][level] = self.path_upper[level - 1];
            direction[0][level] = self.direction_upper[level - 1];
            direction[1][level] = self.direction_upper[level - 1];
        }
        Some(Merkle2Witness {
            leaf: [leaf0, self.leaf1],
            path,
            direction,
        })
    }

    pub fn root(&self) -> Option<[Val; DIGEST_ELEMS]> {
        let witness = self.merkle_witness()?;
        super::merkle::try_merkle2_root(&witness)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CompositeAir;

impl<F: Field> BaseAir<F> for CompositeAir {
    fn width(&self) -> usize {
        COMPOSITE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        COMPOSITE_PUBLIC_VALUES
    }

    fn num_periodic_columns(&self) -> usize {
        2
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]>
    where
        F: Clone,
    {
        merkle_periodic()
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..DIGEST_ELEMS)
            .map(|i| LANE0_AUX + CUR + i)
            .chain((0..DIGEST_ELEMS).map(|i| lane_aux_base(1) + CUR + i))
            .collect()
    }
}

impl<AB: AirBuilder> Air<AB> for CompositeAir
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let local: [AB::Var; COMPOSITE_WIDTH] = {
            let main = builder.main();
            let slice = main.current_slice();
            core::array::from_fn(|i| slice[i])
        };
        let next: [AB::Var; COMPOSITE_WIDTH] = {
            let main = builder.main();
            let slice = main.next_slice();
            core::array::from_fn(|i| slice[i])
        };

        eval_merkle2(builder, &local[..MERKLE2_WIDTH], &next[..MERKLE2_WIDTH]);
        eval_gadget(builder, &local, MERKLE2_WIDTH, DIGEST_ELEMS);

        // The lane-0 leaf must be exactly the public gadget values. This ties
        // the integer statement to the Merkle root instead of proving two
        // unrelated statements side by side.
        let public = builder.public_values().to_vec();
        let mut first = builder.when_first_row();
        for i in 0..DIGEST_ELEMS {
            first.assert_eq(local[LANE0_AUX + CUR + i], public[DIGEST_ELEMS + i]);
        }
    }
}

/// Build the composite trace. Returns `None` for a wrapping sum or zero `b`.
pub fn composite_trace(witness: &CompositeWitness) -> Option<RowMajorMatrix<Val>> {
    let merkle = witness.merkle_witness()?;
    let (_, _, _) = witness.gadget_values()?;
    let rows = PADDED_TRACE_ROWS;
    let mut trace = RowMajorMatrix::new(Val::zero_vec(rows * COMPOSITE_WIDTH), COMPOSITE_WIDTH);
    let merkle_trace = super::merkle::merkle2_trace(&merkle);
    let gadget_trace = super::gadget::u128_trace(&witness.gadget)?;
    for row in 0..rows {
        for col in 0..MERKLE2_WIDTH {
            trace.values[row * COMPOSITE_WIDTH + col] =
                merkle_trace.values[row * MERKLE2_WIDTH + col];
        }
        for col in 0..GADGET_WIDTH {
            trace.values[row * COMPOSITE_WIDTH + MERKLE2_WIDTH + col] =
                gadget_trace.values[row * GADGET_WIDTH + col];
        }
    }
    Some(trace)
}

/// Public values for the composite statement, in the exact AIR order.
pub fn composite_public_values(
    witness: &CompositeWitness,
) -> Option<[Val; COMPOSITE_PUBLIC_VALUES]> {
    let root = witness.root()?;
    let (leaf0, _, _) = witness.gadget_values()?;
    let mut public = [Val::new(0); COMPOSITE_PUBLIC_VALUES];
    public[..DIGEST_ELEMS].copy_from_slice(&root);
    public[DIGEST_ELEMS..].copy_from_slice(&leaf0);
    Some(public)
}

/// Deterministic fixture helper. Not part of the C ABI.
pub fn sample_witness(seed: u64) -> CompositeWitness {
    let leaf1 = [
        Val::new(seed),
        Val::new(seed + 1),
        Val::new(seed + 2),
        Val::new(seed + 3),
    ];
    let mut path_upper = [[Val::new(0); DIGEST_ELEMS]; MERKLE_DEPTH - 1];
    let mut direction_upper = [false; MERKLE_DEPTH - 1];
    for level in 0..MERKLE_DEPTH - 1 {
        path_upper[level] = [
            Val::new(seed.wrapping_add(level as u64 * 4 + 10)),
            Val::new(seed.wrapping_add(level as u64 * 4 + 11)),
            Val::new(seed.wrapping_add(level as u64 * 4 + 12)),
            Val::new(seed.wrapping_add(level as u64 * 4 + 13)),
        ];
        direction_upper[level] = level % 2 == 1;
    }
    CompositeWitness {
        gadget: U128Witness {
            u: 0x1111_2222_3333_4444_5555_6666_7777_8888,
            v: 0x9999_aaaa_bbbb_cccc_dddd_eeee_ffff_0000,
            select: true,
            b: 0x0000_0001_0000_0002,
        },
        leaf1,
        path_upper,
        direction_upper,
    }
}

#[cfg(test)]
mod tests {
    use super::super::gadget::{GADGET_OUT, GADGET_X, u128_to_limbs};
    use super::*;
    use p3_field::PrimeField64;

    #[test]
    fn composite_root_and_public_values_are_consistent() {
        let witness = sample_witness(7);
        let public = composite_public_values(&witness).expect("consistent");
        let trace = composite_trace(&witness).expect("valid trace");
        let leaf_base = LANE0_AUX + CUR;
        for i in 0..DIGEST_ELEMS {
            assert_eq!(trace.values[leaf_base + i], public[DIGEST_ELEMS + i]);
        }
    }

    #[test]
    fn gadget_leaf_is_bound_to_public_values() {
        let witness = sample_witness(9);
        let (leaf0, x, out) = witness.gadget_values().unwrap();
        let low = |v: u128| Val::new((v & 0xffff_ffff_ffff_ffff) as u64);
        let high = |v: u128| Val::new((v >> 64) as u64);
        assert_eq!(leaf0, [low(x), high(x), low(out), high(out)]);
        assert!(out >= x);
    }

    #[test]
    fn limb_helpers_are_used_by_the_trace() {
        let witness = sample_witness(3);
        let trace = composite_trace(&witness).unwrap();
        let x = witness.gadget.x();
        let limbs = u128_to_limbs(x);
        for i in 0..8 {
            assert_eq!(
                trace.values[MERKLE2_WIDTH + GADGET_X + i].as_canonical_u64(),
                limbs[i]
            );
        }
        let _ = GADGET_OUT;
    }
}
