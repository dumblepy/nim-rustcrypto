//! Optimized single-path binary Merkle membership AIR (fixed depth 32).
//!
//! One row consumes one level of the path. The row's Poseidon2 rate block is
//! the direction-selected concatenation of the current node and the private
//! sibling, and the next row's current node is bound to this row's digest.
//! The depth and the active window are compile-time periodic columns, so a
//! prover cannot choose a shorter path or an arbitrary active prefix.
//!
//! Compared with the two-lane [`super::merkle::Merkle2Air`], only the current
//! node, one sibling and one direction bit are committed per level, which
//! removes one full permutation block and one auxiliary lane per row.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

use super::air::{eval_hash_core, write_hash_row_at};
use super::config::Val;
use super::merkle::merkle_periodic;
use super::profile::*;

/// Auxiliary block holding the current node.
pub const MERKLE1_CUR: usize = HASH_COLS;
/// Auxiliary block holding the private sibling.
pub const MERKLE1_SIB: usize = MERKLE1_CUR + DIGEST_ELEMS;
/// Auxiliary direction bit column.
pub const MERKLE1_DIR: usize = MERKLE1_SIB + DIGEST_ELEMS;
/// Hash-core columns plus current, sibling and one direction bit.
pub const MERKLE1_WIDTH: usize = HASH_COLS + DIGEST_ELEMS + DIGEST_ELEMS + 1;

/// One-lane Merkle membership against a public root.
#[derive(Clone, Copy, Debug, Default)]
pub struct Merkle1Air;

impl<F: Field> BaseAir<F> for Merkle1Air {
    fn width(&self) -> usize {
        MERKLE1_WIDTH
    }

    fn num_public_values(&self) -> usize {
        DIGEST_ELEMS
    }

    fn num_periodic_columns(&self) -> usize {
        2
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]>
    where
        F: Clone,
    {
        // `active` covers the first 32 rows, `last_active` is row 31.
        merkle_periodic()
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        // Only the next row's current node is read.
        (0..DIGEST_ELEMS).map(|i| MERKLE1_CUR + i).collect()
    }
}

fn select<AB: AirBuilder>(
    builder: &mut AB,
    dir: AB::Expr,
    when_true: AB::Expr,
    when_false: AB::Expr,
) -> AB::Expr {
    // when_false + dir * (when_true - when_false)
    let _ = builder;
    when_false.clone() + dir * (when_true - when_false)
}

impl<AB: AirBuilder> Air<AB> for Merkle1Air
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let local: [AB::Var; MERKLE1_WIDTH] = {
            let main = builder.main();
            let slice = main.current_slice();
            core::array::from_fn(|i| slice[i])
        };
        let next: [AB::Var; MERKLE1_WIDTH] = {
            let main = builder.main();
            let slice = main.next_slice();
            core::array::from_fn(|i| slice[i])
        };
        let periodic: [AB::Expr; 2] = {
            let values = builder.periodic_values();
            [values[0].into(), values[1].into()]
        };
        let public = builder.public_values().to_vec();

        let hash_cols: [AB::Var; HASH_COLS] = core::array::from_fn(|i| local[i]);
        eval_hash_core(builder, &hash_cols);

        let dir: AB::Expr = local[MERKLE1_DIR].into();
        builder.assert_bool(local[MERKLE1_DIR]);

        // Rate block: current||sibling for dir=0, sibling||current for dir=1.
        for i in 0..DIGEST_ELEMS {
            let current: AB::Expr = local[MERKLE1_CUR + i].into();
            let sibling: AB::Expr = local[MERKLE1_SIB + i].into();
            let left = select(builder, dir.clone(), sibling.clone(), current.clone());
            let right = select(builder, dir.clone(), current, sibling);
            builder.assert_eq(local[i], left);
            builder.assert_eq(local[DIGEST_ELEMS + i], right);
        }
        builder.assert_eq(local[RATE], AB::F::from_u64(DOMAIN_MERKLE_INTERNAL));
        for i in 1..CAPACITY {
            builder.assert_eq(local[RATE + i], AB::F::ZERO);
        }

        // Next current node = this row's digest. Padding rows are valid
        // hashes of their chained current node with a zero sibling, so this
        // holds across the whole fixed trace.
        let final_base = TOTAL_ROUNDS * STATE_WIDTH;
        let mut transition = builder.when_transition();
        for i in 0..DIGEST_ELEMS {
            transition.assert_eq(next[MERKLE1_CUR + i], local[final_base + i]);
        }

        // Bind the root at the fixed last active row. `last_active` is a
        // public periodic column, not a witness selector.
        let mut last = builder.when(periodic[1].clone());
        for i in 0..DIGEST_ELEMS {
            last.assert_eq(local[final_base + i], public[i]);
        }
    }
}

/// Witness for the one-path Merkle statement.
pub struct Merkle1Witness {
    pub leaf: [Val; DIGEST_ELEMS],
    pub path: [[Val; DIGEST_ELEMS]; MERKLE_DEPTH],
    pub direction: [bool; MERKLE_DEPTH],
}

/// Builds the fixed [`PADDED_TRACE_ROWS`]-row trace. Rows outside the active
/// window hash the chained current node with a zero sibling and direction 0,
/// so every transition and hash-core constraint holds on the padding too.
pub fn merkle1_trace(w: &Merkle1Witness) -> RowMajorMatrix<Val> {
    let rows = PADDED_TRACE_ROWS;
    let mut trace = RowMajorMatrix::new(Val::zero_vec(rows * MERKLE1_WIDTH), MERKLE1_WIDTH);
    let mut current = w.leaf;
    for row in 0..rows {
        let (sibling, dir) = if row < MERKLE_DEPTH {
            (w.path[row], w.direction[row])
        } else {
            ([Val::new(0); DIGEST_ELEMS], false)
        };
        for i in 0..DIGEST_ELEMS {
            trace.values[row * MERKLE1_WIDTH + MERKLE1_CUR + i] = current[i];
            trace.values[row * MERKLE1_WIDTH + MERKLE1_SIB + i] = sibling[i];
        }
        trace.values[row * MERKLE1_WIDTH + MERKLE1_DIR] =
            if dir { Val::new(1) } else { Val::new(0) };

        let mut input = [Val::new(0); RATE];
        if dir {
            input[..DIGEST_ELEMS].copy_from_slice(&sibling);
            input[DIGEST_ELEMS..].copy_from_slice(&current);
        } else {
            input[..DIGEST_ELEMS].copy_from_slice(&current);
            input[DIGEST_ELEMS..].copy_from_slice(&sibling);
        }
        current = write_hash_row_at(&mut trace, row, 0, DOMAIN_MERKLE_INTERNAL, &input);
    }
    trace
}

/// Compute the Merkle root for a witness (used by tests and fixtures).
///
/// The fixed-size arrays make every step well defined, so this cannot fail.
pub fn merkle1_root(w: &Merkle1Witness) -> [Val; DIGEST_ELEMS] {
    let mut current = w.leaf;
    for level in 0..MERKLE_DEPTH {
        let sibling = w.path[level];
        let mut input = [Val::new(0); RATE];
        if w.direction[level] {
            input[..DIGEST_ELEMS].copy_from_slice(&sibling);
            input[DIGEST_ELEMS..].copy_from_slice(&current);
        } else {
            input[..DIGEST_ELEMS].copy_from_slice(&current);
            input[DIGEST_ELEMS..].copy_from_slice(&sibling);
        }
        current = super::hash::compress(DOMAIN_MERKLE_INTERNAL, &input);
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plonky3::config::config_with_seed;
    use p3_matrix::Matrix;
    use p3_uni_stark::{prove, verify};

    fn sample_witness(seed: u64) -> Merkle1Witness {
        let leaf = [
            Val::new(seed),
            Val::new(seed.wrapping_add(1)),
            Val::new(seed.wrapping_add(2)),
            Val::new(seed.wrapping_add(3)),
        ];
        let mut path = [[Val::new(0); DIGEST_ELEMS]; MERKLE_DEPTH];
        let mut direction = [false; MERKLE_DEPTH];
        for level in 0..MERKLE_DEPTH {
            let base = seed.wrapping_add(level as u64 * 4 + 10);
            path[level] = [
                Val::new(base),
                Val::new(base.wrapping_add(1)),
                Val::new(base.wrapping_add(2)),
                Val::new(base.wrapping_add(3)),
            ];
            direction[level] = level % 2 == 1;
        }
        Merkle1Witness {
            leaf,
            path,
            direction,
        }
    }

    fn root_with_depth(w: &Merkle1Witness, depth: usize) -> [Val; DIGEST_ELEMS] {
        let mut current = w.leaf;
        for level in 0..depth {
            let sibling = w.path[level];
            let mut input = [Val::new(0); RATE];
            if w.direction[level] {
                input[..DIGEST_ELEMS].copy_from_slice(&sibling);
                input[DIGEST_ELEMS..].copy_from_slice(&current);
            } else {
                input[..DIGEST_ELEMS].copy_from_slice(&current);
                input[DIGEST_ELEMS..].copy_from_slice(&sibling);
            }
            current = super::super::hash::compress(DOMAIN_MERKLE_INTERNAL, &input);
        }
        current
    }

    #[test]
    fn root_matches_trace_last_active_row() {
        let witness = sample_witness(3);
        let root = merkle1_root(&witness);
        let trace = merkle1_trace(&witness);
        assert_eq!(trace.height(), PADDED_TRACE_ROWS);
        assert_eq!(trace.width(), MERKLE1_WIDTH);

        let final_base = TOTAL_ROUNDS * STATE_WIDTH;
        let last_active = MERKLE_DEPTH - 1;
        for i in 0..DIGEST_ELEMS {
            assert_eq!(
                trace.values[last_active * MERKLE1_WIDTH + final_base + i],
                root[i]
            );
            // Row 0's current node is the private leaf.
            assert_eq!(trace.values[MERKLE1_CUR + i], witness.leaf[i]);
        }
    }

    #[test]
    fn direction_selects_the_rate_order() {
        let witness = sample_witness(4);
        let trace = merkle1_trace(&witness);
        // Row 1 has direction `true`, so its rate block is sibling||current.
        let row = 1;
        let base = row * MERKLE1_WIDTH;
        for i in 0..DIGEST_ELEMS {
            assert_eq!(trace.values[base + i], witness.path[row][i]);
            assert_eq!(
                trace.values[base + DIGEST_ELEMS + i],
                trace.values[base + MERKLE1_CUR + i]
            );
        }
    }

    #[test]
    fn merkle1_proof_roundtrip() {
        let witness = sample_witness(13);
        let root = merkle1_root(&witness);
        let cfg = config_with_seed(7);
        let trace = merkle1_trace(&witness);
        let proof = prove(&cfg, &Merkle1Air, trace, &root).expect("prove");
        verify(&cfg, &Merkle1Air, &proof, &root).expect("verify");
    }

    #[test]
    fn wrong_root_is_rejected() {
        let witness = sample_witness(17);
        let root = merkle1_root(&witness);
        let cfg = config_with_seed(8);
        let trace = merkle1_trace(&witness);
        let proof = prove(&cfg, &Merkle1Air, trace, &root).expect("prove");

        let mut wrong = root;
        wrong[2] = wrong[2] + Val::new(1);
        assert!(verify(&cfg, &Merkle1Air, &proof, &wrong).is_err());
        verify(&cfg, &Merkle1Air, &proof, &root).expect("verify");
    }

    #[test]
    fn truncated_path_or_flipped_direction_changes_the_root() {
        let witness = sample_witness(23);
        let root = merkle1_root(&witness);

        // A depth-31 prover cannot reuse the depth-32 public root.
        let truncated = root_with_depth(&witness, MERKLE_DEPTH - 1);
        assert_ne!(truncated, root);

        // Flipping the last direction bit reorders the final rate block.
        let mut flipped = sample_witness(23);
        let last = MERKLE_DEPTH - 1;
        flipped.direction[last] = !flipped.direction[last];
        assert_ne!(merkle1_root(&flipped), root);

        // A proof bound to the full root must not verify against the truncated
        // root (the AIR commits the last active row, not a chosen depth).
        let cfg = config_with_seed(9);
        let trace = merkle1_trace(&witness);
        let proof = prove(&cfg, &Merkle1Air, trace, &root).expect("prove");
        assert!(verify(&cfg, &Merkle1Air, &proof, &truncated).is_err());
    }
}
