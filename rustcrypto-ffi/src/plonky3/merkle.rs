//! Fixed-depth binary Merkle membership AIR (1 or 2 paths).
//!
//! Each active row consumes one level of a binary Merkle path. The row's
//! Poseidon2 input is the direction-selected concatenation of the current
//! node and the private sibling, and the next row's current node is bound to
//! this row's digest. The last active row binds the digest to the public root.
//! The depth and the active window are compile-time periodic columns, so a
//! prover cannot choose a shorter path.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

use super::air::{eval_hash_core, write_hash_row_at};
use super::config::Val;
use super::profile::*;

const LANE_AUX: usize = DIGEST_ELEMS + DIGEST_ELEMS + 1;
pub const LANE0_HASH: usize = 0;
const LANE1_HASH: usize = HASH_COLS;
pub const LANE0_AUX: usize = 2 * HASH_COLS;
const LANE1_AUX: usize = LANE0_AUX + LANE_AUX;
pub const MERKLE2_WIDTH: usize = 2 * HASH_COLS + 2 * LANE_AUX;

pub const CUR: usize = 0;
const SIB: usize = DIGEST_ELEMS;
const DIR: usize = DIGEST_ELEMS * 2;

fn lane_hash_base(lane: usize) -> usize {
    if lane == 0 { LANE0_HASH } else { LANE1_HASH }
}

pub fn lane_aux_base(lane: usize) -> usize {
    if lane == 0 { LANE0_AUX } else { LANE1_AUX }
}

/// Periodic columns: `active` is 1 for the first 32 rows, `last_active` is 1
/// only at row 31. Both have period 128, which is the only accepted trace
/// height for this AIR.
pub fn merkle_periodic<F: Field>() -> Cow<'static, [Vec<F>]> {
    let mut active = vec![F::ZERO; PADDED_TRACE_ROWS];
    let mut last_active = vec![F::ZERO; PADDED_TRACE_ROWS];
    for value in active.iter_mut().take(MERKLE_DEPTH) {
        *value = F::ONE;
    }
    last_active[MERKLE_DEPTH - 1] = F::ONE;
    Cow::Owned(vec![active, last_active])
}

/// Merkle membership with two independent paths that must produce the same
/// public root. The AIR is the same for one path; the unused lane is a second
/// valid path.
#[derive(Clone, Copy, Debug, Default)]
pub struct Merkle2Air;

impl<F: Field> BaseAir<F> for Merkle2Air {
    fn width(&self) -> usize {
        MERKLE2_WIDTH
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
        merkle_periodic()
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        // Every component of both `current` blocks is read on the next row.
        // Declaring only the first column of each block would be wrong for any
        // consumer that uses this list to select opened columns.
        (0..DIGEST_ELEMS)
            .map(|i| LANE0_AUX + CUR + i)
            .chain((0..DIGEST_ELEMS).map(|i| LANE1_AUX + CUR + i))
            .collect()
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

fn eval_lane<AB: AirBuilder>(
    builder: &mut AB,
    local: &[AB::Var],
    next: &[AB::Var],
    lane: usize,
    periodic: &[AB::Expr; 2],
) where
    AB::F: Field,
{
    let hash_base = lane_hash_base(lane);
    let aux_base = lane_aux_base(lane);

    let current: [AB::Expr; DIGEST_ELEMS] =
        core::array::from_fn(|i| local[aux_base + CUR + i].into());
    let sibling: [AB::Expr; DIGEST_ELEMS] =
        core::array::from_fn(|i| local[aux_base + SIB + i].into());
    let dir: AB::Expr = local[aux_base + DIR].into();

    // Direction is a bit. The periodic `active` column bounds the depth; a
    // padding row is still a valid hash but is outside the public statement.
    builder.assert_bool(local[aux_base + DIR]);

    // Hash input: rate = current||sibling when dir=0, sibling||current when
    // dir=1. Capacity is the fixed internal-node domain.
    for i in 0..DIGEST_ELEMS {
        let left = select(builder, dir.clone(), sibling[i].clone(), current[i].clone());
        let right = select(builder, dir.clone(), current[i].clone(), sibling[i].clone());
        builder.assert_eq(local[hash_base + i], left);
        builder.assert_eq(local[hash_base + DIGEST_ELEMS + i], right);
    }
    builder.assert_eq(
        local[hash_base + RATE],
        AB::F::from_u64(DOMAIN_MERKLE_INTERNAL),
    );
    for i in 1..CAPACITY {
        builder.assert_eq(local[hash_base + RATE + i], AB::F::ZERO);
    }

    // Next row current = this row digest.
    let final_base = hash_base + TOTAL_ROUNDS * STATE_WIDTH;
    let mut transition = builder.when_transition();
    for i in 0..DIGEST_ELEMS {
        transition.assert_eq(next[aux_base + CUR + i], local[final_base + i]);
    }

    // Bind the root at the fixed last active row. `last_active` is a public
    // periodic column, not a witness selector.
    let public = builder.public_values().to_vec();
    let mut last = builder.when(periodic[1].clone());
    for i in 0..DIGEST_ELEMS {
        last.assert_eq(local[final_base + i], public[i]);
    }
}

impl<AB: AirBuilder> Air<AB> for Merkle2Air
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let local: [AB::Var; MERKLE2_WIDTH] = {
            let main = builder.main();
            let slice = main.current_slice();
            core::array::from_fn(|i| slice[i])
        };
        let next: [AB::Var; MERKLE2_WIDTH] = {
            let main = builder.main();
            let slice = main.next_slice();
            core::array::from_fn(|i| slice[i])
        };
        eval_merkle2(builder, &local, &next);
    }
}

/// Evaluate all Merkle2 constraints for a caller-provided row window. The
/// composite AIR calls this with its own column slice sliced to the first
/// `MERKLE2_WIDTH` columns.
pub fn eval_merkle2<AB: AirBuilder>(builder: &mut AB, local: &[AB::Var], next: &[AB::Var])
where
    AB::F: Field,
{
    let periodic: [AB::Expr; 2] = {
        let values = builder.periodic_values();
        [values[0].into(), values[1].into()]
    };

    eval_hash_core_lane(builder, local, 0);
    eval_hash_core_lane(builder, local, 1);
    eval_lane(builder, local, next, 0, &periodic);
    eval_lane(builder, local, next, 1, &periodic);
}

fn eval_hash_core_lane<AB: AirBuilder>(builder: &mut AB, local: &[AB::Var], lane: usize)
where
    AB::F: Field,
{
    let base = lane_hash_base(lane);
    let lane_cols: [AB::Var; HASH_COLS] = core::array::from_fn(|i| local[base + i]);
    eval_hash_core(builder, &lane_cols);
}

/// Witness for the two-path Merkle statement.
pub struct Merkle2Witness {
    pub leaf: [[Val; DIGEST_ELEMS]; 2],
    pub path: [[[Val; DIGEST_ELEMS]; MERKLE_DEPTH]; 2],
    pub direction: [[bool; MERKLE_DEPTH]; 2],
}

/// Builds the fixed 128-row trace. Rows outside the active window are valid
/// hashes of zero so the hash-core constraints hold everywhere.
pub fn merkle2_trace(witness: &Merkle2Witness) -> RowMajorMatrix<Val> {
    let rows = PADDED_TRACE_ROWS;
    let mut trace = RowMajorMatrix::new(Val::zero_vec(rows * MERKLE2_WIDTH), MERKLE2_WIDTH);
    let mut current = witness.leaf;
    let mut root = [Val::new(0); DIGEST_ELEMS];
    for row in 0..rows {
        for lane in 0..2 {
            let hash_base = lane_hash_base(lane);
            let aux_base = lane_aux_base(lane);
            // Padding rows continue the same hash chain with a zero sibling
            // and direction 0, so every transition constraint (including the
            // current <- digest link) holds across the whole fixed trace.
            let cur = current[lane];
            let (sib, dir) = if row < MERKLE_DEPTH {
                (witness.path[lane][row], witness.direction[lane][row])
            } else {
                ([Val::new(0); DIGEST_ELEMS], false)
            };
            let mut input = [Val::new(0); RATE];
            if !dir {
                input[..DIGEST_ELEMS].copy_from_slice(&cur);
                input[DIGEST_ELEMS..].copy_from_slice(&sib);
            } else {
                input[..DIGEST_ELEMS].copy_from_slice(&sib);
                input[DIGEST_ELEMS..].copy_from_slice(&cur);
            }
            for i in 0..DIGEST_ELEMS {
                trace.values[row * MERKLE2_WIDTH + aux_base + CUR + i] = cur[i];
                trace.values[row * MERKLE2_WIDTH + aux_base + SIB + i] = sib[i];
            }
            trace.values[row * MERKLE2_WIDTH + aux_base + DIR] =
                if dir { Val::new(1) } else { Val::new(0) };
            let digest =
                write_hash_row_at(&mut trace, row, hash_base, DOMAIN_MERKLE_INTERNAL, &input);
            current[lane] = digest;
            if row == MERKLE_DEPTH - 1 {
                root = digest;
            }
        }
    }
    let _ = root;
    trace
}

/// Compute the root for a witness (used by tests and fixture generation).
///
/// Panics when the two paths do not share a root; untrusted callers must use
/// [`try_merkle2_root`].
pub fn merkle2_root(witness: &Merkle2Witness) -> [Val; DIGEST_ELEMS] {
    try_merkle2_root(witness).expect("two paths must share the root")
}

/// Fallible root computation for untrusted witnesses.
pub fn try_merkle2_root(witness: &Merkle2Witness) -> Option<[Val; DIGEST_ELEMS]> {
    let mut current = witness.leaf;
    for row in 0..MERKLE_DEPTH {
        for lane in 0..2 {
            let cur = current[lane];
            let sib = witness.path[lane][row];
            let dir = witness.direction[lane][row];
            let mut input = [Val::new(0); RATE];
            if !dir {
                input[..DIGEST_ELEMS].copy_from_slice(&cur);
                input[DIGEST_ELEMS..].copy_from_slice(&sib);
            } else {
                input[..DIGEST_ELEMS].copy_from_slice(&sib);
                input[DIGEST_ELEMS..].copy_from_slice(&cur);
            }
            current[lane] = super::hash::compress(DOMAIN_MERKLE_INTERNAL, &input);
        }
    }
    if current[0] == current[1] {
        Some(current[0])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plonky3::hash;

    fn sample_witness() -> Merkle2Witness {
        let leaf = [
            [Val::new(11), Val::new(12), Val::new(13), Val::new(14)],
            [Val::new(11), Val::new(12), Val::new(13), Val::new(14)],
        ];
        let mut path = [[[Val::new(0); DIGEST_ELEMS]; MERKLE_DEPTH]; 2];
        let mut direction = [[false; MERKLE_DEPTH]; 2];
        for lane in 0..2 {
            for level in 0..MERKLE_DEPTH {
                path[lane][level] = [
                    Val::new((level as u64) + 1),
                    Val::new((level as u64) + 101),
                    Val::new((level as u64) + 201),
                    Val::new((level as u64) + 301),
                ];
                direction[lane][level] = ((level + lane) % 2) == 1;
            }
        }
        // Make both paths share the same root by using the same leaf and the
        // same path/direction. This is the simplest two-path fixture; the AIR
        // also supports distinct paths.
        Merkle2Witness {
            leaf: [leaf[0], leaf[1]],
            path: [path[0], path[0]],
            direction: [direction[0], direction[0]],
        }
    }

    #[test]
    fn root_matches_trace_last_active_row() {
        let witness = sample_witness();
        let root = merkle2_root(&witness);
        let trace = merkle2_trace(&witness);
        let final_base = TOTAL_ROUNDS * STATE_WIDTH;
        for lane in 0..2 {
            let base = lane_hash_base(lane);
            for i in 0..DIGEST_ELEMS {
                assert_eq!(
                    trace.values[(MERKLE_DEPTH - 1) * MERKLE2_WIDTH + base + final_base + i],
                    root[i]
                );
            }
        }
    }

    #[test]
    fn distinct_paths_must_share_a_root() {
        // Two different siblings at the same level usually produce different
        // roots; the fallible helper must reject that instead of silently
        // ignoring the second lane.
        let witness = sample_witness();
        let mut other = sample_witness();
        other.path[1][0][0] = Val::new(999);
        assert!(try_merkle2_root(&witness).is_some());
        assert!(try_merkle2_root(&other).is_none());
    }

    #[test]
    fn hash_core_matches_compress() {
        let witness = sample_witness();
        let mut input = [Val::new(0); RATE];
        input[..DIGEST_ELEMS].copy_from_slice(&witness.leaf[0]);
        input[DIGEST_ELEMS..].copy_from_slice(&witness.path[0][0]);
        let expected = hash::compress(DOMAIN_MERKLE_INTERNAL, &input);
        let trace = merkle2_trace(&witness);
        let final_base = TOTAL_ROUNDS * STATE_WIDTH;
        for i in 0..DIGEST_ELEMS {
            assert_eq!(trace.values[final_base + i], expected[i]);
        }
    }
}
