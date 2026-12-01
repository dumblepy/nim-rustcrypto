//! Fixed depth-32 membership for two independently supplied binary paths.
//!
//! Each path occupies its own columns; a shared public schedule controls which
//! rows are active. The enclosing AIR binds first-row leaves and dummy flags
//! to its commitment and amount gadgets.

use p3_air::AirBuilder;
use p3_field::{Field, PrimeCharacteristicRing};

use super::{
    application_hash::{Digest, SpongeLayout},
    config::Val,
    profile::MERKLE_DEPTH,
};

const STEP: usize = 0;
const ACTIVE: usize = 1;
const TERMINAL: usize = 2;
const TERMINAL_INV: usize = 3;
const HEADER: usize = 4;

const CURRENT: usize = 0;
const SIBLING: usize = 4;
const DIRECTION: usize = 8;
const DUMMY: usize = 9;
const HASH: usize = 10;

#[derive(Clone, Copy)]
pub struct MembershipPath {
    pub leaf: Digest,
    pub siblings: [Digest; MERKLE_DEPTH],
    /// At depth i, true means the current node is the right child.
    pub directions: [bool; MERKLE_DEPTH],
    pub dummy: bool,
}

pub struct MerklePairLayout {
    hash: SpongeLayout,
}

impl Default for MerklePairLayout {
    fn default() -> Self {
        Self::new()
    }
}

impl MerklePairLayout {
    pub const fn new() -> Self {
        Self {
            hash: SpongeLayout::merkle(),
        }
    }

    const fn lane_width(&self) -> usize {
        HASH + self.hash.width()
    }

    pub const fn width(&self) -> usize {
        HEADER + 2 * self.lane_width()
    }

    fn lane_offset(&self, lane: usize) -> usize {
        assert!(lane < 2);
        HEADER + lane * self.lane_width()
    }

    pub fn leaf<T: Copy>(&self, row: &[T], lane: usize) -> [T; 4] {
        let start = self.lane_offset(lane) + CURRENT;
        row[start..start + 4].try_into().expect("digest width")
    }

    pub fn dummy<T: Copy>(&self, row: &[T], lane: usize) -> T {
        row[self.lane_offset(lane) + DUMMY]
    }

    /// Write this gadget's columns to consecutively scheduled trace rows.
    /// The function does not write adjacent gadgets' columns.
    pub fn write(
        &self,
        trace: &mut [Val],
        row_width: usize,
        offset: usize,
        paths: &[MembershipPath; 2],
    ) -> Option<[Digest; 2]> {
        let end = offset.checked_add(self.width())?;
        if row_width == 0
            || row_width < end
            || trace.len() % row_width != 0
            || trace.len() / row_width <= MERKLE_DEPTH
        {
            return None;
        }
        let mut roots = paths.each_ref().map(|path| path.leaf);
        for (index, cells) in trace.chunks_exact_mut(row_width).enumerate() {
            let row = &mut cells[offset..end];
            row.fill(Val::ZERO);
            let step = index.min(MERKLE_DEPTH);
            row[STEP] = Val::from_usize(step);
            let distance = row[STEP] - Val::from_usize(MERKLE_DEPTH - 1);
            row[TERMINAL] = Val::from_bool(distance == Val::ZERO);
            row[TERMINAL_INV] = distance.try_inverse().unwrap_or(Val::ZERO);
            if step == MERKLE_DEPTH {
                continue;
            }
            row[ACTIVE] = Val::ONE;
            for (lane, path) in paths.iter().enumerate() {
                let start = self.lane_offset(lane);
                let lane_row = &mut row[start..start + self.lane_width()];
                let current = roots[lane];
                let sibling = path.siblings[step];
                let direction = path.directions[step];
                lane_row[CURRENT..CURRENT + 4].copy_from_slice(&current);
                lane_row[SIBLING..SIBLING + 4].copy_from_slice(&sibling);
                lane_row[DIRECTION] = Val::from_bool(direction);
                lane_row[DUMMY] = Val::from_bool(path.dummy);
                let digest = if direction {
                    [sibling, current]
                } else {
                    [current, sibling]
                };
                let message: [Val; 8] = core::array::from_fn(|index| digest[index / 4][index % 4]);
                roots[lane] = self.hash.write(&mut lane_row[HASH..], &message)?;
            }
        }
        Some(roots)
    }

    pub fn eval<AB: AirBuilder<F = Val>>(
        &self,
        builder: &mut AB,
        row: &[AB::Var],
        next: &[AB::Var],
        root: &[AB::Expr; 4],
    ) {
        let active = row[ACTIVE];
        let terminal = row[TERMINAL];
        let inverse = row[TERMINAL_INV];
        let distance = row[STEP] - Val::from_usize(MERKLE_DEPTH - 1);
        builder.assert_bool(active);
        builder.assert_bool(terminal);
        builder.assert_zero(distance.clone() * terminal);
        builder.assert_eq(distance * inverse, AB::Expr::ONE - terminal);
        builder.assert_zero(terminal * inverse);
        builder.when_first_row().assert_zero(row[STEP]);
        builder.when_first_row().assert_one(active);
        builder.when_last_row().assert_zero(active);
        builder
            .when_transition()
            .assert_eq(next[STEP], row[STEP] + active);
        let carry = active * (AB::Expr::ONE - terminal);
        builder
            .when_transition()
            .assert_eq(next[ACTIVE], carry.clone());

        for lane in 0..2 {
            let start = self.lane_offset(lane);
            let lane_row = &row[start..start + self.lane_width()];
            let current = self.leaf(row, lane);
            let sibling = &lane_row[SIBLING..SIBLING + 4];
            let direction = lane_row[DIRECTION];
            let dummy = lane_row[DUMMY];
            builder.assert_bool(direction);
            builder.assert_bool(dummy);
            for &cell in lane_row {
                builder.when(AB::Expr::ONE - active).assert_zero(cell);
            }

            // A disabled path has a unique empty input. Subsequent current
            // nodes are still computed and constrained through all levels.
            builder.when_first_row().when(dummy).assert_zeros(current);
            builder
                .when(dummy)
                .assert_zeros(core::array::from_fn::<_, 4, _>(|i| sibling[i]));
            builder.when(dummy).assert_zero(direction);
            builder
                .when_transition()
                .when(carry.clone())
                .assert_eq(self.dummy(next, lane), dummy);

            let selected = core::array::from_fn::<_, 8, _>(|index| {
                let limb = index % 4;
                let delta = (sibling[limb] - current[limb]) * direction;
                if index < 4 {
                    current[limb] + delta
                } else {
                    sibling[limb] - delta
                }
            });
            let digest = self
                .hash
                .eval(&mut builder.when(active), &lane_row[HASH..], &selected);
            let next_current = self.leaf(next, lane);
            for limb in 0..4 {
                builder
                    .when_transition()
                    .when(carry.clone())
                    .assert_eq(next_current[limb], digest[limb]);
                builder
                    .when(terminal)
                    .when(AB::Expr::ONE - dummy)
                    .assert_eq(digest[limb], root[limb].clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_trace_shapes_leave_output_unchanged() {
        let layout = MerklePairLayout::new();
        let path = MembershipPath {
            leaf: [Val::ZERO; 4],
            siblings: [[Val::ZERO; 4]; MERKLE_DEPTH],
            directions: [false; MERKLE_DEPTH],
            dummy: true,
        };
        let paths = [path; 2];
        let mut trace = vec![Val::ONE; layout.width() * MERKLE_DEPTH];
        let original = trace.clone();
        for (width, offset) in [
            (0, 0),
            (layout.width(), 0),
            (layout.width(), 1),
            (layout.width(), usize::MAX),
        ] {
            assert!(layout.write(&mut trace, width, offset, &paths).is_none());
            assert_eq!(trace, original);
        }
    }
}
