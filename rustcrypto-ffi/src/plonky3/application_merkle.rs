//! Generic single-path ordered Merkle membership core.
//!
//! The core owns one path's current/sibling/direction columns, the ordered
//! hash, and a depth-parameterized step/active/terminal schedule. It does not
//! know how many paths exist, whether paths share a root, or what a dummy or
//! optional path means. Those are consumer policy built on top of this core.
//!
//! The core keeps a reserved [`POLICY`] column in each lane so a consumer can
//! place a policy flag (for example a dummy-enable bit) without changing the
//! hash or transport layout.

use p3_air::AirBuilder;
use p3_field::{Field, PrimeCharacteristicRing};

use super::{
    application_hash::{Digest, SpongeLayout},
    config::Val,
};

/// Shared schedule columns: step, active, terminal, terminal inverse.
pub const SCHEDULE_WIDTH: usize = 4;
pub const STEP: usize = 0;
pub const ACTIVE: usize = 1;
pub const TERMINAL: usize = 2;
pub const TERMINAL_INV: usize = 3;

/// Single-path lane columns, relative to the start of the lane.
pub const CURRENT: usize = 0;
pub const SIBLING: usize = 4;
pub const DIRECTION: usize = 8;
/// Reserved for consumer policy (for example a dummy-enable bit).
pub const POLICY: usize = 9;
pub const HASH: usize = 10;

/// Depth-parameterized schedule shared by one or more path lanes.
///
/// The caller chooses `DEPTH` as a trusted layout parameter. A zero depth is
/// rejected at compile time; trace rows must be at least `DEPTH + 1` so the
/// terminal row exists.
#[derive(Clone, Copy, Debug, Default)]
pub struct MerkleSchedule<const DEPTH: usize>;

impl<const DEPTH: usize> MerkleSchedule<DEPTH> {
    pub const fn new() -> Self {
        assert!(DEPTH > 0, "Merkle depth must be non-zero");
        Self
    }

    pub const fn width(&self) -> usize {
        SCHEDULE_WIDTH
    }

    /// Write the shared schedule columns for `step` (0..=DEPTH).
    pub fn write_header(&self, row: &mut [Val], step: usize) -> Option<()> {
        if row.len() < SCHEDULE_WIDTH || step > DEPTH {
            return None;
        }
        row[..SCHEDULE_WIDTH].fill(Val::ZERO);
        row[STEP] = Val::from_usize(step);
        let distance = row[STEP] - Val::from_usize(DEPTH - 1);
        row[TERMINAL] = Val::from_bool(distance == Val::ZERO);
        row[TERMINAL_INV] = distance.try_inverse().unwrap_or(Val::ZERO);
        if step < DEPTH {
            row[ACTIVE] = Val::ONE;
        }
        Some(())
    }

    /// Constrain the shared schedule for the configured depth.
    pub fn eval_header<AB: AirBuilder<F = Val>>(
        &self,
        builder: &mut AB,
        row: &[AB::Var],
        next: &[AB::Var],
    ) {
        let active = row[ACTIVE];
        let terminal = row[TERMINAL];
        let inverse = row[TERMINAL_INV];
        let distance = row[STEP] - Val::from_usize(DEPTH - 1);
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
        builder.when_transition().assert_eq(next[ACTIVE], carry);
    }
}

/// One ordered Merkle path lane.
///
/// A caller that needs two paths instantiates two lanes and supplies the
/// per-path root. Sharing a root between paths is enclosing-AIR policy.
#[derive(Clone, Copy, Debug)]
pub struct MerklePathLayout {
    hash: SpongeLayout,
}

impl Default for MerklePathLayout {
    fn default() -> Self {
        Self::new()
    }
}

impl MerklePathLayout {
    pub const fn new() -> Self {
        Self {
            hash: SpongeLayout::merkle(),
        }
    }

    pub const fn lane_width(&self) -> usize {
        HASH + self.hash.width()
    }

    pub fn leaf<T: Copy>(&self, lane_row: &[T]) -> [T; 4] {
        lane_row[CURRENT..CURRENT + 4]
            .try_into()
            .expect("digest width")
    }

    pub fn sibling<T: Copy>(&self, lane_row: &[T]) -> [T; 4] {
        lane_row[SIBLING..SIBLING + 4]
            .try_into()
            .expect("digest width")
    }

    pub fn direction<T: Copy>(&self, lane_row: &[T]) -> T {
        lane_row[DIRECTION]
    }

    /// Write one lane. The caller owns the policy column and any dummy/active
    /// rules; this function clears the lane and writes only core columns.
    pub fn write_lane(
        &self,
        lane_row: &mut [Val],
        current: Digest,
        sibling: Digest,
        direction: bool,
    ) -> Option<Digest> {
        if lane_row.len() < self.lane_width() {
            return None;
        }
        lane_row[..self.lane_width()].fill(Val::ZERO);
        lane_row[CURRENT..CURRENT + 4].copy_from_slice(&current);
        lane_row[SIBLING..SIBLING + 4].copy_from_slice(&sibling);
        lane_row[DIRECTION] = Val::from_bool(direction);
        let digest = if direction {
            [sibling, current]
        } else {
            [current, sibling]
        };
        let message: [Val; 8] = core::array::from_fn(|index| digest[index / 4][index % 4]);
        self.hash
            .write(&mut lane_row[HASH..HASH + self.hash.width()], &message)
    }

    /// Constrain one lane.
    ///
    /// `active`, `terminal` and `carry` come from a caller-owned schedule.
    /// `bind_root` is an enclosing-AIR expression: 1 binds the terminal digest
    /// to `root`, 0 suppresses the binding for a policy-disabled path. The
    /// caller must still constrain its policy flag and the disabled input.
    #[allow(clippy::too_many_arguments)]
    pub fn eval_lane<AB: AirBuilder<F = Val>>(
        &self,
        builder: &mut AB,
        row: &[AB::Var],
        next: &[AB::Var],
        active: AB::Expr,
        terminal: AB::Expr,
        carry: AB::Expr,
        root: &[AB::Expr; 4],
        bind_root: AB::Expr,
    ) {
        let lane_row = &row[..self.lane_width()];
        let current = self.leaf(row);
        let sibling = self.sibling(row);
        let direction = self.direction(row);
        builder.assert_bool(direction);
        for &cell in lane_row {
            builder
                .when(AB::Expr::ONE - active.clone())
                .assert_zero(cell);
        }

        let selected = core::array::from_fn::<_, 8, _>(|index| {
            let limb = index % 4;
            let delta = (sibling[limb] - current[limb]) * direction;
            if index < 4 {
                current[limb] + delta
            } else {
                sibling[limb] - delta
            }
        });
        let digest = self.hash.eval(
            &mut builder.when(active.clone()),
            &lane_row[HASH..],
            &selected,
        );
        let next_current = self.leaf(next);
        let root_binding = terminal * bind_root;
        for limb in 0..4 {
            builder
                .when_transition()
                .when(carry.clone())
                .assert_eq(next_current[limb], digest[limb]);
            builder
                .when(root_binding.clone())
                .assert_eq(digest[limb], root[limb].clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_requires_a_terminal_row_and_valid_steps() {
        let mut row = [Val::ONE; SCHEDULE_WIDTH];
        let schedule = MerkleSchedule::<3>::new();
        assert_eq!(schedule.write_header(&mut row[..3], 0), None);
        assert_eq!(schedule.write_header(&mut row, 4), None);
        assert_eq!(schedule.write_header(&mut row, 0), Some(()));
        assert_eq!(row[ACTIVE], Val::ONE);
        assert_eq!(row[TERMINAL], Val::ZERO);
        assert_eq!(schedule.write_header(&mut row, 3), Some(()));
        assert_eq!(row[ACTIVE], Val::ZERO);
        assert_eq!(row[TERMINAL], Val::ZERO);
        assert_eq!(schedule.write_header(&mut row, 2), Some(()));
        assert_eq!(row[TERMINAL], Val::ONE);
    }

    #[test]
    fn writes_only_core_columns_and_rejects_short_lanes() {
        let layout = MerklePathLayout::new();
        let mut lane = vec![Val::ONE; layout.lane_width()];
        assert_eq!(
            layout.write_lane(
                &mut lane[..layout.lane_width() - 1],
                [Val::ZERO; 4],
                [Val::ZERO; 4],
                false,
            ),
            None
        );
        let left = layout
            .write_lane(&mut lane, [Val::ONE; 4], [Val::new(2); 4], false)
            .expect("valid lane");
        assert_eq!(lane[POLICY], Val::ZERO);
        assert_eq!(lane[DIRECTION], Val::ZERO);
        let mut lane_right = vec![Val::ZERO; layout.lane_width()];
        let right = layout
            .write_lane(&mut lane_right, [Val::ONE; 4], [Val::new(2); 4], true)
            .expect("valid lane");
        assert_eq!(lane_right[DIRECTION], Val::ONE);
        assert_ne!(left, right, "direction must change the ordered hash");
    }
}
