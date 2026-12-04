//! Two-path, shared-root Merkle membership policy for the example Spend AIR.
//!
//! The generic single-path core lives in `rustcrypto_ffi::plonky3::
//! application_merkle`. This module owns the example-specific policy:
//! exactly two independent paths, a shared public root, and a dummy flag that
//! disables one path. This code is deliberately outside the library so a
//! different consumer can compose the core into its own statement.

use p3_air::AirBuilder;
use p3_field::PrimeCharacteristicRing;

use rust_crypto_ffi::plonky3::application_merkle::{
    self as core, MerklePathLayout, MerkleSchedule,
};
use rust_crypto_ffi::plonky3::{application_hash::Digest, config::Val};

use crate::MERKLE_DEPTH;

#[derive(Clone, Copy)]
pub struct MembershipPath {
    pub leaf: Digest,
    pub siblings: [Digest; MERKLE_DEPTH],
    /// At depth i, true means the current node is the right child.
    pub directions: [bool; MERKLE_DEPTH],
    pub dummy: bool,
}

pub struct MerklePairLayout {
    path: MerklePathLayout,
    schedule: MerkleSchedule<MERKLE_DEPTH>,
}

impl Default for MerklePairLayout {
    fn default() -> Self {
        Self::new()
    }
}

impl MerklePairLayout {
    pub const fn new() -> Self {
        Self {
            path: MerklePathLayout::new(),
            schedule: MerkleSchedule::new(),
        }
    }

    const fn lane_width(&self) -> usize {
        self.path.lane_width()
    }

    pub const fn width(&self) -> usize {
        core::SCHEDULE_WIDTH + 2 * self.lane_width()
    }

    fn lane_offset(&self, lane: usize) -> usize {
        assert!(lane < 2);
        core::SCHEDULE_WIDTH + lane * self.lane_width()
    }

    pub fn leaf<T: Copy>(&self, row: &[T], lane: usize) -> [T; 4] {
        self.path.leaf(&row[self.lane_offset(lane)..])
    }

    pub fn dummy<T: Copy>(&self, row: &[T], lane: usize) -> T {
        row[self.lane_offset(lane) + core::POLICY]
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
            self.schedule.write_header(row, step)?;
            if step == MERKLE_DEPTH {
                continue;
            }
            for (lane, path) in paths.iter().enumerate() {
                let start = self.lane_offset(lane);
                let lane_row = &mut row[start..start + self.lane_width()];
                let digest = self.path.write_lane(
                    lane_row,
                    roots[lane],
                    path.siblings[step],
                    path.directions[step],
                )?;
                lane_row[core::POLICY] = Val::from_bool(path.dummy);
                roots[lane] = digest;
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
        self.schedule.eval_header(
            builder,
            &row[..core::SCHEDULE_WIDTH],
            &next[..core::SCHEDULE_WIDTH],
        );
        let active: AB::Expr = row[core::ACTIVE].into();
        let terminal: AB::Expr = row[core::TERMINAL].into();
        let carry = active.clone() * (AB::Expr::ONE - terminal.clone());

        for lane in 0..2 {
            let start = self.lane_offset(lane);
            let lane_row = &row[start..start + self.lane_width()];
            let next_lane = &next[start..start + self.lane_width()];
            let current = self.leaf(row, lane);
            let sibling = self.path.sibling(lane_row);
            let direction = self.path.direction(lane_row);
            let dummy = lane_row[core::POLICY];
            builder.assert_bool(dummy);

            // A disabled path has a unique empty input. Subsequent current
            // nodes are still computed and constrained through all levels.
            builder.when_first_row().when(dummy).assert_zeros(current);
            builder.when(dummy).assert_zeros(sibling);
            builder.when(dummy).assert_zero(direction);
            builder
                .when_transition()
                .when(carry.clone())
                .assert_eq(self.dummy(next, lane), dummy);

            self.path.eval_lane(
                builder,
                lane_row,
                next_lane,
                active.clone(),
                terminal.clone(),
                carry.clone(),
                root,
                AB::Expr::ONE - dummy.into(),
            );
        }
    }
}
