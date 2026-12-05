//! Direct AIR constraint tests.
//!
//! `p3_air::check_constraints` panics on the first violated row. These tests
//! use it to show that honest traces pass and specifically tampered traces are
//! rejected, rather than relying only on prove/verify success.

use std::panic::{AssertUnwindSafe, catch_unwind};

use p3_air::check_constraints;

use super::air::{Poseidon2PreimageAir, preimage_trace};
use super::chain::{ChainAir, ChainWitness, chain_public, chain_trace};
use super::composite::{CompositeAir, composite_public_values, composite_trace, sample_witness};
use super::config::Val;
use super::gadget::{U128GadgetAir, U128Witness, u128_trace};
use super::merkle::{MERKLE2_WIDTH, Merkle2Air, Merkle2Witness, merkle2_root, merkle2_trace};
use super::merkle1::{MERKLE1_DIR, Merkle1Air, Merkle1Witness, merkle1_root, merkle1_trace};
use super::profile::*;
use super::uint::{
    U64Air, U64SubAir, U64SubWitness, U64Witness, U80Air, U80Witness, u64_public, u64_sub_public,
    u64_sub_trace, u64_trace, u80_public, u80_trace,
};

fn passes<A>(air: &A, trace: &p3_matrix::dense::RowMajorMatrix<Val>, public: &[Val])
where
    A: for<'a> p3_air::Air<p3_air::DebugConstraintBuilder<'a, Val>> + p3_air::BaseAir<Val>,
{
    check_constraints(air, trace, public);
}

fn rejects<A>(air: &A, trace: &p3_matrix::dense::RowMajorMatrix<Val>, public: &[Val])
where
    A: for<'a> p3_air::Air<p3_air::DebugConstraintBuilder<'a, Val>> + p3_air::BaseAir<Val>,
{
    let panicked = catch_unwind(AssertUnwindSafe(|| check_constraints(air, trace, public)));
    assert!(
        panicked.is_err(),
        "tampered trace satisfied all constraints"
    );
}

#[test]
fn preimage_domain_and_public_digest_are_constrained() {
    let preimage: [Val; RATE] = core::array::from_fn(|i| Val::new((i as u64) + 1));
    let public = super::hash::compress(DOMAIN_PREIMAGE, &preimage);
    let trace = preimage_trace(&preimage, PADDED_TRACE_ROWS);
    passes(&Poseidon2PreimageAir, &trace, &public);

    let mut wrong_public = public;
    wrong_public[0] += Val::new(1);
    rejects(&Poseidon2PreimageAir, &trace, &wrong_public);

    let mut wrong_domain = trace.clone();
    wrong_domain.values[RATE] = Val::new(DOMAIN_MERKLE_LEAF);
    rejects(&Poseidon2PreimageAir, &wrong_domain, &public);
}

fn merkle1_sample() -> Merkle1Witness {
    let leaf = [Val::new(1), Val::new(2), Val::new(3), Val::new(4)];
    let mut path = [[Val::new(0); DIGEST_ELEMS]; MERKLE_DEPTH];
    let mut direction = [false; MERKLE_DEPTH];
    for level in 0..MERKLE_DEPTH {
        path[level] = [
            Val::new(level as u64 + 10),
            Val::new(level as u64 + 20),
            Val::new(level as u64 + 30),
            Val::new(level as u64 + 40),
        ];
        direction[level] = level % 2 == 1;
    }
    Merkle1Witness {
        leaf,
        path,
        direction,
    }
}

#[test]
fn merkle1_direction_and_root_are_constrained() {
    let w = merkle1_sample();
    let public = merkle1_root(&w);
    let trace = merkle1_trace(&w);
    passes(&Merkle1Air, &trace, &public);

    let mut wrong_root = public;
    wrong_root[0] += Val::new(1);
    rejects(&Merkle1Air, &trace, &wrong_root);

    let mut bad_dir = trace.clone();
    bad_dir.values[MERKLE1_DIR] = Val::new(2);
    rejects(&Merkle1Air, &bad_dir, &public);

    let mut bad_domain = trace;
    bad_domain.values[RATE] = Val::new(DOMAIN_MERKLE_LEAF);
    rejects(&Merkle1Air, &bad_domain, &public);
}

#[test]
fn merkle2_transition_and_root_are_constrained() {
    let leaf0 = [Val::new(1), Val::new(2), Val::new(3), Val::new(4)];
    let leaf1 = [Val::new(5), Val::new(6), Val::new(7), Val::new(8)];
    let mut path = [[[Val::new(0); DIGEST_ELEMS]; MERKLE_DEPTH]; 2];
    let mut direction = [[false; MERKLE_DEPTH]; 2];
    path[0][0] = leaf1;
    path[1][0] = leaf0;
    direction[1][0] = true;
    for level in 1..MERKLE_DEPTH {
        let sib = [
            Val::new(level as u64),
            Val::new(level as u64 + 1),
            Val::new(level as u64 + 2),
            Val::new(level as u64 + 3),
        ];
        path[0][level] = sib;
        path[1][level] = sib;
        direction[0][level] = level % 2 == 1;
        direction[1][level] = level % 2 == 1;
    }
    let w = Merkle2Witness {
        leaf: [leaf0, leaf1],
        path,
        direction,
    };
    let public = merkle2_root(&w);
    let trace = merkle2_trace(&w);
    passes(&Merkle2Air, &trace, &public);

    let mut wrong_root = public;
    wrong_root[1] += Val::new(1);
    rejects(&Merkle2Air, &trace, &wrong_root);
}

#[test]
fn u128_limb_and_carry_are_constrained() {
    let w = U128Witness {
        u: 0x1111_2222_3333_4444_5555_6666_7777_8888,
        v: 0x9999_aaaa_bbbb_cccc_dddd_eeee_ffff_0000,
        select: true,
        b: 0x0000_0001_0000_0002,
    };
    let trace = u128_trace(&w).expect("valid");
    let x = w.x();
    let out = w.out().expect("checked");
    let low = |v: u128| Val::new((v & 0xffff_ffff_ffff_ffff) as u64);
    let high = |v: u128| Val::new((v >> 64) as u64);
    let public = [low(x), high(x), low(out), high(out)];
    passes(&U128GadgetAir, &trace, &public);

    let mut bad = trace.clone();
    bad.values[super::gadget::GADGET_OUT] += Val::new(1);
    rejects(&U128GadgetAir, &bad, &public);

    let mut bad_select = trace;
    bad_select.values[super::gadget::GADGET_S] = Val::new(2);
    rejects(&U128GadgetAir, &bad_select, &public);
}

#[test]
fn u64_add_and_sub_constraints_are_enforced() {
    let w = U64Witness { x: 100, b: 23 };
    let trace = u64_trace(&w).expect("valid");
    let public = u64_public(&w).expect("public");
    passes(&U64Air, &trace, &public);

    let mut bad = trace.clone();
    bad.values[super::uint::U64_OUT] += Val::new(1);
    rejects(&U64Air, &bad, &public);

    let mut bad_carry = trace;
    bad_carry.values[super::uint::U64_CARRY] = Val::new(2);
    rejects(&U64Air, &bad_carry, &public);

    let mut bad_public = public;
    bad_public[1] = Val::new(1);
    rejects(&U64Air, &bad_carry, &bad_public);
}

#[test]
fn u80_and_sub_constraints_are_enforced() {
    let w80 = U80Witness {
        x: 0x0123_4567_89ab_cdef_1234,
        b: 0x5678,
    };
    let t80 = u80_trace(&w80).expect("valid");
    let p80 = u80_public(&w80).expect("public");
    passes(&U80Air, &t80, &p80);
    let mut bad80 = t80;
    bad80.values[super::uint::U80_OUT] += Val::new(1);
    rejects(&U80Air, &bad80, &p80);

    let ws = U64SubWitness { a: 1000, b: 1 };
    let ts = u64_sub_trace(&ws).expect("valid");
    let ps = u64_sub_public(&ws).expect("public");
    passes(&U64SubAir, &ts, &ps);
    let mut bads = ts;
    bads.values[super::uint::U64_OUT] += Val::new(1);
    rejects(&U64SubAir, &bads, &ps);
}

#[test]
fn chain_and_composite_constraints_are_enforced() {
    let initial: [Val; RATE] = core::array::from_fn(|i| Val::new((i as u64) + 3));
    let cw = ChainWitness { initial };
    let cp = chain_public(&cw);
    let ct = chain_trace(&cw);
    passes(&ChainAir, &ct, &cp);

    let mut bad_chain = ct.clone();
    bad_chain.values[TOTAL_ROUNDS * STATE_WIDTH] += Val::new(1);
    rejects(&ChainAir, &bad_chain, &cp);

    let mut bad_domain = ct;
    bad_domain.values[RATE] = Val::new(DOMAIN_MERKLE_LEAF);
    rejects(&ChainAir, &bad_domain, &cp);

    let comp = sample_witness(5);
    let public = composite_public_values(&comp).expect("public");
    let trace = composite_trace(&comp).expect("trace");
    passes(&CompositeAir, &trace, &public);

    let mut bad = trace.clone();
    bad.values[super::merkle::LANE0_AUX + super::merkle::CUR] += Val::new(1);
    rejects(&CompositeAir, &bad, &public);

    let mut bad_select = trace;
    bad_select.values[MERKLE2_WIDTH + super::gadget::GADGET_S] = Val::new(2);
    rejects(&CompositeAir, &bad_select, &public);
}
