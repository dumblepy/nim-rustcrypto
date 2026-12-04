//! Deterministic fixture builders for examples, benchmarks, and Nim tests.
//!
//! These are not part of the C ABI and must not be used as a production
//! entropy source. They exist so native/WASI/browser/ICP runs can share the
//! same witness/public bytes.

use super::codec;
use super::config::Val;
use super::legacy_codec;
use super::profile::*;
use super::registry::{
    AirSpec, CHAIN_SPEC, COMPOSITE_SPEC, MERKLE1_SPEC, MERKLE2_SPEC, PREIMAGE_SPEC, U64_SPEC,
    U64_SUB_SPEC, U80_SPEC, U128_SPEC,
};

pub fn encode_public(spec: AirSpec, values: &[Val]) -> Vec<u8> {
    legacy_codec::encode_public(spec, values).expect("public envelope")
}

pub fn preimage_fixture() -> (Vec<u8>, Vec<u8>) {
    let preimage: [Val; RATE] = core::array::from_fn(|i| Val::new((i as u64) + 100));
    let digest = super::hash::compress(DOMAIN_PREIMAGE, &preimage);
    (
        codec::encode_field_bytes(&preimage),
        encode_public(PREIMAGE_SPEC, &digest),
    )
}

pub fn u128_fixture() -> (Vec<u8>, Vec<u8>) {
    let u = 0x1111_2222_3333_4444_5555_6666_7777_8888u128;
    let v = 0x9999_aaaa_bbbb_cccc_dddd_eeee_ffff_0000u128;
    let b = 0x0000_0001_0000_0002u128;
    let x = v;
    let out = x + b;
    let mut witness = Vec::with_capacity(49);
    witness.extend_from_slice(&u.to_le_bytes());
    witness.extend_from_slice(&v.to_le_bytes());
    witness.extend_from_slice(&b.to_le_bytes());
    witness.push(1);
    let low = |value: u128| Val::new((value & 0xffff_ffff_ffff_ffff) as u64);
    let high = |value: u128| Val::new((value >> 64) as u64);
    let public = encode_public(U128_SPEC, &[low(x), high(x), low(out), high(out)]);
    (witness, public)
}

pub fn pack_directions(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, bit) in bits.iter().enumerate() {
        if *bit {
            out[i / 8] |= 1 << (i % 8);
        }
    }
    out
}

pub fn merkle2_fixture() -> (Vec<u8>, Vec<u8>) {
    let leaf0 = [Val::new(1), Val::new(2), Val::new(3), Val::new(4)];
    let leaf1 = [Val::new(5), Val::new(6), Val::new(7), Val::new(8)];
    let mut path = [[[Val::new(0); DIGEST_ELEMS]; MERKLE_DEPTH]; 2];
    let mut direction = [[false; MERKLE_DEPTH]; 2];
    path[0][0] = leaf1;
    path[1][0] = leaf0;
    direction[1][0] = true;
    for level in 1..MERKLE_DEPTH {
        let sibling = [
            Val::new(level as u64 * 4 + 10),
            Val::new(level as u64 * 4 + 11),
            Val::new(level as u64 * 4 + 12),
            Val::new(level as u64 * 4 + 13),
        ];
        path[0][level] = sibling;
        path[1][level] = sibling;
        direction[0][level] = level % 2 == 1;
        direction[1][level] = level % 2 == 1;
    }
    let root = super::merkle::merkle2_root(&super::merkle::Merkle2Witness {
        leaf: [leaf0, leaf1],
        path,
        direction,
    });
    let mut witness = Vec::new();
    witness.extend_from_slice(&codec::encode_field_bytes(&leaf0));
    witness.extend_from_slice(&codec::encode_field_bytes(&leaf1));
    for lane in 0..2 {
        for level in 0..MERKLE_DEPTH {
            witness.extend_from_slice(&codec::encode_field_bytes(&path[lane][level]));
        }
    }
    witness.extend_from_slice(&pack_directions(&direction[0]));
    witness.extend_from_slice(&pack_directions(&direction[1]));
    (witness, encode_public(MERKLE2_SPEC, &root))
}

pub fn composite_fixture() -> (Vec<u8>, Vec<u8>) {
    let witness = super::composite::sample_witness(7);
    let public_values = super::composite::composite_public_values(&witness).expect("consistent");
    let mut bytes = Vec::new();
    let gadget = &witness.gadget;
    bytes.extend_from_slice(&gadget.u.to_le_bytes());
    bytes.extend_from_slice(&gadget.v.to_le_bytes());
    bytes.extend_from_slice(&gadget.b.to_le_bytes());
    bytes.push(if gadget.select { 1 } else { 0 });
    bytes.extend_from_slice(&codec::encode_field_bytes(&witness.leaf1));
    for level in 0..MERKLE_DEPTH - 1 {
        bytes.extend_from_slice(&codec::encode_field_bytes(&witness.path_upper[level]));
    }
    bytes.extend_from_slice(&pack_directions(&witness.direction_upper));
    (bytes, encode_public(COMPOSITE_SPEC, &public_values))
}

pub fn all_fixtures() -> Vec<(&'static str, u32, Vec<u8>, Vec<u8>)> {
    let (p_w, p_p) = preimage_fixture();
    let (u_w, u_p) = u128_fixture();
    let (m_w, m_p) = merkle2_fixture();
    let (c_w, c_p) = composite_fixture();
    let (u64_w, u64_p) = u64_fixture();
    let (u80_w, u80_p) = u80_fixture();
    let (chain_w, chain_p) = chain_fixture();
    let (sub_w, sub_p) = u64_sub_fixture();
    let (m1_w, m1_p) = merkle1_fixture();
    vec![
        ("P0-preimage", AIR_POSEIDON2_PREIMAGE, p_w, p_p),
        ("P1-u128", AIR_U128_GADGET, u_w, u_p),
        ("P1-u64", AIR_U64_ADD, u64_w, u64_p),
        ("P1-u80", AIR_U80_ADD, u80_w, u80_p),
        ("P1-u64-sub", AIR_U64_SUB, sub_w, sub_p),
        ("P2-chain", AIR_HASH_CHAIN, chain_w, chain_p),
        ("P3-merkle1", AIR_MERKLE_PATH1, m1_w, m1_p),
        ("P4-merkle2", AIR_MERKLE_PATH2, m_w, m_p),
        ("P5-composite", AIR_COMPOSITE, c_w, c_p),
    ]
}

pub fn u64_fixture() -> (Vec<u8>, Vec<u8>) {
    let witness = super::uint::U64Witness {
        x: 0x0123_4567_89ab_cdef,
        b: 0x1111_2222_3333_4444,
    };
    let public = super::uint::u64_public(&witness).expect("valid public");
    let mut bytes = Vec::with_capacity(16);
    bytes.extend_from_slice(&witness.x.to_le_bytes());
    bytes.extend_from_slice(&witness.b.to_le_bytes());
    (bytes, encode_public(U64_SPEC, &public))
}

pub fn u80_fixture() -> (Vec<u8>, Vec<u8>) {
    let witness = super::uint::U80Witness {
        x: 0x0123_4567_89ab_cdef_1234,
        b: 0x0000_0000_0000_0000_5678,
    };
    let public = super::uint::u80_public(&witness).expect("valid public");
    let mut bytes = Vec::with_capacity(20);
    bytes.extend_from_slice(&witness.x.to_le_bytes()[..10]);
    bytes.extend_from_slice(&witness.b.to_le_bytes()[..10]);
    (bytes, encode_public(U80_SPEC, &public))
}

pub fn chain_fixture() -> (Vec<u8>, Vec<u8>) {
    let initial: [Val; RATE] = core::array::from_fn(|i| Val::new((i as u64) + 20));
    let witness = super::chain::ChainWitness { initial };
    let public = super::chain::chain_public(&witness);
    (
        codec::encode_field_bytes(&initial),
        encode_public(CHAIN_SPEC, &public),
    )
}

pub fn u64_sub_fixture() -> (Vec<u8>, Vec<u8>) {
    let witness = super::uint::U64SubWitness {
        a: 0xffff_0000_1234_5678,
        b: 0x0000_0000_0000_0001,
    };
    let public = super::uint::u64_sub_public(&witness).expect("valid public");
    let mut bytes = Vec::with_capacity(16);
    bytes.extend_from_slice(&witness.a.to_le_bytes());
    bytes.extend_from_slice(&witness.b.to_le_bytes());
    (bytes, encode_public(U64_SUB_SPEC, &public))
}

pub fn merkle1_fixture() -> (Vec<u8>, Vec<u8>) {
    let leaf = [Val::new(11), Val::new(12), Val::new(13), Val::new(14)];
    let mut path = [[Val::new(0); DIGEST_ELEMS]; MERKLE_DEPTH];
    let mut direction = [false; MERKLE_DEPTH];
    for level in 0..MERKLE_DEPTH {
        path[level] = [
            Val::new(level as u64 + 1),
            Val::new(level as u64 + 101),
            Val::new(level as u64 + 201),
            Val::new(level as u64 + 301),
        ];
        direction[level] = level % 2 == 1;
    }
    let witness = super::merkle1::Merkle1Witness {
        leaf,
        path,
        direction,
    };
    let root = super::merkle1::merkle1_root(&witness);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&codec::encode_field_bytes(&leaf));
    for sibling in path.iter() {
        bytes.extend_from_slice(&codec::encode_field_bytes(sibling));
    }
    bytes.extend_from_slice(&pack_directions(&direction));
    (bytes, encode_public(MERKLE1_SPEC, &root))
}
