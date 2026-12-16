//! Exports the checked-in public fixtures for the consumer-owned external
//! circuits `0x2_0002`, `0x2_0003` and `0x2_0004`.
//!
//! Only public proof / public-instance / digest artifacts are written.  The
//! synthetic witness used to produce a proof is constructed in memory here and
//! is **never** written to disk or printed.  The Nim consumer reconstructs the
//! same deterministic test-only witness in memory for its Native/WASI prove
//! checks.
//!
//! Usage:
//!
//! ```text
//! cargo run --locked --release --example export_external_circuit_fixtures -- <out-dir>
//! ```

use std::path::Path;

use halo2_proofs::arithmetic::Field;
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
use rust_crypto_ffi::zakura::circuits::merkle_root;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::profile::FIELD_LEN;
use rust_crypto_ffi::zakura::registry::{self, DigestKind};
use zakura_external_circuit::prf::{PrfCircuit, WITNESS_LEN as UNIT_WITNESS_LEN, prf_native};
use zakura_external_circuit::two_path_u128::{
    MERKLE_DEPTH, MIN_K as BASE_MIN_K, TwoPathU128Circuit, WITNESS_LEN as BASE_WITNESS_LEN,
    fp_from_u128,
};
use zakura_external_circuit::two_path_u128_prf::{
    LIMBS, MIN_K as COMPOSITE_MIN_K, PRF_DOMAIN, TwoPathU128PrfCircuit,
    WITNESS_LEN as COMPOSITE_WITNESS_LEN,
};

const KEY0: Fp = Fp::from_raw([
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
    0x0f1e_2d3c_4b5a_6978,
    0x0011_2233_4455_6677,
]);

const KEY1: Fp = Fp::from_raw([
    0x8899_aabb_ccdd_eeff,
    0x1020_3040_5060_7080,
    0x90a0_b0c0_d0e0_f001,
    0x0022_4466_88aa_cc01,
]);

const UNIT_KEY: Fp = Fp::from_raw([
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
    0x0f1e_2d3c_4b5a_6978,
    0x0011_2233_4455_6677,
]);

const UNIT_DOMAIN: Fp = Fp::from_raw([
    0x9e37_79b9_7f4a_7c15,
    0xbf58_476d_1ce4_e5b9,
    0x94d0_49bb_1331_11eb,
    0x0000_0000_0000_0001,
]);

const UNIT_CONTEXT: Fp = Fp::from_raw([
    0xdead_beef_cafe_babe,
    0x0000_0000_0000_0000,
    0x1111_2222_3333_4444,
    0x0000_0000_0000_0002,
]);

fn limb(value: u128, index: usize) -> u128 {
    (value >> (16 * index)) & 0xffff
}

fn sum_carries(a: u128, b: u128) -> [u8; LIMBS] {
    let mut carry = 0u128;
    let mut out = [0u8; LIMBS];
    for (index, byte) in out.iter_mut().enumerate() {
        let t = limb(a, index) + limb(b, index) + carry;
        *byte = (t >> 16) as u8;
        carry = t >> 16;
    }
    out
}

fn sum3_carries(a: u128, b: u128, c: u128) -> [u8; LIMBS] {
    let mut carry = 0u128;
    let mut out = [0u8; LIMBS];
    for (index, byte) in out.iter_mut().enumerate() {
        let t = limb(a, index) + limb(b, index) + limb(c, index) + carry;
        *byte = (t >> 16) as u8;
        carry = t >> 16;
    }
    out
}

fn deterministic_paths() -> ([Fp; 2], [[Fp; MERKLE_DEPTH]; 2], [[Fp; MERKLE_DEPTH]; 2], Fp) {
    let leaf0 = Fp::from(11);
    let leaf1 = Fp::from(22);

    let mut siblings = [[Fp::ZERO; MERKLE_DEPTH]; 2];
    siblings[0][0] = leaf1;
    siblings[1][0] = leaf0;
    for level in 1..MERKLE_DEPTH {
        let sibling = Fp::from(1000 + level as u64);
        siblings[0][level] = sibling;
        siblings[1][level] = sibling;
    }

    let mut bool_dirs = [[false; MERKLE_DEPTH]; 2];
    bool_dirs[0][0] = false;
    bool_dirs[1][0] = true;
    for level in 1..MERKLE_DEPTH {
        let direction = level % 2 == 0;
        bool_dirs[0][level] = direction;
        bool_dirs[1][level] = direction;
    }

    let root0 = merkle_root(leaf0, &siblings[0], &bool_dirs[0]);
    let root1 = merkle_root(leaf1, &siblings[1], &bool_dirs[1]);
    assert_eq!(root0, root1, "deterministic paths must share one root");

    let mut directions = [[Fp::ZERO; MERKLE_DEPTH]; 2];
    for path in 0..2 {
        for level in 0..MERKLE_DEPTH {
            directions[path][level] = if bool_dirs[path][level] {
                Fp::ONE
            } else {
                Fp::ZERO
            };
        }
    }
    ([leaf0, leaf1], siblings, directions, root0)
}

fn base_witness_and_instances() -> (Vec<u8>, Vec<u8>) {
    let (leaves, siblings, directions, root) = deterministic_paths();
    let amounts = [1_000u128, 2_500, 1_200, 1_800];
    let fee = 500u128;
    let total_in = amounts[0] + amounts[1];
    let total_out = amounts[2] + amounts[3];
    assert_eq!(total_in, total_out + fee);

    let mut witness = Vec::with_capacity(BASE_WITNESS_LEN);
    for path in 0..2 {
        witness.extend_from_slice(&encode_field(leaves[path]));
        for level in 0..MERKLE_DEPTH {
            witness.extend_from_slice(&encode_field(siblings[path][level]));
        }
        for level in 0..MERKLE_DEPTH {
            witness.push(u8::from(directions[path][level] == Fp::ONE));
        }
    }
    for amount in amounts {
        witness.extend_from_slice(&amount.to_le_bytes());
    }
    for carry in sum_carries(amounts[0], amounts[1]) {
        witness.push(carry);
    }
    for carry in sum3_carries(amounts[2], amounts[3], fee) {
        witness.push(carry);
    }
    assert_eq!(witness.len(), BASE_WITNESS_LEN);

    let instances = encode_external_instances::<TwoPathU128Circuit>(
        BASE_MIN_K,
        &[vec![
            root,
            fp_from_u128(total_in),
            fp_from_u128(total_out),
            fp_from_u128(fee),
        ]],
    )
    .expect("encode 0x2_0002 instances");
    (witness, instances)
}

fn key_repr(key: Fp) -> [u8; FIELD_LEN] {
    let repr = key.to_repr();
    let mut out = [0u8; FIELD_LEN];
    out.copy_from_slice(repr.as_ref());
    out
}

fn composite_witness_and_instances() -> (Vec<u8>, Vec<u8>) {
    let (leaves, siblings, directions, root) = deterministic_paths();
    let amounts = [1_000u128, 2_500, 1_200, 1_800];
    let fee = 500u128;
    let total_in = amounts[0] + amounts[1];
    let total_out = amounts[2] + amounts[3];
    assert_eq!(total_in, total_out + fee);

    let mut witness = Vec::with_capacity(COMPOSITE_WITNESS_LEN);
    for path in 0..2 {
        witness.extend_from_slice(&encode_field(leaves[path]));
        for level in 0..MERKLE_DEPTH {
            witness.extend_from_slice(&encode_field(siblings[path][level]));
        }
        for level in 0..MERKLE_DEPTH {
            witness.push(u8::from(directions[path][level] == Fp::ONE));
        }
    }
    for amount in amounts {
        witness.extend_from_slice(&amount.to_le_bytes());
    }
    for carry in sum_carries(amounts[0], amounts[1]) {
        witness.push(carry);
    }
    for carry in sum3_carries(amounts[2], amounts[3], fee) {
        witness.push(carry);
    }
    witness.extend_from_slice(&key_repr(KEY0));
    witness.extend_from_slice(&key_repr(KEY1));
    assert_eq!(witness.len(), COMPOSITE_WITNESS_LEN);

    let keys = [KEY0, KEY1];
    let prf0 = prf_native(keys[0], PRF_DOMAIN, leaves[0]);
    let prf1 = prf_native(keys[1], PRF_DOMAIN, leaves[1]);
    let instances = encode_external_instances::<TwoPathU128PrfCircuit>(
        COMPOSITE_MIN_K,
        &[vec![
            root,
            fp_from_u128(total_in),
            fp_from_u128(total_out),
            fp_from_u128(fee),
            prf0,
            prf1,
        ]],
    )
    .expect("encode 0x2_0003 instances");
    (witness, instances)
}

fn unit_witness_and_instances() -> (Vec<u8>, Vec<u8>) {
    let expected = prf_native(UNIT_KEY, UNIT_DOMAIN, UNIT_CONTEXT);
    let mut witness = Vec::with_capacity(UNIT_WITNESS_LEN);
    witness.extend_from_slice(&encode_field(UNIT_KEY));
    witness.extend_from_slice(&encode_field(UNIT_DOMAIN));
    witness.extend_from_slice(&encode_field(UNIT_CONTEXT));
    assert_eq!(witness.len(), UNIT_WITNESS_LEN);
    let instances =
        encode_external_instances::<PrfCircuit>(8, &[vec![expected]]).expect("encode instances");
    (witness, instances)
}

fn write_digest(path: &Path, bytes: &[u8; 32]) {
    let mut text = String::with_capacity(65);
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text.push('\n');
    std::fs::write(path, text).expect("write digest fixture");
}

fn export<C: ApprovedCircuit>(
    out_dir: &Path,
    stem: &str,
    k: u32,
    witness: &[u8],
    instances: &[u8],
) where
    C::Config: Send,
{
    let profile = C::PROFILE;
    assert_eq!(witness.len(), profile.witness_len);
    assert_eq!(
        instances.len(),
        36 + profile.total_instance_values() * FIELD_LEN,
        "{stem}: instances envelope shape"
    );

    let handle = prepare_external::<C>(k).expect("prepare external circuit");
    let proof = prove_external::<C>(handle, witness, instances).expect("prove external circuit");
    assert!(
        registry::verify(handle, &proof, instances).expect("verify proof"),
        "{stem}: honest proof must verify"
    );
    let params_digest =
        registry::digest_for_handle(handle, DigestKind::Params).expect("params digest");
    let vk_digest =
        registry::digest_for_handle(handle, DigestKind::VerifyingKey).expect("vk digest");
    registry::release(handle).expect("release external handle");

    let proof_path = out_dir.join(format!("{stem}.proof"));
    let instances_path = out_dir.join(format!("{stem}.instances"));
    let vk_path = out_dir.join(format!("{stem}.vk_digest"));
    let params_path = out_dir.join(format!("{stem}.params_digest"));
    std::fs::write(&proof_path, &proof).expect("write proof fixture");
    std::fs::write(&instances_path, instances).expect("write instances fixture");
    write_digest(&vk_path, &vk_digest);
    write_digest(&params_path, &params_digest);

    println!(
        "exported=0x{:x} stem={stem} k={k} witness_bytes={} public_bytes={} \
         proof_bytes={} verified=true",
        profile.circuit_id,
        witness.len(),
        instances.len(),
        proof.len(),
    );
}

fn main() {
    let Some(out_dir) = std::env::args().nth(1) else {
        eprintln!("usage: export_external_circuit_fixtures <out-dir>");
        std::process::exit(2);
    };
    let out_dir = Path::new(&out_dir);
    std::fs::create_dir_all(out_dir).expect("create fixture output directory");

    let (base_witness, base_instances) = base_witness_and_instances();
    export::<TwoPathU128Circuit>(
        out_dir,
        "two-path-u128",
        BASE_MIN_K,
        &base_witness,
        &base_instances,
    );

    let (composite_witness, composite_instances) = composite_witness_and_instances();
    export::<TwoPathU128PrfCircuit>(
        out_dir,
        "two-path-u128-prf",
        COMPOSITE_MIN_K,
        &composite_witness,
        &composite_instances,
    );

    let (unit_witness, unit_instances) = unit_witness_and_instances();
    export::<PrfCircuit>(out_dir, "prf", 8, &unit_witness, &unit_instances);

    println!("external_fixture_export=ok out={}", out_dir.display());
}
