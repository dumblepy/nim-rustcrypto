//! Deterministic fixture generator for the branch-88 composite circuits.
//!
//! Usage:
//!
//! ```text
//! cargo run --release --example generate_fixture --manifest-path \
//!   examples/halo2-ipa-composite-ic-verifier/Cargo.toml -- \
//!   --out-dir /tmp/opencode/ic-branch88-composite \
//!   [--u128-k 9] [--merkle2-k 13] [--merkle2-domain-k 13] [--chained-k 8] \
//!   [--range-lookup-k 9] [--range-lookup4-k 8]
//! ```
//!
//! For each circuit it writes `<name>.vk`, `.pk`, `.proof`, `.instances`, and
//! `.witness`. The canister build consumes the `.vk` files through the
//! `HALO2_IPA_COMPOSITE_*_VK` environment variables.
//!
//! The RNG seed is fixed for fixtures only (never use a fixed seed in a
//! production prover). Every fixture is verified through the same registry
//! path the canister uses before it is written.
//!
//! `halo2-axiom`'s vendored fork samples part of the vanishing argument from
//! `rand::thread_rng()` internally, so `PROOF` is not guaranteed byte-identical
//! across runs even with a seeded `prove_with_rng`. VK/PK/instances/witness are
//! deterministic for a fixed `k` and circuit layout.

use halo2_axiom::halo2curves::bn256::Fr;
use halo2_ipa_composite_ic_verifier::{
    CHAINED_WITNESS_VALUES, MERKLE_DEPTH, MERKLE_DOMAIN_TAG, MERKLE2_WITNESS_VALUES,
    RANGE_LOOKUP_WITNESS_VALUES, RANGE_LOOKUP4_ROWS, RANGE_LOOKUP8_ROWS, RangeU128LookupCircuit,
    SecretChainedHashCircuit, TWO_PATH_MERKLE_ROWS, TwoPathMerkleCircuit, U128_WITNESS_VALUES,
    U128Circuit, chained_instance, two_path_merkle_roots, two_path_merkle_rows, u128_instance,
};
use rand::SeedableRng;
use rand::rngs::StdRng;
use rust_crypto_ffi::halo2_ipa::{encode_fr_be, encode_instances_v1};
use rust_crypto_ffi::halo2_ipa_registry::{
    ApprovedCircuit, params_digest, pk_digest, prepare, prove_with_rng, verify, vk_digest,
};

const FIXTURE_SEED: [u8; 32] = [0x88u8; 32];

#[derive(Clone, Copy, Debug)]
struct Plan {
    u128_k: u32,
    merkle2_k: u32,
    merkle2_domain_k: u32,
    chained_k: u32,
    range_lookup_k: u32,
    range_lookup4_k: u32,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            u128_k: 9,
            merkle2_k: 13,
            merkle2_domain_k: 13,
            chained_k: 8,
            range_lookup_k: 9,
            range_lookup4_k: 8,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn encode_values(values: &[Fr]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| encode_fr_be(*value))
        .collect()
}

fn sample(seed: u64, count: usize) -> Vec<Fr> {
    (0..count)
        .map(|index| Fr::from(seed.wrapping_mul(1_000_003).wrapping_add(index as u64 + 1)))
        .collect()
}

fn parse_args() -> Result<(std::path::PathBuf, Plan), String> {
    let mut args = std::env::args().skip(1);
    let mut out_dir = None;
    let mut plan = Plan::default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out-dir" => {
                out_dir = Some(
                    args.next()
                        .ok_or_else(|| "--out-dir requires a path".to_string())?,
                );
            }
            "--u128-k" => plan.u128_k = parse_k(args.next())?,
            "--merkle2-k" => plan.merkle2_k = parse_k(args.next())?,
            "--merkle2-domain-k" => plan.merkle2_domain_k = parse_k(args.next())?,
            "--chained-k" => plan.chained_k = parse_k(args.next())?,
            "--range-lookup-k" => plan.range_lookup_k = parse_k(args.next())?,
            "--range-lookup4-k" => plan.range_lookup4_k = parse_k(args.next())?,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let out_dir = out_dir
        .ok_or_else(|| "usage: generate_fixture --out-dir <dir> [--<circuit>-k N]".to_string())?;
    Ok((out_dir.into(), plan))
}

fn parse_k(value: Option<String>) -> Result<u32, String> {
    value
        .ok_or_else(|| "missing k value".to_string())?
        .parse()
        .map_err(|_| "k must be an integer".to_string())
}

struct Fixture {
    name: &'static str,
    circuit_id: u32,
    k: u32,
    rows: usize,
    witness_values: usize,
    instance_values: usize,
    instance: Vec<Fr>,
    witness: Vec<u8>,
    vk: Vec<u8>,
    pk: Vec<u8>,
    proof: Vec<u8>,
    instances: Vec<u8>,
}

fn make_fixture<C: ApprovedCircuit>(
    name: &'static str,
    k: u32,
    rows: usize,
    witness_values: usize,
    instance: Vec<Fr>,
    witness: Vec<u8>,
) -> Fixture {
    let profile = C::profile();
    let (vk, pk) = prepare::<C>(k).expect("deterministic keygen should succeed");
    let instances = encode_instances_v1(&[instance.clone()]).expect("instances encoding");
    let mut rng = StdRng::from_seed(FIXTURE_SEED);
    let proof = prove_with_rng::<C, _>(&pk, &witness, &instances, &mut rng)
        .expect("proof generation should succeed");
    verify::<C>(&vk, &proof, &instances).expect("generated fixture must verify");
    assert_eq!(profile.witness_len, witness.len());
    assert_eq!(
        profile.total_instance_values(),
        instance.len(),
        "{name} instance length"
    );
    Fixture {
        name,
        circuit_id: profile.circuit_id,
        k,
        rows,
        witness_values,
        instance_values: instance.len(),
        instance,
        witness,
        vk,
        pk,
        proof,
        instances,
    }
}

fn build_u128(k: u32) -> Fixture {
    let a = Fr::from(1u64 << 50) * Fr::from(1u64 << 50) + Fr::from(12_345u64);
    let b = Fr::from(987_654_321u64);
    let cond = Fr::from(1u64);
    let instance = u128_instance(a, b, cond).expect("boolean cond").to_vec();
    let witness = encode_values(&[a, b, cond]);
    make_fixture::<U128Circuit>(
        "u128",
        k,
        halo2_ipa_composite_ic_verifier::U128_ROWS,
        U128_WITNESS_VALUES,
        instance,
        witness,
    )
}

fn build_range_lookup<C: ApprovedCircuit>(name: &'static str, k: u32, rows: usize) -> Fixture {
    // Same logical statement and witness as `build_u128`; only the range
    // primitive changes (lookup table instead of bit decomposition).
    let a = Fr::from(1u64 << 50) * Fr::from(1u64 << 50) + Fr::from(12_345u64);
    let b = Fr::from(987_654_321u64);
    let cond = Fr::from(1u64);
    let instance = u128_instance(a, b, cond).expect("boolean cond").to_vec();
    let witness = encode_values(&[a, b, cond]);
    make_fixture::<C>(
        name,
        k,
        rows,
        RANGE_LOOKUP_WITNESS_VALUES,
        instance,
        witness,
    )
}

fn merkle_inputs() -> ([Fr; 2], [[Fr; MERKLE_DEPTH]; 2], [[Fr; MERKLE_DEPTH]; 2]) {
    let leaves = [Fr::from(0xAAAA_1111u64), Fr::from(0xBBBB_2222u64)];
    let siblings: [[Fr; MERKLE_DEPTH]; 2] = core::array::from_fn(|path| {
        core::array::from_fn(|index| Fr::from(7_000 + (path * 1_000 + index) as u64))
    });
    let directions: [[Fr; MERKLE_DEPTH]; 2] = core::array::from_fn(|path| {
        core::array::from_fn(|index| Fr::from(((index + path) % 2) as u64))
    });
    (leaves, siblings, directions)
}

fn merkle_witness(
    leaves: [Fr; 2],
    siblings: [[Fr; MERKLE_DEPTH]; 2],
    directions: [[Fr; MERKLE_DEPTH]; 2],
) -> Vec<u8> {
    let mut values = Vec::with_capacity(MERKLE2_WITNESS_VALUES);
    values.extend_from_slice(&leaves);
    for path in 0..2 {
        values.extend_from_slice(&siblings[path]);
    }
    for path in 0..2 {
        values.extend_from_slice(&directions[path]);
    }
    encode_values(&values)
}

fn build_merkle(k: u32, domain: bool) -> Fixture {
    assert_eq!(two_path_merkle_rows(), TWO_PATH_MERKLE_ROWS);
    let (leaves, siblings, directions) = merkle_inputs();
    let domain_tag = if domain {
        Some(Fr::from(MERKLE_DOMAIN_TAG))
    } else {
        None
    };
    let roots = two_path_merkle_roots::<MERKLE_DEPTH>(leaves, &siblings, &directions, domain_tag)
        .expect("boolean directions");
    let witness = merkle_witness(leaves, siblings, directions);
    if domain {
        make_fixture::<TwoPathMerkleCircuit<MERKLE_DEPTH, true>>(
            "merkle2_domain",
            k,
            TWO_PATH_MERKLE_ROWS,
            MERKLE2_WITNESS_VALUES,
            roots.to_vec(),
            witness,
        )
    } else {
        make_fixture::<TwoPathMerkleCircuit<MERKLE_DEPTH, false>>(
            "merkle2",
            k,
            TWO_PATH_MERKLE_ROWS,
            MERKLE2_WITNESS_VALUES,
            roots.to_vec(),
            witness,
        )
    }
}

fn build_chained(k: u32) -> Fixture {
    let preimage: [Fr; 3] = sample(51, 3).try_into().expect("3 values");
    let tail: [Fr; 2] = sample(52, 2).try_into().expect("2 values");
    let instance = chained_instance(preimage, tail).to_vec();
    let mut all = Vec::with_capacity(CHAINED_WITNESS_VALUES);
    all.extend_from_slice(&preimage);
    all.extend_from_slice(&tail);
    let witness = encode_values(&all);
    make_fixture::<SecretChainedHashCircuit>(
        "chained",
        k,
        SecretChainedHashCircuit::rows(),
        CHAINED_WITNESS_VALUES,
        instance,
        witness,
    )
}

fn write_fixture(dir: &std::path::Path, fixture: &Fixture) {
    std::fs::write(dir.join(format!("{}.vk", fixture.name)), &fixture.vk).expect("write vk");
    std::fs::write(dir.join(format!("{}.pk", fixture.name)), &fixture.pk).expect("write pk");
    std::fs::write(dir.join(format!("{}.proof", fixture.name)), &fixture.proof)
        .expect("write proof");
    std::fs::write(
        dir.join(format!("{}.instances", fixture.name)),
        &fixture.instances,
    )
    .expect("write instances");
    std::fs::write(
        dir.join(format!("{}.witness", fixture.name)),
        &fixture.witness,
    )
    .expect("write witness");

    println!(
        "{}: circuit_id=0x{:x} k={} rows={} witness_values={} instance_values={}",
        fixture.name,
        fixture.circuit_id,
        fixture.k,
        fixture.rows,
        fixture.witness_values,
        fixture.instance_values
    );
    println!(
        "  vk={} B (digest {}), pk={} B, proof={} B, instances={} B, witness={} B",
        fixture.vk.len(),
        hex(&vk_digest(&fixture.vk)),
        fixture.pk.len(),
        fixture.proof.len(),
        fixture.instances.len(),
        fixture.witness.len()
    );
    println!(
        "  pk digest {}, params digest {}, instance[0] {}",
        hex(&pk_digest(&fixture.pk)),
        hex(&params_digest(fixture.k)),
        hex(&encode_fr_be(fixture.instance[0]))
    );
}

fn main() {
    let (out_dir, plan) = match parse_args() {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    std::fs::create_dir_all(&out_dir).expect("create output directory");

    let fixtures = [
        build_u128(plan.u128_k),
        build_merkle(plan.merkle2_k, false),
        build_merkle(plan.merkle2_domain_k, true),
        build_chained(plan.chained_k),
        build_range_lookup::<RangeU128LookupCircuit<8>>(
            "range_lookup8",
            plan.range_lookup_k,
            RANGE_LOOKUP8_ROWS,
        ),
        build_range_lookup::<RangeU128LookupCircuit<4>>(
            "range_lookup4",
            plan.range_lookup4_k,
            RANGE_LOOKUP4_ROWS,
        ),
    ];
    for fixture in &fixtures {
        write_fixture(&out_dir, fixture);
    }
    println!(
        "wrote {} fixture sets to {}",
        fixtures.len(),
        out_dir.display()
    );
}
