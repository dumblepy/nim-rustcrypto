//! Native benchmark/probe for the opt-in Zakura namespace.
//!
//! This is intentionally a *measurement probe*, not a security or acceptance
//! gate. It reports cold prepare (deterministic keygen), warm prove/verify for
//! each built-in circuit, and proof/public-instance sizes. Run with:
//!
//! ```bash
//! cd rustcrypto-ffi
//! cargo run --release --no-default-features --features zakura --example zakura_bench
//! ```
//!
//! `ZAKURA_BENCH_RUNS` (default 5) controls measured warm iterations and
//! `ZAKURA_BENCH_WARMUP` (default 2) controls warmup prove/verify iterations.
//! Percentiles use the nearest-rank method over sorted samples:
//! `rank = ceil(pct * n / 100)`, `index = max(0, min(n - 1, rank - 1))`.
//! The output is a human table plus one JSON object per circuit on stdout.
//! `params_artifact_bytes` is null because upstream zakura-halo2-proofs 4.0.0
//! does not expose a public params wire format; params are identified by
//! `params_digest`.

use halo2_proofs::arithmetic::Field;
use halo2_proofs::dev::CircuitGates;
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
use halo2_proofs::plonk::Circuit;
use rust_crypto_ffi::zakura::circuits::{
    CubicCircuit, MERKLE_DEPTH, MerkleMembershipCircuit, PoseidonPreimageCircuit,
    RangeU128Circuit, RangeU64Circuit, U128ConservationCircuit, ValueConservationCircuit,
    cubic_output, merkle_root, poseidon_preimage_digest, u128_conservation_commitment,
};
use rust_crypto_ffi::zakura::codec::{EnvelopeHeader, encode_field, encode_instances};
use rust_crypto_ffi::zakura::gadget_circuits::{
    ARBITRARY_DEPTH_MERKLE_MAX_DEPTH, ArbitraryDepthMerkleCircuit, ConditionalSelectCircuit,
    EqualityNonzeroCircuit, NoteCommitmentCircuit, NullifierCircuit,
    native_arbitrary_merkle_root, native_note_commitment, native_nullifier,
};
use rust_crypto_ffi::zakura::profile::{
    CIRCUIT_ARBITRARY_DEPTH_MERKLE, CIRCUIT_CONDITIONAL_SELECT, CIRCUIT_CUBIC,
    CIRCUIT_EQUALITY_NONZERO, CIRCUIT_MERKLE_MEMBERSHIP, CIRCUIT_NOTE_COMMITMENT,
    CIRCUIT_NULLIFIER, CIRCUIT_POSEIDON_PREIMAGE, CIRCUIT_RANGE_U64, CIRCUIT_RANGE_U128,
    CIRCUIT_U128_CONSERVATION, CIRCUIT_VALUE_CONSERVATION, PROFILE_VESTA_IPA, profile_for,
};
use std::collections::HashSet;
use rust_crypto_ffi::zakura::registry::{
    DigestKind, digest_for_handle, prepare, prove, release, verify,
};
use std::time::{Duration, Instant};

fn instances_for(circuit_id: u32, k: u32, values: &[Fp]) -> Vec<u8> {
    let profile = profile_for(circuit_id).expect("built-in profile");
    let header = EnvelopeHeader::new(PROFILE_VESTA_IPA, circuit_id, profile.circuit_version, k)
        .expect("profile id");
    assert_eq!(profile.instance_columns.len(), 1);
    assert_eq!(profile.instance_columns[0], values.len());
    encode_instances(&header, &[values.to_vec()]).expect("encode instances")
}

fn percentile(mut values: Vec<Duration>, pct: usize) -> Duration {
    assert!(!values.is_empty(), "percentile requires at least one sample");
    assert!((1..=100).contains(&pct), "percentile must be in 1..=100");
    values.sort();
    let rank = (pct * values.len() + 99) / 100;
    let index = rank.saturating_sub(1).min(values.len() - 1);
    values[index]
}

fn min_duration(values: &[Duration]) -> Duration {
    values
        .iter()
        .min()
        .copied()
        .expect("at least one sample")
}

fn max_duration(values: &[Duration]) -> Duration {
    values
        .iter()
        .max()
        .copied()
        .expect("at least one sample")
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

struct Measurement {
    circuit: &'static str,
    circuit_id: u32,
    k: u32,
    warmup: usize,
    runs: usize,
    prepare_ms: f64,
    prepare_scope: &'static str,
    prepare_params_cache_state: &'static str,
    prepare_process_cold: bool,
    prove_p50_ms: f64,
    prove_p95_ms: f64,
    prove_min_ms: f64,
    prove_max_ms: f64,
    verify_p50_ms: f64,
    verify_p95_ms: f64,
    verify_min_ms: f64,
    verify_max_ms: f64,
    proof_bytes: usize,
    public_instances_bytes: usize,
    params_digest_hex: String,
    vk_digest_hex: String,
    pk_digest_hex: String,
    constraint_count: usize,
    gate_count: usize,
}

fn constraint_metadata<C: Circuit<Fp>>() -> (usize, usize) {
    let text = CircuitGates::collect::<Fp, C>().to_string();
    let parse = |prefix: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(prefix))
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0)
    };
    (
        parse("Total custom constraint polynomials: "),
        parse("Total gates: "),
    )
}

fn classify_prepare(
    k: u32,
    first: &mut bool,
    seen: &mut HashSet<u32>,
) -> (&'static str, &'static str, bool) {
    let was_first = *first;
    *first = false;
    let was_seen = !seen.insert(k);
    if was_first {
        ("process_cold_params_miss_keygen", "miss", true)
    } else if !was_seen {
        ("params_miss_in_process_keygen", "miss", false)
    } else {
        ("params_hit_keygen", "hit", false)
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[(byte >> 4) as usize]));
        out.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn measure(
    circuit: &'static str,
    circuit_id: u32,
    k: u32,
    witness: &[u8],
    instances: &[u8],
    runs: usize,
    warmup: usize,
    prepare_scope: &'static str,
    prepare_params_cache_state: &'static str,
    prepare_process_cold: bool,
    constraint_count: usize,
    gate_count: usize,
) -> Measurement {
    let start = Instant::now();
    let handle = prepare(circuit_id, 1, k).expect("prepare");
    let prepare_time = start.elapsed();

    // Warm up so measured samples do not include one-time caches.
    for _ in 0..warmup {
        let proof = prove(handle, witness, instances).expect("warmup prove");
        assert!(!proof.is_empty(), "warmup proof must not be empty");
        assert!(
            verify(handle, &proof, instances).expect("warmup verify"),
            "warmup proof must verify"
        );
    }

    let mut prove_times = Vec::with_capacity(runs);
    let mut verify_times = Vec::with_capacity(runs);
    let mut proof_len = 0usize;
    for _ in 0..runs {
        let start = Instant::now();
        let proof = prove(handle, witness, instances).expect("prove");
        prove_times.push(start.elapsed());
        assert!(!proof.is_empty(), "proof must not be empty");
        proof_len = proof.len();
        let start = Instant::now();
        assert!(
            verify(handle, &proof, instances).expect("verify"),
            "valid proof must verify"
        );
        verify_times.push(start.elapsed());
    }

    let params_digest = digest_for_handle(handle, DigestKind::Params).expect("params digest");
    let vk_digest = digest_for_handle(handle, DigestKind::VerifyingKey).expect("vk digest");
    let pk_digest = digest_for_handle(handle, DigestKind::ProvingKey).expect("pk digest");
    release(handle).expect("release");

    Measurement {
        circuit,
        circuit_id,
        k,
        warmup,
        runs,
        prepare_ms: ms(prepare_time),
        prepare_scope,
        prepare_params_cache_state,
        prepare_process_cold,
        prove_p50_ms: ms(percentile(prove_times.clone(), 50)),
        prove_p95_ms: ms(percentile(prove_times.clone(), 95)),
        prove_min_ms: ms(min_duration(&prove_times)),
        prove_max_ms: ms(max_duration(&prove_times)),
        verify_p50_ms: ms(percentile(verify_times.clone(), 50)),
        verify_p95_ms: ms(percentile(verify_times.clone(), 95)),
        verify_min_ms: ms(min_duration(&verify_times)),
        verify_max_ms: ms(max_duration(&verify_times)),
        proof_bytes: proof_len,
        public_instances_bytes: instances.len(),
        params_digest_hex: hex(&params_digest),
        vk_digest_hex: hex(&vk_digest),
        pk_digest_hex: hex(&pk_digest),
        constraint_count,
        gate_count,
    }
}

fn main() {
    let runs = std::env::var("ZAKURA_BENCH_RUNS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(5);
    let warmup = std::env::var("ZAKURA_BENCH_WARMUP")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(2);

    let mut results = Vec::new();
    let mut seen_k = HashSet::new();
    let mut first_prepare = true;
    macro_rules! push_measure {
        ($name:expr, $id:expr, $k:expr, $witness:expr, $instances:expr, $ty:ty) => {{
            let (constraint_count, gate_count) = constraint_metadata::<$ty>();
            let (scope, cache_state, process_cold) =
                classify_prepare($k, &mut first_prepare, &mut seen_k);
            results.push(measure(
                $name,
                $id,
                $k,
                $witness,
                $instances,
                runs,
                warmup,
                scope,
                cache_state,
                process_cold,
                constraint_count,
                gate_count,
            ));
        }};
    }

    let x = Fp::from(3);
    let cubic_instances = instances_for(CIRCUIT_CUBIC, 8, &[cubic_output(x)]);
    push_measure!(
        "cubic",
        CIRCUIT_CUBIC,
        8,
        &encode_field(x),
        &cubic_instances,
        CubicCircuit
    );

    let preimage = [Fp::from(7), Fp::from(11)];
    let preimage_instances = instances_for(
        CIRCUIT_POSEIDON_PREIMAGE,
        8,
        &[poseidon_preimage_digest(preimage)],
    );
    let preimage_witness = [encode_field(preimage[0]), encode_field(preimage[1])].concat();
    push_measure!(
        "poseidon-preimage",
        CIRCUIT_POSEIDON_PREIMAGE,
        8,
        &preimage_witness,
        &preimage_instances,
        PoseidonPreimageCircuit
    );

    let amount = 1_234_567_890u64;
    let range_instances = instances_for(CIRCUIT_RANGE_U64, 8, &[Fp::from(amount)]);
    push_measure!(
        "range-u64",
        CIRCUIT_RANGE_U64,
        8,
        &amount.to_le_bytes(),
        &range_instances,
        RangeU64Circuit
    );

    let range_u128 = (1u128 << 100) + 0x1234_5678;
    let range_u128_instances = instances_for(CIRCUIT_RANGE_U128, 9, &[Fp::from_u128(range_u128)]);
    push_measure!(
        "range-u128",
        CIRCUIT_RANGE_U128,
        9,
        &range_u128.to_le_bytes(),
        &range_u128_instances,
        RangeU128Circuit
    );

    let values = [10u64, 20, 5, 25];
    let mut value_witness = Vec::new();
    for value in values {
        value_witness.extend_from_slice(&value.to_le_bytes());
    }
    let value_instances = instances_for(
        CIRCUIT_VALUE_CONSERVATION,
        9,
        &[Fp::from(values[2] + values[3]), Fp::from(0x5a4b_3c2d)],
    );
    push_measure!(
        "value-conservation",
        CIRCUIT_VALUE_CONSERVATION,
        9,
        &value_witness,
        &value_instances,
        ValueConservationCircuit
    );

    let leaf = Fp::from(0x1234);
    let mut siblings = [Fp::ZERO; MERKLE_DEPTH];
    let mut directions = [false; MERKLE_DEPTH];
    for index in 0..MERKLE_DEPTH {
        siblings[index] = Fp::from((index as u64) + 7);
        directions[index] = index % 2 == 0;
    }
    let root = merkle_root(leaf, &siblings, &directions);
    let mut merkle_witness = encode_field(leaf).to_vec();
    for sibling in siblings {
        merkle_witness.extend_from_slice(&encode_field(sibling));
    }
    for direction in directions {
        merkle_witness.push(u8::from(direction));
    }
    let merkle_instances = instances_for(CIRCUIT_MERKLE_MEMBERSHIP, 11, &[root]);
    push_measure!(
        "merkle-membership-32",
        CIRCUIT_MERKLE_MEMBERSHIP,
        11,
        &merkle_witness,
        &merkle_instances,
        MerkleMembershipCircuit
    );

    let a = Fp::from(3);
    let b = Fp::from(7);
    let mut conditional_witness = Vec::new();
    conditional_witness.extend_from_slice(&encode_field(a));
    conditional_witness.extend_from_slice(&encode_field(b));
    conditional_witness.extend_from_slice(&encode_field(Fp::ONE));
    let conditional_instances = instances_for(CIRCUIT_CONDITIONAL_SELECT, 8, &[b]);
    push_measure!(
        "conditional-select",
        CIRCUIT_CONDITIONAL_SELECT,
        8,
        &conditional_witness,
        &conditional_instances,
        ConditionalSelectCircuit
    );

    let eq_a = Fp::from(5);
    let eq_b = Fp::from(5);
    let eq_inv = Option::<Fp>::from(eq_a.invert()).unwrap();
    let mut equality_witness = Vec::new();
    equality_witness.extend_from_slice(&encode_field(eq_a));
    equality_witness.extend_from_slice(&encode_field(eq_b));
    equality_witness.extend_from_slice(&encode_field(eq_inv));
    let equality_instances = instances_for(CIRCUIT_EQUALITY_NONZERO, 8, &[Fp::ONE, Fp::ONE]);
    push_measure!(
        "equality-nonzero",
        CIRCUIT_EQUALITY_NONZERO,
        8,
        &equality_witness,
        &equality_instances,
        EqualityNonzeroCircuit
    );

    let note_domain = Fp::from(0x5a4b);
    let note_owner = Fp::from(0x1234_5678);
    let note_randomness = Fp::from(0x99);
    let note_amount = 42u64;
    let note_commitment =
        native_note_commitment(note_domain, note_amount, note_owner, note_randomness);
    let mut note_witness = note_amount.to_le_bytes().to_vec();
    note_witness.extend_from_slice(&encode_field(note_owner));
    note_witness.extend_from_slice(&encode_field(note_randomness));
    let note_instances = instances_for(
        CIRCUIT_NOTE_COMMITMENT,
        8,
        &[note_owner, note_domain, note_commitment],
    );
    push_measure!(
        "note-commitment",
        CIRCUIT_NOTE_COMMITMENT,
        8,
        &note_witness,
        &note_instances,
        NoteCommitmentCircuit
    );

    let owner_secret = Fp::from(0xabcd);
    let nullifier = native_nullifier(note_domain, note_commitment, owner_secret);
    let mut nullifier_witness = encode_field(note_commitment).to_vec();
    nullifier_witness.extend_from_slice(&encode_field(owner_secret));
    let nullifier_instances = instances_for(CIRCUIT_NULLIFIER, 8, &[note_domain, nullifier]);
    push_measure!(
        "nullifier",
        CIRCUIT_NULLIFIER,
        8,
        &nullifier_witness,
        &nullifier_instances,
        NullifierCircuit
    );

    let arb_depth = 3usize;
    let arb_leaf = Fp::from(0x77);
    let mut arb_siblings = [Fp::ZERO; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
    let mut arb_directions = [false; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
    arb_siblings[0] = Fp::from(11);
    arb_siblings[1] = Fp::from(12);
    arb_siblings[2] = Fp::from(13);
    arb_directions[0] = true;
    arb_directions[2] = true;
    let arb_root =
        native_arbitrary_merkle_root(arb_leaf, &arb_siblings, &arb_directions, arb_depth);
    let mut arb_witness = vec![arb_depth as u8];
    arb_witness.extend_from_slice(&encode_field(arb_leaf));
    for sibling in arb_siblings {
        arb_witness.extend_from_slice(&encode_field(sibling));
    }
    for direction in arb_directions {
        arb_witness.push(u8::from(direction));
    }
    let arb_instances = instances_for(
        CIRCUIT_ARBITRARY_DEPTH_MERKLE,
        11,
        &[arb_root, Fp::from(arb_depth as u64)],
    );
    push_measure!(
        "arbitrary-depth-merkle",
        CIRCUIT_ARBITRARY_DEPTH_MERKLE,
        11,
        &arb_witness,
        &arb_instances,
        ArbitraryDepthMerkleCircuit
    );

    let u128_values = [7u128, 11, 5, 13];
    let u128_domain = Fp::from(0x5a4b_3c2d);
    let mut u128_witness = Vec::new();
    for value in u128_values {
        u128_witness.extend_from_slice(&value.to_le_bytes());
    }
    u128_witness.extend_from_slice(&encode_field(u128_domain));
    let u128_total_in = Fp::from_u128(u128_values[0]) + Fp::from_u128(u128_values[1]);
    let u128_total_out = Fp::from_u128(u128_values[2]) + Fp::from_u128(u128_values[3]);
    let u128_commitment = u128_conservation_commitment(u128_domain, u128_values);
    let u128_instances = instances_for(
        CIRCUIT_U128_CONSERVATION,
        11,
        &[
            u128_total_in,
            u128_total_out,
            u128_domain,
            u128_commitment,
        ],
    );
    push_measure!(
        "u128-conservation",
        CIRCUIT_U128_CONSERVATION,
        11,
        &u128_witness,
        &u128_instances,
        U128ConservationCircuit
    );

    println!(
        "{:<24} {:>4} {:>12} {:>12} {:>12} {:>12} {:>12} {:>10} {:>10}",
        "circuit",
        "k",
        "prepare_ms",
        "prove_p50",
        "prove_p95",
        "verify_p50",
        "verify_p95",
        "proof_B",
        "public_B"
    );
    for result in &results {
        println!(
            "{:<24} {:>4} {:>12.2} {:>12.2} {:>12.2} {:>12.2} {:>12.2} {:>10} {:>10}",
            result.circuit,
            result.k,
            result.prepare_ms,
            result.prove_p50_ms,
            result.prove_p95_ms,
            result.verify_p50_ms,
            result.verify_p95_ms,
            result.proof_bytes,
            result.public_instances_bytes
        );
        println!(
            "{{\"schema\":\"zakura-bench-122-v1\",\"record\":\"circuit\",\"target\":\"native-rust-probe\",\"scheme\":\"zakura-vesta-ipa\",\"profile\":\"vesta-ipa\",\"security_target_bits\":128,\"circuit\":\"{}\",\"circuit_id\":{},\"k\":{},\"domain_rows\":{},\"warmup\":{},\"runs\":{},\"prepare_ms\":{:.3},\"prepare_scope\":\"{}\",\"prepare_params_cache_state\":\"{}\",\"prepare_process_cold\":{},\"prove_p50_ms\":{:.3},\"prove_p95_ms\":{:.3},\"prove_min_ms\":{:.3},\"prove_max_ms\":{:.3},\"verify_p50_ms\":{:.3},\"verify_p95_ms\":{:.3},\"verify_min_ms\":{:.3},\"verify_max_ms\":{:.3},\"proof_bytes\":{},\"public_instances_bytes\":{},\"params_artifact_bytes\":null,\"params_digest\":\"{}\",\"vk_digest\":\"{}\",\"pk_digest\":\"{}\",\"constraint_count\":{},\"gate_count\":{},\"constraint_count_source\":\"halo2_CircuitGates_custom_constraint_polynomials\",\"used_rows\":null}}",
            result.circuit,
            result.circuit_id,
            result.k,
            1u64 << result.k,
            result.warmup,
            result.runs,
            result.prepare_ms,
            result.prepare_scope,
            result.prepare_params_cache_state,
            result.prepare_process_cold,
            result.prove_p50_ms,
            result.prove_p95_ms,
            result.prove_min_ms,
            result.prove_max_ms,
            result.verify_p50_ms,
            result.verify_p95_ms,
            result.verify_min_ms,
            result.verify_max_ms,
            result.proof_bytes,
            result.public_instances_bytes,
            result.params_digest_hex,
            result.vk_digest_hex,
            result.pk_digest_hex,
            result.constraint_count,
            result.gate_count
        );
    }
}
