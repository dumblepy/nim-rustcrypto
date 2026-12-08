//! Native Sinsemilla vs Pasta Poseidon hash-cost evaluation.
//!
//! This is **not** a Sinsemilla circuit profile and does not prove membership.
//! It measures the upstream native Sinsemilla hash and a zero-padded 32-level
//! Merkle chain for comparison with the Poseidon path used by the Zakura
//! circuits. The Sinsemilla chip's fixed Orchard-style table/domain and circuit
//! constraint impact are not benchmarked here.
use halo2_gadgets::sinsemilla::primitives::HashDomain;
use halo2_proofs::arithmetic::Field;
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
use rust_crypto_ffi::zakura::circuits::poseidon_preimage_digest;
use std::time::Instant;

const DOMAIN: &str = "zaku-sinsemilla-poc";
const DEPTH: usize = 32;

fn field_bits(value: Fp) -> Vec<bool> {
    let repr = value.to_repr();
    let bytes = repr.as_ref();
    (0..255)
        .map(|bit| ((bytes[bit / 8] >> (bit % 8)) & 1) == 1)
        .collect()
}

fn sinsemilla_hash_pair(a: Fp, b: Fp) -> Fp {
    let mut bits = field_bits(a);
    bits.extend(field_bits(b));
    let hash = HashDomain::new(DOMAIN).hash(bits.into_iter());
    Option::<Fp>::from(hash).expect("Sinsemilla hash of two fields")
}

fn poseidon_root(leaf: Fp) -> Fp {
    let mut current = leaf;
    for _ in 0..DEPTH {
        current = poseidon_preimage_digest([current, Fp::ZERO]);
    }
    current
}

fn sinsemilla_root(leaf: Fp) -> Fp {
    let mut current = leaf;
    for _ in 0..DEPTH {
        current = sinsemilla_hash_pair(current, Fp::ZERO);
    }
    current
}

fn measure(label: &str, runs: usize, mut f: impl FnMut() -> Fp) -> (f64, f64, Fp) {
    let mut output = f();
    let mut samples = Vec::with_capacity(runs);
    for _ in 0..runs {
        let started = Instant::now();
        output = f();
        samples.push(started.elapsed().as_secs_f64() * 1_000_000.0);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = samples[samples.len() / 2];
    let min = samples[0];
    println!("{label:<28} min_us={min:>10.2} median_us={median:>10.2} output={output:?}");
    (min, median, output)
}

fn main() {
    let leaf = Fp::from(0x1234);
    let runs = std::env::var("ZAKURA_SINSEMILLA_RUNS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(5);

    println!("depth={DEPTH} domain={DOMAIN} runs={runs}");
    let (s_min, s_med, s_root) =
        measure("sinsemilla 32-level root", runs, || sinsemilla_root(leaf));
    let (p_min, p_med, p_root) = measure("poseidon 32-level root", runs, || poseidon_root(leaf));
    println!(
        "{{\"schema\":\"zakura-sinsemilla-poc/v1\",\"depth\":{DEPTH},\"sinsemilla_min_us\":{s_min:.3},\"sinsemilla_median_us\":{s_med:.3},\"poseidon_min_us\":{p_min:.3},\"poseidon_median_us\":{p_med:.3},\"roots_equal\":{}}}",
        s_root == p_root
    );
    assert_ne!(
        s_root, p_root,
        "different hash functions must not share roots"
    );
}
