//! FRI parameter sweep for the external application AIRs.
//!
//! This is a measurement tool, not a pass/fail gate and not a new profile. It
//! proves and verifies the DepositLike and Spend fixtures with the raw
//! `p3_uni_stark` entry points and a caller-supplied FRI configuration. The
//! registered profile always uses [`FriSettings::profile`]; **proofs produced
//! with any other setting below are not accepted by the fixed application
//! verifier** and must not be published as `RCP3PRF2`.
//!
//! Proven security is recomputed with the same inputs as
//! `rustcrypto-ffi/src/plonky3/application.rs`:
//!   * `num_modulus_bits = CHALLENGE_FIELD_BITS - 1`
//!   * `collision_resistance = 127`
//!   * symbolic constraint count and maximum degree from the actual AIR
//!   * the same quotient-chunk and batched-opening formulas
//!   * grinding at the out-of-domain and batch-combination sites.
//!
//! Timing uses one warm-up and three repetitions; the median is printed.
//!
//! Usage:
//!   cargo run --release --manifest-path examples/plonky3-external-air/Cargo.toml --example sweep
//!
//! A `--features verify-only` build has no prover, so this example is a no-op.

#[cfg(not(feature = "verify-only"))]
mod run {
    use std::time::Instant;

    use p3_air::{BaseAir, SymbolicExpr, get_symbolic_constraints};
    use p3_security::fri::FriRegime;
    use p3_security::grinding::GrindingSites;
    use p3_uni_stark::{
        AirLayout, OpeningShape, ProvenSecurity, StarkSecurityParams, num_batched_openings,
    };

    use plonky3_external_air::{deposit, spend};
    use rust_crypto_ffi::plonky3::application::{ApprovedAir, ProverAir};
    use rust_crypto_ffi::plonky3::config::{FriSettings, Val, config_with_seed_and_fri};
    use rust_crypto_ffi::plonky3::descriptor::APPLICATION_HEADER_BYTES;
    use rust_crypto_ffi::plonky3::profile::*;

    const WARMUP: usize = 1;
    const REPETITIONS: usize = 3;

    /// The sweep requested by the branch rule, starting with the current profile.
    const CASES: [FriSettings; 6] = [
        FriSettings {
            log_blowup: 5,
            num_queries: 48,
            batch_pow_bits: 16,
            query_pow_bits: 16,
            ood_pow_bits: 16,
        },
        FriSettings {
            log_blowup: 5,
            num_queries: 54,
            batch_pow_bits: 16,
            query_pow_bits: 16,
            ood_pow_bits: 16,
        },
        FriSettings {
            log_blowup: 6,
            num_queries: 40,
            batch_pow_bits: 16,
            query_pow_bits: 16,
            ood_pow_bits: 16,
        },
        FriSettings {
            log_blowup: 6,
            num_queries: 48,
            batch_pow_bits: 16,
            query_pow_bits: 16,
            ood_pow_bits: 16,
        },
        FriSettings {
            log_blowup: 4,
            num_queries: 48,
            batch_pow_bits: 16,
            query_pow_bits: 16,
            ood_pow_bits: 16,
        },
        FriSettings {
            log_blowup: 5,
            num_queries: 40,
            batch_pow_bits: 16,
            query_pow_bits: 16,
            ood_pow_bits: 16,
        },
    ];

    struct Shape {
        constraints: usize,
        degree: usize,
        quotient_chunks: usize,
        degree_bits: usize,
        trace_next: bool,
    }

    /// Mirror the shape/security derivation in `application.rs`.
    fn shape_of<A: ApprovedAir>(air: &A::Air) -> Shape {
        let descriptor = A::descriptor();
        let layout = AirLayout::from_air(air);
        let constraints = get_symbolic_constraints(air, layout);
        let constraints_count = constraints.len();
        let degree = constraints
            .iter()
            .map(SymbolicExpr::degree_multiple)
            .max()
            .unwrap_or(0);
        let chunk_degree = degree.max(air.max_constraint_degree().unwrap_or(0));
        let quotient_chunks = chunk_degree.max(1).next_power_of_two() * 2;
        Shape {
            constraints: constraints_count,
            degree,
            quotient_chunks,
            degree_bits: descriptor.shape.committed_degree_bits as usize,
            trace_next: !air.main_next_row_columns().is_empty(),
        }
    }

    fn proven_bits<A: ApprovedAir>(air: &A::Air, shape: &Shape, settings: FriSettings) -> usize {
        let layout = AirLayout::from_air(air);
        let params = StarkSecurityParams::new(
            FriRegime {
                log_blowup: settings.log_blowup,
                num_queries: settings.num_queries,
                log_final_poly_len: FRI_LOG_FINAL_POLY_LEN,
                max_log_arity: FRI_MAX_LOG_ARITY,
                commit_pow_bits: FRI_COMMIT_PROOF_OF_WORK_BITS,
                query_pow_bits: settings.query_pow_bits,
            },
            CHALLENGE_FIELD_BITS - 1,
            127,
            shape.constraints,
            shape.degree,
            1 + usize::from(shape.trace_next),
            num_batched_openings(
                layout.main_width,
                shape.trace_next,
                0,
                false,
                shape.quotient_chunks,
                CHALLENGE_DEGREE,
                OpeningShape::hiding(HIDING_RANDOM_CODEWORDS),
            ),
            shape.quotient_chunks,
        )
        .with_grinding(GrindingSites {
            out_of_domain: settings.ood_pow_bits,
            batch_combination: settings.batch_pow_bits,
            lookup_challenge: 0,
        });
        ProvenSecurity::compute_from_proof(shape.degree_bits, &params).security_bits()
    }

    fn median_ms(mut samples: Vec<f64>) -> f64 {
        samples.sort_by(f64::total_cmp);
        samples[samples.len() / 2]
    }

    fn sweep_air<A: ProverAir>(name: &str, witness_bytes: &[u8], values: &[Val]) {
        let air = A::air();
        let shape = shape_of::<A>(&air);
        let witness = A::decode_witness(witness_bytes).expect("fixture witness");
        let trace = A::build_trace(&witness, values).expect("fixture trace");

        for (case, settings) in CASES.iter().copied().enumerate() {
            let config = config_with_seed_and_fri(0x5100 + case as u64, settings);
            let bits = proven_bits::<A>(&air, &shape, settings);

            for _ in 0..WARMUP {
                p3_uni_stark::prove(&config, &air, trace.clone(), values)
                    .unwrap_or_else(|_| panic!("warm-up prove failed for {name} {settings:?}"));
            }

            let mut prove_samples = Vec::with_capacity(REPETITIONS);
            let mut proof = None;
            for _ in 0..REPETITIONS {
                let start = Instant::now();
                let proved = p3_uni_stark::prove(&config, &air, trace.clone(), values)
                    .unwrap_or_else(|_| panic!("prove failed for {name} {settings:?}"));
                prove_samples.push(start.elapsed().as_secs_f64() * 1_000.0);
                proof = Some(proved);
            }
            let proof = proof.expect("at least one repetition");

            p3_uni_stark::verify(&config, &air, &proof, values)
                .unwrap_or_else(|_| panic!("warm-up verify failed for {name} {settings:?}"));
            let mut verify_samples = Vec::with_capacity(REPETITIONS);
            for _ in 0..REPETITIONS {
                let start = Instant::now();
                let result = p3_uni_stark::verify(&config, &air, &proof, values);
                verify_samples.push(start.elapsed().as_secs_f64() * 1_000.0);
                assert!(result.is_ok(), "verify failed for {name} {settings:?}");
            }

            let proof_bytes = bincode::serialized_size(&proof).expect("proof size");
            println!(
                "{name},{},{},{},{},{},{},{},{},{},{},{},{:.3},{:.3},true",
                settings.log_blowup,
                settings.num_queries,
                settings.batch_pow_bits,
                settings.query_pow_bits,
                settings.ood_pow_bits,
                bits,
                shape.constraints,
                shape.degree,
                shape.quotient_chunks,
                shape.degree_bits,
                proof_bytes,
                median_ms(prove_samples),
                median_ms(verify_samples),
            );
        }
    }

    pub fn main() {
        eprintln!(
            "note: only (log_blowup=5, queries=48) is the registered profile. \
             Other rows are sweep-only and are not accepted by the fixed verifier."
        );
        println!(
            "air,log_blowup,num_queries,batch_pow,query_pow,ood_pow,proven_bits,constraints,constraint_degree,quotient_chunks,degree_bits,proof_bytes,prove_median_ms,verify_median_ms,verify_ok"
        );

        {
            let (witness, public) = deposit::fixture();
            sweep_air::<deposit::DepositLike>("deposit", &witness, &public);
        }
        {
            let (witness, public_envelope) = spend::fixture();
            let descriptor = spend::Spend::descriptor();
            let values = descriptor
                .decode_public_body(&public_envelope[APPLICATION_HEADER_BYTES..])
                .expect("spend public body");
            sweep_air::<spend::Spend>("spend", &witness, &values);
        }
    }
}

#[cfg(not(feature = "verify-only"))]
fn main() {
    run::main();
}

// A verify-only build has no prover, so the example is a no-op there. Cargo
// still type-checks example targets.
#[cfg(feature = "verify-only")]
fn main() {
    eprintln!("skipping sweep: verify-only build has no prover");
}
