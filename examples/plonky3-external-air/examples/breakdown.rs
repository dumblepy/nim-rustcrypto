//! Proof-size component breakdown for the external application AIRs.
//!
//! The two AIRs are proved with the fixed profile (`FriSettings::profile()`)
//! and raw `p3_uni_stark` entry points. Every row is
//! `bincode::serialized_size` of the actual `p3_uni_stark::Proof` field, so the
//! rows add up to the fixed-int bincode body the production codec wraps in its
//! 62-byte `RCP3PRF2` envelope. This is the measurement needed to see where the
//! roughly 920-1000 KiB proof goes before evaluating any size optimization.
//!
//! `query_proofs.*` is further split into opened rows, per-leaf hiding salts
//! and the deduplicated Merkle multi-proof, because the FRI input openings are
//! the dominant component and the size trade-offs differ between them.
//!
//! Usage:
//!   cargo run --release --manifest-path examples/plonky3-external-air/Cargo.toml --example breakdown
//!
//! A `--features verify-only` build has no prover, so this example is a no-op.

#[cfg(not(feature = "verify-only"))]
mod run {
    use plonky3_external_air::{deposit, spend};
    use rust_crypto_ffi::plonky3::application::{ApprovedAir, ProverAir};
    use rust_crypto_ffi::plonky3::config::{FriSettings, Val, config_with_seed_and_fri};
    use rust_crypto_ffi::plonky3::descriptor::APPLICATION_HEADER_BYTES;

    macro_rules! size_of {
        ($value:expr) => {
            bincode::serialized_size(&$value).expect("proof component serializes")
        };
    }

    fn breakdown<A: ProverAir>(name: &str, witness_bytes: &[u8], values: &[Val]) {
        let air = A::air();
        let witness = A::decode_witness(witness_bytes).expect("fixture witness");
        let trace = A::build_trace(&witness, values).expect("fixture trace");
        let config = config_with_seed_and_fri(0xBEEF, FriSettings::profile());
        let proof = p3_uni_stark::prove(&config, &air, trace, values).expect("prove");
        p3_uni_stark::verify(&config, &air, &proof, values).expect("verify");

        let commitments_trace = size_of!(proof.commitments.trace);
        let commitments_quotient = size_of!(proof.commitments.quotient_chunks);
        let commitments_random = size_of!(proof.commitments.random);

        let opened_trace_local = size_of!(proof.opened_values.trace_local);
        let opened_trace_next = size_of!(proof.opened_values.trace_next);
        let opened_quotient = size_of!(proof.opened_values.quotient_chunks);
        let opened_random = size_of!(proof.opened_values.random);
        // `OpenedValuesRepr` writes the preprocessed local and next rows as two
        // `None` tags (one byte each) for a uni-STARK without preprocessing.
        let opened_preprocessed_tags = if proof.opened_values.preprocessed.is_none() {
            2
        } else {
            0
        };
        let pcs_hidden_openings = size_of!(proof.opening_proof.0);

        let fri = &proof.opening_proof.1;
        let commit_phase_commitments = size_of!(fri.commit_phase_commits);
        let input_openings = size_of!(fri.input_openings);
        let commit_phase_openings = size_of!(fri.commit_phase_openings);
        let final_poly = size_of!(fri.final_poly);

        // Split the two FRI opening vectors. A tuple has no header, so each
        // batch is exactly `rows + salts + merkle_paths`; the outer vector
        // contributes an 8-byte length prefix.
        let mut input_rows = 0;
        let mut input_salts = 0;
        let mut input_paths = 0;
        for batch in &fri.input_openings {
            input_rows += size_of!(batch.opened_values);
            input_salts += size_of!(batch.opening_proof.0);
            input_paths += size_of!(batch.opening_proof.1);
        }
        assert_eq!(input_openings, 8 + input_rows + input_salts + input_paths);

        let mut commit_rows = 0;
        let mut commit_salts = 0;
        let mut commit_paths = 0;
        for step in &fri.commit_phase_openings {
            commit_rows += size_of!(step.sibling_values);
            commit_salts += size_of!(step.opening_proof.0);
            commit_paths += size_of!(step.opening_proof.1);
        }
        assert_eq!(
            commit_phase_openings,
            8 + commit_rows + commit_salts + commit_paths
        );

        let pow_ood = size_of!(proof.ood_pow_witness);
        let pow_batch = size_of!(fri.batch_pow_witness);
        let pow_commit_phase = size_of!(fri.commit_pow_witnesses);
        let pow_query = size_of!(fri.query_pow_witness);

        let commitments_total = commitments_trace + commitments_quotient + commitments_random;
        let opened_total = opened_trace_local
            + opened_trace_next
            + opened_quotient
            + opened_random
            + opened_preprocessed_tags;
        let query_total = input_openings + commit_phase_openings;
        let pow_total = pow_ood + pow_batch + pow_commit_phase + pow_query;
        let misc = size_of!(proof.degree_bits);

        let total = size_of!(proof);
        let accounted = commitments_total
            + opened_total
            + pcs_hidden_openings
            + commit_phase_commitments
            + query_total
            + final_poly
            + pow_total
            + misc;
        let residual = total.saturating_sub(accounted);
        assert_eq!(residual, 0, "component breakdown does not sum to the proof");

        let envelope = total + APPLICATION_HEADER_BYTES as u64;
        eprintln!(
            "{name}: degree_bits={} raw_body_bytes={} envelope_bytes={} envelope_kiB={:.1}",
            proof.degree_bits,
            total,
            envelope,
            envelope as f64 / 1024.0
        );

        let rows: [(&str, u64); 34] = [
            ("commitments.trace", commitments_trace),
            ("commitments.quotient_chunks", commitments_quotient),
            ("commitments.random", commitments_random),
            ("opened_values.trace_local", opened_trace_local),
            ("opened_values.trace_next", opened_trace_next),
            ("opened_values.quotient_chunks", opened_quotient),
            ("opened_values.random", opened_random),
            ("opened_values.preprocessed_tags", opened_preprocessed_tags),
            ("pcs.hidden_random_openings", pcs_hidden_openings),
            ("fri.commit_phase_commitments", commit_phase_commitments),
            ("query_proofs.input_openings", input_openings),
            ("query_proofs.input_openings.rows", input_rows),
            ("query_proofs.input_openings.salts", input_salts),
            ("query_proofs.input_openings.merkle_paths", input_paths),
            ("query_proofs.commit_phase_openings", commit_phase_openings),
            (
                "query_proofs.commit_phase_openings.sibling_values",
                commit_rows,
            ),
            ("query_proofs.commit_phase_openings.salts", commit_salts),
            (
                "query_proofs.commit_phase_openings.merkle_paths",
                commit_paths,
            ),
            ("query_proofs.total", query_total),
            ("fri.final_poly", final_poly),
            ("pow.out_of_domain", pow_ood),
            ("pow.batch_combination", pow_batch),
            ("pow.commit_phase", pow_commit_phase),
            ("pow.query", pow_query),
            ("pow.total", pow_total),
            ("misc.degree_bits", misc),
            ("total.commitments", commitments_total),
            ("total.opened_values", opened_total),
            ("total.query_proofs", query_total),
            ("total.pow", pow_total),
            ("total.accounted", accounted),
            ("total.raw_body", total),
            ("total.residual", residual),
            (
                "total.envelope_with_rcp3prf2_header",
                total + APPLICATION_HEADER_BYTES as u64,
            ),
        ];
        for (component, bytes) in rows {
            let percent = if total == 0 {
                0.0
            } else {
                bytes as f64 * 100.0 / total as f64
            };
            println!("{name},{component},{bytes},{percent:.2}");
        }
    }

    pub fn main() {
        eprintln!(
            "breakdown uses FriSettings::profile(); sizes are the bincode proof body, \
             without the {APPLICATION_HEADER_BYTES}-byte RCP3PRF2 envelope header"
        );
        println!("air,component,bytes,percent_of_raw_body");

        {
            let (witness, public) = deposit::fixture();
            breakdown::<deposit::DepositLike>("deposit", &witness, &public);
        }
        {
            let (witness, public_envelope) = spend::fixture();
            let descriptor = spend::Spend::descriptor();
            let values = descriptor
                .decode_public_body(&public_envelope[APPLICATION_HEADER_BYTES..])
                .expect("spend public body");
            breakdown::<spend::Spend>("spend", &witness, &values);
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
    eprintln!("skipping breakdown: verify-only build has no prover");
}
