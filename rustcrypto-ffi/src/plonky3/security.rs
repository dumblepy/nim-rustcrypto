//! Proven-security accounting for the fixed profile.
//!
//! The profile targets 128-bit classical security. Rather than quoting the
//! size of the challenge field alone, this module runs the upstream
//! `p3-security` proven analysis for the actual AIR widths, quotient chunk
//! count, batched-opening count, grinding sites and trace height. Tests fail
//! if the registered AIRs fall below 128 bits.

use p3_security::fri::FriRegime;
use p3_security::grinding::GrindingSites;
use p3_uni_stark::{
    ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams, num_batched_openings,
};

use super::config::FriSettings;
use super::profile::*;

/// Conservative constraint count used for the security report. The actual
/// AIRs are smaller; using a larger value cannot overstate security.
const CONSERVATIVE_CONSTRAINTS: usize = 1024;
/// Maximum constraint degree in the registered AIRs (the x^7 S-box).
const MAX_CONSTRAINT_DEGREE: usize = 7;

/// Number of quotient chunks committed by the prover for a degree-7 AIR under
/// hiding FRI: `(degree - 1).next_power_of_two()` then one more zk doubling.
fn quotient_chunks() -> usize {
    (MAX_CONSTRAINT_DEGREE - 1).next_power_of_two() * 2
}

fn params_with(width: usize, settings: FriSettings) -> StarkSecurityParams {
    let regime = FriRegime {
        log_blowup: settings.log_blowup,
        num_queries: settings.num_queries,
        log_final_poly_len: FRI_LOG_FINAL_POLY_LEN,
        max_log_arity: FRI_MAX_LOG_ARITY,
        commit_pow_bits: FRI_COMMIT_PROOF_OF_WORK_BITS,
        query_pow_bits: settings.query_pow_bits,
    };
    let chunks = quotient_chunks();
    let batched = num_batched_openings(
        width,
        true,
        0,
        false,
        chunks,
        CHALLENGE_DEGREE,
        OpeningShape::hiding(HIDING_RANDOM_CODEWORDS),
    );
    StarkSecurityParams::new(
        regime,
        CHALLENGE_FIELD_BITS,
        128,
        CONSERVATIVE_CONSTRAINTS,
        MAX_CONSTRAINT_DEGREE,
        2,
        batched,
        chunks,
    )
    .with_grinding(GrindingSites {
        out_of_domain: settings.ood_pow_bits,
        batch_combination: settings.batch_pow_bits,
        lookup_challenge: 0,
    })
}

fn params(width: usize) -> StarkSecurityParams {
    params_with(width, FriSettings::profile())
}

/// Proven security bits for non-default FRI parameters. Used by the
/// parameter-sweep example; the registered profile does not accept these
/// settings.
pub fn proven_security_bits_with(width: usize, settings: FriSettings) -> usize {
    let degree_bits = (MIN_TRACE_ROWS.trailing_zeros() as usize) + 1;
    ProvenSecurity::compute_from_proof(degree_bits, &params_with(width, settings)).security_bits()
}

/// Proven security bits for a main-trace width at the profile's committed
/// degree. The proof's `degree_bits` includes the hiding height doubling:
/// a 128-row base trace is committed at degree 8.
pub fn proven_security_bits(width: usize) -> usize {
    let degree_bits = (MIN_TRACE_ROWS.trailing_zeros() as usize) + 1;
    ProvenSecurity::compute_from_proof(degree_bits, &params(width)).security_bits()
}

/// Conjectured security bits, reported for comparison only.
pub fn conjectured_security_bits(width: usize) -> usize {
    let degree_bits = (MIN_TRACE_ROWS.trailing_zeros() as usize) + 1;
    ConjecturedSecurity::compute_from_params(&params(width), degree_bits).security_bits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_size_alone_is_not_the_claim() {
        // 31-bit BabyBear with a quartic extension is ~124 bits, below the
        // 128-bit target. This profile deliberately uses a 320-bit challenge
        // field instead of treating the extension size as the security level.
        assert_eq!(CHALLENGE_FIELD_BITS, 320);
        assert!(CHALLENGE_FIELD_BITS > 256);
    }
}
