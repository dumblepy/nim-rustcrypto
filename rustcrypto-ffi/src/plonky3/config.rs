//! Concrete Plonky3 configuration for the fixed profile.
//!
//! Both commitments use the hiding Merkle MMCS: the trace commitment and the
//! FRI commitment. The PCS is `HidingFriPcs`, not the non-hiding
//! `TwoAdicFriPcs`, and the profile never exposes a non-hiding fallback.

use p3_challenger::{CanObserve, DuplexChallenger};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2Dit;
use p3_field::extension::BinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::Goldilocks;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::StarkConfig;
use rand10::SeedableRng;
use rand10::rngs::StdRng;
#[cfg(not(feature = "plonky3-verify-only"))]
use rand10::rngs::SysRng;

use super::hash::Perm;
use super::profile::*;

pub type Val = Goldilocks;
pub type Challenge = BinomialExtensionField<Val, CHALLENGE_DEGREE>;
pub type ValMmcsHash = PaddingFreeSponge<Perm, STATE_WIDTH, RATE, DIGEST_ELEMS>;
pub type ValMmcsCompress = TruncatedPermutation<Perm, 2, DIGEST_ELEMS, STATE_WIDTH>;
pub type HidingValMmcs = MerkleTreeHidingMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    ValMmcsHash,
    ValMmcsCompress,
    StdRng,
    2,
    DIGEST_ELEMS,
    HIDING_SALT_ELEMS,
>;
pub type HidingChallengeMmcs = ExtensionMmcs<Val, Challenge, HidingValMmcs>;
pub type Challenger = DuplexChallenger<Val, Perm, STATE_WIDTH, RATE>;
pub type Dft = Radix2Dit<Val>;
pub type Pcs = HidingFriPcs<Val, Dft, HidingValMmcs, HidingChallengeMmcs, StdRng>;
pub type Plonky3Config = StarkConfig<Pcs, Challenge, Challenger>;

/// FRI parameters that are safe to vary for benchmarks. The wire profile uses
/// [`FriSettings::profile`]; other values are for parameter sweeps only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FriSettings {
    pub log_blowup: usize,
    pub num_queries: usize,
    pub batch_pow_bits: usize,
    pub query_pow_bits: usize,
    pub ood_pow_bits: usize,
}

impl FriSettings {
    pub const fn profile() -> Self {
        Self {
            log_blowup: FRI_LOG_BLOWUP,
            num_queries: FRI_NUM_QUERIES,
            batch_pow_bits: FRI_BATCH_PROOF_OF_WORK_BITS,
            query_pow_bits: FRI_QUERY_PROOF_OF_WORK_BITS,
            ood_pow_bits: OOD_PROOF_OF_WORK_BITS,
        }
    }
}

/// Build a configuration with caller-supplied FRI settings and RNG seed.
///
/// This is intended for the parameter sweep example. The registered profile
/// always uses [`FriSettings::profile`]; a proof made with other settings is
/// not accepted by the fixed verifier.
pub fn config_with_seed_and_fri(seed: u64, settings: FriSettings) -> Plonky3Config {
    config_with_rngs(
        StdRng::seed_from_u64(seed.wrapping_add(2)),
        StdRng::seed_from_u64(seed.wrapping_add(1)),
        settings,
        None,
    )
}

/// Build the profile configuration with caller-supplied RNG seeds.
///
/// `seed` is only for reproducible fixtures and tests. Production proving
/// uses [`config_with_os_entropy`], which fails closed when OS entropy is
/// unavailable.
pub fn config_with_seed(seed: u64) -> Plonky3Config {
    config_with_seed_and_fri(seed, FriSettings::profile())
}

/// Build the profile configuration seeded from OS entropy.
///
/// The hiding PCS and the hiding MMCS must use independent, unpredictable RNG
/// streams. Returns `None` when the platform cannot provide entropy; callers
/// must fail closed instead of substituting a fixed seed.
#[cfg(not(feature = "plonky3-verify-only"))]
pub fn config_with_os_entropy() -> Option<Plonky3Config> {
    config_with_entropy(None)
}

#[cfg(not(feature = "plonky3-verify-only"))]
pub(super) fn config_with_entropy(descriptor: Option<[u8; 32]>) -> Option<Plonky3Config> {
    let mut sys = SysRng;
    let pcs_seed = StdRng::try_from_rng(&mut sys).ok()?;
    let mmcs_seed = StdRng::try_from_rng(&mut sys).ok()?;
    Some(config_with_rngs(
        pcs_seed,
        mmcs_seed,
        FriSettings::profile(),
        descriptor,
    ))
}

fn config_with_rngs(
    pcs_rng: StdRng,
    mmcs_rng: StdRng,
    settings: FriSettings,
    descriptor: Option<[u8; 32]>,
) -> Plonky3Config {
    let perm = super::hash::permutation();
    let hash = ValMmcsHash::new(perm.clone());
    let compress = ValMmcsCompress::new(perm.clone());
    let val_mmcs = HidingValMmcs::new(hash, compress, MMCS_CAP_HEIGHT, mmcs_rng);
    let challenge_mmcs = HidingChallengeMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup: settings.log_blowup,
        log_final_poly_len: FRI_LOG_FINAL_POLY_LEN,
        max_log_arity: FRI_MAX_LOG_ARITY,
        num_queries: settings.num_queries,
        batch_proof_of_work_bits: settings.batch_pow_bits,
        commit_proof_of_work_bits: FRI_COMMIT_PROOF_OF_WORK_BITS,
        query_proof_of_work_bits: settings.query_pow_bits,
        mmcs: challenge_mmcs,
    };
    let pcs = Pcs::new(
        Dft::default(),
        val_mmcs,
        fri_params,
        HIDING_RANDOM_CODEWORDS,
        pcs_rng,
    );
    let mut challenger = Challenger::new(perm);
    if let Some(digest) = descriptor {
        challenger.observe(Val::from_u64(u64::from_le_bytes(*b"RCP3AIR2")));
        for limb in digest.chunks_exact(2) {
            challenger.observe(Val::from_u16(u16::from_le_bytes([limb[0], limb[1]])));
        }
    }
    Plonky3Config::new(pcs, challenger).with_ood_proof_of_work_bits(settings.ood_pow_bits)
}

/// The verifier configuration. Verification does not consume prover
/// randomness, but the PCS type still carries an RNG parameter; a fixed,
/// never-used seed is therefore sufficient and does not enable proving.
pub fn verifier_config() -> Plonky3Config {
    config_with_seed(0)
}

pub(super) fn application_verifier_config(descriptor: [u8; 32]) -> Plonky3Config {
    config_with_rngs(
        StdRng::seed_from_u64(2),
        StdRng::seed_from_u64(1),
        FriSettings::profile(),
        Some(descriptor),
    )
}
