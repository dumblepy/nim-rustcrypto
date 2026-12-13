//! Field-native keyed-sponge PRF over the Pasta base field `Fp`.
//!
//! This module instantiates the standard **keyed sponge with secret capacity**
//! (a published sponge mode; see the keyed-sponge analyses of
//! Andreeva–Daemen–Mennink–Van Assche and Mennink) with the already pinned
//! upstream Poseidon permutation [`P128Pow5T3`].  It does **not** define a new
//! permutation, new round constants, or a reduced-round variant.
//!
//! # Construction (exact)
//!
//! - Field: Pasta `Fp`.
//! - Permutation: upstream `P128Pow5T3`, width 3, rate 2, capacity 1,
//!   `R_F = 8`, `R_P = 56`, `x^5` S-box, upstream round constants/MDS.
//! - Capacity lane: `state[RATE]` (index 2), matching the upstream
//!   `halo2_gadgets` layout.  The rate lanes are indices 0 and 1.
//! - Fixed capacity tag: [`CAPACITY_TAG`], the ASCII bytes of
//!   `"RCG-PASTA-PRF-CAP/v1"` interpreted as a little-endian integer and
//!   reduced to `Fp` (the tag is canonical by construction).
//! - Initial state: `[0, 0, key + CAPACITY_TAG]`.
//! - Message: `[domain, context]`, added to the two rate lanes (absorbed as
//!   two rate-2 sponge inputs, i.e. exactly one rate block, no padding).
//! - Permute once, then output `state[0]` (a single `Fp`).
//!
//! ```text
//! prf(key, domain, context):
//!     state = [0, 0, key + CAPACITY_TAG]
//!     state[0] += domain
//!     state[1] += context
//!     state = P128Pow5T3::permute(state)
//!     return state[0]
//! ```
//!
//! # Key / domain policy
//!
//! [`validate_key`] rejects keys that make the capacity public or collide with
//! the upstream `ConstantLength<2>` Merkle domain:
//!
//! - `key == 0` (`key + CAPACITY_TAG == CAPACITY_TAG`),
//! - `key + CAPACITY_TAG == 0`,
//! - `key + CAPACITY_TAG == ConstantLength::<2>::initial_capacity_element()`.
//!
//! This is a high-level caller/API policy.  The circuit itself accepts any
//! canonical `Fp` witness; it constrains `key` to the capacity lane but does not
//! reject a mathematically valid (if policy-invalid) key.  Callers MUST generate
//! keys with a CSPRNG and at least 128 bits of entropy.
//!
//! `domain` is a caller-registered, purpose-separating `Fp`.  It is never
//! host-only: this circuit allocates it as a constrained advice cell (a fixed
//! public constant or an instance-bound value is also fine for a concrete
//! application, as long as it is constrained).
//!
//! # Non-claims
//!
//! Experimental only.  Not audited, no third-party KAT, and the single-`Fp`
//! output has a generic bound near `2^-127.5`, so this MUST NOT be described as
//! strict 128-bit security.  The keyed-sponge PRF assumption is not covered by
//! a Merkle-hash collision/preimage audit.  No production use.

use halo2_gadgets::poseidon::{
    PaddedWord, PoseidonInstructions, PoseidonSpongeInstructions, Pow5Chip, Pow5Config, StateWord,
    primitives::{Absorbing, ConstantLength, Domain, P128Pow5T3, Spec},
};
use halo2_proofs::arithmetic::Field;
use halo2_proofs::circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::pasta::Fp;
use halo2_proofs::plonk::{
    Advice, Circuit, Column, ConstraintSystem, Error, Expression, Instance, Selector,
};
use halo2_proofs::poly::Rotation;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::decode_field;
use rust_crypto_ffi::zakura::external::{ApprovedCircuit, ExternalCircuitProfile};
use rust_crypto_ffi::zakura::profile::{DIGEST_LEN, FIELD_LEN};

/// Poseidon state width (`P128Pow5T3`).
pub const STATE_WIDTH: usize = 3;

/// Poseidon rate: the capacity lane is `state[RATE]`.
pub const RATE: usize = 2;

/// Full rounds of `P128Pow5T3`.
pub const FULL_ROUNDS: usize = 8;

/// Partial rounds of `P128Pow5T3`.
pub const PARTIAL_ROUNDS: usize = 56;

/// Application-owned external circuit id (`>= EXTERNAL_CIRCUIT_ID_BASE`).
///
/// Distinct from the composite `0x2_0003` two-path/u128/PRF circuit.
pub const CIRCUIT_ID: u32 = 0x2_0004;

/// Application-owned circuit version. The external adapter accepts only `1`.
pub const CIRCUIT_VERSION: u32 = 1;

/// Smallest and largest accepted `k`: a single input region plus one 64-round
/// Poseidon permutation fits one `2^8`-row domain.
pub const MIN_K: u32 = 8;
pub const MAX_K: u32 = 8;

/// Exact witness length: `key || domain || context`, each a canonical
/// big-endian `Fp` (32 bytes).
pub const WITNESS_LEN: usize = 3 * FIELD_LEN;

/// One instance column with the single PRF output.
pub const INSTANCE_COLUMNS: &[usize] = &[1];

/// App-owned digest binding this circuit id/version/layout.
///
/// It is a fresh setup pin for the new circuit and differs from the composite
/// `0x2_0003` digest (`[0x9e; 32]`). It is not part of the wire envelope; pin
/// it out of band in a real deployment.
pub const CIRCUIT_DIGEST: [u8; DIGEST_LEN] = [0x9f; DIGEST_LEN];

/// ASCII profile tag used to derive [`CAPACITY_TAG`].
pub const CAPACITY_TAG_ASCII: &[u8] = b"RCG-PASTA-PRF-CAP/v1";

/// Fixed, non-zero capacity tag.
///
/// Derived deterministically from [`CAPACITY_TAG_ASCII`]: the ASCII bytes are
/// read as a little-endian integer (zero padded to 32 bytes) and reduced into
/// `Fp` with `Fp::from_raw`.  The string is 20 bytes long, so the integer is far
/// below the modulus and the representation is canonical.  The test
/// `capacity_tag_matches_ascii_derivation` re-derives the same value from the
/// bytes.
pub const CAPACITY_TAG: Fp = Fp::from_raw([
    0x5453_4150_2d47_4352,
    0x4143_2d46_5250_2d41,
    0x0000_0000_3176_2f50,
    0x0000_0000_0000_0000,
]);

/// Rejection reasons for the high-level key policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrfKeyError {
    /// `key == 0` makes the capacity equal to the public tag.
    ZeroKey,
    /// `key + CAPACITY_TAG == 0` makes the capacity public.
    CapacityBecomesZero,
    /// `key + CAPACITY_TAG` collides with the upstream Merkle domain
    /// (`ConstantLength<2>` initial capacity element).
    MerkleDomainCapacityCollision,
}

/// Capacity value `key + CAPACITY_TAG` for `key`.
pub fn capacity_for_key(key: Fp) -> Fp {
    key + CAPACITY_TAG
}

/// High-level key policy (canonical `Fp`, CSPRNG-generated, at least 128 bits).
///
/// The circuit accepts any canonical key; this helper is the documented caller
/// policy that prevents publicly known capacities and the Merkle domain
/// collision.
pub fn validate_key(key: Fp) -> Result<(), PrfKeyError> {
    if key == Fp::ZERO {
        return Err(PrfKeyError::ZeroKey);
    }
    let capacity = capacity_for_key(key);
    if capacity == Fp::ZERO {
        return Err(PrfKeyError::CapacityBecomesZero);
    }
    let merkle_capacity = <ConstantLength<2> as Domain<Fp, RATE>>::initial_capacity_element();
    if capacity == merkle_capacity {
        return Err(PrfKeyError::MerkleDomainCapacityCollision);
    }
    Ok(())
}

fn pow5(value: Fp) -> Fp {
    let square = value * value;
    square * square * value
}

fn apply_mds(state: &mut [Fp; STATE_WIDTH], mds: &[[Fp; STATE_WIDTH]; STATE_WIDTH]) {
    let mut next = [Fp::ZERO; STATE_WIDTH];
    for (row, output) in mds.iter().zip(next.iter_mut()) {
        *output = row
            .iter()
            .zip(state.iter())
            .fold(Fp::ZERO, |acc, (coefficient, word)| {
                acc + *coefficient * *word
            });
    }
    *state = next;
}

/// Independent native reference for the `P128Pow5T3` permutation.
///
/// The upstream `permute` is crate-private, so this is a direct transcription
/// of the published full/partial round structure using
/// `P128Pow5T3::constants()`.  It is not a new permutation.
pub fn permute_native(state: &mut [Fp; STATE_WIDTH]) {
    let (round_constants, mds, _) = <P128Pow5T3 as Spec<Fp, STATE_WIDTH, RATE>>::constants();
    let half_full = FULL_ROUNDS / 2;

    let full_round = |state: &mut [Fp; STATE_WIDTH], rc: &[Fp; STATE_WIDTH]| {
        for (word, constant) in state.iter_mut().zip(rc.iter()) {
            *word = pow5(*word + *constant);
        }
        apply_mds(state, &mds);
    };
    let partial_round = |state: &mut [Fp; STATE_WIDTH], rc: &[Fp; STATE_WIDTH]| {
        for (word, constant) in state.iter_mut().zip(rc.iter()) {
            *word += *constant;
        }
        state[0] = pow5(state[0]);
        apply_mds(state, &mds);
    };

    for rc in round_constants.iter().take(half_full) {
        full_round(state, rc);
    }
    for rc in round_constants.iter().skip(half_full).take(PARTIAL_ROUNDS) {
        partial_round(state, rc);
    }
    for rc in round_constants.iter().skip(half_full + PARTIAL_ROUNDS) {
        full_round(state, rc);
    }
}

/// Native reference PRF: one keyed-sponge permutation, output `state[0]`.
///
/// This function intentionally does **not** apply [`validate_key`]; it is the
/// mathematical reference used by KATs (including edge keys such as `0`,
/// `1`, and `p - 1`).  Use [`prf_native_checked`] at API boundaries.
pub fn prf_native(key: Fp, domain: Fp, context: Fp) -> Fp {
    let mut state = [Fp::ZERO, Fp::ZERO, capacity_for_key(key)];
    state[0] += domain;
    state[1] += context;
    permute_native(&mut state);
    state[0]
}

/// [`prf_native`] with the high-level key policy applied first.
pub fn prf_native_checked(key: Fp, domain: Fp, context: Fp) -> Result<Fp, PrfKeyError> {
    validate_key(key)?;
    Ok(prf_native(key, domain, context))
}

/// Deterministic layout for [`PrfCircuit`].
#[derive(Clone, Debug)]
pub struct PrfConfig {
    poseidon: Pow5Config<Fp, STATE_WIDTH, RATE>,
    state: [Column<Advice>; STATE_WIDTH],
    key: Column<Advice>,
    capacity: Column<Advice>,
    domain: Column<Advice>,
    context: Column<Advice>,
    expected: Column<Advice>,
    instance: Column<Instance>,
    s_capacity: Selector,
}

/// In-circuit PRF statement: `expected == prf_native(key, domain, context)`.
///
/// `key`, `domain`, `context`, and `expected` are all advice witnesses; the
/// output is constrained to `expected` and `expected` is bound to the public
/// instance column (one value).
#[derive(Clone, Debug, Default)]
pub struct PrfCircuit {
    /// Secret key (canonical `Fp`; policy is enforced by the caller helper).
    pub key: Value<Fp>,
    /// Purpose-separating domain, constrained as a witness.
    pub domain: Value<Fp>,
    /// Context, constrained as a witness.
    pub context: Value<Fp>,
    /// Expected output, constrained to the permutation output and the instance.
    pub expected: Value<Fp>,
}

impl PrfCircuit {
    /// Builds a circuit whose expected output is the native reference output.
    pub fn new(key: Fp, domain: Fp, context: Fp) -> Self {
        Self {
            key: Value::known(key),
            domain: Value::known(domain),
            context: Value::known(context),
            expected: Value::known(prf_native(key, domain, context)),
        }
    }

    /// Builds a circuit from explicit values (including a caller-supplied
    /// expected output, e.g. for negative tests).
    pub fn with_expected(key: Fp, domain: Fp, context: Fp, expected: Fp) -> Self {
        Self {
            key: Value::known(key),
            domain: Value::known(domain),
            context: Value::known(context),
            expected: Value::known(expected),
        }
    }
}

impl Circuit<Fp> for PrfCircuit {
    type Config = PrfConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let state: [Column<Advice>; STATE_WIDTH] = core::array::from_fn(|_| meta.advice_column());
        let partial_sbox = meta.advice_column();
        let rc_a: [Column<halo2_proofs::plonk::Fixed>; STATE_WIDTH] =
            core::array::from_fn(|_| meta.fixed_column());
        let rc_b: [Column<halo2_proofs::plonk::Fixed>; STATE_WIDTH] =
            core::array::from_fn(|_| meta.fixed_column());
        meta.enable_constant(rc_b[0]);
        let poseidon = Pow5Chip::configure::<P128Pow5T3>(meta, state, partial_sbox, rc_a, rc_b);

        let key = meta.advice_column();
        let capacity = meta.advice_column();
        let domain = meta.advice_column();
        let context = meta.advice_column();
        let expected = meta.advice_column();
        for column in [key, capacity, domain, context, expected] {
            meta.enable_equality(column);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);

        // Binds the capacity lane to the secret key.  Without this gate the
        // capacity cell would be an independent witness and `key` would not
        // influence the permutation.
        let s_capacity = meta.selector();
        meta.create_gate("prf capacity = key + tag", |meta| {
            let s = meta.query_selector(s_capacity);
            let key = meta.query_advice(key, Rotation::cur());
            let capacity = meta.query_advice(capacity, Rotation::cur());
            vec![s * (capacity - key - Expression::Constant(CAPACITY_TAG))]
        });

        Self::Config {
            poseidon,
            state,
            key,
            capacity,
            domain,
            context,
            expected,
            instance,
            s_capacity,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let chip = Pow5Chip::<Fp, STATE_WIDTH, RATE>::construct(config.poseidon.clone());

        let (initial_state, domain_cell, context_cell, expected_cell) = layouter.assign_region(
            || "prf initial state",
            |mut region| {
                config.s_capacity.enable(&mut region, 0)?;
                let zero_rate = region.assign_advice_from_constant(
                    || "rate 0",
                    config.state[0],
                    0,
                    Fp::ZERO,
                )?;
                let zero_rate_1 = region.assign_advice_from_constant(
                    || "rate 1",
                    config.state[1],
                    0,
                    Fp::ZERO,
                )?;
                region.assign_advice(|| "key", config.key, 0, || self.key)?;
                let capacity_cell = region.assign_advice(
                    || "capacity",
                    config.capacity,
                    0,
                    || self.key.map(capacity_for_key),
                )?;
                let domain_cell =
                    region.assign_advice(|| "domain", config.domain, 0, || self.domain)?;
                let context_cell =
                    region.assign_advice(|| "context", config.context, 0, || self.context)?;
                let expected_cell =
                    region.assign_advice(|| "expected", config.expected, 0, || self.expected)?;
                Ok((
                    [
                        StateWord::from(zero_rate),
                        StateWord::from(zero_rate_1),
                        StateWord::from(capacity_cell),
                    ],
                    domain_cell,
                    context_cell,
                    expected_cell,
                ))
            },
        )?;

        let mut input = Absorbing::<PaddedWord<Fp>, RATE>::init_empty();
        input
            .absorb(PaddedWord::Message(domain_cell))
            .expect("rate lane 0 is empty");
        input
            .absorb(PaddedWord::Message(context_cell))
            .expect("rate lane 1 is empty");

        let state = <Pow5Chip<Fp, STATE_WIDTH, RATE> as PoseidonSpongeInstructions<
            Fp,
            P128Pow5T3,
            ConstantLength<2>,
            STATE_WIDTH,
            RATE,
        >>::add_input(&chip, &mut layouter, &initial_state, &input)?;
        let state = <Pow5Chip<Fp, STATE_WIDTH, RATE> as PoseidonInstructions<
            Fp,
            P128Pow5T3,
            STATE_WIDTH,
            RATE,
        >>::permute(&chip, &mut layouter, &state)?;

        let output: AssignedCell<Fp, Fp> = state[0].clone().into();
        layouter.assign_region(
            || "prf bind output",
            |mut region| region.constrain_equal(output.cell(), expected_cell.cell()),
        )?;
        layouter.constrain_instance(expected_cell.cell(), config.instance, 0)
    }
}

/// Compile-time external registration for the single PRF statement.
///
/// The witness is exactly 96 bytes: `key || domain || context`, each a
/// canonical big-endian `Fp`. The circuit's `expected` output is always the
/// independent native reference [`prf_native`], so a real proof whose public
/// instance is `prf_native(key, domain, context)` binds the in-circuit output
/// to the native value.
impl ApprovedCircuit for PrfCircuit {
    const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
        CIRCUIT_ID,
        CIRCUIT_VERSION,
        "prf-fp",
        MIN_K,
        MAX_K,
        INSTANCE_COLUMNS,
        WITNESS_LEN,
        CIRCUIT_DIGEST,
    );

    fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError> {
        if witness.len() != WITNESS_LEN {
            return Err(ZakuraError::InvalidLength);
        }
        let key = decode_field(&witness[..FIELD_LEN])?;
        let domain = decode_field(&witness[FIELD_LEN..2 * FIELD_LEN])?;
        let context = decode_field(&witness[2 * FIELD_LEN..])?;
        Ok(Self::new(key, domain, context))
    }
}
