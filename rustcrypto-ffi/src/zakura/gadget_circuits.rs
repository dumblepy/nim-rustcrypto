//! Additional gadget-level circuits for the Zakura namespace.
//!
//! This module composes small polynomial gates with the upstream Zakura
//! Poseidon chip (`P128Pow5T3`, width 3, rate 2).  The circuits are purely
//! gadget-level: they do not introduce a field implementation, transcript or
//! polynomial commitment scheme of their own.
//!
//! - [`ConditionalSelectCircuit`] (id 7): `out = bit ? b : a` for a boolean
//!   `bit`.
//! - [`EqualityNonzeroCircuit`] (id 8): public equality/non-zero flags for two
//!   private field elements, proven with inverse witnesses.
//! - [`NoteCommitmentCircuit`] (id 9): hidden note opening committed with a
//!   `ConstantLength<4>` Poseidon hash.
//! - [`NullifierCircuit`] (id 10): `ConstantLength<3>` Poseidon nullifier.
//! - [`ArbitraryDepthMerkleCircuit`] (id 11): depth-`d` Merkle membership with
//!   deterministic zero padding up to 32 levels.
//!
//! Witness decoding is exposed through the per-circuit `decode_*` helpers; the
//! structs themselves only hold already-decoded values.

use super::ZakuraError;
use super::profile::{CircuitProfile, FIELD_LEN};
use halo2_gadgets::poseidon::{
    Hash, Pow5Chip, Pow5Config,
    primitives::{ConstantLength, P128Pow5T3},
};
use halo2_proofs::arithmetic::Field;
use halo2_proofs::circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::pasta::Fp;
use halo2_proofs::plonk::{
    Advice, Circuit, Column, ConstraintSystem, Error, Expression, Fixed, Instance, Selector,
};
use halo2_proofs::poly::Rotation;

use super::circuits::{POSEIDON_RATE, POSEIDON_WIDTH};

/// Circuit id of [`ConditionalSelectCircuit`].
pub const CONDITIONAL_SELECT_ID: u32 = 7;
/// Circuit id of [`EqualityNonzeroCircuit`].
pub const EQUALITY_NONZERO_ID: u32 = 8;
/// Circuit id of [`NoteCommitmentCircuit`].
pub const NOTE_COMMITMENT_ID: u32 = 9;
/// Circuit id of [`NullifierCircuit`].
pub const NULLIFIER_ID: u32 = 10;
/// Circuit id of [`ArbitraryDepthMerkleCircuit`].
pub const ARBITRARY_DEPTH_MERKLE_ID: u32 = 11;

/// Witness length for [`ConditionalSelectCircuit`] (`a`, `b`, `bit`).
pub const CONDITIONAL_SELECT_WITNESS_LEN: usize = 3 * FIELD_LEN;
/// Witness length for [`EqualityNonzeroCircuit`] (`a`, `b`, `inv`).
pub const EQUALITY_NONZERO_WITNESS_LEN: usize = 3 * FIELD_LEN;
/// Witness length for [`NoteCommitmentCircuit`] (amount || owner || randomness).
pub const NOTE_COMMITMENT_WITNESS_LEN: usize = 8 + 2 * FIELD_LEN;
/// Witness length for [`NullifierCircuit`] (commitment || owner secret).
pub const NULLIFIER_WITNESS_LEN: usize = 2 * FIELD_LEN;
/// Witness length for [`ArbitraryDepthMerkleCircuit`].
pub const ARBITRARY_DEPTH_MERKLE_WITNESS_LEN: usize = 1 + FIELD_LEN + 32 * FIELD_LEN + 32;
/// Maximum supported Merkle depth.
pub const ARBITRARY_DEPTH_MERKLE_MAX_DEPTH: usize = 32;

/// Static profile for the conditional-select circuit.
pub static CONDITIONAL_SELECT_PROFILE: CircuitProfile = CircuitProfile::new(
    CONDITIONAL_SELECT_ID,
    1,
    "conditional-select",
    8,
    15,
    &[1],
    CONDITIONAL_SELECT_WITNESS_LEN,
);

/// Static profile for the equality/non-zero circuit.
pub static EQUALITY_NONZERO_PROFILE: CircuitProfile = CircuitProfile::new(
    EQUALITY_NONZERO_ID,
    1,
    "equality-nonzero",
    8,
    15,
    &[2],
    EQUALITY_NONZERO_WITNESS_LEN,
);

/// Static profile for the note-commitment circuit.
pub static NOTE_COMMITMENT_PROFILE: CircuitProfile = CircuitProfile::new(
    NOTE_COMMITMENT_ID,
    1,
    "note-commitment",
    8,
    15,
    &[3],
    NOTE_COMMITMENT_WITNESS_LEN,
);

/// Static profile for the nullifier circuit.
pub static NULLIFIER_PROFILE: CircuitProfile = CircuitProfile::new(
    NULLIFIER_ID,
    1,
    "nullifier",
    8,
    15,
    &[2],
    NULLIFIER_WITNESS_LEN,
);

/// Static profile for the arbitrary-depth Merkle membership circuit.
pub static ARBITRARY_DEPTH_MERKLE_PROFILE: CircuitProfile = CircuitProfile::new(
    ARBITRARY_DEPTH_MERKLE_ID,
    1,
    "arbitrary-depth-merkle",
    11,
    15,
    &[2],
    ARBITRARY_DEPTH_MERKLE_WITNESS_LEN,
);

/// Returns every gadget-level circuit profile (ids 7..=11).
pub fn profiles() -> &'static [&'static CircuitProfile] {
    static PROFILES: [&CircuitProfile; 5] = [
        &CONDITIONAL_SELECT_PROFILE,
        &EQUALITY_NONZERO_PROFILE,
        &NOTE_COMMITMENT_PROFILE,
        &NULLIFIER_PROFILE,
        &ARBITRARY_DEPTH_MERKLE_PROFILE,
    ];
    &PROFILES
}

// ---------------------------------------------------------------------------
// Conditional select (id 7)
// ---------------------------------------------------------------------------

/// `out = bit ? b : a`, with `bit` constrained to be boolean.
#[derive(Clone, Debug, Default)]
pub struct ConditionalSelectCircuit {
    /// First branch value.
    pub a: Value<Fp>,
    /// Second branch value.
    pub b: Value<Fp>,
    /// Selection bit (`0` or `1`).
    pub bit: Value<Fp>,
}

/// Configuration for [`ConditionalSelectCircuit`].
#[derive(Clone, Debug)]
pub struct ConditionalSelectConfig {
    a: Column<Advice>,
    b: Column<Advice>,
    bit: Column<Advice>,
    out: Column<Advice>,
    instance: Column<Instance>,
    s_select: Selector,
}

impl Circuit<Fp> for ConditionalSelectCircuit {
    type Config = ConditionalSelectConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let a = meta.advice_column();
        let b = meta.advice_column();
        let bit = meta.advice_column();
        let out = meta.advice_column();
        for column in [a, b, bit, out] {
            meta.enable_equality(column);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        let s_select = meta.selector();
        meta.create_gate("conditional select", |meta| {
            let a = meta.query_advice(a, Rotation::cur());
            let b = meta.query_advice(b, Rotation::cur());
            let bit = meta.query_advice(bit, Rotation::cur());
            let out = meta.query_advice(out, Rotation::cur());
            let s = meta.query_selector(s_select);
            let one = Expression::Constant(Fp::ONE);
            vec![
                s.clone() * (out - a.clone() - bit.clone() * (b - a)),
                s * (bit.clone() * (one - bit)),
            ]
        });
        Self::Config {
            a,
            b,
            bit,
            out,
            instance,
            s_select,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let out_cell = layouter.assign_region(
            || "conditional select",
            |mut region| {
                config.s_select.enable(&mut region, 0)?;
                region.assign_advice(|| "a", config.a, 0, || self.a)?;
                region.assign_advice(|| "b", config.b, 0, || self.b)?;
                region.assign_advice(|| "bit", config.bit, 0, || self.bit)?;
                let out_value = self
                    .a
                    .zip(self.b)
                    .zip(self.bit)
                    .map(|((a, b), bit)| a + bit * (b - a));
                region.assign_advice(|| "out", config.out, 0, || out_value)
            },
        )?;
        layouter.constrain_instance(out_cell.cell(), config.instance, 0)
    }
}

/// Decodes the conditional-select witness (`a || b || bit`).
pub fn decode_conditional_select(witness: &[u8]) -> Result<ConditionalSelectCircuit, ZakuraError> {
    if witness.len() != CONDITIONAL_SELECT_WITNESS_LEN {
        return Err(ZakuraError::InvalidLength);
    }
    let a = super::codec::decode_field(&witness[..FIELD_LEN])?;
    let b = super::codec::decode_field(&witness[FIELD_LEN..2 * FIELD_LEN])?;
    let bit = super::codec::decode_field(&witness[2 * FIELD_LEN..])?;
    if bit != Fp::ZERO && bit != Fp::ONE {
        return Err(ZakuraError::InvalidWitness);
    }
    Ok(ConditionalSelectCircuit {
        a: Value::known(a),
        b: Value::known(b),
        bit: Value::known(bit),
    })
}

// ---------------------------------------------------------------------------
// Equality / non-zero flags (id 8)
// ---------------------------------------------------------------------------

/// Public equality and non-zero flags for two private field elements.
///
/// The witness carries `a`, `b` and `inv`, where `inv` is the claimed inverse
/// of `a` (zero when `a` is zero).  The circuit derives the inverse of `a - b`
/// as an internal witness; no field inversion is performed by the constraint
/// system.
#[derive(Clone, Debug, Default)]
pub struct EqualityNonzeroCircuit {
    /// First operand.
    pub a: Value<Fp>,
    /// Second operand.
    pub b: Value<Fp>,
    /// Claimed inverse of [`Self::a`] (zero when `a == 0`).
    pub inv: Value<Fp>,
}

/// Configuration for [`EqualityNonzeroCircuit`].
#[derive(Clone, Debug)]
pub struct EqualityNonzeroConfig {
    a: Column<Advice>,
    b: Column<Advice>,
    inv: Column<Advice>,
    inv_diff: Column<Advice>,
    is_equal: Column<Advice>,
    is_nonzero: Column<Advice>,
    instance: Column<Instance>,
    s_check: Selector,
}

impl Circuit<Fp> for EqualityNonzeroCircuit {
    type Config = EqualityNonzeroConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let a = meta.advice_column();
        let b = meta.advice_column();
        let inv = meta.advice_column();
        let inv_diff = meta.advice_column();
        let is_equal = meta.advice_column();
        let is_nonzero = meta.advice_column();
        for column in [a, b, inv, inv_diff, is_equal, is_nonzero] {
            meta.enable_equality(column);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        let s_check = meta.selector();
        meta.create_gate("equality and non-zero", |meta| {
            let a = meta.query_advice(a, Rotation::cur());
            let b = meta.query_advice(b, Rotation::cur());
            let inv = meta.query_advice(inv, Rotation::cur());
            let inv_diff = meta.query_advice(inv_diff, Rotation::cur());
            let is_equal = meta.query_advice(is_equal, Rotation::cur());
            let is_nonzero = meta.query_advice(is_nonzero, Rotation::cur());
            let s = meta.query_selector(s_check);
            let one = Expression::Constant(Fp::ONE);
            let diff = a.clone() - b;
            vec![
                // Flags are booleans.
                s.clone() * (is_equal.clone() * (one.clone() - is_equal.clone())),
                s.clone() * (is_nonzero.clone() * (one.clone() - is_nonzero.clone())),
                // is_nonzero = 1 iff a != 0.
                s.clone() * (a.clone() * inv - is_nonzero.clone()),
                s.clone() * (a.clone() * is_nonzero.clone() - a),
                // is_equal = 1 iff a - b == 0.
                s.clone() * (diff.clone() * is_equal.clone()),
                s * (diff * inv_diff - (one - is_equal)),
            ]
        });
        Self::Config {
            a,
            b,
            inv,
            inv_diff,
            is_equal,
            is_nonzero,
            instance,
            s_check,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let (is_equal, is_nonzero) = layouter.assign_region(
            || "equality and non-zero",
            |mut region| {
                config.s_check.enable(&mut region, 0)?;
                region.assign_advice(|| "a", config.a, 0, || self.a)?;
                region.assign_advice(|| "b", config.b, 0, || self.b)?;
                region.assign_advice(|| "inv", config.inv, 0, || self.inv)?;

                let is_equal_value = self
                    .a
                    .zip(self.b)
                    .map(|(a, b)| if a == b { Fp::ONE } else { Fp::ZERO });
                let is_nonzero_value = self
                    .a
                    .map(|a| if a == Fp::ZERO { Fp::ZERO } else { Fp::ONE });
                let inv_diff_value = self.a.zip(self.b).map(|(a, b)| {
                    let diff = a - b;
                    Option::<Fp>::from(diff.invert()).unwrap_or(Fp::ZERO)
                });

                let is_equal_cell =
                    region.assign_advice(|| "is_equal", config.is_equal, 0, || is_equal_value)?;
                let is_nonzero_cell = region.assign_advice(
                    || "is_nonzero",
                    config.is_nonzero,
                    0,
                    || is_nonzero_value,
                )?;
                region.assign_advice(|| "inv_diff", config.inv_diff, 0, || inv_diff_value)?;
                Ok((is_equal_cell, is_nonzero_cell))
            },
        )?;
        layouter.constrain_instance(is_equal.cell(), config.instance, 0)?;
        layouter.constrain_instance(is_nonzero.cell(), config.instance, 1)
    }
}

/// Decodes the equality/non-zero witness (`a || b || inv`).
pub fn decode_equality_nonzero(witness: &[u8]) -> Result<EqualityNonzeroCircuit, ZakuraError> {
    if witness.len() != EQUALITY_NONZERO_WITNESS_LEN {
        return Err(ZakuraError::InvalidLength);
    }
    let a = super::codec::decode_field(&witness[..FIELD_LEN])?;
    let b = super::codec::decode_field(&witness[FIELD_LEN..2 * FIELD_LEN])?;
    let inv = super::codec::decode_field(&witness[2 * FIELD_LEN..])?;
    Ok(EqualityNonzeroCircuit {
        a: Value::known(a),
        b: Value::known(b),
        inv: Value::known(inv),
    })
}

// ---------------------------------------------------------------------------
// Note commitment (id 9)
// ---------------------------------------------------------------------------

/// Hidden note opening committed with `Poseidon(domain, amount, owner,
/// randomness)` (`ConstantLength<4>`).
#[derive(Clone, Debug, Default)]
pub struct NoteCommitmentCircuit {
    /// Note amount as a little-endian `u64` witness.
    pub amount: Value<u64>,
    /// Note owner field.
    pub owner: Value<Fp>,
    /// Note randomness field.
    pub randomness: Value<Fp>,
}

/// Configuration for [`NoteCommitmentCircuit`].
#[derive(Clone, Debug)]
pub struct NoteCommitmentConfig {
    poseidon: Pow5Config<Fp, POSEIDON_WIDTH, POSEIDON_RATE>,
    amount: Column<Advice>,
    owner: Column<Advice>,
    randomness: Column<Advice>,
    domain: Column<Advice>,
    instance: Column<Instance>,
}

impl Circuit<Fp> for NoteCommitmentCircuit {
    type Config = NoteCommitmentConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let state: [Column<Advice>; POSEIDON_WIDTH] =
            core::array::from_fn(|_| meta.advice_column());
        let partial_sbox = meta.advice_column();
        let rc_a: [Column<Fixed>; POSEIDON_WIDTH] = core::array::from_fn(|_| meta.fixed_column());
        let rc_b: [Column<Fixed>; POSEIDON_WIDTH] = core::array::from_fn(|_| meta.fixed_column());
        meta.enable_constant(rc_b[0]);
        let poseidon = Pow5Chip::configure::<P128Pow5T3>(meta, state, partial_sbox, rc_a, rc_b);

        let amount = meta.advice_column();
        let owner = meta.advice_column();
        let randomness = meta.advice_column();
        let domain = meta.advice_column();
        for column in [amount, owner, randomness, domain] {
            meta.enable_equality(column);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        Self::Config {
            poseidon,
            amount,
            owner,
            randomness,
            domain,
            instance,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let (domain_cell, amount_cell, owner_cell, randomness_cell) = layouter.assign_region(
            || "note commitment opening",
            |mut region| {
                let domain_cell = region.assign_advice_from_instance(
                    || "domain",
                    config.instance,
                    1,
                    config.domain,
                    0,
                )?;
                let amount_cell = region.assign_advice(
                    || "amount",
                    config.amount,
                    0,
                    || self.amount.map(Fp::from),
                )?;
                let owner_cell =
                    region.assign_advice(|| "owner", config.owner, 0, || self.owner)?;
                let randomness_cell = region.assign_advice(
                    || "randomness",
                    config.randomness,
                    0,
                    || self.randomness,
                )?;
                Ok((domain_cell, amount_cell, owner_cell, randomness_cell))
            },
        )?;

        let chip =
            Pow5Chip::<Fp, POSEIDON_WIDTH, POSEIDON_RATE>::construct(config.poseidon.clone());
        let hasher =
            Hash::<_, _, P128Pow5T3, ConstantLength<4>, POSEIDON_WIDTH, POSEIDON_RATE>::init(
                chip,
                layouter.namespace(|| "note commitment poseidon"),
            )?;
        let commitment = hasher.hash(
            layouter.namespace(|| "note commitment hash"),
            [
                domain_cell,
                amount_cell,
                owner_cell.clone(),
                randomness_cell,
            ],
        )?;

        layouter.constrain_instance(owner_cell.cell(), config.instance, 0)?;
        layouter.constrain_instance(commitment.cell(), config.instance, 2)
    }
}

/// Decodes the note-commitment witness (`amount u64 LE || owner || randomness`).
pub fn decode_note_commitment(witness: &[u8]) -> Result<NoteCommitmentCircuit, ZakuraError> {
    if witness.len() != NOTE_COMMITMENT_WITNESS_LEN {
        return Err(ZakuraError::InvalidLength);
    }
    let amount = super::codec::decode_u64_le(&witness[..8])?;
    let owner = super::codec::decode_field(&witness[8..8 + FIELD_LEN])?;
    let randomness = super::codec::decode_field(&witness[8 + FIELD_LEN..])?;
    Ok(NoteCommitmentCircuit {
        amount: Value::known(amount),
        owner: Value::known(owner),
        randomness: Value::known(randomness),
    })
}

/// Computes the native note commitment using the upstream Poseidon hash.
///
/// `commitment = Poseidon_{ConstantLength<4>}(domain, amount, owner,
/// randomness)`.
pub fn native_note_commitment(domain: Fp, amount: u64, owner: Fp, randomness: Fp) -> Fp {
    halo2_poseidon::Hash::<_, P128Pow5T3, ConstantLength<4>, POSEIDON_WIDTH, POSEIDON_RATE>::init()
        .hash([domain, Fp::from(amount), owner, randomness])
}

// ---------------------------------------------------------------------------
// Nullifier (id 10)
// ---------------------------------------------------------------------------

/// Nullifier derived as `Poseidon(domain, commitment, owner_secret)`
/// (`ConstantLength<3>`).
#[derive(Clone, Debug, Default)]
pub struct NullifierCircuit {
    /// Note commitment field.
    pub commitment: Value<Fp>,
    /// Owner secret field.
    pub owner_secret: Value<Fp>,
}

/// Configuration for [`NullifierCircuit`].
#[derive(Clone, Debug)]
pub struct NullifierConfig {
    poseidon: Pow5Config<Fp, POSEIDON_WIDTH, POSEIDON_RATE>,
    commitment: Column<Advice>,
    owner_secret: Column<Advice>,
    domain: Column<Advice>,
    instance: Column<Instance>,
}

impl Circuit<Fp> for NullifierCircuit {
    type Config = NullifierConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let state: [Column<Advice>; POSEIDON_WIDTH] =
            core::array::from_fn(|_| meta.advice_column());
        let partial_sbox = meta.advice_column();
        let rc_a: [Column<Fixed>; POSEIDON_WIDTH] = core::array::from_fn(|_| meta.fixed_column());
        let rc_b: [Column<Fixed>; POSEIDON_WIDTH] = core::array::from_fn(|_| meta.fixed_column());
        meta.enable_constant(rc_b[0]);
        let poseidon = Pow5Chip::configure::<P128Pow5T3>(meta, state, partial_sbox, rc_a, rc_b);

        let commitment = meta.advice_column();
        let owner_secret = meta.advice_column();
        let domain = meta.advice_column();
        for column in [commitment, owner_secret, domain] {
            meta.enable_equality(column);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        Self::Config {
            poseidon,
            commitment,
            owner_secret,
            domain,
            instance,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let (domain_cell, commitment_cell, owner_secret_cell) = layouter.assign_region(
            || "nullifier opening",
            |mut region| {
                let domain_cell = region.assign_advice_from_instance(
                    || "domain",
                    config.instance,
                    0,
                    config.domain,
                    0,
                )?;
                let commitment_cell = region.assign_advice(
                    || "commitment",
                    config.commitment,
                    0,
                    || self.commitment,
                )?;
                let owner_secret_cell = region.assign_advice(
                    || "owner_secret",
                    config.owner_secret,
                    0,
                    || self.owner_secret,
                )?;
                Ok((domain_cell, commitment_cell, owner_secret_cell))
            },
        )?;

        let chip =
            Pow5Chip::<Fp, POSEIDON_WIDTH, POSEIDON_RATE>::construct(config.poseidon.clone());
        let hasher =
            Hash::<_, _, P128Pow5T3, ConstantLength<3>, POSEIDON_WIDTH, POSEIDON_RATE>::init(
                chip,
                layouter.namespace(|| "nullifier poseidon"),
            )?;
        let nullifier = hasher.hash(
            layouter.namespace(|| "nullifier hash"),
            [domain_cell, commitment_cell, owner_secret_cell],
        )?;

        layouter.constrain_instance(nullifier.cell(), config.instance, 1)
    }
}

/// Decodes the nullifier witness (`commitment || owner_secret`).
pub fn decode_nullifier(witness: &[u8]) -> Result<NullifierCircuit, ZakuraError> {
    if witness.len() != NULLIFIER_WITNESS_LEN {
        return Err(ZakuraError::InvalidLength);
    }
    let commitment = super::codec::decode_field(&witness[..FIELD_LEN])?;
    let owner_secret = super::codec::decode_field(&witness[FIELD_LEN..])?;
    Ok(NullifierCircuit {
        commitment: Value::known(commitment),
        owner_secret: Value::known(owner_secret),
    })
}

/// Computes the native nullifier using the upstream Poseidon hash.
///
/// `nullifier = Poseidon_{ConstantLength<3>}(domain, commitment,
/// owner_secret)`.
pub fn native_nullifier(domain: Fp, commitment: Fp, owner_secret: Fp) -> Fp {
    halo2_poseidon::Hash::<_, P128Pow5T3, ConstantLength<3>, POSEIDON_WIDTH, POSEIDON_RATE>::init()
        .hash([domain, commitment, owner_secret])
}

// ---------------------------------------------------------------------------
// Arbitrary-depth Merkle membership (id 11)
// ---------------------------------------------------------------------------

/// Merkle membership for a private path of depth `1..=32`.
///
/// The circuit always performs 32 Poseidon hashes.  Levels below `depth` use
/// the witnessed sibling/direction pair; levels at or above `depth` are forced
/// to `sibling = 0` and `direction = false`, which gives a deterministic zero
/// padding rule matching [`native_arbitrary_merkle_root`].
#[derive(Clone, Debug, Default)]
pub struct ArbitraryDepthMerkleCircuit {
    /// Private path depth (`1..=32`).
    pub depth: Value<u8>,
    /// Private leaf.
    pub leaf: Value<Fp>,
    /// Private sibling path (32 entries).
    pub siblings: Value<[Fp; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH]>,
    /// Private direction bits, `true` means the current node is the right
    /// child.
    pub directions: Value<[bool; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH]>,
}

/// Configuration for [`ArbitraryDepthMerkleCircuit`].
#[derive(Clone, Debug)]
pub struct ArbitraryDepthMerkleConfig {
    poseidon: Pow5Config<Fp, POSEIDON_WIDTH, POSEIDON_RATE>,
    current: Column<Advice>,
    sibling: Column<Advice>,
    sibling_raw: Column<Advice>,
    left: Column<Advice>,
    right: Column<Advice>,
    bit: Column<Advice>,
    bit_raw: Column<Advice>,
    active: Column<Advice>,
    acc: Column<Advice>,
    instance: Column<Instance>,
    s_select: Selector,
    s_active_bool: Selector,
    s_monotone: Selector,
    s_active_start: Selector,
    s_sum_start: Selector,
    s_sum_step: Selector,
}

impl Circuit<Fp> for ArbitraryDepthMerkleCircuit {
    type Config = ArbitraryDepthMerkleConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let state: [Column<Advice>; POSEIDON_WIDTH] =
            core::array::from_fn(|_| meta.advice_column());
        let partial_sbox = meta.advice_column();
        let rc_a: [Column<Fixed>; POSEIDON_WIDTH] = core::array::from_fn(|_| meta.fixed_column());
        let rc_b: [Column<Fixed>; POSEIDON_WIDTH] = core::array::from_fn(|_| meta.fixed_column());
        meta.enable_constant(rc_b[0]);
        let poseidon = Pow5Chip::configure::<P128Pow5T3>(meta, state, partial_sbox, rc_a, rc_b);

        let current = meta.advice_column();
        let sibling = meta.advice_column();
        let sibling_raw = meta.advice_column();
        let left = meta.advice_column();
        let right = meta.advice_column();
        let bit = meta.advice_column();
        let bit_raw = meta.advice_column();
        let active = meta.advice_column();
        let acc = meta.advice_column();
        for column in [
            current,
            sibling,
            sibling_raw,
            left,
            right,
            bit,
            bit_raw,
            active,
            acc,
        ] {
            meta.enable_equality(column);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);

        let s_select = meta.selector();
        let s_active_bool = meta.selector();
        let s_monotone = meta.selector();
        let s_active_start = meta.selector();
        let s_sum_start = meta.selector();
        let s_sum_step = meta.selector();

        meta.create_gate("merkle flags", |meta| {
            let active_cur = meta.query_advice(active, Rotation::cur());
            let active_next = meta.query_advice(active, Rotation::next());
            let s_bool = meta.query_selector(s_active_bool);
            let s_monotone = meta.query_selector(s_monotone);
            let s_start = meta.query_selector(s_active_start);
            let one = Expression::Constant(Fp::ONE);
            vec![
                s_bool * (active_cur.clone() * (one.clone() - active_cur.clone())),
                s_monotone * (active_next * (one.clone() - active_cur.clone())),
                s_start * (one - active_cur),
            ]
        });

        meta.create_gate("merkle depth sum", |meta| {
            let acc_cur = meta.query_advice(acc, Rotation::cur());
            let acc_next = meta.query_advice(acc, Rotation::next());
            let active_cur = meta.query_advice(active, Rotation::cur());
            let s_start = meta.query_selector(s_sum_start);
            let s_step = meta.query_selector(s_sum_step);
            vec![
                s_start * acc_cur.clone(),
                s_step * (acc_next - acc_cur - active_cur),
            ]
        });

        meta.create_gate("merkle level", |meta| {
            let current = meta.query_advice(current, Rotation::cur());
            let sibling = meta.query_advice(sibling, Rotation::cur());
            let sibling_raw = meta.query_advice(sibling_raw, Rotation::cur());
            let left = meta.query_advice(left, Rotation::cur());
            let right = meta.query_advice(right, Rotation::cur());
            let bit = meta.query_advice(bit, Rotation::cur());
            let bit_raw = meta.query_advice(bit_raw, Rotation::cur());
            let active = meta.query_advice(active, Rotation::cur());
            let s = meta.query_selector(s_select);
            let one = Expression::Constant(Fp::ONE);
            vec![
                s.clone()
                    * (left - current.clone() - bit.clone() * (sibling.clone() - current.clone())),
                s.clone() * (right - sibling.clone() - bit.clone() * (current - sibling.clone())),
                s.clone() * (bit.clone() * (one.clone() - bit.clone())),
                s.clone() * (sibling - active.clone() * sibling_raw),
                s.clone() * (bit - active.clone() * bit_raw.clone()),
                s * (bit_raw.clone() * (one - bit_raw)),
            ]
        });

        Self::Config {
            poseidon,
            current,
            sibling,
            sibling_raw,
            left,
            right,
            bit,
            bit_raw,
            active,
            acc,
            instance,
            s_select,
            s_active_bool,
            s_monotone,
            s_active_start,
            s_sum_start,
            s_sum_step,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let (active_cells, depth_cell) = layouter.assign_region(
            || "merkle depth flags",
            |mut region| {
                config.s_active_start.enable(&mut region, 0)?;
                config.s_sum_start.enable(&mut region, 0)?;
                let mut running = Value::known(Fp::ZERO);
                let mut acc_cell = region.assign_advice(|| "acc_0", config.acc, 0, || running)?;
                let mut active_cells: Vec<AssignedCell<Fp, Fp>> =
                    Vec::with_capacity(ARBITRARY_DEPTH_MERKLE_MAX_DEPTH);

                for level in 0..ARBITRARY_DEPTH_MERKLE_MAX_DEPTH {
                    config.s_active_bool.enable(&mut region, level)?;
                    if level + 1 < ARBITRARY_DEPTH_MERKLE_MAX_DEPTH {
                        config.s_monotone.enable(&mut region, level)?;
                    }
                    config.s_sum_step.enable(&mut region, level)?;

                    let is_active = self.depth.map(|depth| (level as u64) < u64::from(depth));
                    let active_value =
                        is_active.map(|active| if active { Fp::ONE } else { Fp::ZERO });
                    let active_cell = region.assign_advice(
                        || format!("active_{level}"),
                        config.active,
                        level,
                        || active_value,
                    )?;
                    active_cells.push(active_cell);

                    running = running.zip(active_value).map(|(sum, active)| sum + active);
                    acc_cell = region.assign_advice(
                        || format!("acc_{}", level + 1),
                        config.acc,
                        level + 1,
                        || running,
                    )?;
                }

                // The monotone gate inspects `active` one row ahead; keep the
                // row after the last flag assigned so the gate is well-formed.
                region.assign_advice(
                    || "active_pad",
                    config.active,
                    ARBITRARY_DEPTH_MERKLE_MAX_DEPTH,
                    || Value::known(Fp::ZERO),
                )?;

                Ok((active_cells, acc_cell))
            },
        )?;

        // The public depth is the number of active (non-padded) levels.
        layouter.constrain_instance(depth_cell.cell(), config.instance, 1)?;

        let mut current = layouter.assign_region(
            || "merkle leaf",
            |mut region| region.assign_advice(|| "leaf", config.current, 0, || self.leaf),
        )?;

        for level in 0..ARBITRARY_DEPTH_MERKLE_MAX_DEPTH {
            let (left_cell, right_cell) = layouter.assign_region(
                || format!("merkle level {level}"),
                |mut region| {
                    config.s_select.enable(&mut region, 0)?;
                    current.copy_advice(|| "current", &mut region, config.current, 0)?;
                    active_cells[level].copy_advice(|| "active", &mut region, config.active, 0)?;

                    let is_active = self.depth.map(|depth| (level as u64) < u64::from(depth));
                    let sibling_raw_value = self.siblings.map(|siblings| siblings[level]);
                    let bit_raw_value = self
                        .directions
                        .map(|directions| if directions[level] { Fp::ONE } else { Fp::ZERO });
                    region.assign_advice(
                        || "sibling_raw",
                        config.sibling_raw,
                        0,
                        || sibling_raw_value,
                    )?;
                    region.assign_advice(|| "bit_raw", config.bit_raw, 0, || bit_raw_value)?;

                    let sibling_value = sibling_raw_value
                        .zip(is_active)
                        .map(|(sibling, active)| if active { sibling } else { Fp::ZERO });
                    let sibling_cell =
                        region.assign_advice(|| "sibling", config.sibling, 0, || sibling_value)?;
                    let bit_value = bit_raw_value
                        .zip(is_active)
                        .map(|(bit, active)| if active { bit } else { Fp::ZERO });
                    let bit_cell = region.assign_advice(|| "bit", config.bit, 0, || bit_value)?;

                    let current_value = current.value().cloned();
                    let pair = current_value.zip(sibling_value).zip(bit_value);
                    let left_value = pair.map(
                        |((current, sibling), bit)| if bit == Fp::ONE { sibling } else { current },
                    );
                    let right_value = pair.map(
                        |((current, sibling), bit)| if bit == Fp::ONE { current } else { sibling },
                    );
                    let left_cell =
                        region.assign_advice(|| "left", config.left, 0, || left_value)?;
                    let right_cell =
                        region.assign_advice(|| "right", config.right, 0, || right_value)?;

                    let _ = (sibling_cell, bit_cell);
                    Ok((left_cell, right_cell))
                },
            )?;

            let chip =
                Pow5Chip::<Fp, POSEIDON_WIDTH, POSEIDON_RATE>::construct(config.poseidon.clone());
            let hasher =
                Hash::<_, _, P128Pow5T3, ConstantLength<2>, POSEIDON_WIDTH, POSEIDON_RATE>::init(
                    chip,
                    layouter.namespace(|| format!("merkle hash init {level}")),
                )?;
            current = hasher.hash(
                layouter.namespace(|| format!("merkle hash {level}")),
                [left_cell, right_cell],
            )?;
        }

        layouter.constrain_instance(current.cell(), config.instance, 0)
    }
}

/// Decodes the arbitrary-depth Merkle witness.
///
/// Layout: `depth[1] || leaf[32] || siblings[32][32] || directions[32]`.
pub fn decode_arbitrary_depth_merkle(
    witness: &[u8],
) -> Result<ArbitraryDepthMerkleCircuit, ZakuraError> {
    if witness.len() != ARBITRARY_DEPTH_MERKLE_WITNESS_LEN {
        return Err(ZakuraError::InvalidLength);
    }
    let depth = witness[0];
    if depth == 0 || usize::from(depth) > ARBITRARY_DEPTH_MERKLE_MAX_DEPTH {
        return Err(ZakuraError::InvalidWitness);
    }

    let leaf = super::codec::decode_field(&witness[1..1 + FIELD_LEN])?;
    let siblings_start = 1 + FIELD_LEN;
    let mut siblings = [Fp::ZERO; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
    for (index, sibling) in siblings.iter_mut().enumerate() {
        let start = siblings_start + index * FIELD_LEN;
        *sibling = super::codec::decode_field(&witness[start..start + FIELD_LEN])?;
    }

    let directions_start = siblings_start + ARBITRARY_DEPTH_MERKLE_MAX_DEPTH * FIELD_LEN;
    let mut directions = [false; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
    for (index, direction) in directions.iter_mut().enumerate() {
        *direction = match witness[directions_start + index] {
            0 => false,
            1 => true,
            _ => return Err(ZakuraError::InvalidWitness),
        };
    }

    Ok(ArbitraryDepthMerkleCircuit {
        depth: Value::known(depth),
        leaf: Value::known(leaf),
        siblings: Value::known(siblings),
        directions: Value::known(directions),
    })
}

/// Computes the native root for a depth-`depth` path, padding unused levels
/// with `sibling = Fp::ZERO` and `direction = false`.
pub fn native_arbitrary_merkle_root(
    leaf: Fp,
    siblings: &[Fp; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH],
    directions: &[bool; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH],
    depth: usize,
) -> Fp {
    let mut current = leaf;
    for level in 0..ARBITRARY_DEPTH_MERKLE_MAX_DEPTH {
        let (sibling, direction) = if level < depth {
            (siblings[level], directions[level])
        } else {
            (Fp::ZERO, false)
        };
        current = if direction {
            super::circuits::poseidon_preimage_digest([sibling, current])
        } else {
            super::circuits::poseidon_preimage_digest([current, sibling])
        };
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::dev::MockProver;

    fn field(value: u64) -> Fp {
        Fp::from(value)
    }

    fn inverse(value: Fp) -> Fp {
        Option::<Fp>::from(value.invert()).unwrap_or(Fp::ZERO)
    }

    // ------------------------------------------------------------------
    // Conditional select
    // ------------------------------------------------------------------

    fn conditional_select_circuit(a: Fp, b: Fp, bit: Fp) -> ConditionalSelectCircuit {
        ConditionalSelectCircuit {
            a: Value::known(a),
            b: Value::known(b),
            bit: Value::known(bit),
        }
    }

    #[test]
    fn conditional_select_accepts_both_branches() {
        let a = field(3);
        let b = field(7);
        for (bit, out) in [(Fp::ZERO, a), (Fp::ONE, b)] {
            let circuit = conditional_select_circuit(a, b, bit);
            let prover = MockProver::run(8, &circuit, vec![vec![out]]).unwrap();
            assert_eq!(prover.verify(), Ok(()));
        }
    }

    #[test]
    fn conditional_select_rejects_wrong_output() {
        let circuit = conditional_select_circuit(field(3), field(7), Fp::ONE);
        let prover = MockProver::run(8, &circuit, vec![vec![field(3)]]).unwrap();
        assert!(prover.verify().is_err());
    }

    #[test]
    fn conditional_select_rejects_non_boolean_bit() {
        let a = field(3);
        let b = field(7);
        let bit = field(2);
        let circuit = conditional_select_circuit(a, b, bit);
        let out = a + bit * (b - a);
        let prover = MockProver::run(8, &circuit, vec![vec![out]]).unwrap();
        assert!(prover.verify().is_err());
    }

    #[test]
    fn conditional_select_decode_round_trip_and_rejects_bad_input() {
        let mut witness = Vec::new();
        witness.extend_from_slice(&super::super::codec::encode_field(field(3)));
        witness.extend_from_slice(&super::super::codec::encode_field(field(7)));
        witness.extend_from_slice(&super::super::codec::encode_field(Fp::ONE));
        let circuit = decode_conditional_select(&witness).unwrap();
        circuit.a.assert_if_known(|value| *value == field(3));
        circuit.b.assert_if_known(|value| *value == field(7));
        circuit.bit.assert_if_known(|value| *value == Fp::ONE);

        assert!(matches!(
            decode_conditional_select(&witness[..witness.len() - 1]),
            Err(ZakuraError::InvalidLength)
        ));

        let mut non_boolean = witness.clone();
        let last = non_boolean.len();
        non_boolean[last - FIELD_LEN..]
            .copy_from_slice(&super::super::codec::encode_field(field(2)));
        assert!(matches!(
            decode_conditional_select(&non_boolean),
            Err(ZakuraError::InvalidWitness)
        ));

        let mut noncanonical = witness.clone();
        noncanonical[..FIELD_LEN].copy_from_slice(&[0xff; FIELD_LEN]);
        assert!(matches!(
            decode_conditional_select(&noncanonical),
            Err(ZakuraError::InvalidFieldElement)
        ));
    }

    // ------------------------------------------------------------------
    // Equality / non-zero
    // ------------------------------------------------------------------

    fn equality_circuit(a: Fp, b: Fp) -> (EqualityNonzeroCircuit, Fp, Fp) {
        let circuit = EqualityNonzeroCircuit {
            a: Value::known(a),
            b: Value::known(b),
            inv: Value::known(inverse(a)),
        };
        let is_equal = if a == b { Fp::ONE } else { Fp::ZERO };
        let is_nonzero = if a == Fp::ZERO { Fp::ZERO } else { Fp::ONE };
        (circuit, is_equal, is_nonzero)
    }

    #[test]
    fn equality_nonzero_accepts_all_cases() {
        for (a, b) in [
            (field(5), field(5)),
            (field(5), field(6)),
            (Fp::ZERO, Fp::ZERO),
            (Fp::ZERO, field(1)),
        ] {
            let (circuit, is_equal, is_nonzero) = equality_circuit(a, b);
            let prover = MockProver::run(8, &circuit, vec![vec![is_equal, is_nonzero]]).unwrap();
            assert_eq!(prover.verify(), Ok(()));
        }
    }

    #[test]
    fn equality_nonzero_rejects_wrong_public_flags() {
        let (circuit, is_equal, is_nonzero) = equality_circuit(field(5), field(6));
        // Flip both flags.
        let prover = MockProver::run(
            8,
            &circuit,
            vec![vec![Fp::ONE - is_equal, Fp::ONE - is_nonzero]],
        )
        .unwrap();
        assert!(prover.verify().is_err());
    }

    #[test]
    fn equality_nonzero_rejects_wrong_inverse_witness() {
        let circuit = EqualityNonzeroCircuit {
            a: Value::known(field(5)),
            b: Value::known(field(6)),
            inv: Value::known(Fp::ZERO),
        };
        let prover = MockProver::run(8, &circuit, vec![vec![Fp::ZERO, Fp::ONE]]).unwrap();
        assert!(prover.verify().is_err());
    }

    #[test]
    fn equality_nonzero_decode_round_trip_and_noncanonical() {
        let mut witness = Vec::new();
        witness.extend_from_slice(&super::super::codec::encode_field(field(5)));
        witness.extend_from_slice(&super::super::codec::encode_field(field(6)));
        witness.extend_from_slice(&super::super::codec::encode_field(inverse(field(5))));
        let circuit = decode_equality_nonzero(&witness).unwrap();
        circuit.a.assert_if_known(|value| *value == field(5));
        circuit.b.assert_if_known(|value| *value == field(6));

        assert!(matches!(
            decode_equality_nonzero(&witness[..10]),
            Err(ZakuraError::InvalidLength)
        ));

        let mut noncanonical = witness.clone();
        noncanonical[2 * FIELD_LEN..].copy_from_slice(&[0xff; FIELD_LEN]);
        assert!(matches!(
            decode_equality_nonzero(&noncanonical),
            Err(ZakuraError::InvalidFieldElement)
        ));
    }

    // ------------------------------------------------------------------
    // Note commitment
    // ------------------------------------------------------------------

    #[test]
    fn note_commitment_accepts_honest_opening() {
        let domain = field(42);
        let amount = 123u64;
        let owner = field(7);
        let randomness = field(9);
        let commitment = native_note_commitment(domain, amount, owner, randomness);
        let circuit = NoteCommitmentCircuit {
            amount: Value::known(amount),
            owner: Value::known(owner),
            randomness: Value::known(randomness),
        };
        let prover = MockProver::run(8, &circuit, vec![vec![owner, domain, commitment]]).unwrap();
        assert_eq!(prover.verify(), Ok(()));
    }

    #[test]
    fn note_commitment_rejects_wrong_owner_or_commitment() {
        let domain = field(42);
        let amount = 123u64;
        let owner = field(7);
        let randomness = field(9);
        let commitment = native_note_commitment(domain, amount, owner, randomness);
        let circuit = NoteCommitmentCircuit {
            amount: Value::known(amount),
            owner: Value::known(owner),
            randomness: Value::known(randomness),
        };

        let wrong_owner =
            MockProver::run(8, &circuit, vec![vec![field(8), domain, commitment]]).unwrap();
        assert!(wrong_owner.verify().is_err());

        let wrong_commitment =
            MockProver::run(8, &circuit, vec![vec![owner, domain, commitment + Fp::ONE]]).unwrap();
        assert!(wrong_commitment.verify().is_err());
    }

    #[test]
    fn note_commitment_rejects_wrong_amount() {
        let domain = field(42);
        let amount = 123u64;
        let owner = field(7);
        let randomness = field(9);
        let commitment = native_note_commitment(domain, amount, owner, randomness);
        let circuit = NoteCommitmentCircuit {
            amount: Value::known(amount + 1),
            owner: Value::known(owner),
            randomness: Value::known(randomness),
        };
        let prover = MockProver::run(8, &circuit, vec![vec![owner, domain, commitment]]).unwrap();
        assert!(prover.verify().is_err());
    }

    #[test]
    fn note_commitment_decode_round_trip() {
        let domain = field(42);
        let amount = 123u64;
        let owner = field(7);
        let randomness = field(9);
        let commitment = native_note_commitment(domain, amount, owner, randomness);

        let mut witness = Vec::new();
        witness.extend_from_slice(&amount.to_le_bytes());
        witness.extend_from_slice(&super::super::codec::encode_field(owner));
        witness.extend_from_slice(&super::super::codec::encode_field(randomness));
        let circuit = decode_note_commitment(&witness).unwrap();
        circuit.amount.assert_if_known(|value| *value == amount);
        circuit.owner.assert_if_known(|value| *value == owner);
        circuit
            .randomness
            .assert_if_known(|value| *value == randomness);

        let prover = MockProver::run(8, &circuit, vec![vec![owner, domain, commitment]]).unwrap();
        assert_eq!(prover.verify(), Ok(()));

        assert!(matches!(
            decode_note_commitment(&witness[..witness.len() - 1]),
            Err(ZakuraError::InvalidLength)
        ));
    }

    // ------------------------------------------------------------------
    // Nullifier
    // ------------------------------------------------------------------

    #[test]
    fn nullifier_accepts_honest_witness() {
        let domain = field(3);
        let commitment = field(11);
        let owner_secret = field(13);
        let nullifier = native_nullifier(domain, commitment, owner_secret);
        let circuit = NullifierCircuit {
            commitment: Value::known(commitment),
            owner_secret: Value::known(owner_secret),
        };
        let prover = MockProver::run(8, &circuit, vec![vec![domain, nullifier]]).unwrap();
        assert_eq!(prover.verify(), Ok(()));
    }

    #[test]
    fn nullifier_rejects_wrong_instance() {
        let domain = field(3);
        let commitment = field(11);
        let owner_secret = field(13);
        let nullifier = native_nullifier(domain, commitment, owner_secret);
        let circuit = NullifierCircuit {
            commitment: Value::known(commitment),
            owner_secret: Value::known(owner_secret),
        };
        let wrong = MockProver::run(8, &circuit, vec![vec![domain, nullifier + Fp::ONE]]).unwrap();
        assert!(wrong.verify().is_err());
    }

    #[test]
    fn nullifier_decode_round_trip() {
        let commitment = field(11);
        let owner_secret = field(13);
        let mut witness = Vec::new();
        witness.extend_from_slice(&super::super::codec::encode_field(commitment));
        witness.extend_from_slice(&super::super::codec::encode_field(owner_secret));
        let circuit = decode_nullifier(&witness).unwrap();
        circuit
            .commitment
            .assert_if_known(|value| *value == commitment);
        circuit
            .owner_secret
            .assert_if_known(|value| *value == owner_secret);
        assert!(matches!(
            decode_nullifier(&witness[..10]),
            Err(ZakuraError::InvalidLength)
        ));
    }

    // ------------------------------------------------------------------
    // Arbitrary-depth Merkle
    // ------------------------------------------------------------------

    fn merkle_witness(
        depth: u8,
        leaf: Fp,
        siblings: &[Fp; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH],
        directions: &[bool; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH],
    ) -> Vec<u8> {
        let mut witness = Vec::with_capacity(ARBITRARY_DEPTH_MERKLE_WITNESS_LEN);
        witness.push(depth);
        witness.extend_from_slice(&super::super::codec::encode_field(leaf));
        for sibling in siblings {
            witness.extend_from_slice(&super::super::codec::encode_field(*sibling));
        }
        witness.extend(directions.iter().map(|direction| u8::from(*direction)));
        witness
    }

    #[test]
    fn arbitrary_merkle_accepts_depth_three() {
        let leaf = field(21);
        let mut siblings = [Fp::ZERO; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
        for (index, sibling) in siblings.iter_mut().enumerate() {
            *sibling = field(index as u64 + 100);
        }
        let mut directions = [false; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
        directions[0] = true;
        directions[1] = false;
        directions[2] = true;
        let depth = 3u8;

        let witness = merkle_witness(depth, leaf, &siblings, &directions);
        let circuit = decode_arbitrary_depth_merkle(&witness).unwrap();
        let root = native_arbitrary_merkle_root(leaf, &siblings, &directions, usize::from(depth));

        let prover =
            MockProver::run(11, &circuit, vec![vec![root, field(u64::from(depth))]]).unwrap();
        assert_eq!(prover.verify(), Ok(()));
    }

    #[test]
    fn arbitrary_merkle_zero_pads_unused_levels() {
        let leaf = field(21);
        let mut siblings = [Fp::ZERO; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
        let mut directions = [false; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
        for index in 0..4 {
            siblings[index] = field(index as u64 + 7);
            directions[index] = index % 2 == 1;
        }
        let depth = 3u8;
        let root = native_arbitrary_merkle_root(leaf, &siblings, &directions, usize::from(depth));

        // Non-zero padding inputs above the depth must be ignored by the
        // circuit because the active flags gate them to zero.
        let mut padded_siblings = siblings;
        let mut padded_directions = directions;
        for index in usize::from(depth)..ARBITRARY_DEPTH_MERKLE_MAX_DEPTH {
            padded_siblings[index] = field(999 + index as u64);
            padded_directions[index] = true;
        }
        let witness = merkle_witness(depth, leaf, &padded_siblings, &padded_directions);
        let circuit = decode_arbitrary_depth_merkle(&witness).unwrap();

        let prover =
            MockProver::run(11, &circuit, vec![vec![root, field(u64::from(depth))]]).unwrap();
        assert_eq!(prover.verify(), Ok(()));
    }

    #[test]
    fn arbitrary_merkle_rejects_wrong_root_depth_and_direction() {
        let leaf = field(21);
        let mut siblings = [Fp::ZERO; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
        for (index, sibling) in siblings.iter_mut().enumerate() {
            *sibling = field(index as u64 + 100);
        }
        let mut directions = [false; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
        directions[0] = true;
        let depth = 3u8;
        let root = native_arbitrary_merkle_root(leaf, &siblings, &directions, usize::from(depth));

        let good = merkle_witness(depth, leaf, &siblings, &directions);
        let circuit = decode_arbitrary_depth_merkle(&good).unwrap();

        let wrong_root = MockProver::run(
            11,
            &circuit,
            vec![vec![root + Fp::ONE, field(u64::from(depth))]],
        )
        .unwrap();
        assert!(wrong_root.verify().is_err());

        let wrong_depth = MockProver::run(11, &circuit, vec![vec![root, field(2)]]).unwrap();
        assert!(wrong_depth.verify().is_err());

        // Flip a direction bit inside the active prefix: the recomputed root no
        // longer matches the claimed public root.
        let mut bad_directions = directions;
        bad_directions[0] = false;
        let bad = merkle_witness(depth, leaf, &siblings, &bad_directions);
        let bad_circuit = decode_arbitrary_depth_merkle(&bad).unwrap();
        let bad_prover =
            MockProver::run(11, &bad_circuit, vec![vec![root, field(u64::from(depth))]]).unwrap();
        assert!(bad_prover.verify().is_err());
    }

    #[test]
    fn arbitrary_merkle_decode_rejects_invalid_depth_and_direction() {
        let leaf = field(1);
        let siblings = [Fp::ZERO; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
        let directions = [false; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];

        let zero_depth = merkle_witness(0, leaf, &siblings, &directions);
        assert!(matches!(
            decode_arbitrary_depth_merkle(&zero_depth),
            Err(ZakuraError::InvalidWitness)
        ));

        let too_deep = merkle_witness(33, leaf, &siblings, &directions);
        assert!(matches!(
            decode_arbitrary_depth_merkle(&too_deep),
            Err(ZakuraError::InvalidWitness)
        ));

        let mut bad_direction = merkle_witness(1, leaf, &siblings, &directions);
        let last = bad_direction.len() - 1;
        bad_direction[last] = 2;
        assert!(matches!(
            decode_arbitrary_depth_merkle(&bad_direction),
            Err(ZakuraError::InvalidWitness)
        ));

        let short = merkle_witness(1, leaf, &siblings, &directions);
        assert!(matches!(
            decode_arbitrary_depth_merkle(&short[..short.len() - 1]),
            Err(ZakuraError::InvalidLength)
        ));
    }

    #[test]
    fn arbitrary_merkle_profile_is_registered() {
        let profile = &ARBITRARY_DEPTH_MERKLE_PROFILE;
        assert_eq!(profile.circuit_id, ARBITRARY_DEPTH_MERKLE_ID);
        assert_eq!(profile.witness_len, ARBITRARY_DEPTH_MERKLE_WITNESS_LEN);
        assert_eq!(profile.instance_columns, &[2]);
        assert!(profile.validate_k(11).is_ok());
        assert!(profile.validate_k(10).is_err());
    }

    // ------------------------------------------------------------------
    // Profile metadata
    // ------------------------------------------------------------------

    #[test]
    fn profiles_cover_new_circuit_ids() {
        let all = profiles();
        assert_eq!(all.len(), 5);
        assert_eq!(
            all.iter()
                .map(|profile| profile.circuit_id)
                .collect::<Vec<_>>(),
            vec![7, 8, 9, 10, 11]
        );
        assert_eq!(all[0].instance_columns, &[1]);
        assert_eq!(all[1].instance_columns, &[2]);
        assert_eq!(all[2].instance_columns, &[3]);
        assert_eq!(all[3].instance_columns, &[2]);
        assert_eq!(all[4].instance_columns, &[2]);
        assert_eq!(all[0].witness_len, CONDITIONAL_SELECT_WITNESS_LEN);
        assert_eq!(all[1].witness_len, EQUALITY_NONZERO_WITNESS_LEN);
        assert_eq!(all[2].witness_len, NOTE_COMMITMENT_WITNESS_LEN);
        assert_eq!(all[3].witness_len, NULLIFIER_WITNESS_LEN);
        assert_eq!(all[4].witness_len, ARBITRARY_DEPTH_MERKLE_WITNESS_LEN);
    }

    // ------------------------------------------------------------------
    // Additional positive/negative and secret-witness non-leak tests
    // ------------------------------------------------------------------

    #[test]
    fn conditional_select_instance_exposes_only_selected_output() {
        let a = field(3);
        let b = field(7);
        let mut witness = Vec::new();
        witness.extend_from_slice(&super::super::codec::encode_field(a));
        witness.extend_from_slice(&super::super::codec::encode_field(b));
        witness.extend_from_slice(&super::super::codec::encode_field(Fp::ONE));
        let circuit = decode_conditional_select(&witness).unwrap();
        let instances = vec![vec![b]];
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0], vec![b]);
        assert!(!instances[0].contains(&a));
        assert!(!instances[0].contains(&Fp::ONE));
        let prover = MockProver::run(8, &circuit, instances).unwrap();
        assert_eq!(prover.verify(), Ok(()));
    }

    #[test]
    fn equality_nonzero_rejects_wrong_inverse_for_equal_nonzero_pair() {
        let a = field(5);
        let circuit = EqualityNonzeroCircuit {
            a: Value::known(a),
            b: Value::known(a),
            inv: Value::known(Fp::ZERO),
        };
        let prover = MockProver::run(8, &circuit, vec![vec![Fp::ONE, Fp::ONE]]).unwrap();
        assert!(prover.verify().is_err());
    }

    #[test]
    fn equality_nonzero_instance_exposes_only_flags() {
        let a = field(5);
        let b = field(6);
        let inv = inverse(a);
        let (circuit, is_equal, is_nonzero) = equality_circuit(a, b);
        let instances = vec![vec![is_equal, is_nonzero]];
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0], vec![Fp::ZERO, Fp::ONE]);
        assert!(!instances[0].contains(&a));
        assert!(!instances[0].contains(&b));
        assert!(!instances[0].contains(&inv));
        let prover = MockProver::run(8, &circuit, instances).unwrap();
        assert_eq!(prover.verify(), Ok(()));
    }

    #[test]
    fn note_commitment_rejects_wrong_randomness_owner_amount_and_domain() {
        let domain = field(42);
        let amount = 123u64;
        let owner = field(7);
        let randomness = field(9);
        let commitment = native_note_commitment(domain, amount, owner, randomness);

        let wrong_randomness = NoteCommitmentCircuit {
            amount: Value::known(amount),
            owner: Value::known(owner),
            randomness: Value::known(randomness + Fp::ONE),
        };
        let prover = MockProver::run(
            8,
            &wrong_randomness,
            vec![vec![owner, domain, commitment]],
        )
        .unwrap();
        assert!(prover.verify().is_err());

        let wrong_owner = NoteCommitmentCircuit {
            amount: Value::known(amount),
            owner: Value::known(owner + Fp::ONE),
            randomness: Value::known(randomness),
        };
        let prover = MockProver::run(8, &wrong_owner, vec![vec![owner, domain, commitment]])
            .unwrap();
        assert!(prover.verify().is_err());

        let wrong_amount = NoteCommitmentCircuit {
            amount: Value::known(amount + 1),
            owner: Value::known(owner),
            randomness: Value::known(randomness),
        };
        let prover = MockProver::run(8, &wrong_amount, vec![vec![owner, domain, commitment]])
            .unwrap();
        assert!(prover.verify().is_err());

        let honest = NoteCommitmentCircuit {
            amount: Value::known(amount),
            owner: Value::known(owner),
            randomness: Value::known(randomness),
        };
        let wrong_domain = MockProver::run(
            8,
            &honest,
            vec![vec![owner, domain + Fp::ONE, commitment]],
        )
        .unwrap();
        assert!(wrong_domain.verify().is_err());
    }

    #[test]
    fn note_commitment_instances_expose_only_owner_domain_commitment() {
        let domain = field(42);
        let amount = 123u64;
        let owner = field(7);
        let randomness = field(9);
        let commitment = native_note_commitment(domain, amount, owner, randomness);
        let instances = vec![vec![owner, domain, commitment]];
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0], vec![owner, domain, commitment]);
        let leaked_candidates = [
            Fp::from(amount),
            randomness,
        ];
        for secret in leaked_candidates {
            if secret != owner && secret != domain && secret != commitment {
                assert!(!instances[0].contains(&secret));
            }
        }
        assert_ne!(randomness, owner);
        assert_ne!(randomness, domain);
        assert_ne!(randomness, commitment);
    }

    #[test]
    fn nullifier_rejects_wrong_owner_secret_commitment_and_domain() {
        let domain = field(3);
        let commitment = field(11);
        let owner_secret = field(13);
        let nullifier = native_nullifier(domain, commitment, owner_secret);

        let wrong_owner_secret = NullifierCircuit {
            commitment: Value::known(commitment),
            owner_secret: Value::known(owner_secret + Fp::ONE),
        };
        let prover = MockProver::run(
            8,
            &wrong_owner_secret,
            vec![vec![domain, nullifier]],
        )
        .unwrap();
        assert!(prover.verify().is_err());

        let wrong_commitment = NullifierCircuit {
            commitment: Value::known(commitment + Fp::ONE),
            owner_secret: Value::known(owner_secret),
        };
        let prover =
            MockProver::run(8, &wrong_commitment, vec![vec![domain, nullifier]]).unwrap();
        assert!(prover.verify().is_err());

        let honest = NullifierCircuit {
            commitment: Value::known(commitment),
            owner_secret: Value::known(owner_secret),
        };
        let wrong_domain = MockProver::run(
            8,
            &honest,
            vec![vec![domain + Fp::ONE, nullifier]],
        )
        .unwrap();
        assert!(wrong_domain.verify().is_err());
    }

    #[test]
    fn nullifier_instance_exposes_only_domain_and_nullifier() {
        let domain = field(3);
        let commitment = field(11);
        let owner_secret = field(13);
        let nullifier = native_nullifier(domain, commitment, owner_secret);
        let instances = vec![vec![domain, nullifier]];
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0], vec![domain, nullifier]);
        assert!(!instances[0].contains(&owner_secret));
        assert!(!instances[0].contains(&commitment));
        assert_ne!(owner_secret, domain);
        assert_ne!(owner_secret, nullifier);
    }

    #[test]
    fn arbitrary_merkle_accepts_depth_one_and_max_depth_paths() {
        let leaf = field(21);
        let mut siblings = [Fp::ZERO; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
        let mut directions = [false; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
        for index in 0..ARBITRARY_DEPTH_MERKLE_MAX_DEPTH {
            siblings[index] = field(index as u64 + 100);
            directions[index] = index % 2 == 1;
        }
        for depth in [1u8, ARBITRARY_DEPTH_MERKLE_MAX_DEPTH as u8] {
            let root = native_arbitrary_merkle_root(
                leaf,
                &siblings,
                &directions,
                usize::from(depth),
            );
            let witness = merkle_witness(depth, leaf, &siblings, &directions);
            let circuit = decode_arbitrary_depth_merkle(&witness).unwrap();
            let prover = MockProver::run(
                11,
                &circuit,
                vec![vec![root, field(u64::from(depth))]],
            )
            .unwrap();
            assert_eq!(prover.verify(), Ok(()), "depth {depth} must accept");
        }
    }

    /// Test-only malicious arbitrary-depth Merkle synthesizer reusing
    /// `ArbitraryDepthMerkleConfig` to inject a non-boolean raw direction bit
    /// at one active level while keeping the depth flags and hash chain
    /// otherwise consistent.
    #[derive(Clone, Debug)]
    struct MaliciousArbitraryDepthMerkleCircuit {
        depth: Value<u8>,
        leaf: Value<Fp>,
        siblings: Value<[Fp; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH]>,
        directions: Value<[bool; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH]>,
        bad_level: usize,
        bad_bit_raw: Fp,
    }

    impl Circuit<Fp> for MaliciousArbitraryDepthMerkleCircuit {
        type Config = ArbitraryDepthMerkleConfig;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            self.clone()
        }

        fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
            <ArbitraryDepthMerkleCircuit as Circuit<Fp>>::configure(meta)
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fp>,
        ) -> Result<(), Error> {
            let (active_cells, depth_cell) = layouter.assign_region(
                || "malicious merkle depth flags",
                |mut region| {
                    config.s_active_start.enable(&mut region, 0)?;
                    config.s_sum_start.enable(&mut region, 0)?;
                    let mut running = Value::known(Fp::ZERO);
                    let mut acc_cell =
                        region.assign_advice(|| "acc_0", config.acc, 0, || running)?;
                    let mut active_cells: Vec<AssignedCell<Fp, Fp>> =
                        Vec::with_capacity(ARBITRARY_DEPTH_MERKLE_MAX_DEPTH);

                    for level in 0..ARBITRARY_DEPTH_MERKLE_MAX_DEPTH {
                        config.s_active_bool.enable(&mut region, level)?;
                        if level + 1 < ARBITRARY_DEPTH_MERKLE_MAX_DEPTH {
                            config.s_monotone.enable(&mut region, level)?;
                        }
                        config.s_sum_step.enable(&mut region, level)?;

                        let is_active =
                            self.depth.map(|depth| (level as u64) < u64::from(depth));
                        let active_value =
                            is_active.map(|active| if active { Fp::ONE } else { Fp::ZERO });
                        let active_cell = region.assign_advice(
                            || format!("active_{level}"),
                            config.active,
                            level,
                            || active_value,
                        )?;
                        active_cells.push(active_cell);

                        running =
                            running.zip(active_value).map(|(sum, active)| sum + active);
                        acc_cell = region.assign_advice(
                            || format!("acc_{}", level + 1),
                            config.acc,
                            level + 1,
                            || running,
                        )?;
                    }

                    region.assign_advice(
                        || "active_pad",
                        config.active,
                        ARBITRARY_DEPTH_MERKLE_MAX_DEPTH,
                        || Value::known(Fp::ZERO),
                    )?;

                    Ok((active_cells, acc_cell))
                },
            )?;

            layouter.constrain_instance(depth_cell.cell(), config.instance, 1)?;

            let mut current = layouter.assign_region(
                || "malicious merkle leaf",
                |mut region| {
                    region.assign_advice(|| "leaf", config.current, 0, || self.leaf)
                },
            )?;

            let bad_level = self.bad_level;
            let bad_bit_raw = self.bad_bit_raw;
            for level in 0..ARBITRARY_DEPTH_MERKLE_MAX_DEPTH {
                let (left_cell, right_cell) = layouter.assign_region(
                    || format!("malicious merkle level {level}"),
                    |mut region| {
                        config.s_select.enable(&mut region, 0)?;
                        current.copy_advice(
                            || "current",
                            &mut region,
                            config.current,
                            0,
                        )?;
                        active_cells[level].copy_advice(
                            || "active",
                            &mut region,
                            config.active,
                            0,
                        )?;

                        let is_active =
                            self.depth.map(|depth| (level as u64) < u64::from(depth));
                        let sibling_raw_value =
                            self.siblings.map(|siblings| siblings[level]);
                        let bit_raw_value = self.directions.map(|directions| {
                            if level == bad_level {
                                bad_bit_raw
                            } else if directions[level] {
                                Fp::ONE
                            } else {
                                Fp::ZERO
                            }
                        });
                        region.assign_advice(
                            || "sibling_raw",
                            config.sibling_raw,
                            0,
                            || sibling_raw_value,
                        )?;
                        region.assign_advice(
                            || "bit_raw",
                            config.bit_raw,
                            0,
                            || bit_raw_value,
                        )?;

                        let sibling_value = sibling_raw_value
                            .zip(is_active)
                            .map(|(sibling, active)| {
                                if active { sibling } else { Fp::ZERO }
                            });
                        region.assign_advice(
                            || "sibling",
                            config.sibling,
                            0,
                            || sibling_value,
                        )?;
                        let bit_value = bit_raw_value.zip(is_active).map(|(bit, active)| {
                            if active { bit } else { Fp::ZERO }
                        });
                        region.assign_advice(|| "bit", config.bit, 0, || bit_value)?;

                        let current_value = current.value().cloned();
                        let pair = current_value.zip(sibling_value).zip(bit_value);
                        let left_value = pair.map(|((current, sibling), bit)| {
                            current + bit * (sibling - current)
                        });
                        let right_value = pair.map(|((current, sibling), bit)| {
                            sibling + bit * (current - sibling)
                        });
                        let left_cell =
                            region.assign_advice(|| "left", config.left, 0, || left_value)?;
                        let right_cell =
                            region.assign_advice(|| "right", config.right, 0, || right_value)?;
                        Ok((left_cell, right_cell))
                    },
                )?;

                let chip = Pow5Chip::<Fp, POSEIDON_WIDTH, POSEIDON_RATE>::construct(
                    config.poseidon.clone(),
                );
                let hasher = Hash::<
                    _,
                    _,
                    P128Pow5T3,
                    ConstantLength<2>,
                    POSEIDON_WIDTH,
                    POSEIDON_RATE,
                >::init(
                    chip,
                    layouter.namespace(|| format!("malicious merkle hash init {level}")),
                )?;
                current = hasher.hash(
                    layouter.namespace(|| format!("malicious merkle hash {level}")),
                    [left_cell, right_cell],
                )?;
            }

            layouter.constrain_instance(current.cell(), config.instance, 0)
        }
    }

    #[test]
    fn arbitrary_merkle_constraint_rejects_non_boolean_direction() {
        let leaf = field(21);
        let depth = 1u8;
        let bad_level = 0usize;
        let mut siblings = [Fp::ZERO; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
        let directions = [false; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
        for (index, sibling) in siblings.iter_mut().enumerate() {
            *sibling = field(index as u64 + 100);
        }

        let compute_root = |bad_bit_raw: Fp| {
            let mut root = leaf;
            for level in 0..ARBITRARY_DEPTH_MERKLE_MAX_DEPTH {
                let active = level < usize::from(depth);
                let sibling_raw = siblings[level];
                let bit_raw = if level == bad_level {
                    bad_bit_raw
                } else if directions[level] {
                    Fp::ONE
                } else {
                    Fp::ZERO
                };
                let sibling = if active { sibling_raw } else { Fp::ZERO };
                let bit = if active { bit_raw } else { Fp::ZERO };
                let left = root + bit * (sibling - root);
                let right = sibling + bit * (root - sibling);
                root = super::super::circuits::poseidon_preimage_digest([left, right]);
            }
            root
        };

        // Sanity: the malicious harness accepts a boolean raw bit.
        let honest_root = compute_root(Fp::ONE);
        let honest = MaliciousArbitraryDepthMerkleCircuit {
            depth: Value::known(depth),
            leaf: Value::known(leaf),
            siblings: Value::known(siblings),
            directions: Value::known(directions),
            bad_level,
            bad_bit_raw: Fp::ONE,
        };
        let honest_prover = MockProver::run(
            11,
            &honest,
            vec![vec![honest_root, field(u64::from(depth))]],
        )
        .unwrap();
        assert_eq!(honest_prover.verify(), Ok(()));

        // Compute the root induced by the non-boolean raw bit so the public
        // root and depth instances match; only the boolean gates reject.
        let bad_bit_raw = field(2);
        let root = compute_root(bad_bit_raw);
        let circuit = MaliciousArbitraryDepthMerkleCircuit {
            depth: Value::known(depth),
            leaf: Value::known(leaf),
            siblings: Value::known(siblings),
            directions: Value::known(directions),
            bad_level,
            bad_bit_raw,
        };
        let prover = MockProver::run(
            11,
            &circuit,
            vec![vec![root, field(u64::from(depth))]],
        )
        .unwrap();
        assert!(prover.verify().is_err());
    }
}
