//! Experimental one-phase Bulletproofs over a locally approved R1CS.
//!
//! This is the single current Bulletproofs R1CS profile. The wire format uses
//! u32 indices and distinguishes linear constraints from multiplication
//! constraints so purely linear equations do not consume multiplication gates.
use bulletproofs::{
    BulletproofGens, PedersenGens,
    r1cs::{ConstraintSystem, LinearCombination, Prover, R1CSProof, Variable, Verifier},
};
use curve25519_dalek::{ristretto::CompressedRistretto, scalar::Scalar};
use merlin::Transcript;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// The single current proof-system label. Do not add generation suffixes.
pub const PROFILE: &[u8] = b"bulletproofs-r1cs-ristretto255";
/// Fixed generator manifest. Capacity is part of the profile, not the circuit.
pub const GENERATOR_PROFILE: &[u8] =
    b"zkcrypto-bulletproofs-5.0.1/ristretto255/pedersen-default/gens-sha3-chain/max-65536/parties-1";
/// Wire format revision for both the circuit artifact and the proof envelope.
pub const SPEC_REVISION: u16 = 2;
pub const PROOF_SYSTEM_VERSION: u64 = 2;

pub const MAX_PUBLIC_INPUTS: usize = 128;
pub const MAX_WITNESS: usize = 65536;
pub const MAX_COMMITTED: usize = 64;
pub const MAX_CONSTRAINTS: usize = 65536;
pub const MAX_GATES: usize = 65536;
pub const MAX_CIRCUIT_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_TOTAL_TERMS: usize = 800_000;
pub const MAX_LC_TERMS: usize = 65536;
pub const MAX_CONTEXT_BYTES: usize = 1024;
const MAX_ROUNDS: usize = 16;
pub const MAX_BODY_BYTES: usize = 1 + (13 + 2 * MAX_ROUNDS) * 32;

const CIRCUIT_MAGIC: &[u8; 5] = b"BPR1C";
const PROOF_MAGIC: &[u8; 5] = b"BPR1P";
const INSPECT_MAGIC: &[u8; 5] = b"BPR1I";
pub const CIRCUIT_HEADER_BYTES: usize = 5 + 2 + 4 * 4;
pub const PROOF_HEADER_BYTES: usize = 5 + 2 + 32 + 4 + 4;
pub const INSPECT_BYTES: usize = 5 + 2 + 32 + 13 * 4;
pub const MAX_PROOF_BYTES: usize = PROOF_HEADER_BYTES + MAX_BODY_BYTES + MAX_COMMITTED * 32;

const TAG_LINEAR: u8 = 0;
const TAG_MULTIPLY: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Error {
    Encoding = -1,
    Limit = -2,
    Count = -3,
    Unsatisfied = -4,
    Randomness = -5,
    Internal = -6,
    Buffer = -7,
}

type Result<T> = std::result::Result<T, Error>;
type ScalarBytes = [u8; 32];

pub struct PublicInputs<'a>(pub &'a [u8]);
pub struct Witness<'a>(pub &'a [u8]);
pub struct Blindings<'a>(pub &'a [u8]);
pub struct Proof<'a>(pub &'a [u8]);
pub struct Commitments<'a>(pub &'a [u8]);

pub type Combination = Vec<(u32, Scalar)>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Constraint {
    Linear(Combination),
    Multiply([Combination; 3]),
}

pub struct CircuitDefinition {
    id: [u8; 32],
    public: usize,
    witness: usize,
    committed: usize,
    constraints: Vec<Constraint>,
    linear_constraints: usize,
    multiply_constraints: usize,
    total_terms: usize,
    actual_gates: usize,
    circuit_bytes: usize,
}

/// Public resource policy for the single current profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub public_inputs: usize,
    pub witness: usize,
    pub committed: usize,
    pub constraints: usize,
    pub actual_gates: usize,
    pub circuit_bytes: usize,
    pub total_terms: usize,
    pub lc_terms: usize,
    pub context_bytes: usize,
}

impl Limits {
    pub const fn current() -> Self {
        Self {
            public_inputs: MAX_PUBLIC_INPUTS,
            witness: MAX_WITNESS,
            committed: MAX_COMMITTED,
            constraints: MAX_CONSTRAINTS,
            actual_gates: MAX_GATES,
            circuit_bytes: MAX_CIRCUIT_BYTES,
            total_terms: MAX_TOTAL_TERMS,
            lc_terms: MAX_LC_TERMS,
            context_bytes: MAX_CONTEXT_BYTES,
        }
    }
}

/// Public metadata returned by the inspect APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspect {
    pub circuit_id: [u8; 32],
    pub spec_revision: u16,
    pub public_inputs: u32,
    pub witness: u32,
    pub committed: u32,
    pub constraints: u32,
    pub linear_constraints: u32,
    pub multiply_constraints: u32,
    pub total_terms: u32,
    pub actual_gates: u32,
    pub padded_gates: u32,
    pub proof_body_len: u32,
    pub proof_len: u32,
    pub generator_bytes: u32,
    pub circuit_bytes: u32,
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (prefix, rest) = input.split_at_checked(len).ok_or(Error::Encoding)?;
    *input = rest;
    Ok(prefix)
}

fn read_u16(input: &mut &[u8]) -> Result<u16> {
    Ok(u16::from_le_bytes(take(input, 2)?.try_into().unwrap()))
}

fn read_u32(input: &mut &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(take(input, 4)?.try_into().unwrap()))
}

fn scalar(bytes: &[u8]) -> Result<Scalar> {
    let bytes = Zeroizing::new(ScalarBytes::try_from(bytes).map_err(|_| Error::Encoding)?);
    Option::from(Scalar::from_canonical_bytes(*bytes)).ok_or(Error::Encoding)
}

fn check_point(bytes: &[u8]) -> Result<()> {
    let point = CompressedRistretto(bytes.try_into().map_err(|_| Error::Encoding)?);
    if point.as_bytes() == &[0; 32] || point.decompress().is_none() {
        return Err(Error::Encoding);
    }
    Ok(())
}

pub fn validate_public_inputs(inputs: PublicInputs<'_>) -> Result<()> {
    validate_elements(inputs.0, MAX_PUBLIC_INPUTS, |bytes| {
        scalar(bytes).map(|_| ())
    })
}

pub fn validate_commitments(commitments: Commitments<'_>) -> Result<()> {
    validate_elements(commitments.0, MAX_COMMITTED, check_point)
}

fn validate_elements(
    bytes: &[u8],
    limit: usize,
    check: impl Fn(&[u8]) -> Result<()>,
) -> Result<()> {
    if bytes.len() > limit * 32 {
        return Err(Error::Limit);
    }
    if bytes.len() % 32 != 0 {
        return Err(Error::Encoding);
    }
    bytes.chunks_exact(32).try_for_each(check)
}

fn checked_add(left: usize, right: usize) -> Result<usize> {
    left.checked_add(right).ok_or(Error::Limit)
}

fn append_scalar(output: &mut Vec<u8>, value: Scalar) {
    output.extend_from_slice(&value.to_bytes());
}

fn append_combination(output: &mut Vec<u8>, terms: &Combination) {
    output.extend_from_slice(&(terms.len() as u32).to_le_bytes());
    for (index, coefficient) in terms {
        output.extend_from_slice(&index.to_le_bytes());
        append_scalar(output, *coefficient);
    }
}

/// Builds canonical circuit artifacts. Linear combinations are normalized by
/// sorting indices and folding duplicate terms before encoding.
#[derive(Debug, Clone, Default)]
pub struct CircuitBuilder {
    public: u32,
    witness: u32,
    committed: u32,
    constraints: Vec<Constraint>,
    total_terms: usize,
}

impl CircuitBuilder {
    pub fn new(public: u32, witness: u32, committed: u32) -> Result<Self> {
        if public as usize > MAX_PUBLIC_INPUTS
            || witness as usize > MAX_WITNESS
            || committed as usize > MAX_COMMITTED
            || committed > witness
        {
            return Err(Error::Limit);
        }
        Ok(Self {
            public,
            witness,
            committed,
            constraints: Vec::new(),
            total_terms: 0,
        })
    }

    pub fn public_count(&self) -> u32 {
        self.public
    }

    pub fn witness_count(&self) -> u32 {
        self.witness
    }

    pub fn committed_count(&self) -> u32 {
        self.committed
    }

    /// Variable 0 is the constant one, followed by public inputs and witness.
    pub fn constant(&self) -> u32 {
        0
    }

    pub fn public(&self, index: u32) -> Result<u32> {
        if index >= self.public {
            return Err(Error::Count);
        }
        Ok(1 + index)
    }

    pub fn witness(&self, index: u32) -> Result<u32> {
        if index >= self.witness {
            return Err(Error::Count);
        }
        Ok(1 + self.public + index)
    }

    fn normalize(&self, terms: &[(u32, Scalar)]) -> Result<Combination> {
        let max_index = 1 + self.public as usize + self.witness as usize;
        let mut sorted = Vec::with_capacity(terms.len());
        for &(index, coefficient) in terms {
            if index as usize >= max_index {
                return Err(Error::Count);
            }
            if coefficient != Scalar::ZERO {
                sorted.push((index, coefficient));
            }
        }
        sorted.sort_by_key(|&(index, _)| index);
        let mut normalized: Combination = Vec::with_capacity(sorted.len());
        for (index, coefficient) in sorted {
            match normalized.last_mut() {
                Some((last_index, last_coefficient)) if *last_index == index => {
                    *last_coefficient += coefficient;
                    if *last_coefficient == Scalar::ZERO {
                        normalized.pop();
                    }
                }
                _ => normalized.push((index, coefficient)),
            }
        }
        if normalized.len() > MAX_LC_TERMS {
            return Err(Error::Limit);
        }
        Ok(normalized)
    }

    fn push(&mut self, constraint: Constraint) -> Result<&mut Self> {
        let terms = match &constraint {
            Constraint::Linear(a) => a.len(),
            Constraint::Multiply([a, b, c]) => a.len() + b.len() + c.len(),
        };
        self.total_terms = checked_add(self.total_terms, terms)?;
        if self.total_terms > MAX_TOTAL_TERMS || self.constraints.len() >= MAX_CONSTRAINTS {
            return Err(Error::Limit);
        }
        self.constraints.push(constraint);
        Ok(self)
    }

    pub fn linear(&mut self, terms: &[(u32, Scalar)]) -> Result<&mut Self> {
        let terms = self.normalize(terms)?;
        self.push(Constraint::Linear(terms))
    }

    pub fn multiply(
        &mut self,
        a: &[(u32, Scalar)],
        b: &[(u32, Scalar)],
        c: &[(u32, Scalar)],
    ) -> Result<&mut Self> {
        let a = self.normalize(a)?;
        let b = self.normalize(b)?;
        let c = self.normalize(c)?;
        self.push(Constraint::Multiply([a, b, c]))
    }

    pub fn build_bytes(&self) -> Result<Vec<u8>> {
        if self.constraints.is_empty() {
            return Err(Error::Count);
        }
        let mut output = Vec::with_capacity(CIRCUIT_HEADER_BYTES);
        output.extend_from_slice(CIRCUIT_MAGIC);
        output.extend_from_slice(&SPEC_REVISION.to_le_bytes());
        output.extend_from_slice(&self.public.to_le_bytes());
        output.extend_from_slice(&self.witness.to_le_bytes());
        output.extend_from_slice(&self.committed.to_le_bytes());
        output.extend_from_slice(&(self.constraints.len() as u32).to_le_bytes());
        for constraint in &self.constraints {
            match constraint {
                Constraint::Linear(a) => {
                    output.push(TAG_LINEAR);
                    append_combination(&mut output, a);
                }
                Constraint::Multiply([a, b, c]) => {
                    output.push(TAG_MULTIPLY);
                    append_combination(&mut output, a);
                    append_combination(&mut output, b);
                    append_combination(&mut output, c);
                }
            }
        }
        if output.len() > MAX_CIRCUIT_BYTES {
            return Err(Error::Limit);
        }
        // Re-parse so every builder output is guaranteed to be a canonical,
        // resource-policy-compliant artifact.
        CircuitDefinition::from_bytes(&output)?;
        Ok(output)
    }

    pub fn build(&self) -> Result<CircuitDefinition> {
        CircuitDefinition::from_bytes(&self.build_bytes()?)
    }
}

impl CircuitDefinition {
    /// Decode the verifier's local circuit definition. The proof carries only its hash.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CIRCUIT_BYTES {
            return Err(Error::Limit);
        }
        let mut input = bytes;
        if take(&mut input, 5)? != CIRCUIT_MAGIC || read_u16(&mut input)? != SPEC_REVISION {
            return Err(Error::Encoding);
        }
        let public = read_u32(&mut input)? as usize;
        let witness = read_u32(&mut input)? as usize;
        let committed = read_u32(&mut input)? as usize;
        let constraint_count = read_u32(&mut input)? as usize;
        if public > MAX_PUBLIC_INPUTS
            || witness > MAX_WITNESS
            || committed > MAX_COMMITTED
            || constraint_count > MAX_CONSTRAINTS
        {
            return Err(Error::Limit);
        }
        if constraint_count == 0 || witness == 0 || committed > witness {
            return Err(Error::Count);
        }
        let max_index = 1 + public + witness;
        let max_lc_terms = max_index.min(MAX_LC_TERMS);
        let uncommitted = witness - committed;
        // Every constraint needs at least a tag and one u32 term count.
        if constraint_count > input.len() / 5 {
            return Err(Error::Encoding);
        }
        let mut total_terms = 0usize;
        let mut linear_constraints = 0usize;
        let mut multiply_constraints = 0usize;
        let parse_combination =
            |input: &mut &[u8], total_terms: &mut usize| -> Result<Combination> {
                let count = read_u32(input)? as usize;
                if count > max_lc_terms {
                    return Err(Error::Count);
                }
                // A canonical term is exactly 36 bytes. Checking before allocation
                // prevents a huge count from forcing a large reservation.
                if count > input.len() / 36 {
                    return Err(Error::Encoding);
                }
                *total_terms = checked_add(*total_terms, count)?;
                if *total_terms > MAX_TOTAL_TERMS {
                    return Err(Error::Limit);
                }
                let mut terms = Vec::with_capacity(count);
                for _ in 0..count {
                    let index = read_u32(input)? as usize;
                    let coefficient = scalar(take(input, 32)?)?;
                    if index >= max_index
                        || coefficient == Scalar::ZERO
                        || terms
                            .last()
                            .is_some_and(|&(previous, _)| previous >= index as u32)
                    {
                        return Err(Error::Encoding);
                    }
                    terms.push((index as u32, coefficient));
                }
                Ok(terms)
            };
        let mut constraints = Vec::with_capacity(constraint_count);
        for _ in 0..constraint_count {
            match take(&mut input, 1)?[0] {
                TAG_LINEAR => {
                    linear_constraints += 1;
                    constraints.push(Constraint::Linear(parse_combination(
                        &mut input,
                        &mut total_terms,
                    )?));
                }
                TAG_MULTIPLY => {
                    multiply_constraints += 1;
                    let a = parse_combination(&mut input, &mut total_terms)?;
                    let b = parse_combination(&mut input, &mut total_terms)?;
                    let c = parse_combination(&mut input, &mut total_terms)?;
                    constraints.push(Constraint::Multiply([a, b, c]));
                }
                _ => return Err(Error::Encoding),
            }
        }
        if !input.is_empty() {
            return Err(Error::Encoding);
        }
        let allocation_gates = uncommitted.div_ceil(2);
        let actual_gates = checked_add(multiply_constraints, allocation_gates)?.max(1);
        if actual_gates > MAX_GATES {
            return Err(Error::Limit);
        }
        Ok(Self {
            id: Sha256::digest(bytes).into(),
            public,
            witness,
            committed,
            constraints,
            linear_constraints,
            multiply_constraints,
            total_terms,
            actual_gates,
            circuit_bytes: bytes.len(),
        })
    }

    pub fn id(&self) -> [u8; 32] {
        self.id
    }

    /// The explicit cryptographic profile of this circuit artifact.
    pub fn profile(&self) -> &'static [u8] {
        PROFILE
    }

    pub fn spec_revision(&self) -> u16 {
        SPEC_REVISION
    }

    pub fn limits(&self) -> Limits {
        Limits::current()
    }

    pub fn constraints(&self) -> usize {
        self.constraints.len()
    }

    pub fn public_inputs(&self) -> usize {
        self.public
    }

    pub fn witness_count(&self) -> usize {
        self.witness
    }

    pub fn committed_count(&self) -> usize {
        self.committed
    }

    pub fn linear_constraints(&self) -> usize {
        self.linear_constraints
    }

    pub fn multiply_constraints(&self) -> usize {
        self.multiply_constraints
    }

    pub fn total_terms(&self) -> usize {
        self.total_terms
    }

    /// Actual multiplication gates after compilation, including witness
    /// allocation. A zero-gate circuit is padded with one semantic no-op gate.
    pub fn multiplication_gates(&self) -> usize {
        self.actual_gates
    }

    pub fn padded_gates(&self) -> usize {
        self.actual_gates.next_power_of_two()
    }

    pub fn proof_body_len(&self) -> usize {
        let rounds = self.padded_gates().trailing_zeros() as usize;
        1 + (13 + 2 * rounds) * 32
    }

    pub fn proof_len(&self) -> usize {
        PROOF_HEADER_BYTES + self.proof_body_len() + self.committed * 32
    }

    pub fn encoded_generator_bytes(&self) -> usize {
        (2 + 2 * self.padded_gates()) * 32
    }

    pub fn inspect(&self) -> Inspect {
        Inspect {
            circuit_id: self.id,
            spec_revision: SPEC_REVISION,
            public_inputs: self.public as u32,
            witness: self.witness as u32,
            committed: self.committed as u32,
            constraints: self.constraints.len() as u32,
            linear_constraints: self.linear_constraints as u32,
            multiply_constraints: self.multiply_constraints as u32,
            total_terms: self.total_terms as u32,
            actual_gates: self.actual_gates as u32,
            padded_gates: self.padded_gates() as u32,
            proof_body_len: self.proof_body_len() as u32,
            proof_len: self.proof_len() as u32,
            generator_bytes: self.encoded_generator_bytes() as u32,
            circuit_bytes: self.circuit_bytes as u32,
        }
    }

    fn transcript(&self, inputs: PublicInputs<'_>, context: &[u8]) -> Result<Transcript> {
        if context.len() > MAX_CONTEXT_BYTES {
            return Err(Error::Limit);
        }
        validate_public_inputs(PublicInputs(inputs.0))?;
        if inputs.0.len() != self.public * 32 {
            return Err(Error::Count);
        }

        let mut transcript = Transcript::new(PROFILE);
        transcript.append_u64(b"proof-system-version", PROOF_SYSTEM_VERSION);
        transcript.append_message(b"circuit-id", &self.id);
        transcript.append_message(
            b"generator-profile-hash",
            &Sha256::digest(GENERATOR_PROFILE),
        );
        transcript.append_message(b"application-context", context);
        transcript.append_message(b"public-inputs", inputs.0);
        transcript.append_u64(b"commitment-count", self.committed as u64);
        // The backend appends each commitment in order using Merlin's length-framed V label.
        Ok(transcript)
    }

    fn generators(&self) -> BulletproofGens {
        BulletproofGens::new(self.padded_gates(), 1)
    }

    fn linear(
        &self,
        terms: &Combination,
        public: &[Scalar],
        variables: &[Variable],
    ) -> LinearCombination {
        terms
            .iter()
            .map(|&(index, coefficient)| {
                let index = index as usize;
                if index <= self.public {
                    (Variable::One(), coefficient * public[index])
                } else {
                    (variables[index - self.public - 1], coefficient)
                }
            })
            .collect()
    }

    fn constrain(
        &self,
        cs: &mut impl ConstraintSystem,
        public: &[Scalar],
        mut variables: Vec<Variable>,
        witness: Option<&[Scalar]>,
    ) -> Result<()> {
        for index in self.committed..self.witness {
            let assignment = witness.map(|values| values[index]);
            variables.push(cs.allocate(assignment).map_err(|_| Error::Internal)?);
        }
        for constraint in &self.constraints {
            match constraint {
                Constraint::Linear(a) => {
                    cs.constrain(self.linear(a, public, &variables));
                }
                Constraint::Multiply([a, b, c]) => {
                    let (_, _, out) = cs.multiply(
                        self.linear(a, public, &variables),
                        self.linear(b, public, &variables),
                    );
                    cs.constrain(out - self.linear(c, public, &variables));
                }
            }
        }
        if (self.witness - self.committed).div_ceil(2) == 0 && self.multiply_constraints == 0 {
            // Keep the upstream prover's internal product argument non-empty.
            let one = vec![(0u32, Scalar::ONE)];
            cs.multiply(
                self.linear(&one, public, &variables),
                self.linear(&one, public, &variables),
            );
        }
        Ok(())
    }

    pub fn prove(
        &self,
        inputs: PublicInputs<'_>,
        witness: Witness<'_>,
        context: &[u8],
    ) -> Result<Vec<u8>> {
        self.prove_with_blindings(inputs, witness, Blindings(&[]), context)
    }

    pub fn prove_with_blindings(
        &self,
        inputs: PublicInputs<'_>,
        witness: Witness<'_>,
        blindings: Blindings<'_>,
        context: &[u8],
    ) -> Result<Vec<u8>> {
        let transcript = self.transcript(PublicInputs(inputs.0), context)?;
        if !blindings.0.is_empty() && blindings.0.len() != self.committed * 32 {
            return Err(Error::Count);
        }
        if witness.0.len() != self.witness * 32 {
            return Err(Error::Count);
        }
        let public = read_public(inputs)?;
        // Create the wiping guard before decoding so malformed witness values
        // also clear all assignments decoded earlier in the same request.
        let mut values = Zeroizing::new(Vec::with_capacity(self.witness));
        for bytes in witness.0.chunks_exact(32) {
            values.push(scalar(bytes)?);
        }
        let eval = |terms: &Combination| -> Scalar {
            terms
                .iter()
                .map(|&(index, coefficient)| {
                    coefficient
                        * if index as usize <= self.public {
                            public[index as usize]
                        } else {
                            values[index as usize - self.public - 1]
                        }
                })
                .sum()
        };
        // Visit every constraint before reporting an invalid witness.
        let mut satisfied = true;
        for constraint in &self.constraints {
            match constraint {
                Constraint::Linear(a) => satisfied &= eval(a) == Scalar::ZERO,
                Constraint::Multiply([a, b, c]) => satisfied &= eval(a) * eval(b) == eval(c),
            }
        }
        if !satisfied {
            return Err(Error::Unsatisfied);
        }

        let pedersen = PedersenGens::default();
        let mut prover = Prover::new(&pedersen, transcript);
        let mut commitments = Vec::with_capacity(self.committed * 32);
        let mut variables = Vec::with_capacity(self.witness);
        for (index, value) in values.iter().take(self.committed).enumerate() {
            let mut blinding = if blindings.0.is_empty() {
                let mut randomness = Zeroizing::new([0; 64]);
                OsRng
                    .try_fill_bytes(&mut *randomness)
                    .map_err(|_| Error::Randomness)?;
                Scalar::from_bytes_mod_order_wide(&randomness)
            } else {
                scalar(&blindings.0[index * 32..(index + 1) * 32])?
            };
            if blinding == Scalar::ZERO {
                return Err(Error::Encoding);
            }
            let (commitment, variable) = prover.commit(*value, blinding);
            blinding.zeroize();
            commitments.extend_from_slice(commitment.as_bytes());
            variables.push(variable);
        }
        self.constrain(&mut prover, &public, variables, Some(&values))?;
        let body = prover
            .prove(&self.generators())
            .map_err(|_| Error::Internal)?
            .to_bytes();
        if body.len() != self.proof_body_len() {
            return Err(Error::Internal);
        }
        let mut proof = Vec::with_capacity(self.proof_len());
        proof.extend_from_slice(PROOF_MAGIC);
        proof.extend_from_slice(&SPEC_REVISION.to_le_bytes());
        proof.extend_from_slice(&self.id);
        proof.extend_from_slice(&(self.committed as u32).to_le_bytes());
        proof.extend_from_slice(&(body.len() as u32).to_le_bytes());
        proof.extend_from_slice(&body);
        proof.extend_from_slice(&commitments);
        decode(Proof(&proof))?;
        Ok(proof)
    }

    pub fn verify(
        &self,
        inputs: PublicInputs<'_>,
        context: &[u8],
        proof: Proof<'_>,
    ) -> Result<bool> {
        self.verify_statement(inputs, context, proof, None)
    }

    pub fn verify_with_commitments(
        &self,
        inputs: PublicInputs<'_>,
        context: &[u8],
        proof: Proof<'_>,
        expected: Commitments<'_>,
    ) -> Result<bool> {
        self.verify_statement(inputs, context, proof, Some(expected))
    }

    fn verify_statement(
        &self,
        inputs: PublicInputs<'_>,
        context: &[u8],
        proof: Proof<'_>,
        expected: Option<Commitments<'_>>,
    ) -> Result<bool> {
        let transcript = self.transcript(PublicInputs(inputs.0), context)?;
        let decoded = decode(proof)?;
        if decoded.id != self.id {
            return Ok(false);
        }
        if decoded.commitments.0.len() != self.committed * 32
            || decoded.body.len() != self.proof_body_len()
        {
            return Err(Error::Count);
        }
        if let Some(expected) = expected {
            validate_commitments(Commitments(expected.0))?;
            if expected.0.len() != self.committed * 32 {
                return Err(Error::Count);
            }
            if expected.0 != decoded.commitments.0 {
                return Ok(false);
            }
        }
        let mut verifier = Verifier::new(transcript);
        let variables = decoded
            .commitments
            .0
            .chunks_exact(32)
            .map(|bytes| verifier.commit(CompressedRistretto(bytes.try_into().unwrap())))
            .collect();
        self.constrain(&mut verifier, &read_public(inputs)?, variables, None)?;
        Ok(verifier
            .verify(&decoded.proof, &PedersenGens::default(), &self.generators())
            .is_ok())
    }
}

impl Inspect {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(INSPECT_BYTES);
        output.extend_from_slice(INSPECT_MAGIC);
        output.extend_from_slice(&self.spec_revision.to_le_bytes());
        output.extend_from_slice(&self.circuit_id);
        for value in [
            self.public_inputs,
            self.witness,
            self.committed,
            self.constraints,
            self.linear_constraints,
            self.multiply_constraints,
            self.total_terms,
            self.actual_gates,
            self.padded_gates,
            self.proof_body_len,
            self.proof_len,
            self.generator_bytes,
            self.circuit_bytes,
        ] {
            output.extend_from_slice(&value.to_le_bytes());
        }
        output
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != INSPECT_BYTES {
            return Err(Error::Encoding);
        }
        let mut input = bytes;
        if take(&mut input, 5)? != INSPECT_MAGIC {
            return Err(Error::Encoding);
        }
        let spec_revision = read_u16(&mut input)?;
        if spec_revision != SPEC_REVISION {
            return Err(Error::Encoding);
        }
        let circuit_id: [u8; 32] = take(&mut input, 32)?.try_into().unwrap();
        let mut field = || read_u32(&mut input);
        Ok(Self {
            circuit_id,
            spec_revision,
            public_inputs: field()?,
            witness: field()?,
            committed: field()?,
            constraints: field()?,
            linear_constraints: field()?,
            multiply_constraints: field()?,
            total_terms: field()?,
            actual_gates: field()?,
            padded_gates: field()?,
            proof_body_len: field()?,
            proof_len: field()?,
            generator_bytes: field()?,
            circuit_bytes: field()?,
        })
    }
}

fn read_public(inputs: PublicInputs<'_>) -> Result<Vec<Scalar>> {
    std::iter::once(Ok(Scalar::ONE))
        .chain(inputs.0.chunks_exact(32).map(scalar))
        .collect()
}

struct Decoded<'a> {
    id: &'a [u8],
    body: &'a [u8],
    proof: R1CSProof,
    commitments: Commitments<'a>,
}

fn decode(proof: Proof<'_>) -> Result<Decoded<'_>> {
    let mut input = proof.0;
    if input.len() > MAX_PROOF_BYTES {
        return Err(Error::Limit);
    }
    if take(&mut input, 5)? != PROOF_MAGIC || read_u16(&mut input)? != SPEC_REVISION {
        return Err(Error::Encoding);
    }
    let id = take(&mut input, 32)?;
    let count = read_u32(&mut input)? as usize;
    let len = read_u32(&mut input)? as usize;
    if count > MAX_COMMITTED || len > MAX_BODY_BYTES {
        return Err(Error::Limit);
    }
    let body = take(&mut input, len)?;
    let commitments = take(&mut input, count * 32)?;
    if !input.is_empty() || len < 417 || (len - 417) % 64 != 0 || body[0] != 0 {
        return Err(Error::Encoding);
    }
    validate_commitments(Commitments(commitments))?;
    let points = body[1..257]
        .chunks_exact(32)
        .chain(body[353..len - 64].chunks_exact(32));
    for point in points {
        check_point(point)?;
    }
    let proof = R1CSProof::from_bytes(body).map_err(|_| Error::Encoding)?;
    Ok(Decoded {
        id,
        body,
        proof,
        commitments: Commitments(commitments),
    })
}

pub fn validate_proof(proof: Proof<'_>) -> Result<()> {
    decode(proof).map(|_| ())
}

pub fn proof_commitments(proof: Proof<'_>) -> Result<Commitments<'_>> {
    Ok(decode(proof)?.commitments)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definition() -> CircuitDefinition {
        let mut builder = CircuitBuilder::new(1, 1, 1).unwrap();
        builder.linear(&[]).unwrap();
        builder.build().unwrap()
    }

    #[test]
    fn circuit_builder_normalizes_and_roundtrips() {
        let mut builder = CircuitBuilder::new(2, 3, 1).unwrap();
        let one = builder.witness(1).unwrap();
        let two = builder.witness(2).unwrap();
        builder
            .multiply(
                &[
                    (two, Scalar::ONE),
                    (one, Scalar::from(2u64)),
                    (two, Scalar::from(3u64)),
                ],
                &[(0, Scalar::ONE)],
                &[(one, -Scalar::ONE), (one, Scalar::ONE), (two, Scalar::ONE)],
            )
            .unwrap();
        builder
            .linear(&[(0, Scalar::ONE), (0, -Scalar::ONE)])
            .unwrap();
        let bytes = builder.build_bytes().unwrap();
        let circuit = CircuitDefinition::from_bytes(&bytes).unwrap();
        assert_eq!(circuit.constraints(), 2);
        assert_eq!(circuit.linear_constraints(), 1);
        assert_eq!(circuit.multiply_constraints(), 1);
        assert_eq!(circuit.multiplication_gates(), 2);
        assert_eq!(circuit.padded_gates(), 2);
        assert_eq!(circuit.proof_body_len(), 1 + (13 + 2) * 32);
        assert_eq!(
            circuit.proof_len(),
            PROOF_HEADER_BYTES + circuit.proof_body_len() + 32
        );
        let inspect = circuit.inspect();
        assert_eq!(Inspect::from_bytes(&inspect.to_bytes()).unwrap(), inspect);
    }

    #[test]
    fn parser_rejects_noncanonical_and_old_artifacts() {
        let bytes = definition().build_bytes_for_test();
        let mut old = bytes.clone();
        old[..5].copy_from_slice(b"BPC1\0");
        assert_eq!(
            CircuitDefinition::from_bytes(&old).err(),
            Some(Error::Encoding)
        );
        let mut revision = bytes.clone();
        revision[5..7].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(
            CircuitDefinition::from_bytes(&revision).err(),
            Some(Error::Encoding)
        );
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            CircuitDefinition::from_bytes(&trailing).err(),
            Some(Error::Encoding)
        );
        assert_eq!(
            CircuitDefinition::from_bytes(&bytes[..bytes.len() - 1]).err(),
            Some(Error::Encoding)
        );
        // Duplicate adjacent term indices in a linear combination.
        let mut duplicate = Vec::new();
        duplicate.extend_from_slice(CIRCUIT_MAGIC);
        duplicate.extend_from_slice(&SPEC_REVISION.to_le_bytes());
        duplicate.extend_from_slice(&0u32.to_le_bytes());
        duplicate.extend_from_slice(&1u32.to_le_bytes());
        duplicate.extend_from_slice(&0u32.to_le_bytes());
        duplicate.extend_from_slice(&1u32.to_le_bytes());
        duplicate.push(TAG_LINEAR);
        duplicate.extend_from_slice(&2u32.to_le_bytes());
        duplicate.extend_from_slice(&0u32.to_le_bytes());
        duplicate.extend_from_slice(&Scalar::ONE.to_bytes());
        duplicate.extend_from_slice(&0u32.to_le_bytes());
        duplicate.extend_from_slice(&Scalar::ONE.to_bytes());
        assert_eq!(
            CircuitDefinition::from_bytes(&duplicate).err(),
            Some(Error::Encoding)
        );
        // A huge LC count must not allocate before the remaining-byte check.
        let mut huge = Vec::new();
        huge.extend_from_slice(CIRCUIT_MAGIC);
        huge.extend_from_slice(&SPEC_REVISION.to_le_bytes());
        huge.extend_from_slice(&0u32.to_le_bytes());
        huge.extend_from_slice(&1u32.to_le_bytes());
        huge.extend_from_slice(&0u32.to_le_bytes());
        huge.extend_from_slice(&1u32.to_le_bytes());
        huge.push(TAG_LINEAR);
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(CircuitDefinition::from_bytes(&huge).is_err());
    }

    #[test]
    fn proof_envelope_rejects_old_and_trailing() {
        let circuit = definition();
        let public = Scalar::ONE.to_bytes();
        let witness = Scalar::ZERO.to_bytes();
        let proof = circuit
            .prove(PublicInputs(&public), Witness(&witness), b"unit")
            .unwrap();
        assert!(
            circuit
                .verify(PublicInputs(&public), b"unit", Proof(&proof))
                .unwrap()
        );
        let mut old = proof.clone();
        old[..6].copy_from_slice(b"BPPF\x01\x01");
        assert_eq!(validate_proof(Proof(&old)).err(), Some(Error::Encoding));
        let mut trailing = proof.clone();
        trailing.push(0);
        assert_eq!(
            validate_proof(Proof(&trailing)).err(),
            Some(Error::Encoding)
        );
        assert_eq!(
            validate_proof(Proof(&proof[..proof.len() - 1])).err(),
            Some(Error::Encoding)
        );
    }

    #[test]
    fn capacity_boundaries_are_checked_before_proving() {
        let mut at_cap = CircuitBuilder::new(0, 1, 1).unwrap();
        for _ in 0..MAX_GATES {
            at_cap.multiply(&[], &[], &[]).unwrap();
        }
        let circuit = at_cap.build().unwrap();
        assert_eq!(circuit.multiplication_gates(), MAX_GATES);
        assert_eq!(circuit.padded_gates(), MAX_GATES);
        assert_eq!(circuit.proof_body_len(), MAX_BODY_BYTES);
        assert_eq!(
            circuit.proof_len(),
            PROOF_HEADER_BYTES + MAX_BODY_BYTES + 32
        );

        // 65,536 witness entries need 32,768 allocation gates. Only 32,768
        // multiplication constraints fit in the same gate budget.
        let mut allocation_boundary = CircuitBuilder::new(0, MAX_WITNESS as u32, 0).unwrap();
        for _ in 0..(MAX_GATES - MAX_WITNESS / 2) {
            allocation_boundary.multiply(&[], &[], &[]).unwrap();
        }
        assert_eq!(
            allocation_boundary.build().unwrap().multiplication_gates(),
            MAX_GATES
        );
        allocation_boundary.multiply(&[], &[], &[]).unwrap();
        assert_eq!(allocation_boundary.build().err(), Some(Error::Limit));
    }

    #[test]
    fn concurrent_prove_verify_and_randomized_proofs() {
        use std::sync::Arc;
        let circuit = Arc::new(definition());
        let public = Scalar::ONE.to_bytes();
        let witness = Scalar::ZERO.to_bytes();
        let first = circuit
            .prove(PublicInputs(&public), Witness(&witness), b"concurrent")
            .unwrap();
        let second = circuit
            .prove(PublicInputs(&public), Witness(&witness), b"concurrent")
            .unwrap();
        assert_ne!(first, second);
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let circuit = Arc::clone(&circuit);
                let public = public;
                let witness = witness;
                std::thread::spawn(move || {
                    let proof = circuit
                        .prove(PublicInputs(&public), Witness(&witness), b"concurrent")
                        .unwrap();
                    circuit
                        .verify(PublicInputs(&public), b"concurrent", Proof(&proof))
                        .unwrap()
                })
            })
            .collect();
        for handle in handles {
            assert!(handle.join().unwrap());
        }
    }

    #[test]
    fn bulletproofs_r1cs_profile_vectors() {
        let pedersen = PedersenGens::default();
        let generators = BulletproofGens::new(1, 1);
        let first = generators.share(0).G(1).next().unwrap().compress();
        let definition = definition();
        let transcript = definition
            .transcript(PublicInputs(&Scalar::ONE.to_bytes()), b"fixture")
            .unwrap();
        let mut prover = Prover::new(&pedersen, transcript);
        let (commitment, _) = prover.commit(Scalar::from(6u64), Scalar::from(2u64));
        let mut challenge = [0; 32];
        prover
            .transcript()
            .challenge_bytes(b"fixture-challenge", &mut challenge);
        for (value, expected) in [
            (
                pedersen.B.compress().to_bytes(),
                "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76",
            ),
            (
                pedersen.B_blinding.compress().to_bytes(),
                "8c9240b456a9e6dc65c377a1048d745f94a08cdb7f44cbcd7b46f34048871134",
            ),
            (
                first.to_bytes(),
                "fc3b25801422672a6a8d3adb5d8457d4301fe92324b4fc56ae934c8713ddfe2d",
            ),
            (
                commitment.to_bytes(),
                "389618c263c7d60e3297796e0176c99bdaa273e94ea8e442520e59a09bca0302",
            ),
        ] {
            let encoded = value
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            assert_eq!(encoded, expected);
        }
        assert_eq!(
            challenge
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            "a622be905d50fbf58cb69a6345c6d08e18e5b403e0c32981c3dd26b1a1e5675e"
        );
    }
}

impl CircuitDefinition {
    #[cfg(test)]
    fn build_bytes_for_test(&self) -> Vec<u8> {
        let mut builder = CircuitBuilder::new(
            self.public as u32,
            self.witness as u32,
            self.committed as u32,
        )
        .unwrap();
        for constraint in &self.constraints {
            match constraint {
                Constraint::Linear(a) => {
                    builder.linear(a).unwrap();
                }
                Constraint::Multiply([a, b, c]) => {
                    builder.multiply(a, b, c).unwrap();
                }
            }
        }
        builder.build_bytes().unwrap()
    }
}
