//! Canonical, versioned wire format for Plonky3 proofs and public values.
//!
//! The envelope is a fixed little-endian header followed by a pinned Plonky3
//! 0.8 proof body. The upstream serde/bincode representation is **encode-only**:
//! the trusted prover serialises through it, while the read side never
//! deserialises untrusted bytes with bincode. Instead, [`decode_body`] uses a
//! checked reader that validates every declared vector length against the
//! remaining bytes and an allocation budget before calling
//! `Vec::try_reserve_exact`. The trusted [`ProofShape`] is derived from the
//! registered AIR, never from the proof.
//!
//! Structural proof checks run before the crypto verifier so malformed shapes
//! are rejected without trusting vectors from the proof. Public values likewise
//! reject non-canonical field elements and trailing bytes.

use p3_field::PrimeCharacteristicRing;
use p3_fri::{BatchMultiOpening, CommitPhaseMultiStep, FriProof};
use p3_merkle_tree::PrunedMerklePaths;
use p3_symmetric::MerkleCap;
use p3_uni_stark::{Commitments, OpenedValues, Proof};

use super::config::{Challenge, HidingChallengeMmcs, HidingValMmcs, Plonky3Config, Val};
use super::profile::*;
use super::registry::{AirKind, AirSpec};

pub type P3Proof = Proof<Plonky3Config>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    TooShort,
    BadMagic,
    BadVersion,
    BadProfile,
    BadAir,
    BadRevision,
    LengthOverflow,
    LengthTooLarge,
    TrailingBytes,
    BadFieldElement,
    BadPublicCount,
    BadProofShape,
    DecodeFailed,
}

impl CodecError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TooShort => "envelope is too short",
            Self::BadMagic => "bad envelope magic",
            Self::BadVersion => "unknown envelope version",
            Self::BadProfile => "unknown profile",
            Self::BadAir => "unknown AIR",
            Self::BadRevision => "unknown AIR revision",
            Self::LengthOverflow => "length overflow",
            Self::LengthTooLarge => "length exceeds profile budget",
            Self::TrailingBytes => "trailing bytes",
            Self::BadFieldElement => "non-canonical field element",
            Self::BadPublicCount => "wrong public-value count",
            Self::BadProofShape => "proof shape is outside the approved profile",
            Self::DecodeFailed => "proof body decode failed",
        }
    }
}

const HEADER_LEN: usize = 8 + 2 + 4 + 4 + 4 + 4;

fn write_header(
    out: &mut Vec<u8>,
    magic: [u8; 8],
    profile_id: u32,
    air_id: u32,
    revision: u32,
    payload_len: usize,
) -> Result<(), CodecError> {
    let payload_len = u32::try_from(payload_len).map_err(|_| CodecError::LengthOverflow)?;
    out.extend_from_slice(&magic);
    out.extend_from_slice(&ENVELOPE_VERSION.to_le_bytes());
    out.extend_from_slice(&profile_id.to_le_bytes());
    out.extend_from_slice(&air_id.to_le_bytes());
    out.extend_from_slice(&revision.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    Ok(())
}

struct Header {
    profile_id: u32,
    air_id: u32,
    revision: u32,
    payload_len: usize,
}

fn read_header(bytes: &[u8], magic: [u8; 8]) -> Result<HeaderWithOffset, CodecError> {
    if bytes.len() < HEADER_LEN {
        return Err(CodecError::TooShort);
    }
    if bytes[..8] != magic {
        return Err(CodecError::BadMagic);
    }
    let version = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
    if version != ENVELOPE_VERSION {
        return Err(CodecError::BadVersion);
    }
    let profile_id = u32::from_le_bytes(bytes[10..14].try_into().unwrap());
    let air_id = u32::from_le_bytes(bytes[14..18].try_into().unwrap());
    let revision = u32::from_le_bytes(bytes[18..22].try_into().unwrap());
    let payload_len = u32::from_le_bytes(bytes[22..26].try_into().unwrap()) as usize;
    if payload_len > MAX_PROOF_BYTES {
        return Err(CodecError::LengthTooLarge);
    }
    if bytes.len() != HEADER_LEN + payload_len {
        return Err(if bytes.len() < HEADER_LEN + payload_len {
            CodecError::TooShort
        } else {
            CodecError::TrailingBytes
        });
    }
    Ok(HeaderWithOffset {
        header: Header {
            profile_id,
            air_id,
            revision,
            payload_len,
        },
        offset: HEADER_LEN,
    })
}

struct HeaderWithOffset {
    header: Header,
    offset: usize,
}

/// Encode a proof body and profile-bound header.
///
/// The write side is trusted and uses the upstream fixed-int bincode
/// representation. The byte layout is the pinned `RCP3PRF1` envelope.
pub fn encode_proof(air: AirSpec, proof: &P3Proof) -> Result<Vec<u8>, CodecError> {
    let body = bincode::serialize(proof).map_err(|_| CodecError::DecodeFailed)?;
    if body.len() > MAX_PROOF_BYTES {
        return Err(CodecError::LengthTooLarge);
    }
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    write_header(
        &mut out,
        PROOF_MAGIC,
        PROFILE_ID,
        air.id,
        air.revision,
        body.len(),
    )?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode a proof envelope, enforcing the expected AIR, revision and profile.
///
/// The header is parsed first, then the body is read through the bounded
/// [`decode_body`] reader with a shape derived from the trusted [`AirSpec`].
/// No untrusted input reaches the upstream serde/bincode decoder.
pub fn decode_proof(bytes: &[u8], air: AirSpec) -> Result<P3Proof, CodecError> {
    let parsed = read_header(bytes, PROOF_MAGIC)?;
    if parsed.header.profile_id != PROFILE_ID {
        return Err(CodecError::BadProfile);
    }
    if parsed.header.air_id != air.id {
        return Err(CodecError::BadAir);
    }
    if parsed.header.revision != air.revision {
        return Err(CodecError::BadRevision);
    }
    let body = &bytes[parsed.offset..];
    let proof = decode_body(legacy_proof_shape(air), body)?;
    validate_proof_shape(air, &proof)?;
    Ok(proof)
}

/// Derive the trusted legacy registry shape from an approved [`AirSpec`].
///
/// The legacy registry predates the descriptor engine. Poseidon2-based AIRs
/// (preimage, both Merkle variants, hash chain and the composite circuit) use
/// the degree-7 hash core and therefore the 16-way hiding quotient. The integer
/// gadgets only contain degree-2 constraints, so their quotient has 4 chunks.
/// Next-row openings are present exactly for the AIRs that declare transition
/// columns.
fn legacy_proof_shape(air: AirSpec) -> ProofShape {
    let (trace_next, quotient_chunks) = match air.kind {
        AirKind::Poseidon2Preimage => (false, 16),
        AirKind::Merkle1 | AirKind::Merkle2 | AirKind::HashChain | AirKind::Composite => (true, 16),
        AirKind::U128Gadget | AirKind::U64Add | AirKind::U80Add | AirKind::U64Sub => (false, 4),
    };
    ProofShape {
        trace_width: air.width,
        trace_next,
        degree_bits: COMMITTED_DEGREE_BITS,
        quotient_chunks,
        max_decode_alloc_bytes: MAX_PROOF_BYTES,
    }
}

/// Structural validation before the cryptographic verifier runs. This is not
/// a verification result; it only bounds shapes and vector lengths.
pub fn validate_proof_shape(air: AirSpec, proof: &P3Proof) -> Result<(), CodecError> {
    // The profile has one committed shape. A proof cannot choose a shorter
    // trace or a different blowup and still be a member of this profile.
    if proof.degree_bits != COMMITTED_DEGREE_BITS {
        return Err(CodecError::BadProofShape);
    }
    const MAX_DEGREE_BITS: usize = COMMITTED_DEGREE_BITS;
    if proof.commitments.trace.num_roots() < 1 || proof.commitments.trace.num_roots() > 2 {
        return Err(CodecError::BadProofShape);
    }
    if proof.commitments.quotient_chunks.num_roots() < 1
        || proof.commitments.quotient_chunks.num_roots() > 2
    {
        return Err(CodecError::BadProofShape);
    }
    if proof.commitments.random.is_none() {
        return Err(CodecError::BadProofShape);
    }
    if proof.opened_values.trace_local.len() != air.width {
        return Err(CodecError::BadProofShape);
    }
    if let Some(next) = &proof.opened_values.trace_next {
        if next.len() != air.width {
            return Err(CodecError::BadProofShape);
        }
    }
    if proof.opened_values.random.as_ref().map_or(0, |v| v.len()) != CHALLENGE_DEGREE {
        return Err(CodecError::BadProofShape);
    }
    if proof.opened_values.quotient_chunks.is_empty() {
        return Err(CodecError::BadProofShape);
    }
    if proof
        .opened_values
        .quotient_chunks
        .iter()
        .any(|chunk| chunk.len() != CHALLENGE_DEGREE)
    {
        return Err(CodecError::BadProofShape);
    }
    // Hiding PCS proofs are `(hiding openings, FRI proof)`. The hiding
    // openings vector is checked by the PCS verifier; the FRI shape is bounded
    // here before the verifier runs.
    let (_hiding_openings, fri) = &proof.opening_proof;
    // Bound every untrusted vector before the FRI verifier derives its
    // schedule. The profile has one input batch and binary folding.
    const MAX_FRI_INPUT_BATCHES: usize = 16;
    if fri.input_openings.len() > MAX_FRI_INPUT_BATCHES {
        return Err(CodecError::BadProofShape);
    }
    if fri.commit_phase_commits.len() > MAX_DEGREE_BITS + FRI_LOG_BLOWUP {
        return Err(CodecError::BadProofShape);
    }
    if fri.commit_phase_openings.len() != fri.commit_phase_commits.len() {
        return Err(CodecError::BadProofShape);
    }
    if fri.commit_pow_witnesses.len() != fri.commit_phase_commits.len() {
        return Err(CodecError::BadProofShape);
    }
    if fri.final_poly.len() != 1 << FRI_LOG_FINAL_POLY_LEN {
        return Err(CodecError::BadProofShape);
    }
    // The verifier re-derives the FRI schedule from the input height, so a
    // mismatch here is a malformed proof, not a parameter choice.
    if fri.commit_phase_openings.iter().any(|step| {
        step.sibling_values.len() != FRI_NUM_QUERIES
            || step
                .sibling_values
                .iter()
                .any(|siblings| siblings.len() > (1 << FRI_MAX_LOG_ARITY) - 1)
    }) {
        return Err(CodecError::BadProofShape);
    }
    if fri
        .input_openings
        .iter()
        .any(|batch| batch.opened_values.len() != FRI_NUM_QUERIES)
    {
        return Err(CodecError::BadProofShape);
    }
    Ok(())
}

/// Encode canonical public values (4 or 8 field elements).
pub fn encode_public(air: AirSpec, values: &[super::config::Val]) -> Result<Vec<u8>, CodecError> {
    if values.len() != air.public_values {
        return Err(CodecError::BadPublicCount);
    }
    let body_len = values.len() * 8;
    let mut out = Vec::with_capacity(HEADER_LEN + body_len);
    write_header(
        &mut out,
        PUBLIC_MAGIC,
        PROFILE_ID,
        air.id,
        air.revision,
        body_len,
    )?;
    for value in values {
        out.extend_from_slice(&encode_field_elem(*value));
    }
    Ok(out)
}

/// Decode canonical public values and reject any non-canonical element.
pub fn decode_public(air: AirSpec, bytes: &[u8]) -> Result<Vec<super::config::Val>, CodecError> {
    let parsed = read_header(bytes, PUBLIC_MAGIC)?;
    if parsed.header.profile_id != PROFILE_ID {
        return Err(CodecError::BadProfile);
    }
    if parsed.header.air_id != air.id {
        return Err(CodecError::BadAir);
    }
    if parsed.header.revision != air.revision {
        return Err(CodecError::BadRevision);
    }
    let expected = air.public_values * 8;
    if parsed.header.payload_len != expected {
        return Err(CodecError::BadPublicCount);
    }
    let body = &bytes[parsed.offset..];
    let mut out = Vec::with_capacity(air.public_values);
    for chunk in body.chunks_exact(8) {
        out.push(decode_field_elem(chunk).ok_or(CodecError::BadFieldElement)?);
    }
    Ok(out)
}

/// Decode raw canonical field elements without an envelope. Used by the C ABI
/// for witness/public byte slices.
pub fn decode_field_bytes(
    bytes: &[u8],
    count: usize,
) -> Result<Vec<super::config::Val>, CodecError> {
    if bytes.len() != count * 8 {
        return Err(CodecError::BadPublicCount);
    }
    let mut out = Vec::with_capacity(count);
    for chunk in bytes.chunks_exact(8) {
        out.push(decode_field_elem(chunk).ok_or(CodecError::BadFieldElement)?);
    }
    Ok(out)
}

pub fn encode_field_bytes(values: &[super::config::Val]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 8);
    for value in values {
        out.extend_from_slice(&encode_field_elem(*value));
    }
    out
}

// ---------------------------------------------------------------------------
// Bounded body decoder
// ---------------------------------------------------------------------------

type DecodeResult<T> = Result<T, CodecError>;
type Digest = [Val; DIGEST_ELEMS];
type Cap = MerkleCap<Val, Digest>;
type Paths = PrunedMerklePaths<Val, DIGEST_ELEMS>;
type Salts = Vec<Vec<Vec<Val>>>;
type Opening = BatchMultiOpening<Val, HidingValMmcs>;
type Step = CommitPhaseMultiStep<Challenge, HidingChallengeMmcs>;

/// Trusted shape derived from the approved AIR and the fixed hiding profile.
#[derive(Clone, Copy, Debug)]
pub struct ProofShape {
    pub trace_width: usize,
    pub trace_next: bool,
    pub degree_bits: usize,
    pub quotient_chunks: usize,
    /// Cumulative bytes reserved for the proof's owned vector elements.
    /// Counts nested vector headers and inline fields of vector elements.
    pub max_decode_alloc_bytes: usize,
}

/// Serialize a proof body with the upstream fixed-int bincode representation.
///
/// This is the trusted write path only. Decoding never calls bincode.
#[cfg(any(test, not(feature = "plonky3-verify-only")))]
pub fn encode_body(proof: &P3Proof, max_body_bytes: usize) -> DecodeResult<Vec<u8>> {
    let size = bincode::serialized_size(proof).map_err(|_| CodecError::DecodeFailed)?;
    if size > max_body_bytes as u64 {
        return Err(CodecError::LengthTooLarge);
    }
    bincode::serialize(proof).map_err(|_| CodecError::DecodeFailed)
}

/// Decode a pinned Plonky3 proof body using only checked reads.
///
/// Every attacker-supplied vector length is checked against the bytes that
/// remain and against `shape.max_decode_alloc_bytes` before any allocation.
pub fn decode_body(shape: ProofShape, bytes: &[u8]) -> DecodeResult<P3Proof> {
    if shape.trace_width == 0
        || !shape.quotient_chunks.is_power_of_two()
        || shape.degree_bits == 0
        || shape.degree_bits > MAX_TRACE_ROWS.trailing_zeros() as usize + 1
    {
        return Err(CodecError::BadProofShape);
    }

    let mut reader = Reader {
        bytes,
        allocation_left: shape.max_decode_alloc_bytes,
    };
    let commitments = Commitments {
        trace: reader.cap()?,
        quotient_chunks: reader.cap()?,
        random: reader.optional(true, Reader::cap)?,
    };
    let opened_values = OpenedValues {
        trace_local: reader.challenges(shape.trace_width)?,
        trace_next: reader.optional(shape.trace_next, |r| r.challenges(shape.trace_width))?,
        preprocessed: None,
        quotient_chunks: {
            reader.optional(false, |_| Ok(()))?;
            reader.optional(false, |_| Ok(()))?;
            reader.exact_vec(shape.quotient_chunks, 8, |r| r.challenges(CHALLENGE_DEGREE))?
        },
        random: reader.optional(true, |r| r.challenges(CHALLENGE_DEGREE))?,
    };

    // Order from p3-uni-stark 0.8 verifier: random, main trace, quotient.
    // The ZK quotient has twice as many chunks, each of half trace height
    // before PCS doubling, so all three batches have the same LDE height.
    let trace_lde_bits = shape.degree_bits + FRI_LOG_BLOWUP;
    let trace_fri_width = shape
        .trace_width
        .checked_add(HIDING_RANDOM_CODEWORDS)
        .ok_or(CodecError::LengthOverflow)?;
    let extension_fri_width = CHALLENGE_DEGREE + HIDING_RANDOM_CODEWORDS;
    let batches = [
        BatchShape {
            matrices: 1,
            points: 1,
            row_width: extension_fri_width,
            log_height: trace_lde_bits,
        },
        BatchShape {
            matrices: 1,
            points: 1 + usize::from(shape.trace_next),
            row_width: trace_fri_width,
            log_height: trace_lde_bits,
        },
        BatchShape {
            matrices: shape.quotient_chunks,
            points: 1,
            row_width: extension_fri_width,
            log_height: trace_lde_bits,
        },
    ];
    let hiding = reader.indexed_vec(batches.len(), 8, |r, batch| {
        r.exact_vec(batches[batch].matrices, 8, |r| {
            r.exact_vec(batches[batch].points, 8, |r| {
                r.challenges(HIDING_RANDOM_CODEWORDS)
            })
        })
    })?;

    // Binary FRI folds one level at a time. The first output codeword has
    // trace_lde_bits - 1 levels, and the last has blowup + final-poly bits.
    const { assert!(FRI_MAX_LOG_ARITY == 1) };
    let folds = trace_lde_bits
        .checked_sub(FRI_LOG_BLOWUP + FRI_LOG_FINAL_POLY_LEN)
        .ok_or(CodecError::BadProofShape)?;
    let fri = FriProof {
        batch_pow_witness: reader.field()?,
        commit_phase_commits: reader.exact_vec(folds, 8, Reader::cap)?,
        commit_pow_witnesses: reader.exact_vec(folds, 8, |r| {
            let witness = r.field()?;
            if FRI_COMMIT_PROOF_OF_WORK_BITS == 0 && witness != Val::ZERO {
                return Err(CodecError::BadProofShape);
            }
            Ok(witness)
        })?,
        input_openings: reader
            .indexed_vec(batches.len(), 8, |r, index| r.batch_opening(batches[index]))?,
        commit_phase_openings: reader.indexed_vec(folds, 8, |r, index| {
            let sibling_values = r.exact_vec(FRI_NUM_QUERIES, 8, |r| r.challenges(1))?;
            let opening_proof = r.multiproof(1, trace_lde_bits - index - 1)?;
            Ok(Step {
                sibling_values,
                opening_proof,
            })
        })?,
        final_poly: reader.challenges(1 << FRI_LOG_FINAL_POLY_LEN)?,
        query_pow_witness: reader.field()?,
    };

    let degree_bits = reader.count()?;
    if degree_bits != shape.degree_bits {
        return Err(CodecError::BadProofShape);
    }
    let ood_pow_witness = reader.field()?;
    if !reader.bytes.is_empty() {
        return Err(CodecError::TrailingBytes);
    }
    Ok(P3Proof {
        commitments,
        opened_values,
        opening_proof: (hiding, fri),
        degree_bits,
        ood_pow_witness,
    })
}

#[derive(Clone, Copy)]
struct BatchShape {
    matrices: usize,
    points: usize,
    row_width: usize,
    log_height: usize,
}

struct Reader<'a> {
    bytes: &'a [u8],
    allocation_left: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> DecodeResult<&'a [u8]> {
        let (item, rest) = self
            .bytes
            .split_at_checked(count)
            .ok_or(CodecError::TooShort)?;
        self.bytes = rest;
        Ok(item)
    }

    fn count(&mut self) -> DecodeResult<usize> {
        let count = u64::from_le_bytes(self.take(8)?.try_into().unwrap());
        usize::try_from(count).map_err(|_| CodecError::LengthOverflow)
    }

    fn field(&mut self) -> DecodeResult<Val> {
        decode_field_elem(self.take(8)?).ok_or(CodecError::BadFieldElement)
    }

    fn field_array<const N: usize>(&mut self) -> DecodeResult<[Val; N]> {
        let mut values = [Val::new(0); N];
        for value in &mut values {
            *value = self.field()?;
        }
        Ok(values)
    }

    fn optional<T>(
        &mut self,
        present: bool,
        read: impl FnOnce(&mut Self) -> DecodeResult<T>,
    ) -> DecodeResult<Option<T>> {
        if self.take(1)?[0] != u8::from(present) {
            return Err(CodecError::BadProofShape);
        }
        if present {
            Ok(Some(read(self)?))
        } else {
            Ok(None)
        }
    }

    fn reserve<T>(&mut self, count: usize, min_wire_bytes: usize) -> DecodeResult<Vec<T>> {
        if count > self.bytes.len() / min_wire_bytes {
            return Err(CodecError::TooShort);
        }
        let allocation = count
            .checked_mul(size_of::<T>())
            .ok_or(CodecError::LengthOverflow)?;
        self.allocation_left = self
            .allocation_left
            .checked_sub(allocation)
            .ok_or(CodecError::LengthTooLarge)?;
        let mut values = Vec::new();
        values
            .try_reserve_exact(count)
            .map_err(|_| CodecError::DecodeFailed)?;
        Ok(values)
    }

    fn indexed_vec<T>(
        &mut self,
        expected: usize,
        min_wire_bytes: usize,
        mut read: impl FnMut(&mut Self, usize) -> DecodeResult<T>,
    ) -> DecodeResult<Vec<T>> {
        if self.count()? != expected {
            return Err(CodecError::BadProofShape);
        }
        let mut values = self.reserve(expected, min_wire_bytes)?;
        for index in 0..expected {
            values.push(read(self, index)?);
        }
        Ok(values)
    }

    fn exact_vec<T>(
        &mut self,
        expected: usize,
        min_wire_bytes: usize,
        mut read: impl FnMut(&mut Self) -> DecodeResult<T>,
    ) -> DecodeResult<Vec<T>> {
        self.indexed_vec(expected, min_wire_bytes, |reader, _| read(reader))
    }

    fn fields(&mut self, expected: usize) -> DecodeResult<Vec<Val>> {
        self.exact_vec(expected, 8, Reader::field)
    }

    fn challenges(&mut self, expected: usize) -> DecodeResult<Vec<Challenge>> {
        self.exact_vec(expected, 8 * CHALLENGE_DEGREE, |r| {
            Ok(Challenge::new(r.field_array()?))
        })
    }

    fn cap(&mut self) -> DecodeResult<Cap> {
        let roots = self.exact_vec(1 << MMCS_CAP_HEIGHT, 8 * DIGEST_ELEMS, Reader::field_array)?;
        Ok(MerkleCap::new(roots))
    }

    fn multiproof(&mut self, matrices: usize, log_height: usize) -> DecodeResult<(Salts, Paths)> {
        let salts = self.exact_vec(FRI_NUM_QUERIES, 8, |r| {
            r.exact_vec(matrices, 8, |r| r.fields(HIDING_SALT_ELEMS))
        })?;
        // The exact frontier follows from the transcript query indices, which
        // the upstream verifier recomputes. A binary full path contributes at
        // most one digest per level, even before pruning duplicate branches.
        let path_depth = log_height.saturating_sub(MMCS_CAP_HEIGHT);
        let count = self.count()?;
        if count > FRI_NUM_QUERIES * path_depth {
            return Err(CodecError::BadProofShape);
        }
        let mut sibling_hashes = self.reserve(count, 8 * DIGEST_ELEMS)?;
        for _ in 0..count {
            sibling_hashes.push(self.field_array()?);
        }
        Ok((salts, PrunedMerklePaths { sibling_hashes }))
    }

    fn batch_opening(&mut self, shape: BatchShape) -> DecodeResult<Opening> {
        let opened_values = self.exact_vec(FRI_NUM_QUERIES, 8, |r| {
            r.exact_vec(shape.matrices, 8, |r| r.fields(shape.row_width))
        })?;
        let opening_proof = self.multiproof(shape.matrices, shape.log_height)?;
        Ok(Opening {
            opened_values,
            opening_proof,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        let fixtures = include_str!("../../../tests/fixtures/plonky3_v1.hex");
        let proof = fixtures
            .lines()
            .find_map(|line| line.strip_prefix("P0_PROOF="))
            .unwrap();
        (26 * 2..proof.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&proof[offset..offset + 2], 16).unwrap())
            .collect()
    }

    fn shape() -> ProofShape {
        let spec = super::super::registry::PREIMAGE_SPEC;
        ProofShape {
            trace_width: spec.width,
            trace_next: false,
            degree_bits: super::super::profile::COMMITTED_DEGREE_BITS,
            quotient_chunks: 16,
            max_decode_alloc_bytes: 1 << 20,
        }
    }

    #[test]
    fn pinned_upstream_wire_roundtrips_byte_for_byte() {
        let body = fixture();
        let proof = decode_body(shape(), &body).expect("pinned legacy P0 body layout");
        assert_eq!(encode_body(&proof, body.len()).unwrap(), body);
        assert_eq!(
            encode_body(&proof, body.len() - 1),
            Err(CodecError::LengthTooLarge)
        );
    }

    #[test]
    fn malformed_lengths_canonicality_and_budget_are_rejected() {
        let mut body = fixture();
        let mut limited = shape();
        limited.max_decode_alloc_bytes = 1;
        assert!(matches!(
            decode_body(limited, &body),
            Err(CodecError::LengthTooLarge)
        ));
        let mut wrong_shape = shape();
        wrong_shape.trace_next = true;
        assert!(matches!(
            decode_body(wrong_shape, &body),
            Err(CodecError::BadProofShape)
        ));
        let truncated_len = body.len() - 1;
        assert!(matches!(
            decode_body(shape(), &body[..truncated_len]),
            Err(CodecError::TooShort)
        ));
        body.push(0);
        assert!(matches!(
            decode_body(shape(), &body),
            Err(CodecError::TrailingBytes)
        ));
        body.pop();
        body[8..16].fill(0xff);
        assert!(matches!(
            decode_body(shape(), &body),
            Err(CodecError::BadFieldElement)
        ));
        body[..8].fill(0xff);
        assert!(matches!(
            decode_body(shape(), &body),
            Err(CodecError::BadProofShape | CodecError::LengthOverflow)
        ));
    }

    #[test]
    fn malformed_nested_length_and_late_invalid_fields_are_rejected() {
        let body = fixture();
        let first_quotient_width = {
            let mut cursor = Reader {
                bytes: &body,
                allocation_left: shape().max_decode_alloc_bytes,
            };
            cursor.cap().unwrap();
            cursor.cap().unwrap();
            cursor.optional(true, Reader::cap).unwrap();
            cursor.challenges(shape().trace_width).unwrap();
            for _ in 0..3 {
                cursor.optional(false, |_| Ok(())).unwrap();
            }
            assert_eq!(cursor.count().unwrap(), shape().quotient_chunks);
            body.len() - cursor.bytes.len()
        };
        let mut malformed = body.clone();
        malformed[first_quotient_width..first_quotient_width + 8].fill(0xff);
        assert!(matches!(
            decode_body(shape(), &malformed),
            Err(CodecError::BadProofShape | CodecError::LengthOverflow)
        ));

        let degree_offset = body.len() - 16;
        malformed.copy_from_slice(&body);
        malformed[degree_offset..degree_offset + 8].copy_from_slice(&9_u64.to_le_bytes());
        assert!(matches!(
            decode_body(shape(), &malformed),
            Err(CodecError::BadProofShape)
        ));

        malformed.copy_from_slice(&body);
        malformed[degree_offset + 8..].fill(0xff);
        assert!(matches!(
            decode_body(shape(), &malformed),
            Err(CodecError::BadFieldElement)
        ));

        let final_poly_count = body.len() - 8 * (1 + CHALLENGE_DEGREE + 3);
        malformed.copy_from_slice(&body);
        malformed[final_poly_count..final_poly_count + 8].fill(0xff);
        assert!(matches!(
            decode_body(shape(), &malformed),
            Err(CodecError::BadProofShape | CodecError::LengthOverflow)
        ));
    }

    #[test]
    fn bounded_decoder_handles_arbitrary_and_truncated_inputs() {
        let body = fixture();
        let mut noise = [0; 4096];
        let mut state = 1_u64;
        for case in 0..256 {
            for chunk in noise.chunks_exact_mut(8) {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                chunk.copy_from_slice(&state.to_le_bytes());
            }
            let len = (state >> 32) as usize % noise.len();
            assert!(decode_body(shape(), &noise[..len]).is_err());
            let len = case * (body.len() / 256);
            assert!(decode_body(shape(), &body[..len]).is_err());
        }
    }

    #[test]
    fn decode_proof_rejects_bincode_valid_but_shape_invalid_body() {
        use bincode::Options;

        let body = fixture();
        let spec = super::super::registry::PREIMAGE_SPEC;
        let mut proof = decode_body(shape(), &body).expect("fixture body");
        proof.degree_bits = COMMITTED_DEGREE_BITS - 1;
        let malformed_body = encode_body(&proof, body.len()).expect("trusted encode");
        assert_eq!(malformed_body.len(), body.len());

        // The upstream serde decoder accepts the mutated body: this is exactly
        // the case the old bincode-based read path could not reject on shape
        // alone. The checked reader derives the shape from the AIR instead.
        let options = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes();
        let bincode_roundtrip: P3Proof = options
            .deserialize(&malformed_body)
            .expect("bincode accepts the mutated body");
        assert_eq!(bincode_roundtrip.degree_bits, COMMITTED_DEGREE_BITS - 1);

        let mut envelope = Vec::new();
        write_header(
            &mut envelope,
            PROOF_MAGIC,
            PROFILE_ID,
            spec.id,
            spec.revision,
            malformed_body.len(),
        )
        .unwrap();
        envelope.extend_from_slice(&malformed_body);
        assert!(matches!(
            decode_proof(&envelope, spec),
            Err(CodecError::BadProofShape)
        ));

        // The allocation budget is charged before `try_reserve_exact`, so an
        // exhausted budget is a deterministic `LengthTooLarge`, not an OOM or
        // an allocator failure.
        let mut limited = shape();
        limited.max_decode_alloc_bytes = 1;
        assert!(matches!(
            decode_body(limited, &body),
            Err(CodecError::LengthTooLarge)
        ));
    }
}
