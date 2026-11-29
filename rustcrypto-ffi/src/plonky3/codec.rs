//! Canonical, versioned wire format for Plonky3 proofs and public values.
//!
//! The envelope is a fixed little-endian header followed by a bounded bincode
//! body. The bincode body is only decoded after the envelope magic, version,
//! profile, AIR, revision and length have been checked, and with a byte limit
//! equal to the declared body length. Structural proof checks run before the
//! crypto verifier so malformed shapes are rejected without trusting vectors
//! from the proof.

use p3_uni_stark::Proof;

use super::config::Plonky3Config;
use super::profile::*;
use super::registry::AirSpec;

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
    use bincode::Options;
    let options = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(parsed.header.payload_len as u64);
    let proof: P3Proof = options
        .deserialize(body)
        .map_err(|_| CodecError::DecodeFailed)?;
    validate_proof_shape(air, &proof)?;
    Ok(proof)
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
