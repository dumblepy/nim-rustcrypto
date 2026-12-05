//! Fixed v1 proof/public envelopes.
//!
//! This module is owned by the independent `plonky3-legacy-air` package; the
//! generic [`super::codec`] library module owns the bounded proof-body reader.
//! The legacy envelope layer binds that body to the fixed `RCP3PRF1` /
//! `RCP3PUB1` header and the compile-time AIR registry.
//!
//! The normal `rustcrypto-ffi` library build does not contain this module, so
//! the generic engine and application frontend cannot accidentally depend on a
//! fixed AIR.

use super::codec::{CodecError, ProofShape, decode_body};
use super::profile::*;
use super::registry::{AirKind, AirSpec};

pub type P3Proof = super::codec::P3Proof;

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

#[cfg(all(test, not(feature = "verify-only")))]
mod tests {
    use super::super::codec::encode_body;
    use super::super::profile::COMMITTED_DEGREE_BITS;
    use super::super::registry::PREIMAGE_SPEC;
    use super::*;

    fn fixture() -> Vec<u8> {
        let fixtures = include_str!("../tests/fixtures/plonky3_v1.hex");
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
        ProofShape {
            trace_width: HASH_COLS,
            trace_next: false,
            degree_bits: COMMITTED_DEGREE_BITS,
            quotient_chunks: 16,
            max_decode_alloc_bytes: 1 << 20,
        }
    }

    #[test]
    fn decode_proof_rejects_bincode_valid_but_shape_invalid_body() {
        use bincode::Options;

        let body = fixture();
        let spec = PREIMAGE_SPEC;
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
