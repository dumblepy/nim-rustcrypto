//! Fixed v1 proof-body codec regressions using the pinned legacy fixture.
//!
//! The generic bounded decoder is owned by `rustcrypto-ffi`; these tests keep
//! the v1 fixture-specific shape (width, degree, quotient chunks) in the
//! legacy package.

use super::codec::{CodecError, ProofShape, decode_body, encode_body};
use super::profile::{COMMITTED_DEGREE_BITS, HASH_COLS, MAX_PROOF_BYTES};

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
        max_decode_alloc_bytes: MAX_PROOF_BYTES,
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
