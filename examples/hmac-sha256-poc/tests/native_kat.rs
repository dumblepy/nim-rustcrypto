//! Native RFC 4231 KATs and profile behavior tests.

use hmac_sha256_poc::{
    HmacSha256Prf, MAX_CONTEXT_LEN, MESSAGE_PREFIX, PrfDigest, PrfError, SecretKey,
    hmac_sha256_raw, profile_message,
};

fn key(seed: u8) -> SecretKey {
    SecretKey::from_bytes([seed; 32]).expect("non-zero test key")
}

fn hex_to_digest(hex: &str) -> PrfDigest {
    assert_eq!(hex.len(), 64, "test vector must be 32 bytes");
    let mut bytes = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        let text = core::str::from_utf8(chunk).expect("ASCII hex");
        bytes[i] = u8::from_str_radix(text, 16).expect("valid hex");
    }
    PrfDigest::from_bytes(bytes)
}

#[test]
fn rfc4231_case1_matches() {
    let got = hmac_sha256_raw(&[0x0b; 20], b"Hi There");
    assert_eq!(
        got,
        hex_to_digest("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );
}

#[test]
fn rfc4231_case2_matches() {
    let got = hmac_sha256_raw(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        got,
        hex_to_digest("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
}

#[test]
fn rfc4231_case3_matches() {
    let got = hmac_sha256_raw(&[0xaa; 20], &[0xdd; 50]);
    assert_eq!(
        got,
        hex_to_digest("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe")
    );
}

#[test]
fn rfc4231_case6_long_key_matches_native() {
    // RFC 4231 case 6: 131-byte key (hashed by HMAC because it exceeds 64 bytes).
    let got = hmac_sha256_raw(
        &[0xaa; 131],
        b"Test Using Larger Than Block-Size Key - Hash Key First",
    );
    assert_eq!(
        got,
        hex_to_digest("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    );
}

#[test]
fn profile_is_deterministic() {
    let domain = [0x42; 32];
    let context = b"deterministic-test-context";
    let first = HmacSha256Prf::evaluate(&key(0x11), &domain, context).unwrap();
    let second = HmacSha256Prf::evaluate(&key(0x11), &domain, context).unwrap();
    assert_eq!(first, second);
}

#[test]
fn different_key_domain_and_context_change_output() {
    let domain_a = [0x01; 32];
    let domain_b = [0x02; 32];
    let context_a = b"context-a";
    let context_b = b"context-b";

    let base = HmacSha256Prf::evaluate(&key(0x11), &domain_a, context_a).unwrap();
    let other_key = HmacSha256Prf::evaluate(&key(0x12), &domain_a, context_a).unwrap();
    let other_domain = HmacSha256Prf::evaluate(&key(0x11), &domain_b, context_a).unwrap();
    let other_context = HmacSha256Prf::evaluate(&key(0x11), &domain_a, context_b).unwrap();

    assert_ne!(base, other_key);
    assert_ne!(base, other_domain);
    assert_ne!(base, other_context);
}

#[test]
fn context_length_prefix_separates_boundaries() {
    // Same byte sequence, different context boundaries/lengths. The u16 length
    // field plus the fixed domain must make these distinct profile messages.
    let domain = [0x33; 32];
    let ab_then_c = HmacSha256Prf::evaluate(&key(0x21), &domain, b"ab").unwrap();
    let abc = HmacSha256Prf::evaluate(&key(0x21), &domain, b"abc").unwrap();
    let empty = HmacSha256Prf::evaluate(&key(0x21), &domain, b"").unwrap();

    assert_ne!(ab_then_c, abc);
    assert_ne!(ab_then_c, empty);
    assert_ne!(abc, empty);
}

#[test]
fn profile_message_uses_declared_prefix_and_length() {
    let domain = [0x44; 32];
    let context = b"framing";
    let message = profile_message(&domain, context).unwrap();

    let expected_len = MESSAGE_PREFIX.len() + 32 + 2 + context.len();
    assert_eq!(message.len(), expected_len);
    assert_eq!(&message[..MESSAGE_PREFIX.len()], MESSAGE_PREFIX);
    assert_eq!(
        &message[MESSAGE_PREFIX.len()..MESSAGE_PREFIX.len() + 32],
        &domain
    );
    assert_eq!(
        &message[MESSAGE_PREFIX.len() + 32..MESSAGE_PREFIX.len() + 34],
        &(context.len() as u16).to_be_bytes()
    );
    assert_eq!(&message[MESSAGE_PREFIX.len() + 34..], context);
}

#[test]
fn profile_is_not_the_unframed_concatenation() {
    let secret = key(0x55);
    let domain = [0x66; 32];
    let context = b"domain-separation";
    let profile = HmacSha256Prf::evaluate(&secret, &domain, context).unwrap();

    let mut unframed = Vec::new();
    unframed.extend_from_slice(&domain);
    unframed.extend_from_slice(context);
    let raw = hmac_sha256_raw(secret.expose_secret(), &unframed);
    assert_ne!(profile, raw);
}

#[test]
fn output_is_a_32_byte_typed_digest() {
    let digest = HmacSha256Prf::evaluate(&key(0x77), &[0x88; 32], b"length").unwrap();
    assert_eq!(digest.as_bytes().len(), 32);
    assert_eq!(digest.to_hex().len(), 64);

    // The typed constructor rejects any non-32-byte slice.
    assert_eq!(
        PrfDigest::try_from([0u8; 31].as_slice()).unwrap_err(),
        PrfError::InvalidDigestLength { len: 31 }
    );
}

#[test]
fn all_zero_key_is_rejected() {
    assert_eq!(
        SecretKey::from_bytes([0u8; 32]).unwrap_err(),
        PrfError::WeakKey
    );
}

#[test]
fn oversized_context_is_rejected() {
    let context = vec![0u8; MAX_CONTEXT_LEN + 1];
    let error = HmacSha256Prf::evaluate(&key(0x99), &[0xaa; 32], &context).unwrap_err();
    assert_eq!(
        error,
        PrfError::ContextTooLong {
            len: MAX_CONTEXT_LEN + 1,
            max: MAX_CONTEXT_LEN,
        }
    );
}

#[test]
fn maximum_context_length_is_accepted() {
    let context = vec![0x5a; MAX_CONTEXT_LEN];
    let digest = HmacSha256Prf::evaluate(&key(0x99), &[0xaa; 32], &context).unwrap();
    assert_eq!(digest.as_bytes().len(), 32);
}

#[test]
fn secret_key_debug_is_redacted() {
    let secret = key(0xab);
    let rendered = format!("{secret:?}");
    assert_eq!(rendered, "SecretKey([REDACTED])");
    assert!(!rendered.contains("171"));
    assert!(!rendered.contains("ab"));
}
