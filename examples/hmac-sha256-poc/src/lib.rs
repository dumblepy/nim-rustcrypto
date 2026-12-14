//! Experimental H3 fallback profile: HMAC-SHA-256 as a separate, byte-oriented,
//! typed PRF profile.
//!
//! This crate is an isolated proof of concept. It is **not** integrated into
//! `RCCIRB1`, `rustcrypto-ffi`, the C ABI, Nim, or WASM. It makes no
//! production-readiness or audit claim. The output is a 32-byte typed digest;
//! it is not a BLS12-381 `Fr` and must not be truncated/reduced to `Fr`.
//!
//! # Profile framing
//!
//! ```text
//! key     = 32 bytes (secret, see [`SecretKey`])
//! domain  = 32 bytes (public purpose label)
//! context = 0..=1024 bytes (public or private caller context)
//!
//! message = b"RCCIRB1/H3/HMAC-SHA-256/v1\x00"
//!           || domain            // 32 bytes
//!           || u16_be(len(context))
//!           || context
//! digest  = HMAC-SHA-256(key, message)   // RFC 2104 / FIPS 198-1
//! ```
//!
//! The fixed prefix and the explicit big-endian context length make the
//! key/domain/context boundary unambiguous. The prefix is not optional and is
//! never derived from the key or context.
//!
//! # Error / key policy (native)
//!
//! * The key is exactly 32 bytes. [`SecretKey::from_bytes`] rejects the
//!   all-zero key as an obviously weak key. Entropy cannot be measured by a
//!   library; callers MUST obtain the key from a CSPRNG with at least 256 bits
//!   of entropy. No key generator is included in this PoC.
//! * Contexts longer than [`MAX_CONTEXT_LEN`] are rejected.
//! * [`SecretKey`] zeroizes its 32-byte buffer on drop and its `Debug`
//!   implementation never prints key bytes. The underlying `hmac`/`sha2`
//!   crates do not promise zeroization of their internal state; this is a
//!   documented residual risk of the native PoC.
//! * This crate never logs key material.

#![forbid(unsafe_code)]

use core::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

/// Stable string identifier for this experimental profile.
pub const PROFILE_ID: &str = "RCCIRB1/H3/HMAC-SHA-256/v1";

/// Profile revision. A framing or output change must increment this value.
pub const PROFILE_REVISION: u32 = 1;

/// Secret key length in bytes.
pub const KEY_LEN: usize = 32;

/// Domain label length in bytes.
pub const DOMAIN_LEN: usize = 32;

/// Digest length in bytes.
pub const DIGEST_LEN: usize = 32;

/// Maximum native context length accepted by this PoC.
pub const MAX_CONTEXT_LEN: usize = 1024;

/// Domain-separation prefix included in every profile message.
pub const MESSAGE_PREFIX: &[u8] = b"RCCIRB1/H3/HMAC-SHA-256/v1\x00";

type HmacSha256 = Hmac<Sha256>;

/// A 32-byte HMAC-SHA-256 output.
///
/// This is deliberately a distinct type, not a BLS12-381 scalar. There is no
/// conversion to `ark_bls12_381::Fr` in this crate.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PrfDigest([u8; DIGEST_LEN]);

impl PrfDigest {
    /// Construct a digest from raw bytes.
    pub const fn from_bytes(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        &self.0
    }

    /// Lowercase hexadecimal representation (convenience for evidence/KATs).
    pub fn to_hex(self) -> String {
        let mut out = String::with_capacity(DIGEST_LEN * 2);
        for byte in self.0 {
            use core::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

impl AsRef<[u8]> for PrfDigest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for PrfDigest {
    type Error = PrfError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let bytes: [u8; DIGEST_LEN] = value
            .try_into()
            .map_err(|_| PrfError::InvalidDigestLength { len: value.len() })?;
        Ok(Self(bytes))
    }
}

impl fmt::Debug for PrfDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrfDigest(")?;
        f.write_str(&self.to_hex())?;
        f.write_str(")")
    }
}

/// Native error contract for this PoC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrfError {
    /// The context exceeds [`MAX_CONTEXT_LEN`].
    ContextTooLong { len: usize, max: usize },
    /// The key is all zero. Entropy itself cannot be checked by this API.
    WeakKey,
    /// A byte slice could not be converted into a 32-byte digest.
    InvalidDigestLength { len: usize },
}

impl fmt::Display for PrfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContextTooLong { len, max } => {
                write!(f, "context length {len} exceeds maximum {max}")
            }
            Self::WeakKey => f.write_str("all-zero key is rejected"),
            Self::InvalidDigestLength { len } => {
                write!(f, "digest must be {DIGEST_LEN} bytes, got {len}")
            }
        }
    }
}

impl std::error::Error for PrfError {}

/// A 32-byte HMAC key with zeroization on drop.
///
/// Not `Clone` on purpose, to avoid accidental secret copies. The caller owns
/// the key lifetime; this type does not allocate or generate entropy.
pub struct SecretKey([u8; KEY_LEN]);

impl SecretKey {
    /// Wrap caller-supplied key bytes.
    ///
    /// Rejects the all-zero key only. The caller MUST use a CSPRNG and at least
    /// 256 bits of entropy; this function cannot verify entropy.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Result<Self, PrfError> {
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(PrfError::WeakKey);
        }
        Ok(Self(bytes))
    }

    /// Borrow the secret bytes.
    ///
    /// The returned reference must not be logged or persisted. Prefer passing
    /// `&SecretKey` to [`HmacSha256Prf::evaluate`] or the R1CS helpers.
    pub fn expose_secret(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Zeroize for SecretKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Raw RFC 2104 HMAC-SHA-256, without the profile framing.
///
/// This is exposed for RFC 4231 known-answer tests and for interoperability
/// evidence. **Do not use it as the H3 profile**: it has no domain separation
/// and no context length encoding. Use [`HmacSha256Prf::evaluate`] instead.
///
/// The key may be any length accepted by RFC 2104. The R1CS helper is limited
/// to keys of at most one SHA-256 block (64 bytes).
pub fn hmac_sha256_raw(key: &[u8], message: &[u8]) -> PrfDigest {
    // HMAC accepts any key length, including empty and > block size keys.
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    let output = mac.finalize().into_bytes();
    let mut digest = [0u8; DIGEST_LEN];
    digest.copy_from_slice(&output);
    PrfDigest(digest)
}

/// Build the exact profile message: prefix || domain || u16_be(len) || context.
pub fn profile_message(domain: &[u8; DOMAIN_LEN], context: &[u8]) -> Result<Vec<u8>, PrfError> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(PrfError::ContextTooLong {
            len: context.len(),
            max: MAX_CONTEXT_LEN,
        });
    }

    let context_len = context.len() as u16;
    let mut message = Vec::with_capacity(
        MESSAGE_PREFIX.len() + DOMAIN_LEN + core::mem::size_of::<u16>() + context.len(),
    );
    message.extend_from_slice(MESSAGE_PREFIX);
    message.extend_from_slice(domain);
    message.extend_from_slice(&context_len.to_be_bytes());
    message.extend_from_slice(context);
    Ok(message)
}

/// The experimental HMAC-SHA-256 PRF profile.
///
/// This is a separate profile, not a Poseidon PRF and not a BLS `Fr` digest.
pub struct HmacSha256Prf;

impl HmacSha256Prf {
    /// Evaluate `HMAC-SHA-256(key, profile_message(domain, context))`.
    ///
    /// The 32-byte digest is returned as a typed [`PrfDigest`]. It is not
    /// reduced or truncated to a BLS12-381 scalar.
    pub fn evaluate(
        key: &SecretKey,
        domain: &[u8; DOMAIN_LEN],
        context: &[u8],
    ) -> Result<PrfDigest, PrfError> {
        let message = profile_message(domain, context)?;
        Ok(hmac_sha256_raw(key.expose_secret(), &message))
    }
}

/// Arkworks 0.5 R1CS constraints for HMAC-SHA-256.
///
/// The implementation uses `ark_crypto_primitives`' `Sha256Gadget`/`UInt8`
/// and builds the HMAC ipad/opad blocks from witness key bytes. It is a
/// satisfaction-level PoC: no Groth16 setup/prove/verify integration is
/// performed here.
pub mod r1cs {
    //! R1CS HMAC-SHA-256 over `ConstraintSystem<ark_bls12_381::Fr>`.

    use ark_bls12_381::Fr;
    use ark_crypto_primitives::crh::sha256::constraints::{DigestVar, Sha256Gadget};
    use ark_r1cs_std::{alloc::AllocVar, uint8::UInt8};
    use ark_relations::r1cs::{ConstraintSystemRef, SynthesisError};

    use super::{DOMAIN_LEN, MAX_CONTEXT_LEN, MESSAGE_PREFIX, SecretKey};

    /// SHA-256 / HMAC block size in bytes.
    pub const HMAC_BLOCK_LEN: usize = 64;

    /// Maximum key length accepted by the constrained HMAC helper.
    pub const R1CS_MAX_KEY_LEN: usize = HMAC_BLOCK_LEN;

    /// HMAC inner pad byte.
    pub const IPAD_BYTE: u8 = 0x36;

    /// HMAC outer pad byte.
    pub const OPAD_BYTE: u8 = 0x5c;

    fn alloc_witness_bytes(
        cs: &ConstraintSystemRef<Fr>,
        bytes: &[u8],
    ) -> Result<Vec<UInt8<Fr>>, SynthesisError> {
        bytes
            .iter()
            .map(|byte| UInt8::new_witness(cs.clone(), || Ok(*byte)))
            .collect()
    }

    fn xor_constant(bytes: &[UInt8<Fr>], constant: u8) -> Vec<UInt8<Fr>> {
        let constant = UInt8::constant(constant);
        bytes.iter().map(|byte| byte.clone() ^ &constant).collect()
    }

    fn hmac_with_key_vars(
        key_vars: &[UInt8<Fr>],
        message_vars: &[UInt8<Fr>],
    ) -> Result<DigestVar<Fr>, SynthesisError> {
        if key_vars.len() > R1CS_MAX_KEY_LEN {
            return Err(SynthesisError::Unsatisfiable);
        }

        let mut inner_block = Vec::with_capacity(HMAC_BLOCK_LEN);
        inner_block.extend(xor_constant(key_vars, IPAD_BYTE));
        inner_block.extend((key_vars.len()..HMAC_BLOCK_LEN).map(|_| UInt8::constant(IPAD_BYTE)));

        let mut inner = Sha256Gadget::<Fr>::default();
        inner.update(&inner_block)?;
        inner.update(message_vars)?;
        let inner_digest = inner.finalize()?;

        let mut outer_block = Vec::with_capacity(HMAC_BLOCK_LEN);
        outer_block.extend(xor_constant(key_vars, OPAD_BYTE));
        outer_block.extend((key_vars.len()..HMAC_BLOCK_LEN).map(|_| UInt8::constant(OPAD_BYTE)));

        let mut outer = Sha256Gadget::<Fr>::default();
        outer.update(&outer_block)?;
        outer.update(&inner_digest.0)?;
        outer.finalize()
    }

    /// Constrain raw RFC 2104 HMAC-SHA-256 (no profile framing).
    ///
    /// Every key and message byte is allocated as a private witness and fed
    /// through the SHA-256 gadget. The returned digest is constrained by the
    /// gadget; the caller must still enforce equality against a public input or
    /// expected constant (as the tests do).
    ///
    /// `key` must be at most 64 bytes. This is sufficient for the profile key
    /// (32 bytes) and RFC 4231 cases 1-4; longer-key HMAC is native-only.
    pub fn hmac_sha256_constrained(
        cs: ConstraintSystemRef<Fr>,
        key: &[u8],
        message: &[u8],
    ) -> Result<DigestVar<Fr>, SynthesisError> {
        if key.len() > R1CS_MAX_KEY_LEN {
            return Err(SynthesisError::Unsatisfiable);
        }
        let key_vars = alloc_witness_bytes(&cs, key)?;
        let message_vars = alloc_witness_bytes(&cs, message)?;
        hmac_with_key_vars(&key_vars, &message_vars)
    }

    /// Constrain the exact H3 profile message
    /// `prefix || domain || u16_be(len) || context`.
    ///
    /// Unlike a caller-built message, this function allocates the domain and
    /// context as witnesses and builds the fixed prefix and length encoding as
    /// constants. The context length is a compile-time parameter because it is
    /// part of the circuit shape; a new length requires new constraints (and in
    /// a future integration, a new setup).
    pub fn profile_digest_constrained<const CONTEXT_LEN: usize>(
        cs: ConstraintSystemRef<Fr>,
        key: &SecretKey,
        domain: &[u8; DOMAIN_LEN],
        context: &[u8; CONTEXT_LEN],
    ) -> Result<DigestVar<Fr>, SynthesisError> {
        if CONTEXT_LEN > MAX_CONTEXT_LEN {
            return Err(SynthesisError::Unsatisfiable);
        }

        let key_vars = alloc_witness_bytes(&cs, key.expose_secret())?;
        let domain_vars = alloc_witness_bytes(&cs, domain)?;
        let context_vars = alloc_witness_bytes(&cs, context)?;

        let mut message_vars =
            Vec::with_capacity(MESSAGE_PREFIX.len() + DOMAIN_LEN + 2 + CONTEXT_LEN);
        message_vars.extend(MESSAGE_PREFIX.iter().map(|byte| UInt8::constant(*byte)));
        message_vars.extend(domain_vars);
        message_vars.extend(
            (CONTEXT_LEN as u16)
                .to_be_bytes()
                .iter()
                .map(|byte| UInt8::constant(*byte)),
        );
        message_vars.extend(context_vars);

        hmac_with_key_vars(&key_vars, &message_vars)
    }
}
