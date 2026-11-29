//! Deterministic, pre-generated public `ParamsIPA` artifacts for the transparent
//! BN254 / IPA / halo2-axiom profile.
//!
//! The generators are still derived from `k` alone by the vendored
//! `halo2-axiom 0.5.3` (`ParamsIPA::new`). There is **no** trusted setup, no
//! ceremony and no secret trapdoor. This module only packages the already
//! deterministic output in a pinned, self-describing container so that a
//! verifier can validate and load it instead of re-running hash-to-curve and
//! the Lagrange transform on every call.
//!
//! # Wire format
//!
//! All integers are big-endian.
//!
//! ```text
//! magic "RCH2PAR1" (8) | profile_id u32 | derivation_revision u32 |
//! codec_version u32 | k u32 | kind u8 | flags [3] (zero) |
//! payload_len u32 | payload | sha256(payload) [32]
//! ```
//!
//! The header is 32 bytes and the trailer digest is 32 bytes, so the total
//! length is exactly `64 + payload_len`.
//!
//! * `kind = 0` (prover/full) payload is byte-for-byte the upstream
//!   `ParamsIPA::write` encoding (`k` as LE u32, `g[n]`, `g_lagrange[n]`, `w`,
//!   `u`).
//! * `kind = 1` (verifier) payload uses the same upstream encoding as the
//!   full payload. This is intentional: `halo2_axiom`'s IPA verifier commits
//!   public instances with `commit_lagrange`, so it needs **both** `g` and
//!   `g_lagrange`. A `g`-only "minimal" representation was evaluated and
//!   rejected because `plonk::verifier::verify_proof` panics on the missing
//!   Lagrange basis. The verifier kind records build intent and selects the
//!   embedded artifact; it does not shrink the point set.
//!
//! Point decoding goes through the upstream `ParamsIPA::read`, and the payload
//! must re-serialize to exactly the same bytes. BN254 G1 has cofactor 1, so an
//! on-curve point is already in the prime-order subgroup.

use core::ffi::c_int;
use std::io::Cursor;

use halo2_axiom::halo2curves::bn256::G1Affine;
use halo2_axiom::poly::commitment::{Params, ParamsProver};
use halo2_axiom::poly::ipa::commitment::ParamsIPA;

use crate::{
    RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA, RUSTCRYPTO_ERR_INVALID_LENGTH,
    RUSTCRYPTO_ERR_INVALID_PARAMETER,
};

/// Artifact container magic.
pub const HALO2_IPA_PARAMS_ARTIFACT_MAGIC: [u8; 8] = *b"RCH2PAR1";
/// Approved profile: BN254 / IPA / halo2-axiom 0.5.3.
pub const HALO2_IPA_PARAMS_PROFILE_ID: u32 = 1;
/// Revision of the deterministic generator derivation / pinned parameters.
pub const HALO2_IPA_PARAMS_DERIVATION_REVISION: u32 = 1;
/// Revision of this wire format.
pub const HALO2_IPA_PARAMS_CODEC_VERSION: u32 = 1;
/// Smallest accepted `k`.
pub const HALO2_IPA_PARAMS_MIN_K: u32 = 4;
/// Largest accepted `k`.
pub const HALO2_IPA_PARAMS_MAX_K: u32 = 16;
/// Compressed BN254 G1 point length.
pub const HALO2_IPA_PARAMS_POINT_LEN: usize = 32;
/// Header (`32`) plus trailer (`32`).
const ARTIFACT_OVERHEAD: usize = 64;
const HEADER_LEN: usize = 32;
const DIGEST_LEN: usize = 32;
/// Hard upper bound for untrusted input, derived from the largest accepted `k`.
pub const HALO2_IPA_PARAMS_MAX_ARTIFACT_LEN: usize = ARTIFACT_OVERHEAD
    + 4
    + (1usize << HALO2_IPA_PARAMS_MAX_K) * HALO2_IPA_PARAMS_POINT_LEN * 2
    + 64;

/// Whether an artifact carries the full prover parameters or only the points
/// needed by IPA verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamsArtifactKind {
    /// Full upstream `ParamsIPA::write` encoding, including `g_lagrange`.
    ProverFull,
    /// Verifier build artifact. It still carries the complete point set.
    ///
    /// `halo2_axiom`'s IPA verifier commits public instances with
    /// `commit_lagrange`, so it reads **both** `g` and `g_lagrange`; a
    /// `g`-only representation fails in `plonk::verifier::verify_proof`.
    /// This kind therefore has the same payload as [`Self::ProverFull`] and
    /// only selects the verifier-oriented embedded artifact / build intent.
    Verifier,
}

impl ParamsArtifactKind {
    fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::ProverFull),
            1 => Some(Self::Verifier),
            _ => None,
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Self::ProverFull => 0,
            Self::Verifier => 1,
        }
    }

    /// Stable, human readable name used by the manifest.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProverFull => "prover-full",
            Self::Verifier => "verifier",
        }
    }
}

/// Fixed metadata recovered from a validated artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamsArtifactManifest {
    pub profile_id: u32,
    pub derivation_revision: u32,
    pub codec_version: u32,
    pub k: u32,
    pub kind: ParamsArtifactKind,
    pub payload_len: u32,
    pub payload_sha256: [u8; DIGEST_LEN],
    /// Total encoded artifact length (`64 + payload_len`).
    pub encoded_len: usize,
}

/// A validated artifact: pinned manifest plus decoded parameters.
#[derive(Debug)]
pub struct ParamsArtifact {
    pub manifest: ParamsArtifactManifest,
    pub params: ParamsIPA<G1Affine>,
}

fn invalid_parameter() -> c_int {
    RUSTCRYPTO_ERR_INVALID_PARAMETER
}

fn invalid_length() -> c_int {
    RUSTCRYPTO_ERR_INVALID_LENGTH
}

fn invalid_data() -> c_int {
    RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
}

fn read_be_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn sha256(bytes: &[u8]) -> [u8; DIGEST_LEN] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

fn expected_full_payload_len(k: u32) -> Option<usize> {
    let n = 1usize.checked_shl(k)?;
    // k(LE u32) + g[n] + g_lagrange[n] + w + u
    4usize
        .checked_add(n.checked_mul(HALO2_IPA_PARAMS_POINT_LEN)?.checked_mul(2)?)?
        .checked_add(HALO2_IPA_PARAMS_POINT_LEN * 2)
}

fn encode_artifact(k: u32, kind: ParamsArtifactKind, payload: &[u8]) -> Result<Vec<u8>, c_int> {
    let payload_len = u32::try_from(payload.len()).map_err(|_| invalid_length())?;
    let total = ARTIFACT_OVERHEAD
        .checked_add(payload.len())
        .ok_or_else(invalid_length)?;
    if total > HALO2_IPA_PARAMS_MAX_ARTIFACT_LEN {
        return Err(invalid_length());
    }

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&HALO2_IPA_PARAMS_ARTIFACT_MAGIC);
    out.extend_from_slice(&HALO2_IPA_PARAMS_PROFILE_ID.to_be_bytes());
    out.extend_from_slice(&HALO2_IPA_PARAMS_DERIVATION_REVISION.to_be_bytes());
    out.extend_from_slice(&HALO2_IPA_PARAMS_CODEC_VERSION.to_be_bytes());
    out.extend_from_slice(&k.to_be_bytes());
    out.push(kind.to_u8());
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&sha256(payload));
    Ok(out)
}

/// Deterministically derives the parameters for `k` and encodes an artifact.
///
/// This is the offline generator used to produce the committed `k = 8..=15`
/// artifacts. It never performs a trusted setup.
pub fn generate(k: u32, kind: ParamsArtifactKind) -> Result<Vec<u8>, c_int> {
    if !(HALO2_IPA_PARAMS_MIN_K..=HALO2_IPA_PARAMS_MAX_K).contains(&k) {
        return Err(invalid_parameter());
    }

    let params = ParamsIPA::<G1Affine>::new(k);
    let mut payload = Vec::new();
    params.write(&mut payload).map_err(|_| invalid_data())?;

    // Both kinds carry `g` and `g_lagrange`. The IPA verifier commits public
    // instances in the Lagrange basis, so omitting `g_lagrange` makes
    // `verify_proof` panic in `commit_lagrange` (length mismatch). See
    // `docs/engineering/halo2-ipa-performance.md`.
    encode_artifact(k, kind, &payload)
}

fn decode_full_payload(payload: &[u8], k: u32) -> Result<ParamsIPA<G1Affine>, c_int> {
    let expected = expected_full_payload_len(k).ok_or_else(invalid_length)?;
    if payload.len() != expected {
        return Err(invalid_length());
    }
    // Check the upstream header's `k` before `ParamsIPA::read`, so an
    // untrusted payload cannot make it pre-allocate for a much larger `k`.
    if payload.len() < 4 {
        return Err(invalid_length());
    }
    let payload_k = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    if payload_k != k {
        return Err(invalid_parameter());
    }

    let mut cursor = Cursor::new(payload);
    let params = ParamsIPA::<G1Affine>::read(&mut cursor).map_err(|_| invalid_data())?;
    if params.k() != k || params.n() != 1u64 << k {
        return Err(invalid_parameter());
    }

    // Re-serialization must reproduce the payload exactly. This rejects
    // non-canonical encodings and any trailing bytes left by `read`.
    let mut reserialized = Vec::with_capacity(expected);
    params
        .write(&mut reserialized)
        .map_err(|_| invalid_data())?;
    if reserialized != payload {
        return Err(invalid_data());
    }

    Ok(params)
}

/// Parses, bounds-checks and validates an artifact.
///
/// `expected_payload_sha256` pins the payload digest; when supplied, a mismatch
/// is rejected. Untrusted input never panics.
pub fn parse_and_validate(
    bytes: &[u8],
    expected_payload_sha256: Option<[u8; DIGEST_LEN]>,
) -> Result<ParamsArtifact, c_int> {
    if bytes.len() < ARTIFACT_OVERHEAD {
        return Err(invalid_length());
    }
    if bytes.len() > HALO2_IPA_PARAMS_MAX_ARTIFACT_LEN {
        return Err(invalid_length());
    }
    if bytes[..8] != HALO2_IPA_PARAMS_ARTIFACT_MAGIC {
        return Err(invalid_parameter());
    }

    let profile_id = read_be_u32(&bytes[8..12]);
    if profile_id != HALO2_IPA_PARAMS_PROFILE_ID {
        return Err(invalid_parameter());
    }
    let derivation_revision = read_be_u32(&bytes[12..16]);
    if derivation_revision != HALO2_IPA_PARAMS_DERIVATION_REVISION {
        return Err(invalid_parameter());
    }
    let codec_version = read_be_u32(&bytes[16..20]);
    if codec_version != HALO2_IPA_PARAMS_CODEC_VERSION {
        return Err(invalid_parameter());
    }

    let k = read_be_u32(&bytes[20..24]);
    if !(HALO2_IPA_PARAMS_MIN_K..=HALO2_IPA_PARAMS_MAX_K).contains(&k) {
        return Err(invalid_parameter());
    }

    let kind = ParamsArtifactKind::from_u8(bytes[24]).ok_or_else(invalid_parameter)?;
    if bytes[25..28] != [0u8; 3] {
        return Err(invalid_parameter());
    }

    let payload_len = read_be_u32(&bytes[28..32]);
    let payload_len = usize::try_from(payload_len).map_err(|_| invalid_length())?;
    if payload_len > HALO2_IPA_PARAMS_MAX_ARTIFACT_LEN - ARTIFACT_OVERHEAD {
        return Err(invalid_length());
    }
    if bytes.len() != ARTIFACT_OVERHEAD + payload_len {
        return Err(invalid_length());
    }

    let payload = &bytes[HEADER_LEN..HEADER_LEN + payload_len];
    let trailer = &bytes[HEADER_LEN + payload_len..];
    let digest: [u8; DIGEST_LEN] = trailer.try_into().map_err(|_| invalid_length())?;
    let actual_digest = sha256(payload);
    if digest != actual_digest {
        return Err(invalid_data());
    }
    if let Some(expected) = expected_payload_sha256 {
        if expected != actual_digest {
            return Err(invalid_data());
        }
    }

    // Both kinds use the full upstream encoding (see `generate`).
    let params = decode_full_payload(payload, k)?;

    let manifest = ParamsArtifactManifest {
        profile_id,
        derivation_revision,
        codec_version,
        k,
        kind,
        payload_len: u32::try_from(payload_len).map_err(|_| invalid_length())?,
        payload_sha256: actual_digest,
        encoded_len: bytes.len(),
    };

    Ok(ParamsArtifact { manifest, params })
}

/// Verifies that `bytes` is the deterministic artifact for `(k, kind)` by
/// regenerating it locally and comparing the full encoding.
pub fn verify_regenerated(
    bytes: &[u8],
    k: u32,
    kind: ParamsArtifactKind,
) -> Result<ParamsArtifact, c_int> {
    let artifact = parse_and_validate(bytes, None)?;
    if artifact.manifest.k != k || artifact.manifest.kind != kind {
        return Err(invalid_parameter());
    }
    let regenerated = generate(k, kind)?;
    if regenerated != bytes {
        return Err(invalid_data());
    }
    Ok(artifact)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Renders the pinned metadata as a JSON object.
pub fn manifest_text(manifest: &ParamsArtifactManifest) -> String {
    format!(
        concat!(
            "{{\n",
            "  \"curve\": \"bn254\",\n",
            "  \"profile\": \"ipa/halo2-axiom-0.5.3\",\n",
            "  \"profile_id\": {},\n",
            "  \"derivation_revision\": {},\n",
            "  \"codec_version\": {},\n",
            "  \"k\": {},\n",
            "  \"kind\": \"{}\",\n",
            "  \"payload_len\": {},\n",
            "  \"encoded_len\": {},\n",
            "  \"payload_sha256\": \"{}\"\n",
            "}}\n"
        ),
        manifest.profile_id,
        manifest.derivation_revision,
        manifest.codec_version,
        manifest.k,
        manifest.kind.as_str(),
        manifest.payload_len,
        manifest.encoded_len,
        hex(&manifest.payload_sha256),
    )
}

/// First `k` packaged by the multi-k embedding feature.
pub const HALO2_IPA_PARAMS_EMBEDDED_K_FIRST: u32 = 8;
/// Last `k` packaged by the multi-k embedding feature.
pub const HALO2_IPA_PARAMS_EMBEDDED_K_LAST: u32 = 15;

/// Expected payload SHA-256 for the committed prover-full artifacts, indexed
/// by `k - HALO2_IPA_PARAMS_EMBEDDED_K_FIRST` (`k = 8..=15`).
///
/// Both kinds share the same full point set, so the verifier table has the
/// same values. Updated whenever the committed artifacts are regenerated.
pub const HALO2_IPA_PARAMS_PROVER_PAYLOAD_SHA256: [[u8; DIGEST_LEN]; 8] = [
    // k = 8
    [
        0x4c, 0x82, 0xd1, 0x45, 0x21, 0x0a, 0x55, 0x2a, 0x02, 0x7d, 0xd2, 0x65, 0x8e, 0x07, 0xbd,
        0x57, 0x05, 0x6b, 0xfa, 0xae, 0x3f, 0x09, 0x80, 0x3b, 0xf0, 0x10, 0xf7, 0xeb, 0x77, 0x9e,
        0xd1, 0xd1,
    ],
    // k = 9
    [
        0xe5, 0xe3, 0xd6, 0x5d, 0xef, 0x33, 0xf0, 0x4f, 0x57, 0xe9, 0x82, 0xe7, 0xc7, 0x5d, 0x14,
        0xbd, 0x37, 0x1a, 0xa1, 0xb2, 0x52, 0xbb, 0x1e, 0xfa, 0x5f, 0x3b, 0x96, 0x07, 0xa3, 0xdc,
        0xf9, 0x4f,
    ],
    // k = 10
    [
        0xcd, 0xc7, 0x38, 0x11, 0xc9, 0x7a, 0xca, 0x4d, 0xdd, 0x9c, 0x89, 0x55, 0x10, 0xfd, 0x13,
        0xa7, 0x92, 0xbf, 0x8b, 0xb2, 0x32, 0xc6, 0x61, 0x93, 0xfb, 0x12, 0x77, 0x19, 0x1b, 0xf0,
        0x97, 0x8d,
    ],
    // k = 11
    [
        0xf8, 0x06, 0x6f, 0x78, 0xd5, 0x3f, 0x9f, 0x53, 0xd3, 0xab, 0x22, 0x36, 0x2f, 0x15, 0xab,
        0xa5, 0x8b, 0x8a, 0x87, 0xf4, 0xd8, 0x17, 0x50, 0xf6, 0xee, 0xf3, 0xfd, 0x12, 0x48, 0xaf,
        0x23, 0x13,
    ],
    // k = 12
    [
        0x3d, 0x99, 0xe1, 0x09, 0xa2, 0xad, 0x14, 0x4c, 0x24, 0x7d, 0x12, 0x70, 0x8d, 0xa4, 0x71,
        0x0b, 0x34, 0x4f, 0x83, 0x18, 0x30, 0x9c, 0xd2, 0x96, 0xdd, 0x7b, 0xe5, 0xe9, 0xc2, 0xc2,
        0xfc, 0x25,
    ],
    // k = 13
    [
        0xd7, 0x4a, 0x1c, 0x77, 0x7a, 0x27, 0xc5, 0x14, 0x8f, 0x16, 0xc2, 0xee, 0x7d, 0x35, 0x61,
        0x06, 0xba, 0x53, 0xe4, 0x03, 0xc2, 0x78, 0x4d, 0x29, 0xba, 0xe1, 0xf8, 0xb6, 0xde, 0xae,
        0x02, 0xe0,
    ],
    // k = 14
    [
        0xd3, 0xe8, 0x6a, 0x2f, 0xa3, 0xdc, 0x63, 0xe8, 0x61, 0xf9, 0xe8, 0xf6, 0xba, 0x78, 0x52,
        0x8b, 0x47, 0x41, 0x8e, 0x85, 0x9c, 0xd2, 0x36, 0xba, 0x05, 0x20, 0xe0, 0x98, 0x31, 0x1d,
        0x34, 0xf7,
    ],
    // k = 15
    [
        0xee, 0x8a, 0x94, 0xe0, 0xe3, 0x16, 0x8a, 0x06, 0xa5, 0x95, 0xb2, 0x4f, 0x1f, 0x3b, 0x0f,
        0xea, 0x41, 0x09, 0x58, 0xf8, 0xab, 0x9f, 0x27, 0x01, 0x64, 0x1e, 0xf9, 0xbf, 0x26, 0xab,
        0x00, 0x77,
    ],
];

/// Expected payload SHA-256 for the committed verifier artifacts, indexed by
/// `k - HALO2_IPA_PARAMS_EMBEDDED_K_FIRST` (`k = 8..=15`).
///
/// The verifier artifact keeps the full point set, so the payload is identical
/// to the prover-full payload for the same `k`.
pub const HALO2_IPA_PARAMS_VERIFIER_PAYLOAD_SHA256: [[u8; DIGEST_LEN]; 8] =
    HALO2_IPA_PARAMS_PROVER_PAYLOAD_SHA256;

/// Expected payload SHA-256 of the committed `k = 8` full/prover artifact.
pub const HALO2_IPA_PARAMS_K8_PROVER_PAYLOAD_SHA256: [u8; DIGEST_LEN] =
    HALO2_IPA_PARAMS_PROVER_PAYLOAD_SHA256[0];
/// Expected payload SHA-256 of the committed `k = 8` verifier artifact.
pub const HALO2_IPA_PARAMS_K8_VERIFIER_PAYLOAD_SHA256: [u8; DIGEST_LEN] =
    HALO2_IPA_PARAMS_VERIFIER_PAYLOAD_SHA256[0];

/// Returns the pinned payload SHA-256 for an embedded `k`/kind pair.
///
/// Returns `None` for `k` outside `8..=15`; the table itself is always
/// available so callers can pin a digest without depending on the embedding
/// feature.
pub fn embedded_payload_sha256(k: u32, kind: ParamsArtifactKind) -> Option<[u8; DIGEST_LEN]> {
    let index = k.checked_sub(HALO2_IPA_PARAMS_EMBEDDED_K_FIRST)?;
    if index > HALO2_IPA_PARAMS_EMBEDDED_K_LAST - HALO2_IPA_PARAMS_EMBEDDED_K_FIRST {
        return None;
    }
    let index = index as usize;
    Some(match kind {
        ParamsArtifactKind::ProverFull => HALO2_IPA_PARAMS_PROVER_PAYLOAD_SHA256[index],
        ParamsArtifactKind::Verifier => HALO2_IPA_PARAMS_VERIFIER_PAYLOAD_SHA256[index],
    })
}

#[cfg(all(
    feature = "halo2-ipa-params-artifact",
    not(feature = "halo2-ipa-params-artifact-multi-verifier-only")
))]
macro_rules! embedded_k {
    ($k:literal, $kind:expr) => {
        match $kind {
            ParamsArtifactKind::ProverFull => Some(
                include_bytes!(concat!(
                    "../artifacts/halo2_ipa_bn254_k",
                    $k,
                    "_prover.bin"
                )) as &'static [u8],
            ),
            ParamsArtifactKind::Verifier => Some(
                include_bytes!(concat!(
                    "../artifacts/halo2_ipa_bn254_k",
                    $k,
                    "_verifier.bin"
                )) as &'static [u8],
            ),
        }
    };
}

/// Verify-only builds need only the verifier arrays.
#[cfg(all(
    feature = "halo2-ipa-params-artifact",
    feature = "halo2-ipa-params-artifact-multi-verifier-only"
))]
macro_rules! embedded_k {
    ($k:literal, $kind:expr) => {
        match $kind {
            ParamsArtifactKind::ProverFull => None,
            ParamsArtifactKind::Verifier => Some(
                include_bytes!(concat!(
                    "../artifacts/halo2_ipa_bn254_k",
                    $k,
                    "_verifier.bin"
                )) as &'static [u8],
            ),
        }
    };
}

/// Returns the build-time embedded approved artifact, if this build has the
/// `halo2-ipa-params-artifact` feature and the requested `(k, kind)` is
/// approved.
///
/// * `halo2-ipa-params-artifact` packages only `k = 8`.
/// * `halo2-ipa-params-artifact-multi` (and therefore
///   `halo2-ipa-params-artifact-required`) packages `k = 8..=15`.
pub fn embedded_artifact(k: u32, kind: ParamsArtifactKind) -> Option<&'static [u8]> {
    #[cfg(feature = "halo2-ipa-params-artifact-multi")]
    let artifact = match k {
        8 => embedded_k!("8", kind),
        9 => embedded_k!("9", kind),
        10 => embedded_k!("10", kind),
        11 => embedded_k!("11", kind),
        12 => embedded_k!("12", kind),
        13 => embedded_k!("13", kind),
        14 => embedded_k!("14", kind),
        15 => embedded_k!("15", kind),
        _ => None,
    };
    #[cfg(all(
        feature = "halo2-ipa-params-artifact",
        not(feature = "halo2-ipa-params-artifact-multi")
    ))]
    let artifact = if k == 8 { embedded_k!("8", kind) } else { None };
    #[cfg(not(feature = "halo2-ipa-params-artifact"))]
    let artifact = {
        let _ = (k, kind);
        None
    };
    artifact
}

/// Validates the embedded artifact for `(k, kind)` against a caller-supplied
/// pinned digest and returns the decoded parameters.
///
/// Returns `Ok(None)` when no embedded artifact is available for the request.
pub fn load_embedded(
    k: u32,
    kind: ParamsArtifactKind,
    expected_payload_sha256: [u8; DIGEST_LEN],
) -> Result<Option<ParamsIPA<G1Affine>>, c_int> {
    match embedded_artifact(k, kind) {
        Some(bytes) => {
            let artifact = parse_and_validate(bytes, Some(expected_payload_sha256))?;
            if artifact.manifest.k != k || artifact.manifest.kind != kind {
                return Err(invalid_parameter());
            }
            Ok(Some(artifact.params))
        }
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const K_SMALL: u32 = 4;

    fn full_payload(bytes: &[u8]) -> &[u8] {
        let payload_len = read_be_u32(&bytes[28..32]) as usize;
        &bytes[HEADER_LEN..HEADER_LEN + payload_len]
    }

    fn recompute_digest(bytes: &mut [u8]) {
        let payload_len = read_be_u32(&bytes[28..32]) as usize;
        let payload = &bytes[HEADER_LEN..HEADER_LEN + payload_len];
        let digest = sha256(payload);
        bytes[HEADER_LEN + payload_len..].copy_from_slice(&digest);
    }

    #[test]
    fn generate_full_matches_params_new() {
        let artifact =
            generate(K_SMALL, ParamsArtifactKind::ProverFull).expect("generate k=4 full artifact");
        let parsed = parse_and_validate(&artifact, None).expect("parse full artifact");
        assert_eq!(parsed.manifest.k, K_SMALL);
        assert_eq!(parsed.manifest.kind, ParamsArtifactKind::ProverFull);

        let reference = ParamsIPA::<G1Affine>::new(K_SMALL);
        let mut reference_bytes = Vec::new();
        reference.write(&mut reference_bytes).unwrap();

        assert_eq!(full_payload(&artifact), reference_bytes.as_slice());
        assert_eq!(parsed.manifest.payload_len as usize, reference_bytes.len());

        let mut reserialized = Vec::new();
        parsed.params.write(&mut reserialized).unwrap();
        assert_eq!(reserialized, reference_bytes);
    }

    #[test]
    fn verifier_artifact_carries_the_full_point_set() {
        let full = generate(K_SMALL, ParamsArtifactKind::ProverFull).unwrap();
        let verifier = generate(K_SMALL, ParamsArtifactKind::Verifier).unwrap();
        let parsed = parse_and_validate(&verifier, None).expect("parse verifier artifact");

        let n = 1usize << K_SMALL;
        assert_eq!(parsed.manifest.kind, ParamsArtifactKind::Verifier);
        assert_eq!(parsed.manifest.k, K_SMALL);
        assert_eq!(parsed.params.k(), K_SMALL);
        assert_eq!(parsed.params.n(), n as u64);
        assert_eq!(parsed.params.get_g().len(), n);

        // The IPA verifier commits public instances with `commit_lagrange`,
        // so the verifier artifact must retain `g_lagrange` as well.
        assert_eq!(full_payload(&verifier), full_payload(&full));
        assert_eq!(parsed.manifest.payload_len, full_payload_len(K_SMALL));
        let mut reserialized = Vec::new();
        parsed.params.write(&mut reserialized).unwrap();
        assert_eq!(reserialized, full_payload(&full));
    }

    fn full_payload_len(k: u32) -> u32 {
        expected_full_payload_len(k).unwrap() as u32
    }

    #[test]
    fn rejects_lengths() {
        let artifact = generate(K_SMALL, ParamsArtifactKind::ProverFull).unwrap();
        assert!(parse_and_validate(&artifact[..artifact.len() - 1], None).is_err());
        assert!(parse_and_validate(&[], None).is_err());

        let mut trailing = artifact.clone();
        trailing.push(0);
        assert!(parse_and_validate(&trailing, None).is_err());

        let mut bad_len = artifact.clone();
        bad_len[28..32].copy_from_slice(&(full_payload_len(K_SMALL) + 1).to_be_bytes());
        assert!(parse_and_validate(&bad_len, None).is_err());
    }

    #[test]
    fn rejects_bad_header_fields() {
        let artifact = generate(K_SMALL, ParamsArtifactKind::ProverFull).unwrap();

        let mut bad_magic = artifact.clone();
        bad_magic[0] ^= 0xff;
        assert!(parse_and_validate(&bad_magic, None).is_err());

        let mut bad_profile = artifact.clone();
        bad_profile[8..12].copy_from_slice(&2u32.to_be_bytes());
        assert!(parse_and_validate(&bad_profile, None).is_err());

        let mut bad_revision = artifact.clone();
        bad_revision[12..16].copy_from_slice(&2u32.to_be_bytes());
        assert!(parse_and_validate(&bad_revision, None).is_err());

        let mut bad_codec = artifact.clone();
        bad_codec[16..20].copy_from_slice(&2u32.to_be_bytes());
        assert!(parse_and_validate(&bad_codec, None).is_err());

        let mut bad_k = artifact.clone();
        bad_k[20..24].copy_from_slice(&(K_SMALL + 1).to_be_bytes());
        assert!(parse_and_validate(&bad_k, None).is_err());

        let mut bad_k_range = artifact.clone();
        bad_k_range[20..24].copy_from_slice(&3u32.to_be_bytes());
        assert!(parse_and_validate(&bad_k_range, None).is_err());

        let mut bad_kind = artifact.clone();
        bad_kind[24] = 2;
        assert!(parse_and_validate(&bad_kind, None).is_err());

        let mut bad_flags = artifact.clone();
        bad_flags[25] = 1;
        assert!(parse_and_validate(&bad_flags, None).is_err());
    }

    #[test]
    fn rejects_digest_mismatch_and_tampering() {
        let artifact = generate(K_SMALL, ParamsArtifactKind::ProverFull).unwrap();

        assert!(parse_and_validate(&artifact, Some([0u8; DIGEST_LEN])).is_err());

        let mut tampered = artifact.clone();
        let last = HEADER_LEN + full_payload_len(K_SMALL) as usize - 1;
        tampered[last] ^= 1;
        assert!(parse_and_validate(&tampered, None).is_err());

        // A payload that decodes but disagrees with the pinned header `k` is
        // rejected before any large pre-allocation.
        let mut recoined = artifact.clone();
        recoined[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&(K_SMALL + 1).to_le_bytes());
        recompute_digest(&mut recoined);
        assert!(parse_and_validate(&recoined, None).is_err());
    }

    #[test]
    fn rejects_noncanonical_or_invalid_point() {
        let mut artifact = generate(K_SMALL, ParamsArtifactKind::Verifier).unwrap();
        // Overwrite the first compressed point with an out-of-range encoding.
        artifact[HEADER_LEN..HEADER_LEN + HALO2_IPA_PARAMS_POINT_LEN].fill(0xff);
        recompute_digest(&mut artifact);
        assert!(parse_and_validate(&artifact, None).is_err());
    }

    #[test]
    fn malformed_inputs_never_panic() {
        let artifact = generate(K_SMALL, ParamsArtifactKind::ProverFull).unwrap();
        let result = std::panic::catch_unwind(|| {
            for cut in 0..artifact.len() {
                let _ = parse_and_validate(&artifact[..cut], None);
            }
            for index in 0..artifact.len().min(64) {
                let mut mutated = artifact.clone();
                mutated[index] ^= 0xff;
                let _ = parse_and_validate(&mutated, None);
            }
            let _ = parse_and_validate(&vec![0u8; HALO2_IPA_PARAMS_MAX_ARTIFACT_LEN + 1], None);
        });
        assert!(result.is_ok());
    }

    #[test]
    fn verify_regenerated_accepts_and_rejects() {
        let artifact = generate(K_SMALL, ParamsArtifactKind::Verifier).unwrap();
        assert!(verify_regenerated(&artifact, K_SMALL, ParamsArtifactKind::Verifier).is_ok());
        assert!(verify_regenerated(&artifact, K_SMALL, ParamsArtifactKind::ProverFull).is_err());
        assert!(
            verify_regenerated(&artifact, K_SMALL + 1, ParamsArtifactKind::Verifier).is_err()
        );
    }

    #[test]
    fn manifest_text_contains_pinned_fields() {
        let artifact = generate(K_SMALL, ParamsArtifactKind::Verifier).unwrap();
        let parsed = parse_and_validate(&artifact, None).unwrap();
        let text = manifest_text(&parsed.manifest);
        assert!(text.contains("\"profile_id\": 1"));
        assert!(text.contains("\"derivation_revision\": 1"));
        assert!(text.contains("\"codec_version\": 1"));
        assert!(text.contains("\"k\": 4"));
        assert!(text.contains("\"kind\": \"verifier\""));
        assert!(text.contains("\"payload_sha256\": \""));
    }

    #[cfg(feature = "halo2-ipa-params-artifact")]
    #[test]
    fn embedded_k8_parses_with_pinned_digest() {
        for (kind, digest) in [
            (
                ParamsArtifactKind::ProverFull,
                HALO2_IPA_PARAMS_K8_PROVER_PAYLOAD_SHA256,
            ),
            (
                ParamsArtifactKind::Verifier,
                HALO2_IPA_PARAMS_K8_VERIFIER_PAYLOAD_SHA256,
            ),
        ] {
            let bytes = embedded_artifact(8, kind).expect("embedded k=8 artifact");
            let artifact =
                parse_and_validate(bytes, Some(digest)).expect("embedded artifact valid");
            assert_eq!(artifact.manifest.k, 8);
            assert_eq!(artifact.manifest.kind, kind);
            assert_eq!(artifact.params.k(), 8);

            let loaded = load_embedded(8, kind, digest).unwrap().expect("loaded");
            assert_eq!(loaded.k(), 8);
        }
        assert!(embedded_artifact(4, ParamsArtifactKind::Verifier).is_none());
    }

    #[test]
    fn embedded_digest_table_covers_k8_through_k15() {
        for k in HALO2_IPA_PARAMS_EMBEDDED_K_FIRST..=HALO2_IPA_PARAMS_EMBEDDED_K_LAST {
            for kind in [ParamsArtifactKind::ProverFull, ParamsArtifactKind::Verifier] {
                let digest = embedded_payload_sha256(k, kind).expect("digest for approved k");
                assert_eq!(digest.len(), DIGEST_LEN);
                // Both kinds retain the full point set.
                assert_eq!(
                    embedded_payload_sha256(k, ParamsArtifactKind::ProverFull),
                    embedded_payload_sha256(k, ParamsArtifactKind::Verifier)
                );
            }
        }
        assert!(embedded_payload_sha256(7, ParamsArtifactKind::ProverFull).is_none());
        assert!(embedded_payload_sha256(16, ParamsArtifactKind::ProverFull).is_none());
    }

    #[cfg(feature = "halo2-ipa-params-artifact-multi")]
    #[test]
    fn embedded_multi_k_parses_with_pinned_digest() {
        for k in HALO2_IPA_PARAMS_EMBEDDED_K_FIRST..=HALO2_IPA_PARAMS_EMBEDDED_K_LAST {
            // The verifier artifact keeps the full point set, so its payload
            // must equal the prover-full payload for the same k (only the
            // header kind byte differs).
            let prover = embedded_artifact(k, ParamsArtifactKind::ProverFull)
                .expect("embedded prover artifact");
            let verifier =
                embedded_artifact(k, ParamsArtifactKind::Verifier).expect("embedded verifier");
            assert_eq!(
                &prover[HEADER_LEN..prover.len() - DIGEST_LEN],
                &verifier[HEADER_LEN..verifier.len() - DIGEST_LEN]
            );

            let digest = embedded_payload_sha256(k, ParamsArtifactKind::ProverFull)
                .expect("pinned digest");
            let artifact =
                parse_and_validate(prover, Some(digest)).expect("embedded artifact valid");
            assert_eq!(artifact.manifest.k, k);
            assert_eq!(artifact.manifest.kind, ParamsArtifactKind::ProverFull);
            assert_eq!(artifact.params.k(), k);
            assert_eq!(artifact.params.n(), 1u64 << k);

            let loaded = load_embedded(k, ParamsArtifactKind::ProverFull, digest)
                .unwrap()
                .expect("loaded");
            assert_eq!(loaded.k(), k);
        }
        assert!(embedded_artifact(7, ParamsArtifactKind::Verifier).is_none());
        assert!(embedded_artifact(16, ParamsArtifactKind::Verifier).is_none());
    }

    #[cfg(all(
        feature = "halo2-ipa-params-artifact",
        not(feature = "halo2-ipa-params-artifact-multi")
    ))]
    #[test]
    fn single_k_feature_still_packages_only_k8() {
        assert!(embedded_artifact(8, ParamsArtifactKind::ProverFull).is_some());
        assert!(embedded_artifact(8, ParamsArtifactKind::Verifier).is_some());
        assert!(embedded_artifact(9, ParamsArtifactKind::ProverFull).is_none());
    }
}
