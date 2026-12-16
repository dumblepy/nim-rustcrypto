//! Canonical wire encoding for the Zakura namespace.
//!
//! External field elements are fixed 32-byte **big-endian** canonical
//! encodings of the Pasta `Fp` scalar field (the Vesta scalar field).  The
//! upstream transcript keeps its own little-endian point/scalar encoding; only
//! the wrapper boundary uses this canonical form.
//!
//! ```text
//! proof:     "RCZKURPF" | version u32 BE | profile u32 BE | circuit u32 BE
//!            | circuit_version u32 BE | k u32 BE | proof_len u32 BE | proof
//! instances: "RCZKURIN" | version u32 BE | profile u32 BE | circuit u32 BE
//!            | circuit_version u32 BE | k u32 BE | column_count u32 BE
//!            | (value_count u32 BE | value[32] BE) * column_count
//! params:    "RCZKURPA" | version u32 BE | k u32 BE | params bytes
//! params artifact: "RCZKURPS" | format_version u32 BE
//!                  | profile u32 BE | derivation_revision u32 BE
//!                  | upstream_encoding_version u32 BE | k u32 BE
//!                  | body_len u32 BE | sha256(body)[32] | body
//! ```
//!
//! All integer fields are big-endian.  Decoders reject bad magic, unknown
//! versions, truncation, trailing bytes, noncanonical field elements, wrong
//! column counts and values at or above the field modulus.

use super::ZakuraError;
use super::profile::{
    DIGEST_LEN, FIELD_LEN, MAX_INSTANCE_COLUMNS, MAX_INSTANCE_VALUES, MAX_K, MAX_PARAMS_ARTIFACT_LEN,
    MAX_PROOF_LEN, MAX_WITNESS_LEN, MIN_K, PARAMS_ARTIFACT_DERIVATION_REVISION,
    PARAMS_ARTIFACT_FORMAT_VERSION, PARAMS_ARTIFACT_HEADER_LEN,
    PARAMS_ARTIFACT_UPSTREAM_ENCODING_VERSION, PROFILE_VESTA_IPA,
};
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;

/// Proof envelope magic.
pub const PROOF_MAGIC: &[u8; 8] = b"RCZKURPF";
/// Public instances envelope magic.
pub const INSTANCES_MAGIC: &[u8; 8] = b"RCZKURIN";
/// Deterministic params envelope magic.
pub const PARAMS_MAGIC: &[u8; 8] = b"RCZKURPA";
/// Strict public params artifact magic.
pub const PARAMS_ARTIFACT_MAGIC: &[u8; 8] = b"RCZKURPS";
/// Pinned verifying-key digest domain separator.
pub const VK_DIGEST_MAGIC: &[u8; 8] = b"RCZKURVK";
/// Pinned proving-key digest domain separator.
pub const PK_DIGEST_MAGIC: &[u8; 8] = b"RCZKURPK";

/// Current codec revision.
pub const CODEC_VERSION: u32 = 1;

/// Envelope header shared by proofs, instances and params artifacts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// Codec revision.
    pub version: u32,
    /// Profile id (`PROFILE_VESTA_IPA`).
    pub profile: u32,
    /// Circuit id.
    pub circuit_id: u32,
    /// Circuit version.
    pub circuit_version: u32,
    /// Circuit size exponent.
    pub k: u32,
}

impl EnvelopeHeader {
    /// Creates a header, rejecting unsupported profile ids.
    pub fn new(
        profile: u32,
        circuit_id: u32,
        circuit_version: u32,
        k: u32,
    ) -> Result<Self, ZakuraError> {
        if profile != PROFILE_VESTA_IPA {
            return Err(ZakuraError::UnsupportedProfile);
        }
        if !(MIN_K..=MAX_K).contains(&k) {
            return Err(ZakuraError::InvalidParameter);
        }
        Ok(Self {
            version: CODEC_VERSION,
            profile,
            circuit_id,
            circuit_version,
            k,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        put_u32(out, self.version);
        put_u32(out, self.profile);
        put_u32(out, self.circuit_id);
        put_u32(out, self.circuit_version);
        put_u32(out, self.k);
    }

    fn read(input: &mut Reader<'_>) -> Result<Self, ZakuraError> {
        let version = input.u32()?;
        if version != CODEC_VERSION {
            return Err(ZakuraError::VersionMismatch);
        }
        let profile = input.u32()?;
        if profile != PROFILE_VESTA_IPA {
            return Err(ZakuraError::UnsupportedProfile);
        }
        let circuit_id = input.u32()?;
        let circuit_version = input.u32()?;
        let k = input.u32()?;
        if !(MIN_K..=MAX_K).contains(&k) {
            return Err(ZakuraError::InvalidParameter);
        }
        Ok(Self {
            version,
            profile,
            circuit_id,
            circuit_version,
            k,
        })
    }

    /// Canonical header bytes (without a magic prefix).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20);
        self.write(&mut out);
        out
    }
}

/// Canonical 32-byte big-endian encoding of an `Fp` value.
pub fn encode_field(value: Fp) -> [u8; FIELD_LEN] {
    let repr = value.to_repr();
    let bytes = repr.as_ref();
    let mut out = [0u8; FIELD_LEN];
    // Pasta's `Repr` is little-endian; reverse into canonical big-endian.
    for (i, byte) in bytes.iter().rev().enumerate() {
        out[i] = *byte;
    }
    out
}

/// Decodes a canonical 32-byte big-endian `Fp`, rejecting values at or above
/// the field modulus (noncanonical encodings).
pub fn decode_field(input: &[u8]) -> Result<Fp, ZakuraError> {
    if input.len() != FIELD_LEN {
        return Err(ZakuraError::InvalidLength);
    }
    let mut little = [0u8; FIELD_LEN];
    for (i, byte) in input.iter().rev().enumerate() {
        little[i] = *byte;
    }
    Option::<Fp>::from(Fp::from_repr(little)).ok_or(ZakuraError::InvalidFieldElement)
}

/// Encodes a decoded `u64` little-endian (the documented witness schema for
/// amount/value circuits).
pub fn decode_u64_le(input: &[u8]) -> Result<u64, ZakuraError> {
    if input.len() != 8 {
        return Err(ZakuraError::InvalidLength);
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(input);
    Ok(u64::from_le_bytes(bytes))
}

/// Appends a `u32` in big-endian order.
pub fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// Encodes a proof payload with its canonical envelope.
pub fn encode_proof(header: &EnvelopeHeader, proof: &[u8]) -> Result<Vec<u8>, ZakuraError> {
    if proof.len() > MAX_PROOF_LEN {
        return Err(ZakuraError::ResourceLimit);
    }
    let proof_len = u32::try_from(proof.len()).map_err(|_| ZakuraError::ResourceLimit)?;
    let capacity = 8usize
        .checked_add(24)
        .and_then(|len| len.checked_add(proof.len()))
        .ok_or(ZakuraError::ResourceLimit)?;
    let mut out = Vec::new();
    out.try_reserve_exact(capacity)
        .map_err(|_| ZakuraError::ResourceLimit)?;
    out.extend_from_slice(PROOF_MAGIC);
    header.write(&mut out);
    put_u32(&mut out, proof_len);
    out.extend_from_slice(proof);
    Ok(out)
}

/// Parsed proof envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofEnvelope<'a> {
    /// Bound circuit metadata.
    pub header: EnvelopeHeader,
    /// Opaque transcript bytes.
    pub proof: &'a [u8],
}

/// Parses and validates a canonical proof envelope.
pub fn parse_proof(input: &[u8]) -> Result<ProofEnvelope<'_>, ZakuraError> {
    let mut reader = Reader::new(input);
    if reader.take(8)? != PROOF_MAGIC {
        return Err(ZakuraError::InvalidProofFormat);
    }
    let header = EnvelopeHeader::read(&mut reader)?;
    let len = usize::try_from(reader.u32()?).map_err(|_| ZakuraError::ResourceLimit)?;
    if len > MAX_PROOF_LEN {
        return Err(ZakuraError::ResourceLimit);
    }
    let proof = reader.take(len)?;
    if !reader.is_empty() {
        return Err(ZakuraError::InvalidProofFormat);
    }
    Ok(ProofEnvelope { header, proof })
}

/// Encodes public instances using the profile column layout.
pub fn encode_instances(
    header: &EnvelopeHeader,
    columns: &[Vec<Fp>],
) -> Result<Vec<u8>, ZakuraError> {
    if columns.len() > MAX_INSTANCE_COLUMNS {
        return Err(ZakuraError::InvalidPublicInputCount);
    }
    let total = columns
        .iter()
        .try_fold(0usize, |acc, column| acc.checked_add(column.len()))
        .ok_or(ZakuraError::InvalidPublicInputCount)?;
    if total > MAX_INSTANCE_VALUES {
        return Err(ZakuraError::InvalidPublicInputCount);
    }
    let capacity = 8usize
        .checked_add(24)
        .and_then(|len| len.checked_add(4))
        .and_then(|len| {
            columns
                .len()
                .checked_mul(4)
                .and_then(|header| len.checked_add(header))
        })
        .and_then(|len| {
            total
                .checked_mul(FIELD_LEN)
                .and_then(|values| len.checked_add(values))
        })
        .ok_or(ZakuraError::ResourceLimit)?;
    let mut out = Vec::new();
    out.try_reserve_exact(capacity)
        .map_err(|_| ZakuraError::ResourceLimit)?;
    out.extend_from_slice(INSTANCES_MAGIC);
    header.write(&mut out);
    put_u32(
        &mut out,
        u32::try_from(columns.len()).map_err(|_| ZakuraError::InvalidPublicInputCount)?,
    );
    for column in columns {
        put_u32(
            &mut out,
            u32::try_from(column.len()).map_err(|_| ZakuraError::InvalidPublicInputCount)?,
        );
        for value in column {
            out.extend_from_slice(&encode_field(*value));
        }
    }
    Ok(out)
}

/// Parsed public instances.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstancesEnvelope {
    /// Bound circuit metadata.
    pub header: EnvelopeHeader,
    /// One vector per instance column.
    pub columns: Vec<Vec<Fp>>,
}

/// Parses public instances and validates the column/value shape.
pub fn parse_instances(input: &[u8]) -> Result<InstancesEnvelope, ZakuraError> {
    let mut reader = Reader::new(input);
    if reader.take(8)? != INSTANCES_MAGIC {
        return Err(ZakuraError::InvalidPublicInputCount);
    }
    let header = EnvelopeHeader::read(&mut reader)?;
    let column_count = usize::try_from(reader.u32()?)
        .map_err(|_| ZakuraError::InvalidPublicInputCount)?;
    if column_count > MAX_INSTANCE_COLUMNS {
        return Err(ZakuraError::InvalidPublicInputCount);
    }
    let mut columns = Vec::new();
    columns
        .try_reserve_exact(column_count)
        .map_err(|_| ZakuraError::ResourceLimit)?;
    let mut total = 0usize;
    for _ in 0..column_count {
        let value_count = usize::try_from(reader.u32()?)
            .map_err(|_| ZakuraError::InvalidPublicInputCount)?;
        if value_count > MAX_INSTANCE_VALUES {
            return Err(ZakuraError::InvalidPublicInputCount);
        }
        total = total
            .checked_add(value_count)
            .ok_or(ZakuraError::InvalidPublicInputCount)?;
        if total > MAX_INSTANCE_VALUES {
            return Err(ZakuraError::InvalidPublicInputCount);
        }
        let mut column = Vec::new();
        column
            .try_reserve_exact(value_count)
            .map_err(|_| ZakuraError::ResourceLimit)?;
        for _ in 0..value_count {
            column.push(decode_field(reader.take(FIELD_LEN)?)?);
        }
        columns.push(column);
    }
    if !reader.is_empty() {
        return Err(ZakuraError::InvalidPublicInputCount);
    }
    Ok(InstancesEnvelope { header, columns })
}

/// Validates that decoded instances match a profile’s exact column layout.
pub fn validate_instance_shape(
    profile: &super::profile::CircuitProfile,
    columns: &[Vec<Fp>],
) -> Result<(), ZakuraError> {
    if columns.len() != profile.instance_columns.len() {
        return Err(ZakuraError::InvalidPublicInputCount);
    }
    for (values, expected) in columns.iter().zip(profile.instance_columns.iter()) {
        if values.len() != *expected {
            return Err(ZakuraError::InvalidPublicInputCount);
        }
    }
    Ok(())
}

/// SHA-256 helper used for pinned digests.
pub fn sha256(data: &[u8]) -> [u8; DIGEST_LEN] {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(data);
    let mut out = [0u8; DIGEST_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Constant-time 32-byte digest comparison (no early exit).
pub fn digest_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != DIGEST_LEN || right.len() != DIGEST_LEN {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Bounded reader with checked arithmetic.
struct Reader<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ZakuraError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(ZakuraError::InvalidLength)?;
        if end > self.input.len() {
            return Err(ZakuraError::InvalidLength);
        }
        let slice = self
            .input
            .get(self.offset..end)
            .ok_or(ZakuraError::InvalidLength)?;
        self.offset = end;
        Ok(slice)
    }

    fn u32(&mut self) -> Result<u32, ZakuraError> {
        let bytes = self.take(4)?;
        let mut raw = [0u8; 4];
        raw.copy_from_slice(bytes);
        Ok(u32::from_be_bytes(raw))
    }

    fn is_empty(&self) -> bool {
        self.offset == self.input.len()
    }
}

/// Exact upstream `Params::write` body length for `k`.
///
/// The encoded body is `k` as little-endian `u32` followed by
/// `((1 << k) * 2 + 2)` compressed 32-byte points.
pub fn params_artifact_body_len(k: u32) -> Result<usize, ZakuraError> {
    if !(MIN_K..=MAX_K).contains(&k) {
        return Err(ZakuraError::InvalidParameter);
    }
    let points = 1usize
        .checked_shl(k)
        .and_then(|n| n.checked_mul(2))
        .and_then(|n| n.checked_add(2))
        .ok_or(ZakuraError::InvalidParameter)?;
    points
        .checked_mul(FIELD_LEN)
        .and_then(|bytes| bytes.checked_add(4))
        .ok_or(ZakuraError::InvalidParameter)
}

/// Parsed, structurally validated public params artifact header.
pub(crate) struct ParamsArtifactHeader<'a> {
    pub k: u32,
    pub body: &'a [u8],
}

/// Strictly parses the public params artifact envelope and body digest.
///
/// This validates all header fields, exact expected lengths, digest strength
/// and the embedded upstream `k`, but leaves `Params::read` and canonicality
/// to [`super::registry::validate_params_artifact`].
pub(crate) fn parse_params_artifact_header(
    input: &[u8],
) -> Result<ParamsArtifactHeader<'_>, ZakuraError> {
    if input.len() > MAX_PARAMS_ARTIFACT_LEN || input.len() < PARAMS_ARTIFACT_HEADER_LEN {
        return Err(ZakuraError::InvalidCircuitData);
    }
    let mut reader = Reader::new(input);
    let magic = reader
        .take(8)
        .map_err(|_| ZakuraError::InvalidCircuitData)?;
    if magic != PARAMS_ARTIFACT_MAGIC {
        return Err(ZakuraError::InvalidCircuitData);
    }
    let format_version = reader
        .u32()
        .map_err(|_| ZakuraError::InvalidCircuitData)?;
    if format_version != PARAMS_ARTIFACT_FORMAT_VERSION {
        return Err(ZakuraError::InvalidCircuitData);
    }
    let profile = reader
        .u32()
        .map_err(|_| ZakuraError::InvalidCircuitData)?;
    if profile != PROFILE_VESTA_IPA {
        return Err(ZakuraError::InvalidCircuitData);
    }
    let derivation_revision = reader
        .u32()
        .map_err(|_| ZakuraError::InvalidCircuitData)?;
    if derivation_revision != PARAMS_ARTIFACT_DERIVATION_REVISION {
        return Err(ZakuraError::InvalidCircuitData);
    }
    let upstream_encoding_version = reader
        .u32()
        .map_err(|_| ZakuraError::InvalidCircuitData)?;
    if upstream_encoding_version != PARAMS_ARTIFACT_UPSTREAM_ENCODING_VERSION {
        return Err(ZakuraError::InvalidCircuitData);
    }
    let k = reader.u32().map_err(|_| ZakuraError::InvalidCircuitData)?;
    if !(MIN_K..=MAX_K).contains(&k) {
        return Err(ZakuraError::InvalidParameter);
    }
    let body_len = usize::try_from(reader.u32().map_err(|_| ZakuraError::InvalidCircuitData)?)
        .map_err(|_| ZakuraError::InvalidCircuitData)?;
    let expected_body_len = params_artifact_body_len(k)?;
    if body_len != expected_body_len {
        return Err(ZakuraError::InvalidCircuitData);
    }
    let digest_bytes = reader
        .take(DIGEST_LEN)
        .map_err(|_| ZakuraError::InvalidCircuitData)?;
    let mut body_sha256 = [0u8; DIGEST_LEN];
    body_sha256.copy_from_slice(digest_bytes);
    let total_len = PARAMS_ARTIFACT_HEADER_LEN
        .checked_add(body_len)
        .ok_or(ZakuraError::InvalidCircuitData)?;
    if input.len() != total_len {
        return Err(ZakuraError::InvalidCircuitData);
    }
    let body = reader
        .take(body_len)
        .map_err(|_| ZakuraError::InvalidCircuitData)?;
    if !reader.is_empty() {
        return Err(ZakuraError::InvalidCircuitData);
    }
    if !digest_eq(&body_sha256, &sha256(body)) {
        return Err(ZakuraError::InvalidCircuitData);
    }
    let embedded_k_bytes = body.get(..4).ok_or(ZakuraError::InvalidCircuitData)?;
    let embedded_k = u32::from_le_bytes(
        embedded_k_bytes
            .try_into()
            .map_err(|_| ZakuraError::InvalidCircuitData)?,
    );
    if embedded_k != k {
        return Err(ZakuraError::InvalidCircuitData);
    }
    Ok(ParamsArtifactHeader { k, body })
}

/// Maximum witness length accepted by the wrapper.
pub const fn max_witness_len() -> usize {
    MAX_WITNESS_LEN
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> EnvelopeHeader {
        EnvelopeHeader::new(PROFILE_VESTA_IPA, 1, 1, 8).unwrap()
    }

    #[test]
    fn field_roundtrip_and_noncanonical_rejection() {
        let value = Fp::from(12345);
        assert_eq!(decode_field(&encode_field(value)).unwrap(), value);
        assert_eq!(
            decode_field(&[0xff; FIELD_LEN]),
            Err(ZakuraError::InvalidFieldElement)
        );
        assert_eq!(decode_field(&[0u8; 31]), Err(ZakuraError::InvalidLength));
    }

    #[test]
    fn proof_envelope_rejects_malformed_input() {
        let proof = encode_proof(&header(), &[1u8, 2, 3]).unwrap();
        assert_eq!(parse_proof(&proof).unwrap().proof, &[1, 2, 3]);
        for cut in 0..proof.len() {
            assert!(parse_proof(&proof[..cut]).is_err());
        }
        let mut trailing = proof.clone();
        trailing.push(0);
        assert_eq!(parse_proof(&trailing), Err(ZakuraError::InvalidProofFormat));
        let mut bad_magic = proof.clone();
        bad_magic[0] ^= 1;
        assert_eq!(
            parse_proof(&bad_magic),
            Err(ZakuraError::InvalidProofFormat)
        );
        let mut bad_version = proof.clone();
        bad_version[8..12].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(parse_proof(&bad_version), Err(ZakuraError::VersionMismatch));
    }

    #[test]
    fn instances_envelope_rejects_wrong_shape() {
        let columns = vec![vec![Fp::from(1), Fp::from(2)]];
        let inst = encode_instances(&header(), &columns).unwrap();
        let parsed = parse_instances(&inst).unwrap();
        assert_eq!(parsed.columns, columns);
        for cut in 0..inst.len() {
            assert!(parse_instances(&inst[..cut]).is_err());
        }
        let mut noncanonical = inst.clone();
        let last = noncanonical.len() - 1;
        for byte in &mut noncanonical[last - FIELD_LEN + 1..] {
            *byte = 0xff;
        }
        assert_eq!(
            parse_instances(&noncanonical),
            Err(ZakuraError::InvalidFieldElement)
        );
        let mut trailing = inst.clone();
        trailing.push(0);
        assert_eq!(
            parse_instances(&trailing),
            Err(ZakuraError::InvalidPublicInputCount)
        );
    }

    #[test]
    fn instance_shape_validation_is_exact() {
        let profile = &crate::zakura::profile::CUBIC_PROFILE;
        assert!(validate_instance_shape(profile, &[vec![Fp::from(1)]]).is_ok());
        assert_eq!(
            validate_instance_shape(profile, &[vec![Fp::from(1), Fp::from(2)]]),
            Err(ZakuraError::InvalidPublicInputCount)
        );
        assert_eq!(
            validate_instance_shape(profile, &[]),
            Err(ZakuraError::InvalidPublicInputCount)
        );
    }

    #[test]
    fn envelopes_reject_bad_k_and_u32_length_boundaries() {
        for k in [0, MIN_K - 1, MAX_K + 1, u32::MAX] {
            assert_eq!(
                EnvelopeHeader::new(PROFILE_VESTA_IPA, 1, 1, k),
                Err(ZakuraError::InvalidParameter)
            );
        }
        let header = header();
        let valid_proof = encode_proof(&header, &[1, 2, 3]).unwrap();
        for k in [0, MIN_K - 1, MAX_K + 1, u32::MAX] {
            let mut bad_k = valid_proof.clone();
            bad_k[24..28].copy_from_slice(&k.to_be_bytes());
            assert_eq!(parse_proof(&bad_k), Err(ZakuraError::InvalidParameter));
        }
        for len in [MAX_PROOF_LEN as u32 + 1, u32::MAX] {
            let mut bad_len = valid_proof.clone();
            bad_len[28..32].copy_from_slice(&len.to_be_bytes());
            assert_eq!(parse_proof(&bad_len), Err(ZakuraError::ResourceLimit));
        }
        let mut truncated_len = valid_proof;
        truncated_len[28..32].copy_from_slice(&(MAX_PROOF_LEN as u32).to_be_bytes());
        assert_eq!(parse_proof(&truncated_len), Err(ZakuraError::InvalidLength));

        let valid_instances = encode_instances(&header, &[vec![Fp::from(1)]]).unwrap();
        for k in [0, MIN_K - 1, MAX_K + 1, u32::MAX] {
            let mut bad_k = valid_instances.clone();
            bad_k[24..28].copy_from_slice(&k.to_be_bytes());
            assert_eq!(
                parse_instances(&bad_k),
                Err(ZakuraError::InvalidParameter)
            );
        }
        for count in [MAX_INSTANCE_COLUMNS as u32 + 1, u32::MAX] {
            let mut bad_columns = valid_instances.clone();
            bad_columns[28..32].copy_from_slice(&count.to_be_bytes());
            assert_eq!(
                parse_instances(&bad_columns),
                Err(ZakuraError::InvalidPublicInputCount)
            );
        }
        let mut bad_values = valid_instances;
        bad_values[32..36].copy_from_slice(&(MAX_INSTANCE_VALUES as u32 + 1).to_be_bytes());
        assert_eq!(
            parse_instances(&bad_values),
            Err(ZakuraError::InvalidPublicInputCount)
        );
        bad_values[32..36].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            parse_instances(&bad_values),
            Err(ZakuraError::InvalidPublicInputCount)
        );
    }

    #[test]
    fn digest_comparison_rejects_differences_and_bad_lengths() {
        let mut left = [0u8; DIGEST_LEN];
        let mut right = left;
        assert!(digest_eq(&left, &right));
        right[31] = 1;
        assert!(!digest_eq(&left, &right));
        assert!(!digest_eq(&left, &[]));
        left[0] = 1;
        assert!(!digest_eq(&left, &right));
    }

    #[test]
    fn params_artifact_body_and_length_bounds_are_exact() {
        for k in MIN_K..=MAX_K {
            let expected = 4 + (((1usize << k) * 2) + 2) * FIELD_LEN;
            assert_eq!(params_artifact_body_len(k).unwrap(), expected);
        }
        assert_eq!(
            params_artifact_body_len(MIN_K - 1),
            Err(ZakuraError::InvalidParameter)
        );
        assert_eq!(
            params_artifact_body_len(MAX_K + 1),
            Err(ZakuraError::InvalidParameter)
        );
        assert_eq!(
            MAX_PARAMS_ARTIFACT_LEN,
            PARAMS_ARTIFACT_HEADER_LEN + params_artifact_body_len(MAX_K).unwrap()
        );
        assert_eq!(PARAMS_ARTIFACT_HEADER_LEN, 64);
    }
}
