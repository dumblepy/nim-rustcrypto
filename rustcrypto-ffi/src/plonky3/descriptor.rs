//! Immutable, experimental application AIR descriptors and public schemas.
//!
//! Descriptor metadata comes from trusted Rust code. Do not construct a
//! descriptor from an untrusted manifest, proof, or witness.

use p3_field::PrimeField64;
use sha2::{Digest, Sha256};

use super::config::Val;
use super::profile::{
    DIGEST_ELEMS, MAX_PROOF_BYTES, MAX_TRACE_ROWS, MAX_WITNESS_BYTES, PADDED_TRACE_ROWS,
    decode_field_elem, encode_field_elem,
};

/// Current application profile id.
///
/// This is a non-compatible identity cutover. The retired identities
/// `0x5033_0002/1`, `0x5033_0002/2` and `0x5033_0003/3` must never be accepted.
/// The Pad10Sponge-based implementation is unchanged; only the wire identity
/// changed, so public envelopes and proofs from the retired identities are
/// intentionally rejected instead of migrated.
pub const APPLICATION_PROFILE_ID: u32 = 0x5033_0003;
/// Current application profile revision.
///
/// The profile revision is independent of the AIR revision: the registered AIR
/// revisions (for example revisions 1 and 2) stay as they are across this
/// identity cutover.
pub const APPLICATION_PROFILE_REVISION: u32 = 1;
pub const APPLICATION_HEADER_BYTES: usize = 62;
pub const MAX_PUBLIC_FIELDS: usize = 128;
const MANIFEST_MAGIC: &[u8; 8] = b"RCP3AIR2";
const MAX_FIELD_NAME_BYTES: usize = 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorError {
    Identity,
    DuplicateIdentity,
    Shape,
    Schema,
    Limits,
    PublicLength,
    NonCanonicalPublic,
    WitnessLength,
    NonCanonicalWitness,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AirKey {
    pub profile_id: u32,
    pub profile_revision: u32,
    pub air_id: u32,
    pub air_revision: u32,
    pub descriptor_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ValueEncoding {
    Field = 1,
    Bool = 2,
    U64 = 3,
    U80 = 4,
    U128 = 5,
    Address20 = 6,
    Bytes32 = 7,
    Digest4 = 8,
}

impl ValueEncoding {
    pub const fn compact_bytes(self) -> usize {
        match self {
            Self::Field | Self::U64 => 8,
            Self::Bool => 1,
            Self::U80 => 10,
            Self::U128 => 16,
            Self::Address20 => 20,
            Self::Bytes32 => 32,
            Self::Digest4 => DIGEST_ELEMS * 8,
        }
    }

    pub const fn field_count(self) -> usize {
        match self {
            Self::Field | Self::Bool => 1,
            Self::Digest4 => DIGEST_ELEMS,
            _ => self.compact_bytes() / 2,
        }
    }

    fn check_public(self, fields: &[Val]) -> Result<(), DescriptorError> {
        let limb_max = match self {
            Self::Field | Self::Digest4 => return Ok(()),
            Self::Bool => 1,
            _ => u64::from(u16::MAX),
        };
        if fields
            .iter()
            .any(|field| field.as_canonical_u64() > limb_max)
        {
            return Err(DescriptorError::NonCanonicalPublic);
        }
        Ok(())
    }

    /// Converts a single compact transport item to its AIR field representation.
    /// Arbitrary bytes retain their order, with the first byte as the low byte
    /// of the first limb. Digest fields require canonical Goldilocks encodings.
    pub fn decode_compact(self, bytes: &[u8]) -> Result<Vec<Val>, DescriptorError> {
        if bytes.len() != self.compact_bytes() {
            return Err(DescriptorError::WitnessLength);
        }
        match self {
            Self::Field | Self::Digest4 => bytes
                .chunks_exact(8)
                .map(|chunk| decode_field_elem(chunk).ok_or(DescriptorError::NonCanonicalWitness))
                .collect(),
            Self::Bool if bytes[0] <= 1 => Ok(vec![Val::new(u64::from(bytes[0]))]),
            Self::Bool => Err(DescriptorError::NonCanonicalWitness),
            _ => Ok(bytes
                .chunks_exact(2)
                .map(|chunk| Val::new(u64::from(u16::from_le_bytes([chunk[0], chunk[1]]))))
                .collect()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemaField {
    pub name: &'static str,
    pub encoding: ValueEncoding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AirShape {
    pub trace_rows: u32,
    pub committed_degree_bits: u32,
    pub trace_width: u32,
    /// Number of statement fields before any transcript binding fields.
    pub public_count: u32,
    pub max_constraint_degree: u32,
    pub constraint_count_bound: u32,
    pub quotient_chunks: u32,
    pub next_row_columns: &'static [u32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AirLimits {
    pub witness_bytes: u32,
    /// Exact public envelope byte length, including its header.
    pub public_bytes: u32,
    /// Maximum proof envelope byte length, including its header.
    pub max_proof_bytes: u32,
    pub max_decode_alloc_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AirDescriptor {
    pub air_id: u32,
    pub air_revision: u32,
    pub source_digest: [u8; 32],
    pub layout_digest: [u8; 32],
    pub dependency_digest: [u8; 32],
    pub context_digest: [u8; 32],
    pub public_schema: &'static [SchemaField],
    pub witness_schema: &'static [SchemaField],
    pub shape: AirShape,
    pub limits: AirLimits,
}

fn schema_size(
    schema: &[SchemaField],
    item_size: fn(ValueEncoding) -> usize,
) -> Result<usize, DescriptorError> {
    let mut names = std::collections::BTreeSet::new();
    let mut size = 0usize;
    for field in schema {
        let name = field.name.as_bytes();
        if name.is_empty()
            || name.len() > MAX_FIELD_NAME_BYTES
            || !name[0].is_ascii_lowercase()
            || !name
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
            || !names.insert(field.name)
        {
            return Err(DescriptorError::Schema);
        }
        size = size
            .checked_add(item_size(field.encoding))
            .ok_or(DescriptorError::Schema)?;
    }
    Ok(size)
}

impl AirDescriptor {
    pub fn validate(&self) -> Result<(), DescriptorError> {
        if self.air_id == 0
            || self.air_revision == 0
            || [
                self.source_digest,
                self.layout_digest,
                self.dependency_digest,
                self.context_digest,
            ]
            .contains(&[0; 32])
        {
            return Err(DescriptorError::Identity);
        }

        let shape = &self.shape;
        let rows = shape.trace_rows;
        if !(PADDED_TRACE_ROWS as u32..=MAX_TRACE_ROWS as u32).contains(&rows)
            || !rows.is_power_of_two()
            || shape.committed_degree_bits != rows.trailing_zeros() + 1
            || shape.trace_width == 0
            || shape.max_constraint_degree == 0
            || shape.constraint_count_bound == 0
            || !shape.quotient_chunks.is_power_of_two()
            || shape
                .next_row_columns
                .iter()
                .any(|&col| col >= shape.trace_width)
            || shape
                .next_row_columns
                .windows(2)
                .any(|cols| cols[0] >= cols[1])
        {
            return Err(DescriptorError::Shape);
        }

        let public_count = schema_size(self.public_schema, ValueEncoding::field_count)?;
        let witness_bytes = schema_size(self.witness_schema, ValueEncoding::compact_bytes)?;
        if public_count > MAX_PUBLIC_FIELDS || public_count != shape.public_count as usize {
            return Err(DescriptorError::Schema);
        }

        let limits = &self.limits;
        if witness_bytes != limits.witness_bytes as usize
            || witness_bytes > MAX_WITNESS_BYTES
            || limits.public_bytes as usize != APPLICATION_HEADER_BYTES + public_count * 8
            || !(APPLICATION_HEADER_BYTES + 1..=MAX_PROOF_BYTES)
                .contains(&(limits.max_proof_bytes as usize))
            || limits.max_decode_alloc_bytes == 0
        {
            return Err(DescriptorError::Limits);
        }
        Ok(())
    }

    /// Canonical binary manifest. Integers are little-endian; schemas contain
    /// a u32 count followed by encoding tag, u8 name length and ASCII name.
    /// Reserved preprocessing and periodic counts must both be zero.
    pub fn manifest(&self) -> Result<Vec<u8>, DescriptorError> {
        self.validate()?;
        let mut manifest = Vec::new();
        manifest.extend_from_slice(MANIFEST_MAGIC);
        for value in [
            APPLICATION_PROFILE_ID,
            APPLICATION_PROFILE_REVISION,
            self.air_id,
            self.air_revision,
        ] {
            manifest.extend_from_slice(&value.to_le_bytes());
        }
        for digest in [
            self.source_digest,
            self.layout_digest,
            self.dependency_digest,
            self.context_digest,
        ] {
            manifest.extend_from_slice(&digest);
        }
        for value in [
            self.shape.trace_rows,
            self.shape.committed_degree_bits,
            self.shape.trace_width,
            self.shape.public_count,
            self.shape.max_constraint_degree,
            self.shape.constraint_count_bound,
            self.shape.quotient_chunks,
            0, // preprocessing columns
            0, // periodic columns
            self.shape.next_row_columns.len() as u32,
        ] {
            manifest.extend_from_slice(&value.to_le_bytes());
        }
        for column in self.shape.next_row_columns {
            manifest.extend_from_slice(&column.to_le_bytes());
        }
        for value in [
            self.limits.witness_bytes,
            self.limits.public_bytes,
            self.limits.max_proof_bytes,
        ] {
            manifest.extend_from_slice(&value.to_le_bytes());
        }
        manifest.extend_from_slice(&self.limits.max_decode_alloc_bytes.to_le_bytes());
        for schema in [self.public_schema, self.witness_schema] {
            manifest.extend_from_slice(&(schema.len() as u32).to_le_bytes());
            for field in schema {
                manifest.push(field.encoding as u8);
                manifest.push(field.name.len() as u8);
                manifest.extend_from_slice(field.name.as_bytes());
            }
        }
        Ok(manifest)
    }

    pub fn digest(&self) -> Result<[u8; 32], DescriptorError> {
        Ok(Sha256::digest(self.manifest()?).into())
    }

    pub fn key(&self) -> Result<AirKey, DescriptorError> {
        Ok(AirKey {
            profile_id: APPLICATION_PROFILE_ID,
            profile_revision: APPLICATION_PROFILE_REVISION,
            air_id: self.air_id,
            air_revision: self.air_revision,
            descriptor_digest: self.digest()?,
        })
    }

    /// Public bodies always use 8-byte canonical field encodings for all AIR
    /// inputs, including the individual limbs of integer and byte types.
    pub fn decode_public_body(&self, bytes: &[u8]) -> Result<Vec<Val>, DescriptorError> {
        self.validate()?;
        if bytes.len() != self.shape.public_count as usize * 8 {
            return Err(DescriptorError::PublicLength);
        }
        let fields = bytes
            .chunks_exact(8)
            .map(|chunk| decode_field_elem(chunk).ok_or(DescriptorError::NonCanonicalPublic))
            .collect::<Result<Vec<_>, _>>()?;
        self.check_public(&fields)?;
        Ok(fields)
    }

    pub fn encode_public_body(&self, fields: &[Val]) -> Result<Vec<u8>, DescriptorError> {
        self.validate()?;
        self.check_public(fields)?;
        Ok(fields.iter().copied().flat_map(encode_field_elem).collect())
    }

    fn check_public(&self, mut fields: &[Val]) -> Result<(), DescriptorError> {
        if fields.len() != self.shape.public_count as usize {
            return Err(DescriptorError::PublicLength);
        }
        for field in self.public_schema {
            let (item, remaining) = fields.split_at(field.encoding.field_count());
            field.encoding.check_public(item)?;
            fields = remaining;
        }
        Ok(())
    }

    /// Validates canonical encoding without allocating or copying witness data.
    pub fn validate_witness(&self, mut bytes: &[u8]) -> Result<(), DescriptorError> {
        self.validate()?;
        if bytes.len() != self.limits.witness_bytes as usize {
            return Err(DescriptorError::WitnessLength);
        }
        for field in self.witness_schema {
            let (item, remaining) = bytes.split_at(field.encoding.compact_bytes());
            match field.encoding {
                ValueEncoding::Field | ValueEncoding::Digest4
                    if item
                        .chunks_exact(8)
                        .any(|chunk| decode_field_elem(chunk).is_none()) =>
                {
                    return Err(DescriptorError::NonCanonicalWitness);
                }
                ValueEncoding::Bool if item[0] > 1 => {
                    return Err(DescriptorError::NonCanonicalWitness);
                }
                _ => {}
            }
            bytes = remaining;
        }
        Ok(())
    }
}

/// Resolves an ID and revision against a trusted application registration.
/// Rejects invalid descriptors and duplicate entries before resolving a key.
pub fn resolve_descriptor<'a>(
    descriptors: &[&'a AirDescriptor],
    air_id: u32,
    air_revision: u32,
) -> Result<&'a AirDescriptor, DescriptorError> {
    let mut identities = std::collections::BTreeSet::new();
    let mut resolved = None;
    for &descriptor in descriptors {
        descriptor.validate()?;
        let identity = (descriptor.air_id, descriptor.air_revision);
        if !identities.insert(identity) {
            return Err(DescriptorError::DuplicateIdentity);
        }
        if identity == (air_id, air_revision) {
            resolved = Some(descriptor);
        }
    }
    resolved.ok_or(DescriptorError::Identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeField64;

    const fn field(name: &'static str, encoding: ValueEncoding) -> SchemaField {
        SchemaField { name, encoding }
    }

    const DESCRIPTOR: AirDescriptor = AirDescriptor {
        air_id: 17,
        air_revision: 2,
        source_digest: [1; 32],
        layout_digest: [2; 32],
        dependency_digest: [3; 32],
        context_digest: [4; 32],
        public_schema: &[
            field("context", ValueEncoding::Field),
            field("flag", ValueEncoding::Bool),
            field("amount", ValueEncoding::U64),
        ],
        witness_schema: &[
            field("field", ValueEncoding::Field),
            field("choice", ValueEncoding::Bool),
            field("bytes", ValueEncoding::Bytes32),
        ],
        shape: AirShape {
            trace_rows: 128,
            committed_degree_bits: 8,
            trace_width: 3,
            public_count: 6,
            max_constraint_degree: 3,
            constraint_count_bound: 9,
            quotient_chunks: 4,
            next_row_columns: &[0, 2],
        },
        limits: AirLimits {
            witness_bytes: 41,
            public_bytes: 110,
            max_proof_bytes: 1_048_576,
            max_decode_alloc_bytes: 10_485_760,
        },
    };

    #[test]
    fn canonical_manifest_golden_digest() {
        let manifest = DESCRIPTOR.manifest().unwrap();
        assert_eq!(manifest.len(), 273);
        assert_eq!(&manifest[..8], b"RCP3AIR2");
        assert_eq!(
            DESCRIPTOR.key().unwrap().descriptor_digest,
            [
                0x2f, 0x45, 0x5a, 0x7f, 0xea, 0x89, 0x70, 0x4d, 0xfc, 0x65, 0xe5, 0xe0, 0xd2, 0x1d,
                0x6b, 0xf7, 0x33, 0xc7, 0xac, 0x50, 0x28, 0x34, 0xc9, 0xca, 0xa1, 0x5e, 0x2b, 0x8b,
                0x1a, 0x71, 0xd4, 0x8b,
            ]
        );
        let foreign_context = AirDescriptor {
            context_digest: [5; 32],
            ..DESCRIPTOR
        };
        assert_ne!(foreign_context.digest(), DESCRIPTOR.digest());
    }

    #[test]
    fn application_key_uses_the_current_profile_identity() {
        assert_eq!(APPLICATION_PROFILE_ID, 0x5033_0003);
        assert_eq!(APPLICATION_PROFILE_REVISION, 1);
        let key = DESCRIPTOR.key().unwrap();
        assert_eq!(key.profile_id, 0x5033_0003);
        assert_eq!(key.profile_revision, 1);
        // The AIR identity is independent and keeps the existing example revision.
        assert_eq!((key.air_id, key.air_revision), (17, 2));
        for (profile_id, revision) in [(0x5033_0002, 1), (0x5033_0002, 2), (0x5033_0003, 3)] {
            assert_ne!(
                (key.profile_id, key.profile_revision),
                (profile_id, revision)
            );
        }
    }

    #[test]
    fn exact_public_body_and_encoding_bounds() {
        let values = [
            Val::new(Val::ORDER_U64 - 1),
            Val::new(1),
            Val::new(65_535),
            Val::new(65_535),
            Val::new(65_535),
            Val::new(65_535),
        ];
        let bytes = DESCRIPTOR.encode_public_body(&values).unwrap();
        assert_eq!(DESCRIPTOR.decode_public_body(&bytes), Ok(values.to_vec()));
        assert_eq!(
            DESCRIPTOR.decode_public_body(&bytes[..47]),
            Err(DescriptorError::PublicLength)
        );
        assert_eq!(
            DESCRIPTOR.decode_public_body(&[bytes.as_slice(), &[0]].concat()),
            Err(DescriptorError::PublicLength)
        );
        for (position, invalid) in [(0, Val::ORDER_U64), (1, 2), (2, 65_536), (5, 65_536)] {
            let mut corrupt = bytes.clone();
            corrupt[position * 8..(position + 1) * 8].copy_from_slice(&invalid.to_le_bytes());
            assert_eq!(
                DESCRIPTOR.decode_public_body(&corrupt),
                Err(DescriptorError::NonCanonicalPublic)
            );
        }
    }

    #[test]
    fn schema_supports_128_public_fields_and_rejects_129() {
        static FIELDS: [SchemaField; 9] = [
            field("bytes0", ValueEncoding::Bytes32),
            field("bytes1", ValueEncoding::Bytes32),
            field("bytes2", ValueEncoding::Bytes32),
            field("bytes3", ValueEncoding::Bytes32),
            field("bytes4", ValueEncoding::Bytes32),
            field("bytes5", ValueEncoding::Bytes32),
            field("bytes6", ValueEncoding::Bytes32),
            field("bytes7", ValueEncoding::Bytes32),
            field("overflow", ValueEncoding::Field),
        ];
        let mut descriptor = DESCRIPTOR;
        descriptor.public_schema = &FIELDS[..8];
        descriptor.shape.public_count = 128;
        descriptor.limits.public_bytes = APPLICATION_HEADER_BYTES as u32 + 128 * 8;
        let fields = [Val::new(u64::from(u16::MAX)); 128];
        let body = descriptor.encode_public_body(&fields).unwrap();
        assert_eq!(body.len(), 1024);
        assert_eq!(descriptor.decode_public_body(&body), Ok(fields.to_vec()));

        descriptor.public_schema = &FIELDS;
        descriptor.shape.public_count = 129;
        descriptor.limits.public_bytes += 8;
        assert_eq!(descriptor.validate(), Err(DescriptorError::Schema));
    }

    #[test]
    fn compact_witness_distinguishes_arbitrary_bytes_and_field_digest() {
        let mut witness = [0xff; 41];
        witness[..8].copy_from_slice(&(Val::ORDER_U64 - 1).to_le_bytes());
        witness[8] = 1;
        assert_eq!(DESCRIPTOR.validate_witness(&witness), Ok(()));
        assert_eq!(
            DESCRIPTOR.validate_witness(&witness[..40]),
            Err(DescriptorError::WitnessLength)
        );
        witness[8] = 2;
        assert_eq!(
            DESCRIPTOR.validate_witness(&witness),
            Err(DescriptorError::NonCanonicalWitness)
        );
        witness[8] = 0;
        witness[..8].copy_from_slice(&Val::ORDER_U64.to_le_bytes());
        assert_eq!(
            DESCRIPTOR.validate_witness(&witness),
            Err(DescriptorError::NonCanonicalWitness)
        );

        assert_eq!(
            ValueEncoding::Bytes32.decode_compact(&[0xff; 32]),
            Ok(vec![Val::new(65_535); 16])
        );
        assert_eq!(
            ValueEncoding::Digest4.decode_compact(&[0xff; 32]),
            Err(DescriptorError::NonCanonicalWitness)
        );
    }

    #[test]
    fn shape_schema_and_registration_validation() {
        let mut invalid = DESCRIPTOR;
        invalid.shape.committed_degree_bits = 7;
        assert_eq!(invalid.validate(), Err(DescriptorError::Shape));
        invalid = DESCRIPTOR;
        invalid.shape.next_row_columns = &[1, 1];
        assert_eq!(invalid.validate(), Err(DescriptorError::Shape));
        invalid = DESCRIPTOR;
        invalid.shape.next_row_columns = &[3];
        assert_eq!(invalid.validate(), Err(DescriptorError::Shape));
        const DUPLICATE_FIELDS: &[SchemaField] = &[
            field("same", ValueEncoding::Bool),
            field("same", ValueEncoding::U80),
        ];
        invalid = DESCRIPTOR;
        invalid.public_schema = DUPLICATE_FIELDS;
        assert_eq!(invalid.validate(), Err(DescriptorError::Schema));
        invalid = DESCRIPTOR;
        invalid.limits.max_proof_bytes += 1;
        assert_eq!(invalid.validate(), Err(DescriptorError::Limits));

        assert_eq!(resolve_descriptor(&[&DESCRIPTOR], 17, 2), Ok(&DESCRIPTOR));
        assert_eq!(
            resolve_descriptor(&[&DESCRIPTOR], 17, 3),
            Err(DescriptorError::Identity)
        );
        assert_eq!(
            resolve_descriptor(&[&DESCRIPTOR, &DESCRIPTOR], 17, 2),
            Err(DescriptorError::DuplicateIdentity)
        );
    }
}
