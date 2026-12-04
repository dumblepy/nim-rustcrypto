//! Generic Plonky3 status type shared by the fixed legacy registry and the
//! descriptor-based application engine.
//!
//! This module deliberately has no dependency on the fixed AIR registry so the
//! generic engine, application frontend and C ABI helpers can be built without
//! the legacy v1 surface.

use super::codec::CodecError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P3Error {
    InvalidParameter,
    InvalidLength,
    InvalidFieldElement,
    InvalidWitness,
    InvalidPublicValues,
    ProofEncoding,
    UnsupportedProfile,
    ResourceLimit,
    VerificationFailed,
    RandomFailed,
    Panic,
}

impl P3Error {
    pub fn status(self) -> i32 {
        match self {
            Self::InvalidParameter => crate::RUSTCRYPTO_ERR_INVALID_PARAMETER,
            Self::InvalidLength => crate::RUSTCRYPTO_ERR_INVALID_LENGTH,
            Self::InvalidFieldElement => crate::RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT,
            Self::InvalidWitness => crate::RUSTCRYPTO_ERR_INVALID_WITNESS,
            Self::InvalidPublicValues => crate::RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
            Self::ProofEncoding => crate::RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
            Self::UnsupportedProfile => crate::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
            Self::ResourceLimit => crate::RUSTCRYPTO_ERR_RESOURCE_LIMIT,
            Self::VerificationFailed => crate::RUSTCRYPTO_ERR_VERIFICATION_FAILED,
            Self::RandomFailed => crate::RUSTCRYPTO_ERR_RANDOM_FAILED,
            Self::Panic => crate::RUSTCRYPTO_ERR_PANIC,
        }
    }
}

impl From<CodecError> for P3Error {
    fn from(value: CodecError) -> Self {
        match value {
            CodecError::BadFieldElement => Self::InvalidFieldElement,
            CodecError::BadPublicCount => Self::InvalidPublicValues,
            CodecError::BadProfile => Self::UnsupportedProfile,
            CodecError::LengthTooLarge => Self::ResourceLimit,
            CodecError::DecodeFailed
            | CodecError::BadMagic
            | CodecError::BadVersion
            | CodecError::BadProofShape
            | CodecError::BadAir
            | CodecError::BadRevision
            | CodecError::TrailingBytes
            | CodecError::LengthOverflow => Self::ProofEncoding,
            CodecError::TooShort => Self::InvalidLength,
        }
    }
}
