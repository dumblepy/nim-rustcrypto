//! Typed entry points for statically approved experimental application AIRs.
//! Callers select Rust types in a fixed registry and construct expected public
//! values independently of the witness and proof.

use std::cell::RefCell;
use std::collections::BTreeMap;

use p3_air::{Air, BaseAir, SymbolicAirBuilder};
use p3_uni_stark::VerifierConstraintFolder;

#[cfg(not(feature = "plonky3-verify-only"))]
use {
    super::config::config_with_entropy,
    p3_air::DebugConstraintBuilder,
    p3_matrix::{Matrix, dense::RowMajorMatrix},
    p3_uni_stark::QuotientAir,
    zeroize::Zeroize,
};

use super::codec::{ProofShape, decode_body};
use super::config::{Plonky3Config, Val, application_verifier_config};
use super::descriptor::{
    APPLICATION_HEADER_BYTES, APPLICATION_PROFILE_ID, APPLICATION_PROFILE_REVISION, AirDescriptor,
};
use super::engine;
use super::profile::*;
use super::registry::P3Error;

const PROOF_MAGIC: &[u8; 8] = b"RCP3PRF2";
const PUBLIC_MAGIC: &[u8; 8] = b"RCP3PUB2";

pub trait ApprovedAir {
    type Air: BaseAir<Val>
        + Air<SymbolicAirBuilder<Val>>
        + for<'a> Air<VerifierConstraintFolder<'a, Plonky3Config>>;

    fn descriptor() -> &'static AirDescriptor;
    fn air() -> Self::Air;
}

#[cfg(not(feature = "plonky3-verify-only"))]
pub trait ProverAir:
    ApprovedAir<Air: QuotientAir<Plonky3Config> + for<'a> Air<DebugConstraintBuilder<'a, Val>>>
{
    type Witness: Zeroize;

    fn decode_witness(bytes: &[u8]) -> Result<Self::Witness, P3Error>;
    fn build_trace(
        witness: &Self::Witness,
        expected: &[Val],
    ) -> Result<RowMajorMatrix<Val>, P3Error>;
}

#[derive(Clone, Copy)]
struct Registration {
    digest: [u8; 32],
    proof_shape: ProofShape,
    conservative_bits: usize,
}

// Per-thread, bounded by the number of compile-time AIR descriptors. The key is
// the address of the trusted `&'static AirDescriptor` returned by
// `ApprovedAir::descriptor`; each approved AIR has exactly one such static, so
// a new key always forces a full recomputation and no untrusted input can
// influence the key. Entries hold only public metadata (descriptor digest,
// derived proof shape and security bits), never witness, trace or proof data.
// A thread-local map avoids atomics/Mutex on wasm32 and keeps native tests
// independent. There is no eviction because the key space is fixed at link
// time by the statically registered AIRs.
thread_local! {
    static REGISTRATIONS: RefCell<BTreeMap<usize, Registration>> = RefCell::new(BTreeMap::new());
}

fn registration<A: ApprovedAir>(air: &A::Air) -> Result<Registration, P3Error> {
    let key = A::descriptor() as *const AirDescriptor as usize;
    if let Some(registered) = REGISTRATIONS.with(|cache| cache.borrow().get(&key).cloned()) {
        return Ok(registered);
    }
    let registered = compute_registration::<A>(air)?;
    // Compute before locking the map so an error (or a re-entrant AIR) never
    // leaves a partially built entry or a poisoned cache.
    REGISTRATIONS.with(|cache| {
        cache.borrow_mut().insert(key, registered.clone());
    });
    Ok(registered)
}

fn compute_registration<A: ApprovedAir>(air: &A::Air) -> Result<Registration, P3Error> {
    let descriptor = A::descriptor();
    let digest = descriptor.digest().map_err(|_| P3Error::InvalidParameter)?;
    let shape = &descriptor.shape;
    let expected_next: Vec<usize> = shape
        .next_row_columns
        .iter()
        .map(|&column| column as usize)
        .collect();
    let max_decode_alloc_bytes = usize::try_from(descriptor.limits.max_decode_alloc_bytes)
        .map_err(|_| P3Error::InvalidParameter)?;
    let limits = engine::RegistrationLimits {
        trace_rows: shape.trace_rows as usize,
        degree_bits: shape.committed_degree_bits as usize,
        trace_width: shape.trace_width as usize,
        public_count: shape.public_count as usize,
        max_constraint_degree: shape.max_constraint_degree as usize,
        constraint_count_bound: shape.constraint_count_bound as usize,
        quotient_chunks: shape.quotient_chunks as usize,
        next_row_columns: &expected_next,
        periodic_columns: 0,
        max_decode_alloc_bytes,
        modulus_bits: CHALLENGE_FIELD_BITS - 1,
        // floor(log2(p^4) / 2), before multi-target and other reductions
        collision_resistance: 127,
        // An experimental floor for the pinned profile. This is not an
        // application security or zero-knowledge claim, nor a production
        // enablement gate.
        min_security_bits: 127,
    };
    let registered = engine::register(air, limits)?;

    // The engine derived the shape from the same trusted limits; re-check the
    // returned metadata against the descriptor so a future engine change cannot
    // silently desynchronise the envelope from the committed proof shape.
    let trace_next = !expected_next.is_empty();
    if registered.proof_shape.trace_width != shape.trace_width as usize
        || registered.proof_shape.trace_next != trace_next
        || registered.proof_shape.degree_bits != shape.committed_degree_bits as usize
        || registered.proof_shape.quotient_chunks != shape.quotient_chunks as usize
        || registered.proof_shape.max_decode_alloc_bytes != max_decode_alloc_bytes
        || registered.main_width != shape.trace_width as usize
        || registered.trace_next != trace_next
        || registered.quotient_chunks != shape.quotient_chunks as usize
        || registered.next_row_columns != expected_next
        || registered.security_bits < 127
    {
        return Err(P3Error::InvalidParameter);
    }

    Ok(Registration {
        digest,
        proof_shape: registered.proof_shape,
        conservative_bits: registered.security_bits,
    })
}

fn write_envelope(
    descriptor: &AirDescriptor,
    digest: &[u8; 32],
    magic: &[u8; 8],
    body: &[u8],
) -> Result<Vec<u8>, P3Error> {
    let length = u32::try_from(body.len()).map_err(|_| P3Error::InvalidLength)?;
    let mut bytes = Vec::with_capacity(APPLICATION_HEADER_BYTES + body.len());
    bytes.extend_from_slice(magic);
    bytes.extend_from_slice(&2u16.to_le_bytes());
    for value in [
        APPLICATION_PROFILE_ID,
        APPLICATION_PROFILE_REVISION,
        descriptor.air_id,
        descriptor.air_revision,
    ] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(digest);
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(body);
    Ok(bytes)
}

fn envelope_body<'a>(
    descriptor: &AirDescriptor,
    digest: &[u8; 32],
    magic: &[u8; 8],
    envelope: &'a [u8],
    cap: usize,
) -> Result<&'a [u8], P3Error> {
    if envelope.len() > cap || envelope.len() < APPLICATION_HEADER_BYTES {
        return Err(P3Error::InvalidLength);
    }
    let (header, body) = envelope.split_at(APPLICATION_HEADER_BYTES);
    if &header[..8] != magic || header[8..10] != 2u16.to_le_bytes() {
        return Err(P3Error::ProofEncoding);
    }
    for (bytes, value) in header[10..26].chunks_exact(4).zip([
        APPLICATION_PROFILE_ID,
        APPLICATION_PROFILE_REVISION,
        descriptor.air_id,
        descriptor.air_revision,
    ]) {
        if bytes != value.to_le_bytes() {
            return Err(P3Error::InvalidParameter);
        }
    }
    if &header[26..58] != digest {
        return Err(P3Error::InvalidParameter);
    }
    if header[58..62] != (body.len() as u32).to_le_bytes() {
        return Err(P3Error::InvalidLength);
    }
    Ok(body)
}

pub fn inspect<A: ApprovedAir>() -> Result<&'static AirDescriptor, P3Error> {
    registration::<A>(&A::air())?;
    Ok(A::descriptor())
}

/// Upstream report for this AIR and pinned configuration, with an integer
/// collision cap of 127 bits. This value does not establish production safety.
pub fn experimental_security_bits<A: ApprovedAir>() -> Result<usize, P3Error> {
    Ok(registration::<A>(&A::air())?.conservative_bits)
}

pub fn encode_public_values<A: ApprovedAir>(values: &[Val]) -> Result<Vec<u8>, P3Error> {
    let registered = registration::<A>(&A::air())?;
    let descriptor = A::descriptor();
    let body = descriptor
        .encode_public_body(values)
        .map_err(|_| P3Error::InvalidPublicValues)?;
    write_envelope(descriptor, &registered.digest, PUBLIC_MAGIC, &body)
}

fn decode_public_values(
    descriptor: &AirDescriptor,
    digest: &[u8; 32],
    expected: &[u8],
) -> Result<Vec<Val>, P3Error> {
    let body = envelope_body(
        descriptor,
        digest,
        PUBLIC_MAGIC,
        expected,
        descriptor.limits.public_bytes as usize,
    )?;
    descriptor
        .decode_public_body(body)
        .map_err(|_| P3Error::InvalidPublicValues)
}

pub fn validate_public<A: ApprovedAir>(expected: &[u8]) -> Result<(), P3Error> {
    let registered = registration::<A>(&A::air())?;
    let descriptor = A::descriptor();
    decode_public_values(descriptor, &registered.digest, expected).map(drop)
}

/// Check envelope and proof structure without verifying the statement.
pub fn validate_proof<A: ApprovedAir>(proof: &[u8]) -> Result<(), P3Error> {
    let registered = registration::<A>(&A::air())?;
    let descriptor = A::descriptor();
    let body = envelope_body(
        descriptor,
        &registered.digest,
        PROOF_MAGIC,
        proof,
        descriptor.limits.max_proof_bytes as usize,
    )?;
    decode_body(registered.proof_shape, body)
        .map(drop)
        .map_err(Into::into)
}

pub fn verify<A: ApprovedAir>(proof: &[u8], expected: &[u8]) -> Result<(), P3Error> {
    let air = A::air();
    let registered = registration::<A>(&air)?;
    let descriptor = A::descriptor();
    let values = decode_public_values(descriptor, &registered.digest, expected)?;
    let body = envelope_body(
        descriptor,
        &registered.digest,
        PROOF_MAGIC,
        proof,
        descriptor.limits.max_proof_bytes as usize,
    )?;
    let config = application_verifier_config(registered.digest);
    engine::verify_body(&config, &air, body, &values, registered.proof_shape)
}

#[cfg(not(feature = "plonky3-verify-only"))]
pub fn prove<A: ProverAir>(witness: &[u8], expected: &[u8]) -> Result<Vec<u8>, P3Error> {
    let air = A::air();
    let registered = registration::<A>(&air)?;
    let descriptor = A::descriptor();
    descriptor
        .validate_witness(witness)
        .map_err(|error| match error {
            super::descriptor::DescriptorError::WitnessLength => P3Error::InvalidLength,
            super::descriptor::DescriptorError::NonCanonicalWitness => P3Error::InvalidWitness,
            _ => P3Error::InvalidParameter,
        })?;
    let values = decode_public_values(descriptor, &registered.digest, expected)?;
    let config = config_with_entropy(Some(registered.digest)).ok_or(P3Error::RandomFailed)?;
    let witness = zeroize::Zeroizing::new(A::decode_witness(witness)?);
    let mut trace = A::build_trace(&witness, &values)?;
    drop(witness);

    let shape = &descriptor.shape;
    // `prove_body` checks the width, matrix size and every constraint. The
    // descriptor additionally pins the exact committed row count.
    if trace.height() != shape.trace_rows as usize {
        trace.values.fill(Val::default());
        return Err(P3Error::InvalidWitness);
    }
    let cap = descriptor.limits.max_proof_bytes as usize - APPLICATION_HEADER_BYTES;
    let body = engine::prove_body(&config, &air, trace, &values, cap)?;
    write_envelope(descriptor, &registered.digest, PROOF_MAGIC, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plonky3::descriptor::{AirLimits, AirShape, SchemaField, ValueEncoding};
    use p3_air::{AirBuilder, WindowAccess};
    use p3_field::PrimeField64;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ROWS: u32 = 128;

    const BASE_DESCRIPTOR: AirDescriptor = AirDescriptor {
        air_id: 91,
        air_revision: 1,
        source_digest: [1; 32],
        layout_digest: [2; 32],
        dependency_digest: [3; 32],
        context_digest: [4; 32],
        public_schema: &[SchemaField {
            name: "square",
            encoding: ValueEncoding::Field,
        }],
        witness_schema: &[SchemaField {
            name: "root",
            encoding: ValueEncoding::Field,
        }],
        shape: AirShape {
            trace_rows: ROWS,
            committed_degree_bits: 8,
            trace_width: 1,
            public_count: 1,
            max_constraint_degree: 2,
            constraint_count_bound: 1,
            quotient_chunks: 4,
            next_row_columns: &[],
        },
        limits: AirLimits {
            witness_bytes: 8,
            public_bytes: 70,
            max_proof_bytes: 1 << 20,
            max_decode_alloc_bytes: 1 << 20,
        },
    };

    static GOOD_DESCRIPTOR: AirDescriptor = BASE_DESCRIPTOR;

    struct Square;
    struct SquareAir;

    impl BaseAir<Val> for SquareAir {
        fn width(&self) -> usize {
            1
        }
        fn num_public_values(&self) -> usize {
            1
        }
        fn main_next_row_columns(&self) -> Vec<usize> {
            Vec::new()
        }
    }

    impl<AB: AirBuilder<F = Val>> Air<AB> for SquareAir {
        fn eval(&self, builder: &mut AB) {
            let root = builder.main().current_slice()[0];
            let expected = builder.public_values()[0];
            builder.assert_eq(root * root, expected);
        }
    }

    impl ApprovedAir for Square {
        type Air = SquareAir;
        fn descriptor() -> &'static AirDescriptor {
            &GOOD_DESCRIPTOR
        }
        fn air() -> SquareAir {
            SquareAir
        }
    }

    // A distinct descriptor/AIR so the evaluation counter cannot be disturbed
    // by other tests running in parallel on their own threads.
    static CACHE_DESCRIPTOR: AirDescriptor = AirDescriptor {
        air_id: 93,
        ..BASE_DESCRIPTOR
    };
    static CACHE_EVALUATIONS: AtomicUsize = AtomicUsize::new(0);

    struct CachedSquare;
    struct CountingSquareAir;

    impl BaseAir<Val> for CountingSquareAir {
        fn width(&self) -> usize {
            1
        }
        fn num_public_values(&self) -> usize {
            1
        }
        fn main_next_row_columns(&self) -> Vec<usize> {
            Vec::new()
        }
    }

    impl<AB: AirBuilder<F = Val>> Air<AB> for CountingSquareAir {
        fn eval(&self, builder: &mut AB) {
            CACHE_EVALUATIONS.fetch_add(1, Ordering::SeqCst);
            let root = builder.main().current_slice()[0];
            let expected = builder.public_values()[0];
            builder.assert_eq(root * root, expected);
        }
    }

    impl ApprovedAir for CachedSquare {
        type Air = CountingSquareAir;
        fn descriptor() -> &'static AirDescriptor {
            &CACHE_DESCRIPTOR
        }
        fn air() -> CountingSquareAir {
            CountingSquareAir
        }
    }

    const TWO_PUBLIC_FIELDS: [SchemaField; 2] = [
        SchemaField {
            name: "left",
            encoding: ValueEncoding::Field,
        },
        SchemaField {
            name: "right",
            encoding: ValueEncoding::Field,
        },
    ];

    static NEXT_ROW_COLUMN: [u32; 1] = [0];

    static BAD_TRACE_WIDTH: AirDescriptor = AirDescriptor {
        shape: AirShape {
            trace_width: 2,
            ..BASE_DESCRIPTOR.shape
        },
        ..BASE_DESCRIPTOR
    };
    static BAD_PUBLIC_COUNT: AirDescriptor = AirDescriptor {
        public_schema: &TWO_PUBLIC_FIELDS,
        shape: AirShape {
            public_count: 2,
            ..BASE_DESCRIPTOR.shape
        },
        limits: AirLimits {
            public_bytes: APPLICATION_HEADER_BYTES as u32 + 2 * 8,
            ..BASE_DESCRIPTOR.limits
        },
        ..BASE_DESCRIPTOR
    };
    static BAD_MAX_CONSTRAINT_DEGREE: AirDescriptor = AirDescriptor {
        shape: AirShape {
            max_constraint_degree: 3,
            ..BASE_DESCRIPTOR.shape
        },
        ..BASE_DESCRIPTOR
    };
    static BAD_NEXT_ROW_COLUMNS: AirDescriptor = AirDescriptor {
        shape: AirShape {
            next_row_columns: &NEXT_ROW_COLUMN,
            ..BASE_DESCRIPTOR.shape
        },
        ..BASE_DESCRIPTOR
    };
    static BAD_QUOTIENT_CHUNKS: AirDescriptor = AirDescriptor {
        shape: AirShape {
            quotient_chunks: 8,
            ..BASE_DESCRIPTOR.shape
        },
        ..BASE_DESCRIPTOR
    };

    macro_rules! bad_air {
        ($name:ident, $descriptor:ident) => {
            struct $name;

            impl ApprovedAir for $name {
                type Air = SquareAir;
                fn descriptor() -> &'static AirDescriptor {
                    &$descriptor
                }
                fn air() -> SquareAir {
                    SquareAir
                }
            }
        };
    }

    bad_air!(BadTraceWidth, BAD_TRACE_WIDTH);
    bad_air!(BadPublicCount, BAD_PUBLIC_COUNT);
    bad_air!(BadMaxConstraintDegree, BAD_MAX_CONSTRAINT_DEGREE);
    bad_air!(BadNextRowColumns, BAD_NEXT_ROW_COLUMNS);
    bad_air!(BadQuotientChunks, BAD_QUOTIENT_CHUNKS);

    #[test]
    fn valid_registration_is_cached_and_digest_is_stable() {
        CACHE_EVALUATIONS.store(0, Ordering::SeqCst);
        let first = inspect::<CachedSquare>().unwrap();
        let evaluations = CACHE_EVALUATIONS.load(Ordering::SeqCst);
        assert!(evaluations > 0, "first registration must evaluate the AIR");
        let digest = first.digest().unwrap();

        let second = inspect::<CachedSquare>().unwrap();
        assert_eq!(
            CACHE_EVALUATIONS.load(Ordering::SeqCst),
            evaluations,
            "a cache hit must not re-evaluate symbolic constraints"
        );
        assert_eq!(second.digest().unwrap(), digest);
    }

    #[test]
    fn registration_rejects_shape_mismatches() {
        for result in [
            inspect::<BadTraceWidth>(),
            inspect::<BadPublicCount>(),
            inspect::<BadMaxConstraintDegree>(),
            inspect::<BadNextRowColumns>(),
            inspect::<BadQuotientChunks>(),
        ] {
            assert_eq!(result, Err(P3Error::InvalidParameter));
        }
    }

    #[test]
    fn encoded_public_values_use_the_registered_digest() {
        let encoded = encode_public_values::<Square>(&[Val::new(49)]).unwrap();
        assert_eq!(&encoded[..8], b"RCP3PUB2");
        assert_eq!(&encoded[26..58], &GOOD_DESCRIPTOR.digest().unwrap());
        assert_eq!(encoded.len(), GOOD_DESCRIPTOR.limits.public_bytes as usize);
        assert_eq!(validate_public::<Square>(&encoded), Ok(()));

        let mut tampered = encoded;
        tampered[26] ^= 1;
        assert_eq!(
            validate_public::<Square>(&tampered),
            Err(P3Error::InvalidParameter)
        );
    }

    #[test]
    fn retired_application_profile_identities_are_rejected_before_body_decode() {
        let encoded = encode_public_values::<Square>(&[Val::new(49)]).unwrap();
        assert_eq!(validate_public::<Square>(&encoded), Ok(()));

        for (profile_id, revision) in [(0x5033_0002u32, 1u32), (0x5033_0002, 2), (0x5033_0003, 3)] {
            let mut tampered = encoded.clone();
            tampered[10..14].copy_from_slice(&profile_id.to_le_bytes());
            tampered[14..18].copy_from_slice(&revision.to_le_bytes());
            assert_eq!(tampered.len(), encoded.len());
            assert_eq!(
                validate_public::<Square>(&tampered),
                Err(P3Error::InvalidParameter),
                "retired identity {profile_id:#010x}/{revision} must be rejected"
            );
        }

        // Mutating only the id or only the revision must not be accepted.
        let mut id_only = encoded.clone();
        id_only[10..14].copy_from_slice(&0x5033_0002u32.to_le_bytes());
        assert_eq!(
            validate_public::<Square>(&id_only),
            Err(P3Error::InvalidParameter)
        );

        let mut revision_only = encoded.clone();
        revision_only[14..18].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            validate_public::<Square>(&revision_only),
            Err(P3Error::InvalidParameter)
        );

        // The identity is checked before the public body is decoded, so a
        // retired identity wins over a deliberately non-canonical body.
        let mut retired_with_bad_body = encoded.clone();
        retired_with_bad_body[10..14].copy_from_slice(&0x5033_0002u32.to_le_bytes());
        retired_with_bad_body[14..18].copy_from_slice(&1u32.to_le_bytes());
        retired_with_bad_body[APPLICATION_HEADER_BYTES..]
            .copy_from_slice(&Val::ORDER_U64.to_le_bytes());
        assert_eq!(
            validate_public::<Square>(&retired_with_bad_body),
            Err(P3Error::InvalidParameter)
        );

        // The unmodified envelope stays valid.
        assert_eq!(validate_public::<Square>(&encoded), Ok(()));
    }

    #[test]
    fn retired_application_profile_identities_are_rejected_before_proof_body_decode() {
        let digest = GOOD_DESCRIPTOR.digest().unwrap();
        let proof = write_envelope(&GOOD_DESCRIPTOR, &digest, PROOF_MAGIC, &[]).unwrap();
        // The current identity reaches the body decoder, which rejects the
        // truncated synthetic body.
        assert_eq!(
            validate_proof::<Square>(&proof),
            Err(P3Error::InvalidLength)
        );

        for (profile_id, revision) in [(0x5033_0002u32, 1u32), (0x5033_0002, 2), (0x5033_0003, 3)] {
            let mut tampered = proof.clone();
            tampered[10..14].copy_from_slice(&profile_id.to_le_bytes());
            tampered[14..18].copy_from_slice(&revision.to_le_bytes());
            assert_eq!(tampered.len(), proof.len());
            assert_eq!(
                validate_proof::<Square>(&tampered),
                Err(P3Error::InvalidParameter),
                "retired identity {profile_id:#010x}/{revision} must be rejected"
            );
        }
    }
}
