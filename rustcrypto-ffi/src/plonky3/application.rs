//! Typed entry points for statically approved experimental application AIRs.
//! Callers select Rust types in a fixed registry and construct expected public
//! values independently of the witness and proof.

use std::cell::RefCell;
use std::collections::BTreeMap;

use p3_air::{
    Air, BaseAir, BaseEntry, BaseLeaf, SymbolicAirBuilder, SymbolicExpr, SymbolicExpression,
    get_symbolic_constraints,
};
use p3_security::{fri::FriRegime, grinding::GrindingSites};
use p3_uni_stark::{
    AirLayout, OpeningShape, ProvenSecurity, StarkSecurityParams, VerifierConstraintFolder,
    num_batched_openings,
};

#[cfg(not(feature = "plonky3-verify-only"))]
use {
    super::codec_v2::encode_body,
    super::config::config_with_entropy,
    p3_air::{DebugConstraintBuilder, check_all_constraints},
    p3_matrix::dense::RowMajorMatrix,
    p3_uni_stark::QuotientAir,
    zeroize::Zeroize,
};

use super::codec_v2::{ProofShape, decode_body};
use super::config::{Plonky3Config, Val, application_verifier_config};
use super::descriptor::{
    APPLICATION_HEADER_BYTES, APPLICATION_PROFILE_ID, APPLICATION_PROFILE_REVISION, AirDescriptor,
};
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
    if let Some(registered) = REGISTRATIONS.with(|cache| cache.borrow().get(&key).copied()) {
        return Ok(registered);
    }
    let registered = compute_registration::<A>(air)?;
    // Compute before locking the map so an error (or a re-entrant AIR) never
    // leaves a partially built entry or a poisoned cache.
    REGISTRATIONS.with(|cache| {
        cache.borrow_mut().insert(key, registered);
    });
    Ok(registered)
}

fn compute_registration<A: ApprovedAir>(air: &A::Air) -> Result<Registration, P3Error> {
    let descriptor = A::descriptor();
    let digest = descriptor.digest().map_err(|_| P3Error::InvalidParameter)?;
    let shape = &descriptor.shape;
    let layout = AirLayout::from_air(air);
    let next = air.main_next_row_columns();
    let trace_next = !next.is_empty();
    let rows = shape.trace_rows as usize;
    let degree_bits = shape.committed_degree_bits as usize;
    if !rows.is_power_of_two()
        || !(PADDED_TRACE_ROWS..=MAX_TRACE_ROWS).contains(&rows)
        || degree_bits != rows.ilog2() as usize + 1
        || layout.main_width != shape.trace_width as usize
        || layout.num_public_values != shape.public_count as usize
        || layout.preprocessed_width != 0
        || air.preprocessed_trace().is_some()
        || air.num_periodic_columns() != 0
        || !air.periodic_columns().is_empty()
        || air.assumes_boolean_trace()
        || !air.public_boundary_io().is_empty()
        || !next
            .iter()
            .copied()
            .eq(shape.next_row_columns.iter().map(|&i| i as usize))
        || rows < 2 * (FRI_NUM_QUERIES + CHALLENGE_DEGREE * (1 + usize::from(trace_next)))
    {
        return Err(P3Error::InvalidParameter);
    }

    let constraints = get_symbolic_constraints(air, layout);
    let count = constraints.len();
    let degree = constraints
        .iter()
        .map(SymbolicExpr::degree_multiple)
        .max()
        .unwrap_or(0);
    let chunk_degree = degree.max(air.max_constraint_degree().unwrap_or(0));
    if count == 0
        || count > shape.constraint_count_bound as usize
        || degree != shape.max_constraint_degree as usize
        || chunk_degree > 1 << FRI_LOG_BLOWUP
        || air.num_constraints().is_some_and(|hint| hint != count)
    {
        return Err(P3Error::InvalidParameter);
    }
    let quotient_chunks = chunk_degree.max(1).next_power_of_two() * 2;
    if quotient_chunks != shape.quotient_chunks as usize {
        return Err(P3Error::InvalidParameter);
    }

    // This detects missing references. Algebraic binding still needs review of
    // the constraints, including selector schedules and cancellations.
    let mut public_used = vec![false; layout.num_public_values];
    let mut next_used = vec![false; layout.main_width];
    for constraint in &constraints {
        record_references(constraint, &mut public_used, &mut next_used);
    }
    if public_used.contains(&false)
        || next_used
            .iter()
            .enumerate()
            .any(|(index, used)| *used && !next.contains(&index))
    {
        return Err(P3Error::InvalidParameter);
    }

    let params = StarkSecurityParams::new(
        FriRegime {
            log_blowup: FRI_LOG_BLOWUP,
            num_queries: FRI_NUM_QUERIES,
            log_final_poly_len: FRI_LOG_FINAL_POLY_LEN,
            max_log_arity: FRI_MAX_LOG_ARITY,
            commit_pow_bits: FRI_COMMIT_PROOF_OF_WORK_BITS,
            query_pow_bits: FRI_QUERY_PROOF_OF_WORK_BITS,
        },
        CHALLENGE_FIELD_BITS - 1,
        // floor(log2(p^4) / 2), before multi-target and other reductions
        127,
        count,
        degree,
        1 + usize::from(trace_next),
        num_batched_openings(
            layout.main_width,
            trace_next,
            0,
            false,
            quotient_chunks,
            CHALLENGE_DEGREE,
            OpeningShape::hiding(HIDING_RANDOM_CODEWORDS),
        ),
        quotient_chunks,
    )
    .with_grinding(GrindingSites {
        out_of_domain: OOD_PROOF_OF_WORK_BITS,
        batch_combination: FRI_BATCH_PROOF_OF_WORK_BITS,
        lookup_challenge: 0,
    });
    let conservative_bits =
        ProvenSecurity::compute_from_proof(degree_bits, &params).security_bits();
    // An experimental floor for the pinned profile. This is not an application
    // security or zero-knowledge claim, nor a production enablement gate.
    if conservative_bits < 127 {
        return Err(P3Error::InvalidParameter);
    }

    Ok(Registration {
        digest,
        proof_shape: ProofShape {
            trace_width: layout.main_width,
            trace_next,
            degree_bits,
            quotient_chunks,
            max_decode_alloc_bytes: usize::try_from(descriptor.limits.max_decode_alloc_bytes)
                .map_err(|_| P3Error::InvalidParameter)?,
        },
        conservative_bits,
    })
}

fn record_references(expr: &SymbolicExpression<Val>, public: &mut [bool], next: &mut [bool]) {
    match expr {
        SymbolicExpr::Leaf(BaseLeaf::Variable(variable)) => match variable.entry {
            BaseEntry::Public => public[variable.index] = true,
            BaseEntry::Main { offset: 1 } => next[variable.index] = true,
            _ => {}
        },
        SymbolicExpr::Leaf(_) => {}
        SymbolicExpr::Add { x, y, .. }
        | SymbolicExpr::Sub { x, y, .. }
        | SymbolicExpr::Mul { x, y, .. } => {
            record_references(x, public, next);
            record_references(y, public, next);
        }
        SymbolicExpr::Neg { x, .. } => record_references(x, public, next),
    }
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
    let proof = decode_body(registered.proof_shape, body)?;
    let config = application_verifier_config(registered.digest);
    p3_uni_stark::verify(&config, &air, &proof, &values).map_err(|_| P3Error::VerificationFailed)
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
    let trace_size = (shape.trace_width as usize)
        .checked_mul(shape.trace_rows as usize)
        .ok_or(P3Error::InvalidParameter)?;
    if trace.width != shape.trace_width as usize
        || trace.values.len() != trace_size
        || !check_all_constraints(&air, &trace, &values, Some(1)).is_ok()
    {
        trace.values.fill(Val::default());
        return Err(P3Error::InvalidWitness);
    }
    // The pinned prover takes ownership of the matrix and internal copies.
    let proof =
        p3_uni_stark::prove(&config, &air, trace, &values).map_err(|_| P3Error::ProofEncoding)?;
    let cap = descriptor.limits.max_proof_bytes as usize - APPLICATION_HEADER_BYTES;
    let body = encode_body(&proof, cap)?;
    write_envelope(descriptor, &registered.digest, PROOF_MAGIC, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plonky3::descriptor::{AirLimits, AirShape, SchemaField, ValueEncoding};
    use p3_air::{AirBuilder, WindowAccess};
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
}
