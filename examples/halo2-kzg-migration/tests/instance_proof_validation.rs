//! Instance-shape and proof-envelope mutation rejections exercised through
//! public core APIs (codec, external validation, prepared-key verification).
#![cfg(not(feature = "verify-only"))]

use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::{
    EnvelopeHeader, INSTANCES_MAGIC, PROOF_MAGIC, encode_field, encode_instances, parse_instances,
    parse_proof,
};
use rust_crypto_ffi::zakura::external::{
    encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::profile::{
    MAX_INSTANCE_VALUES, MAX_PROOF_LEN, PROFILE_VESTA_IPA,
};
use rust_crypto_ffi::zakura::registry;

use halo2_kzg_migration::multi::{CIRCUIT_ID as MULTI_ID, MultiInstanceCircuit};
use halo2_kzg_migration::single::SingleInstanceCircuit;

const MULTI_K: u32 = 10;
const SINGLE_K: u32 = 8;

fn witness(value: Fp) -> Vec<u8> {
    encode_field(value).to_vec()
}

fn single_instances() -> Vec<u8> {
    encode_external_instances::<SingleInstanceCircuit>(SINGLE_K, &[vec![Fp::from(42)]])
        .expect("single instances")
}

fn multi_instances() -> Vec<u8> {
    encode_external_instances::<MultiInstanceCircuit>(
        MULTI_K,
        &[
            vec![Fp::from(1), Fp::from(2)],
            vec![Fp::from(2), Fp::from(4)],
        ],
    )
    .expect("multi instances")
}

fn multi_header() -> EnvelopeHeader {
    EnvelopeHeader::new(PROFILE_VESTA_IPA, MULTI_ID, 2, MULTI_K).unwrap()
}

#[test]
fn instance_shape_validation_rejects_wrong_layout() {
    // Wrong column count.
    assert_eq!(
        encode_external_instances::<SingleInstanceCircuit>(SINGLE_K, &[]),
        Err(ZakuraError::InvalidPublicInputCount)
    );
    assert_eq!(
        encode_external_instances::<SingleInstanceCircuit>(
            SINGLE_K,
            &[vec![Fp::from(42)], vec![Fp::from(1)]]
        ),
        Err(ZakuraError::InvalidPublicInputCount)
    );
    assert_eq!(
        encode_external_instances::<MultiInstanceCircuit>(
            MULTI_K,
            &[vec![Fp::from(1), Fp::from(2)]]
        ),
        Err(ZakuraError::InvalidPublicInputCount)
    );
    assert_eq!(
        encode_external_instances::<MultiInstanceCircuit>(
            MULTI_K,
            &[
                vec![Fp::from(1), Fp::from(2)],
                vec![Fp::from(2), Fp::from(4)],
                vec![Fp::from(3)],
            ]
        ),
        Err(ZakuraError::InvalidPublicInputCount)
    );

    // Wrong per-column value count (including empty column).
    assert_eq!(
        encode_external_instances::<SingleInstanceCircuit>(
            SINGLE_K,
            &[vec![Fp::from(1), Fp::from(2)]]
        ),
        Err(ZakuraError::InvalidPublicInputCount)
    );
    assert_eq!(
        encode_external_instances::<SingleInstanceCircuit>(SINGLE_K, &[vec![]]),
        Err(ZakuraError::InvalidPublicInputCount)
    );
    assert_eq!(
        encode_external_instances::<MultiInstanceCircuit>(
            MULTI_K,
            &[vec![Fp::from(1)], vec![Fp::from(2), Fp::from(4)]]
        ),
        Err(ZakuraError::InvalidPublicInputCount)
    );
    assert_eq!(
        encode_external_instances::<MultiInstanceCircuit>(
            MULTI_K,
            &[
                vec![Fp::from(1), Fp::from(2)],
                vec![Fp::from(2), Fp::from(4), Fp::from(6)],
            ]
        ),
        Err(ZakuraError::InvalidPublicInputCount)
    );
}

#[test]
fn mutated_instances_rejected_by_codec_and_verify() {
    let single_handle = prepare_external::<SingleInstanceCircuit>(SINGLE_K).expect("prepare single");
    let single_instances = single_instances();
    let single_proof = prove_external::<SingleInstanceCircuit>(
        single_handle,
        &witness(Fp::from(42)),
        &single_instances,
    )
    .expect("prove single");
    let multi_handle = prepare_external::<MultiInstanceCircuit>(MULTI_K).expect("prepare multi");
    let multi_instances = multi_instances();
    let multi_proof = prove_external::<MultiInstanceCircuit>(
        multi_handle,
        &witness(Fp::from(1)),
        &multi_instances,
    )
    .expect("prove multi");

    // Header layout of the canonical instances envelope:
    // magic(8) | version/profile/circuit/version/k (20) | column_count (4) ...
    const COLUMN_COUNT_OFFSET: usize = 28;
    const COL0_COUNT_OFFSET: usize = 32;

    // Wrong column count in the wire envelope.
    let mut one_column = multi_instances.clone();
    one_column[COLUMN_COUNT_OFFSET..COLUMN_COUNT_OFFSET + 4].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        parse_instances(&one_column),
        Err(ZakuraError::InvalidPublicInputCount)
    );
    assert!(registry::verify(multi_handle, &multi_proof, &one_column).is_err());

    let mut three_columns = multi_instances.clone();
    three_columns[COLUMN_COUNT_OFFSET..COLUMN_COUNT_OFFSET + 4]
        .copy_from_slice(&3u32.to_be_bytes());
    assert!(parse_instances(&three_columns).is_err());
    assert!(registry::verify(multi_handle, &multi_proof, &three_columns).is_err());

    // Wrong per-column value count in the wire envelope (2 -> 1).
    let mut short_column = multi_instances.clone();
    short_column[COL0_COUNT_OFFSET..COL0_COUNT_OFFSET + 4].copy_from_slice(&1u32.to_be_bytes());
    assert!(parse_instances(&short_column).is_err());
    assert!(registry::verify(multi_handle, &multi_proof, &short_column).is_err());

    // Wrong per-column value count / length with a structurally valid envelope.
    let wrong_shape = encode_instances(
        &multi_header(),
        &[vec![Fp::from(1), Fp::from(2)], vec![Fp::from(2), Fp::from(4), Fp::from(6)]],
    )
    .unwrap();
    assert_eq!(
        registry::verify(multi_handle, &multi_proof, &wrong_shape),
        Err(ZakuraError::InvalidPublicInputCount)
    );

    // Multi column swap: same shape, different semantic binding -> rejected.
    let swapped_columns = encode_instances(
        &multi_header(),
        &[
            vec![Fp::from(2), Fp::from(4)],
            vec![Fp::from(1), Fp::from(2)],
        ],
    )
    .unwrap();
    assert_eq!(parse_instances(&swapped_columns).unwrap().columns.len(), 2);
    assert!(!registry::verify(multi_handle, &multi_proof, &swapped_columns).unwrap());

    // Within-column value order mutation.
    let reordered = encode_instances(
        &multi_header(),
        &[
            vec![Fp::from(2), Fp::from(1)],
            vec![Fp::from(2), Fp::from(4)],
        ],
    )
    .unwrap();
    assert!(!registry::verify(multi_handle, &multi_proof, &reordered).unwrap());

    // Truncated / trailing instances.
    let truncated = &multi_instances[..multi_instances.len() - 1];
    assert!(parse_instances(truncated).is_err());
    assert!(registry::verify(multi_handle, &multi_proof, truncated).is_err());
    let mut trailing = multi_instances.clone();
    trailing.push(0);
    assert_eq!(
        parse_instances(&trailing),
        Err(ZakuraError::InvalidPublicInputCount)
    );
    assert!(registry::verify(multi_handle, &multi_proof, &trailing).is_err());

    // Non-canonical scalar (all 0xff >= Fp modulus) in the last value.
    let mut noncanonical = multi_instances.clone();
    let last = noncanonical.len();
    noncanonical[last - 32..].fill(0xff);
    assert_eq!(
        parse_instances(&noncanonical),
        Err(ZakuraError::InvalidFieldElement)
    );
    assert_eq!(
        registry::verify(multi_handle, &multi_proof, &noncanonical),
        Err(ZakuraError::InvalidFieldElement)
    );

    // Empty / oversized instance envelopes.
    assert_eq!(parse_instances(&[]), Err(ZakuraError::InvalidLength));
    assert_eq!(
        registry::verify(multi_handle, &multi_proof, &[]),
        Err(ZakuraError::InvalidLength)
    );
    let mut huge_count = multi_instances.clone();
    huge_count[COL0_COUNT_OFFSET..COL0_COUNT_OFFSET + 4]
        .copy_from_slice(&(u32::MAX).to_be_bytes());
    assert_eq!(
        parse_instances(&huge_count),
        Err(ZakuraError::InvalidPublicInputCount)
    );
    let oversized = vec![0u8; MAX_INSTANCE_VALUES * 32 + 1024];
    assert!(parse_instances(&oversized).is_err());
    assert!(registry::verify(multi_handle, &multi_proof, &oversized).is_err());

    // Sanity: original blobs still verify.
    assert!(registry::verify(single_handle, &single_proof, &single_instances).unwrap());
    assert!(registry::verify(multi_handle, &multi_proof, &multi_instances).unwrap());

    registry::release(single_handle).unwrap();
    registry::release(multi_handle).unwrap();
}

#[test]
fn proof_tamper_truncate_trailing_and_oversize_rejected() {
    let handle = prepare_external::<SingleInstanceCircuit>(SINGLE_K).expect("prepare single");
    let instances = single_instances();
    let proof = prove_external::<SingleInstanceCircuit>(
        handle,
        &witness(Fp::from(42)),
        &instances,
    )
    .expect("prove single");
    assert_eq!(parse_proof(&proof).unwrap().header.circuit_id, 0x2_1001);

    // Tampered payload byte.
    let mut tampered = proof.clone();
    let middle = tampered.len() / 2;
    tampered[middle] ^= 0x01;
    assert!(matches!(
        registry::verify(handle, &tampered, &instances),
        Ok(false) | Err(_)
    ));

    // Truncated proof envelope.
    let truncated = &proof[..proof.len() - 1];
    assert_eq!(parse_proof(truncated), Err(ZakuraError::InvalidLength));
    assert!(registry::verify(handle, truncated, &instances).is_err());

    // Trailing byte after the envelope.
    let mut trailing = proof.clone();
    trailing.push(0);
    assert_eq!(
        parse_proof(&trailing),
        Err(ZakuraError::InvalidProofFormat)
    );
    assert_eq!(
        registry::verify(handle, &trailing, &instances),
        Err(ZakuraError::InvalidProofFormat)
    );

    // Oversized proof length field is rejected before reading a payload.
    let mut oversized_len = proof.clone();
    // magic(8) | version/profile/circuit/version/k (20) | proof_len (4)
    oversized_len[28..32].copy_from_slice(&((MAX_PROOF_LEN as u32) + 1).to_be_bytes());
    assert_eq!(parse_proof(&oversized_len), Err(ZakuraError::ResourceLimit));
    assert_eq!(
        registry::verify(handle, &oversized_len, &instances),
        Err(ZakuraError::ResourceLimit)
    );

    // A well-framed proof with an extra transcript byte must fail verification.
    let envelope = parse_proof(&proof).unwrap();
    let mut payload = envelope.proof.to_vec();
    payload.push(0);
    let overlong_payload =
        rust_crypto_ffi::zakura::codec::encode_proof(&envelope.header, &payload).unwrap();
    assert_eq!(parse_proof(&overlong_payload).unwrap().proof.len(), payload.len());
    assert!(matches!(
        registry::verify(handle, &overlong_payload, &instances),
        Ok(false) | Err(_)
    ));

    // Magic/header sanity.
    assert_eq!(&proof[..8], PROOF_MAGIC);
    assert_eq!(&instances[..8], INSTANCES_MAGIC);

    registry::release(handle).unwrap();
}
