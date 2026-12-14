//! Generate the shared native/Browser/ICP fixtures for the external AIRs.
//!
//! The command writes the proof/public pairs for AIR 3, 4, 6, 8 and 9 into the
//! requested directory (`deposit`, `spend`, `spend_u128`, `spend_u128_prf`,
//! `prf_unit`, plus the revision 2 variants). Proof randomness comes from the
//! OS CSPRNG; only the witness and expected statement are deterministic.
//!
//! By default the proof/public files are the only artifacts and never contain
//! the witness. An optional second argument names a separate witness directory
//! for local/CI prover smoke tests (for example the Nim `air_prf_smoke`). The
//! deterministic fixture witnesses are test data, not user secrets; they are
//! written only when that directory is requested and are never part of the
//! shared proof/public fixture set.
//!
//! ```text
//! fixtures <proof/public-directory> [witness-directory]
//! ```

use std::fs;
use std::path::PathBuf;

use plonky3_external_air::{
    deposit, deposit_v2, prf_unit, spend, spend_u128, spend_u128_prf, spend_v2,
};
use rust_crypto_ffi::plonky3::application::{self, ApprovedAir};
use rust_crypto_ffi::plonky3::descriptor::APPLICATION_HEADER_BYTES;

#[cfg(not(feature = "verify-only"))]
fn generate() {
    let directory = PathBuf::from(
        std::env::args()
            .nth(1)
            .expect("usage: fixtures <output-directory> [witness-directory]"),
    );
    fs::create_dir_all(&directory).expect("create fixture directory");
    let witness_directory = std::env::args().nth(2).map(PathBuf::from);
    if let Some(witness_directory) = &witness_directory {
        fs::create_dir_all(witness_directory).expect("create witness directory");
    }

    let deposit = {
        let (witness, public) = deposit::fixture();
        let expected =
            application::encode_public_values::<deposit::DepositLike>(&public).expect("public");
        let proof = application::prove::<deposit::DepositLike>(&witness, &expected).expect("prove");
        application::verify::<deposit::DepositLike>(&proof, &expected).expect("verify");
        (proof, expected, witness.to_vec())
    };
    let spend = {
        let (witness, expected) = spend::fixture();
        let proof = application::prove::<spend::Spend>(&witness, &expected).expect("prove");
        application::verify::<spend::Spend>(&proof, &expected).expect("verify");
        (proof, expected, witness)
    };
    let deposit_v2 = {
        let (witness, public) = deposit::fixture();
        let expected =
            application::encode_public_values::<deposit_v2::DepositV2>(&public).expect("public");
        let proof =
            application::prove::<deposit_v2::DepositV2>(&witness, &expected).expect("prove");
        application::verify::<deposit_v2::DepositV2>(&proof, &expected).expect("verify");
        (proof, expected, witness.to_vec())
    };
    let spend_v2 = {
        let (witness, expected_v1) = spend::fixture();
        let public = spend::Spend::descriptor()
            .decode_public_body(&expected_v1[APPLICATION_HEADER_BYTES..])
            .expect("v1 public");
        let expected =
            application::encode_public_values::<spend_v2::SpendV2>(&public).expect("public");
        let proof = application::prove::<spend_v2::SpendV2>(&witness, &expected).expect("prove");
        application::verify::<spend_v2::SpendV2>(&proof, &expected).expect("verify");
        (proof, expected, witness)
    };
    let spend_u128 = {
        let (witness, expected) = spend_u128::fixture();
        let proof =
            application::prove::<spend_u128::SpendU128>(&witness, &expected).expect("prove");
        application::verify::<spend_u128::SpendU128>(&proof, &expected).expect("verify");
        (proof, expected, witness)
    };
    let spend_u128_prf = {
        let (witness, expected) = spend_u128_prf::fixture();
        let proof =
            application::prove::<spend_u128_prf::SpendU128Prf>(&witness, &expected).expect("prove");
        application::verify::<spend_u128_prf::SpendU128Prf>(&proof, &expected).expect("verify");
        (proof, expected, witness)
    };
    let prf_unit = {
        let (witness, expected) = prf_unit::fixture();
        let proof = application::prove::<prf_unit::PrfUnit>(&witness, &expected).expect("prove");
        application::verify::<prf_unit::PrfUnit>(&proof, &expected).expect("verify");
        (proof, expected, witness)
    };

    for (name, (proof, expected, witness)) in [
        ("deposit", deposit),
        ("spend", spend),
        ("deposit_v2", deposit_v2),
        ("spend_v2", spend_v2),
        ("spend_u128", spend_u128),
        ("spend_u128_prf", spend_u128_prf),
        ("prf_unit", prf_unit),
    ] {
        fs::write(directory.join(format!("{name}.proof")), &proof).expect("write proof");
        fs::write(directory.join(format!("{name}.public")), &expected).expect("write public");
        if let Some(witness_directory) = &witness_directory {
            fs::write(witness_directory.join(format!("{name}.witness")), &witness)
                .expect("write witness");
            println!(
                "{name}: proof={} bytes public={} bytes witness={} bytes",
                proof.len(),
                expected.len(),
                witness.len()
            );
        } else {
            println!(
                "{name}: proof={} bytes public={} bytes",
                proof.len(),
                expected.len()
            );
        }
    }
}

#[cfg(not(feature = "verify-only"))]
fn main() {
    generate();
}

#[cfg(feature = "verify-only")]
fn main() {
    eprintln!("skipping fixture generation: verify-only build has no prover");
}
