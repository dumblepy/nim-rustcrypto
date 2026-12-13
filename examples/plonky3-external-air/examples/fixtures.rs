//! Generate the shared native/Browser/ICP fixtures for the external AIRs.
//!
//! The command writes the proof/public pairs for AIR 3, 4, 6, 8 and 9 into the
//! requested directory (`deposit`, `spend`, `spend_u128`, `spend_u128_prf`,
//! `prf_unit`, plus the revision 2 variants). Proof randomness comes from the
//! OS CSPRNG; only the witness and expected statement are deterministic. The
//! files are public artifacts and never contain the witness.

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
            .expect("usage: fixtures <output-directory>"),
    );
    fs::create_dir_all(&directory).expect("create fixture directory");

    let deposit = {
        let (witness, public) = deposit::fixture();
        let expected =
            application::encode_public_values::<deposit::DepositLike>(&public).expect("public");
        let proof = application::prove::<deposit::DepositLike>(&witness, &expected).expect("prove");
        application::verify::<deposit::DepositLike>(&proof, &expected).expect("verify");
        (proof, expected)
    };
    let spend = {
        let (witness, expected) = spend::fixture();
        let proof = application::prove::<spend::Spend>(&witness, &expected).expect("prove");
        application::verify::<spend::Spend>(&proof, &expected).expect("verify");
        (proof, expected)
    };
    let deposit_v2 = {
        let (witness, public) = deposit::fixture();
        let expected = application::encode_public_values::<deposit_v2::DepositV2>(&public)
            .expect("public");
        let proof = application::prove::<deposit_v2::DepositV2>(&witness, &expected).expect("prove");
        application::verify::<deposit_v2::DepositV2>(&proof, &expected).expect("verify");
        (proof, expected)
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
        (proof, expected)
    };
    let spend_u128 = {
        let (witness, expected) = spend_u128::fixture();
        let proof = application::prove::<spend_u128::SpendU128>(&witness, &expected).expect("prove");
        application::verify::<spend_u128::SpendU128>(&proof, &expected).expect("verify");
        (proof, expected)
    };
    let spend_u128_prf = {
        let (witness, expected) = spend_u128_prf::fixture();
        let proof = application::prove::<spend_u128_prf::SpendU128Prf>(&witness, &expected)
            .expect("prove");
        application::verify::<spend_u128_prf::SpendU128Prf>(&proof, &expected).expect("verify");
        (proof, expected)
    };
    let prf_unit = {
        let (witness, expected) = prf_unit::fixture();
        let proof = application::prove::<prf_unit::PrfUnit>(&witness, &expected).expect("prove");
        application::verify::<prf_unit::PrfUnit>(&proof, &expected).expect("verify");
        (proof, expected)
    };

    for (name, (proof, expected)) in [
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
        println!(
            "{name}: proof={} bytes public={} bytes",
            proof.len(),
            expected.len()
        );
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
