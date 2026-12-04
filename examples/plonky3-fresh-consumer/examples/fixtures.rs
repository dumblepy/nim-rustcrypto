//! Generate the deterministic witness/statement fixtures for the fresh AIR.
//!
//! `fresh.public` and `fresh.proof` are written to the requested directory.
//! The witness and expected public values are deterministic; proof randomness
//! comes from the OS CSPRNG. The witness is never written to disk.
//!
//! Relation, for x = 3 and y = 4:
//! * public[0] = x + y = 7
//! * public[1] = x * x + y = 13

#[cfg(not(feature = "verify-only"))]
fn generate() {
    use std::fs;
    use std::path::PathBuf;

    use plonky3_fresh_consumer::{FreshAir, WITNESS_BYTES};
    use rust_crypto_ffi::plonky3::{application, config::Val};

    let directory = PathBuf::from(
        std::env::args()
            .nth(1)
            .expect("usage: fixtures <output-directory>"),
    );
    fs::create_dir_all(&directory).expect("create fixture directory");

    let (x, y) = (3u64, 4u64);
    let mut witness = Vec::with_capacity(WITNESS_BYTES as usize);
    witness.extend_from_slice(&x.to_le_bytes());
    witness.extend_from_slice(&y.to_le_bytes());
    assert_eq!(witness.len(), WITNESS_BYTES as usize);

    let expected =
        application::encode_public_values::<FreshAir>(&[Val::new(x + y), Val::new(x * x + y)])
            .expect("encode public values");

    let proof = application::prove::<FreshAir>(&witness, &expected).expect("prove fresh AIR");
    application::verify::<FreshAir>(&proof, &expected).expect("verify fresh AIR");
    application::validate_proof::<FreshAir>(&proof).expect("structural proof validation");
    application::validate_public::<FreshAir>(&expected).expect("structural public validation");

    fs::write(directory.join("fresh.proof"), &proof).expect("write fresh.proof");
    fs::write(directory.join("fresh.public"), &expected).expect("write fresh.public");

    println!(
        "fresh: proof={} bytes public={} bytes witness={} bytes",
        proof.len(),
        expected.len(),
        witness.len()
    );
}

#[cfg(not(feature = "verify-only"))]
fn main() {
    generate();
}

#[cfg(feature = "verify-only")]
fn main() {
    eprintln!("skipping fresh fixture generation: verify-only build has no prover");
}
