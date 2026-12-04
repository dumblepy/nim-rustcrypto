//! Emits the committed Plonky3 fixture as hex key/value lines.
//!
//! `cargo run --release --manifest-path examples/plonky3-legacy-air/Cargo.toml --example plonky3_fixture`

#[cfg(not(feature = "verify-only"))]
mod run {
    use plonky3_legacy_air::fixtures::{
        chain_fixture, composite_fixture, merkle1_fixture, preimage_fixture, u64_fixture,
        u64_sub_fixture, u80_fixture, u128_fixture,
    };
    use plonky3_legacy_air::profile::{AIR_POSEIDON2_PREIMAGE, AIR_U128_GADGET, PROFILE_REVISION};
    use plonky3_legacy_air::registry::prove_with_seed;

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    pub fn main() {
        let (witness, public) = preimage_fixture();
        let proof = prove_with_seed(
            AIR_POSEIDON2_PREIMAGE,
            PROFILE_REVISION,
            &witness,
            &public,
            1,
        )
        .expect("prove preimage");
        println!("P0_WITNESS={}", hex(&witness));
        println!("P0_PUBLIC={}", hex(&public));
        println!("P0_PROOF={}", hex(&proof));

        let (witness, public) = u128_fixture();
        let proof = prove_with_seed(AIR_U128_GADGET, PROFILE_REVISION, &witness, &public, 2)
            .expect("prove u128");
        println!("P1_WITNESS={}", hex(&witness));
        println!("P1_PUBLIC={}", hex(&public));
        println!("P1_PROOF={}", hex(&proof));

        for (name, (witness, public)) in [
            ("P1_U64", u64_fixture()),
            ("P1_U80", u80_fixture()),
            ("P1_U64_SUB", u64_sub_fixture()),
            ("P2_CHAIN", chain_fixture()),
            ("P3_MERKLE1", merkle1_fixture()),
            ("P5_COMPOSITE", composite_fixture()),
        ] {
            println!("{name}_WITNESS={}", hex(&witness));
            println!("{name}_PUBLIC={}", hex(&public));
        }
    }
}

#[cfg(feature = "verify-only")]
fn main() {
    eprintln!("plonky3_fixture requires a prover build");
}

#[cfg(not(feature = "verify-only"))]
fn main() {
    run::main();
}
