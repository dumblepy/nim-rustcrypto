//! Verify the Chromium Worker artifacts in the native registry, and run the
//! same air/revision whitelist as a `wasm32-wasip1` verifier under WASI.
//!
//! Native mode reads the `<fixture>-{proof,expected,wrong,manifest}.bin` files
//! produced by external fixtures.
//!
//! WASI mode reads one `<fixture>-proof.bin` (or `fixtures <dir>` output named
//! `<fixture>.proof` with the matching `<fixture>.public`) and verifies it in
//! the same fixed registry. Historical Node/Chromium matrix scripts were
//! removed by ADR-0126; Wasmer/WASI execution is owned by the Nim-centered
//! test platform.

use std::{env, fs, io, path::Path};

use plonky3_external_air::{
    deposit::DepositLike, deposit_v2::DepositV2, prf_unit::PrfUnit, spend::Spend,
    spend_u128::SpendU128, spend_u128_prf::SpendU128Prf, spend_v2::SpendV2,
};
use rust_crypto_ffi::plonky3::application::{self, ApprovedAir};

/// Fixed air/revision whitelist shared by the native and WASI verifiers.
///
/// The names are the fixture families emitted by
/// `examples/plonky3-external-air/examples/fixtures.rs` and the Browser smoke.
const FIXTURES: &[(&str, u32, u32)] = &[
    ("deposit", 3, 1),
    ("spend", 4, 1),
    ("deposit_v2", 3, 2),
    ("spend_v2", 4, 2),
    ("spend_u128", 6, 1),
    ("spend_u128_prf", 8, 1),
    ("prf_unit", 9, 1),
];

fn check<A: ApprovedAir>(
    label: &str,
    proof: &[u8],
    expected: &[u8],
    wrong: Option<&[u8]>,
    manifest: Option<&[u8]>,
) {
    let descriptor = application::inspect::<A>().unwrap_or_else(|error| {
        panic!("{label}: registry inspect failed: {error:?}");
    });
    if let Some(manifest) = manifest {
        assert_eq!(descriptor.manifest().unwrap(), manifest, "{label} manifest");
    }
    application::verify::<A>(proof, expected).unwrap_or_else(|error| {
        panic!("{label}: proof did not verify: {error:?}");
    });
    if let Some(wrong) = wrong {
        assert!(
            application::verify::<A>(proof, wrong).is_err(),
            "{label}: wrong public values were accepted"
        );
    }
    assert!(proof.len() > 30, "{label}: fixture proof is too small");
    assert!(
        application::verify::<A>(&proof[..30], expected).is_err(),
        "{label}: truncated proof was accepted"
    );
}

fn dispatch(
    air: u32,
    revision: u32,
    label: &str,
    proof: &[u8],
    expected: &[u8],
    wrong: Option<&[u8]>,
    manifest: Option<&[u8]>,
) -> io::Result<()> {
    match (air, revision) {
        (3, 1) => check::<DepositLike>(label, proof, expected, wrong, manifest),
        (3, 2) => check::<DepositV2>(label, proof, expected, wrong, manifest),
        (4, 1) => check::<Spend>(label, proof, expected, wrong, manifest),
        (4, 2) => check::<SpendV2>(label, proof, expected, wrong, manifest),
        (6, 1) => check::<SpendU128>(label, proof, expected, wrong, manifest),
        (8, 1) => check::<SpendU128Prf>(label, proof, expected, wrong, manifest),
        (9, 1) => check::<PrfUnit>(label, proof, expected, wrong, manifest),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{label}: unregistered AIR {air}/{revision}"),
            ));
        }
    }
    println!("{label}: verify accepted proof and rejected negative cases");
    Ok(())
}

#[cfg(target_os = "wasi")]
fn fixture(name: &str) -> io::Result<(&'static str, u32, u32)> {
    FIXTURES
        .iter()
        .find(|(fixture, _, _)| *fixture == name)
        .map(|(fixture, air, revision)| (*fixture, *air, *revision))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown fixture family: {name}"),
            )
        })
}

#[cfg(not(target_os = "wasi"))]
fn main() -> io::Result<()> {
    let directory = env::args_os().nth(1).expect("fixture directory argument");
    let directory = Path::new(&directory);
    for (name, air, revision) in FIXTURES {
        let read = |kind| fs::read(directory.join(format!("{name}-{kind}.bin")));
        let proof = read("proof")?;
        let expected = read("expected")?;
        let wrong = read("wrong")?;
        let manifest = read("manifest")?;
        dispatch(
            *air,
            *revision,
            name,
            &proof,
            &expected,
            Some(&wrong),
            Some(&manifest),
        )?;
    }
    Ok(())
}

#[cfg(target_os = "wasi")]
fn main() -> io::Result<()> {
    let path = env::args()
        .nth(1)
        .unwrap_or_else(|| "/data/prf_unit.proof".to_string());
    let path = Path::new(&path);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "fixture path has no file name")
        })?;

    let (name, proof, expected, wrong, manifest) =
        if let Some(name) = file_name.strip_suffix("-proof.bin") {
            // Browser smoke naming: `<case>-proof.bin` with the public values
            // in `<case>-expected.bin` (not `<case>.public`).
            let read = |kind| fs::read(parent.join(format!("{name}-{kind}.bin")));
            (
                name,
                read("proof")?,
                read("expected")?,
                Some(read("wrong")?),
                Some(read("manifest")?),
            )
        } else if let Some(name) = file_name.strip_suffix(".proof") {
            (
                name,
                fs::read(path)?,
                fs::read(parent.join(format!("{name}.public")))?,
                None,
                None,
            )
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported fixture file name: {file_name}"),
            ));
        };
    let (_, air, revision) = fixture(name)?;
    dispatch(
        air,
        revision,
        name,
        &proof,
        &expected,
        wrong.as_deref(),
        manifest.as_deref(),
    )?;
    println!(
        "wasi {name}: PASS air={air} revision={revision} proof={} public={}",
        proof.len(),
        expected.len()
    );
    Ok(())
}
