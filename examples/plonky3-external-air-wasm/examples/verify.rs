//! Verify the Chromium Worker artifacts in the native registry.

use std::{env, fs, io, path::Path};

use plonky3_external_air::{
    deposit::DepositLike, deposit_v2::DepositV2, spend::Spend, spend_v2::SpendV2,
};
use rust_crypto_ffi::plonky3::application::{self, ApprovedAir};

fn verify<A: ApprovedAir>(directory: &Path, fixture: &str) -> io::Result<()> {
    let read = |kind| fs::read(directory.join(format!("{fixture}-{kind}.bin")));
    let proof = read("proof")?;
    let expected = read("expected")?;
    let wrong = read("wrong")?;
    let manifest = read("manifest")?;
    let descriptor = application::inspect::<A>().expect("registered fixture");
    assert_eq!(
        descriptor.manifest().unwrap(),
        manifest,
        "{fixture} manifest"
    );
    application::verify::<A>(&proof, &expected).expect("browser proof verifies natively");
    assert!(application::verify::<A>(&proof, &wrong).is_err());
    assert!(application::verify::<A>(&proof[..30], &expected).is_err());
    println!("{fixture}: native verify accepted Chromium proof and rejected negative cases");
    Ok(())
}

fn main() -> io::Result<()> {
    let directory = env::args_os().nth(1).expect("fixture directory argument");
    let directory = Path::new(&directory);
    verify::<DepositLike>(directory, "deposit")?;
    verify::<Spend>(directory, "spend")?;
    verify::<DepositV2>(directory, "deposit_v2")?;
    verify::<SpendV2>(directory, "spend_v2")
}
