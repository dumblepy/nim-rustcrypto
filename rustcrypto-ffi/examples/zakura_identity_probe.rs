//! Cross-process identity probe for the Zakura public artifacts.
//!
//! ```bash
//! cd rustcrypto-ffi
//! cargo run --release --no-default-features --features zakura \
//!   --example zakura_identity_probe -- emit /tmp/zakura-id
//! cargo run --release --no-default-features --features zakura \
//!   --example zakura_identity_probe -- verify /tmp/zakura-id
//! ```
//!
//! `emit` writes only proof, instances, digest and public params artifacts; it
//! never writes a witness.  `verify` is intended to run in a fresh process and
//! pins params/VK digests, checks honest verification and negative paths.

use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::circuits::cubic_output;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::profile::{CIRCUIT_CUBIC, CIRCUIT_RANGE_U64};
use rust_crypto_ffi::zakura::registry::{
    DigestKind, digest_for_handle, encode_builtin_instances, load_params_artifact,
    params_artifact, prepare, prove, release, validate_params_artifact, verify_pinned,
};
use rust_crypto_ffi::zakura::ZakuraError;
use std::fs;
use std::path::Path;

type ProbeResult<T> = Result<T, String>;

fn err(error: ZakuraError) -> String {
    format!("{error:?}")
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[(byte >> 4) as usize]));
        out.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    out
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(input: &str) -> ProbeResult<Vec<u8>> {
    let bytes = input.trim().as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("hex length must be even".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "invalid hex digit".to_string())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "invalid hex digit".to_string())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn read_digest_file(path: &Path) -> ProbeResult<[u8; 32]> {
    let text = fs::read_to_string(path)
        .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
    let bytes = hex_decode(&text)?;
    bytes
        .try_into()
        .map_err(|_| format!("digest file {} is not 32 bytes", path.display()))
}

fn write_digest_file(path: &Path, digest: &[u8; 32]) -> ProbeResult<()> {
    fs::write(path, format!("{}\n", hex_encode(digest)))
        .map_err(|error| format!("failed to write {}: {error}", path.display()))
}

struct IdentityCase {
    name: &'static str,
    circuit_id: u32,
    witness: Vec<u8>,
    instances: Vec<u8>,
}

fn identity_cases() -> ProbeResult<Vec<IdentityCase>> {
    let k = 8;
    let cubic_x = Fp::from(3);
    let cubic_instances = encode_builtin_instances(CIRCUIT_CUBIC, 1, k, &[cubic_output(cubic_x)])
        .map_err(err)?;

    let amount = 1_234_567_890u64;
    let range_instances =
        encode_builtin_instances(CIRCUIT_RANGE_U64, 1, k, &[Fp::from(amount)]).map_err(err)?;

    Ok(vec![
        IdentityCase {
            name: "cubic",
            circuit_id: CIRCUIT_CUBIC,
            witness: encode_field(cubic_x).to_vec(),
            instances: cubic_instances,
        },
        IdentityCase {
            name: "range-u64",
            circuit_id: CIRCUIT_RANGE_U64,
            witness: amount.to_le_bytes().to_vec(),
            instances: range_instances,
        },
    ])
}

fn emit(dir: &Path) -> ProbeResult<()> {
    fs::create_dir_all(dir)
        .map_err(|error| format!("failed to create {}: {error}", dir.display()))?;
    for case in identity_cases()? {
        let handle = prepare(case.circuit_id, 1, 8).map_err(err)?;
        let outcome = (|| -> ProbeResult<()> {
            let vk_digest = digest_for_handle(handle, DigestKind::VerifyingKey).map_err(err)?;
            let params_digest = digest_for_handle(handle, DigestKind::Params).map_err(err)?;
            let proof = prove(handle, &case.witness, &case.instances).map_err(err)?;
            let verified = verify_pinned(handle, &vk_digest, &proof, &case.instances).map_err(err)?;
            if !verified {
                return Err(format!("{}: self verifyPinned returned false", case.name));
            }
            let artifact = params_artifact(8).map_err(err)?;
            let validated = validate_params_artifact(&artifact).map_err(err)?;
            if validated != params_digest {
                return Err(format!("{}: params artifact digest mismatch", case.name));
            }

            fs::write(dir.join(format!("{}.proof", case.name)), &proof)
                .map_err(|error| format!("failed to write proof: {error}"))?;
            fs::write(
                dir.join(format!("{}.instances", case.name)),
                &case.instances,
            )
            .map_err(|error| format!("failed to write instances: {error}"))?;
            write_digest_file(
                &dir.join(format!("{}.vkdigest", case.name)),
                &vk_digest,
            )?;
            write_digest_file(
                &dir.join(format!("{}.paramsdigest", case.name)),
                &params_digest,
            )?;
            fs::write(
                dir.join(format!("{}.params.artifact", case.name)),
                &artifact,
            )
            .map_err(|error| format!("failed to write params artifact: {error}"))?;
            Ok(())
        })();
        let released = release(handle).map_err(err);
        outcome?;
        released?;
        println!("emit {}: ok", case.name);
    }
    println!("emitted identity artifacts to {}", dir.display());
    Ok(())
}

fn verify(dir: &Path) -> ProbeResult<()> {
    for (name, circuit_id) in [("cubic", CIRCUIT_CUBIC), ("range-u64", CIRCUIT_RANGE_U64)] {
        let proof = fs::read(dir.join(format!("{name}.proof")))
            .map_err(|error| format!("failed to read {name} proof: {error}"))?;
        let instances = fs::read(dir.join(format!("{name}.instances")))
            .map_err(|error| format!("failed to read {name} instances: {error}"))?;
        let approved_vk_digest = read_digest_file(&dir.join(format!("{name}.vkdigest")))?;
        let approved_params_digest =
            read_digest_file(&dir.join(format!("{name}.paramsdigest")))?;
        let artifact = fs::read(dir.join(format!("{name}.params.artifact")))
            .map_err(|error| format!("failed to read {name} params artifact: {error}"))?;

        let loaded_digest =
            load_params_artifact(&artifact, &approved_params_digest).map_err(err)?;
        if loaded_digest != approved_params_digest {
            return Err(format!("{name}: loaded params digest mismatch"));
        }

        let handle = prepare(circuit_id, 1, 8).map_err(err)?;
        let outcome = (|| -> ProbeResult<()> {
            let handle_params = digest_for_handle(handle, DigestKind::Params).map_err(err)?;
            if handle_params != approved_params_digest {
                return Err(format!("{name}: prepared params digest mismatch"));
            }
            let handle_vk = digest_for_handle(handle, DigestKind::VerifyingKey).map_err(err)?;
            if handle_vk != approved_vk_digest {
                return Err(format!("{name}: prepared VK digest mismatch"));
            }
            let verified =
                verify_pinned(handle, &approved_vk_digest, &proof, &instances).map_err(err)?;
            if !verified {
                return Err(format!("{name}: honest proof did not verify"));
            }

            let mut tampered_proof = proof.clone();
            if tampered_proof.is_empty() {
                return Err(format!("{name}: empty proof"));
            }
            let last = tampered_proof.len() - 1;
            tampered_proof[last] ^= 1;
            match verify_pinned(handle, &approved_vk_digest, &tampered_proof, &instances) {
                Ok(false) => {}
                Ok(true) => return Err(format!("{name}: tampered proof accepted")),
                Err(error) => {
                    return Err(format!("{name}: tampered proof errored: {error:?}"));
                }
            }

            let mut tampered_artifact = artifact.clone();
            let last = tampered_artifact
                .len()
                .checked_sub(1)
                .ok_or_else(|| format!("{name}: empty params artifact"))?;
            tampered_artifact[last] ^= 1;
            if validate_params_artifact(&tampered_artifact).is_ok() {
                return Err(format!("{name}: tampered params artifact accepted by validate"));
            }
            if load_params_artifact(&tampered_artifact, &approved_params_digest).is_ok() {
                return Err(format!("{name}: tampered params artifact accepted by load"));
            }

            let mut wrong_expected = approved_params_digest;
            wrong_expected[0] ^= 1;
            if load_params_artifact(&artifact, &wrong_expected).is_ok() {
                return Err(format!(
                    "{name}: wrong expected params digest accepted"
                ));
            }
            Ok(())
        })();
        let released = release(handle).map_err(err);
        outcome?;
        released?;
        println!("verify {name}: ok");
    }
    println!("verified identity artifacts in {}", dir.display());
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.as_slice() {
        [_, command, dir] if command == "emit" => emit(Path::new(dir)),
        [_, command, dir] if command == "verify" => verify(Path::new(dir)),
        _ => Err("usage: zakura_identity_probe <emit|verify> <dir>".into()),
    };
    if let Err(error) = result {
        eprintln!("zakura_identity_probe: {error}");
        std::process::exit(1);
    }
}
