//! Prover-side host entropy and CSPRNG for the canonical Groth16/BLS12-381
//! prover. No circuit parser, synthesis, key format or verifier dependency.

use crate::RUSTCRYPTO_ERR_RANDOM_FAILED;
use rand_core::{CryptoRng, RngCore};

type Result<T> = core::result::Result<T, i32>;

/// ChaCha20 CSPRNG with zeroizing state. Use a fresh 256-bit host entropy seed.
pub struct ProverRng(chacha20::ChaCha20);

impl ProverRng {
    pub fn from_entropy(seed: &[u8; 32]) -> Self {
        use chacha20::cipher::KeyIvInit;
        Self(chacha20::ChaCha20::new(seed.into(), (&[0u8; 12]).into()))
    }
}

impl CryptoRng for ProverRng {}

impl RngCore for ProverRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest)
            .expect("ChaCha20 stream exhausted");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), rand_core::Error> {
        use chacha20::cipher::StreamCipher;
        dest.fill(0);
        self.0.try_apply_keystream(dest).map_err(|_| {
            rand_core::Error::from(
                core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap(),
            )
        })
    }
}

/// Host randomness callback: fill the entire requested buffer, return 0 on
/// success. Must use OS getrandom / Web Crypto. Deterministic callbacks are
/// test-only and must not be exposed to applications.
pub type RandomCallback = unsafe extern "C" fn(*mut u8, usize) -> i32;

pub(crate) fn host_rng(callback: Option<RandomCallback>) -> Result<ProverRng> {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    let callback = callback.ok_or(RUSTCRYPTO_ERR_RANDOM_FAILED)?;
    if unsafe { callback(seed.as_mut_ptr(), 32) } != 0 {
        return Err(RUSTCRYPTO_ERR_RANDOM_FAILED);
    }
    Ok(ProverRng::from_entropy(&seed))
}
