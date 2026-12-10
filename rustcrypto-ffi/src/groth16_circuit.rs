//! Curve-bound R1CS circuit IR for the Groth16/BLS12-381 profile.
//!
//! This is a **new** circuit version (`RCCIRB1\0`) and is not interchangeable
//! with the legacy BN254 `RCCIR01` format. Slot order and operation semantics
//! are part of the ABI:
//!
//! 1. public inputs (`public` slots),
//! 2. private witnesses (`private` slots),
//! 3. one result slot per operation, in order.
//!
//! Operations may only reference earlier slots. Constant values are canonical
//! 32-byte big-endian BLS12-381 `Fr` values.
//!
//! The profile has no hash gadget in its first revision (#123 is the shared
//! field/hash contract). `poseidon`, `merkle_root` and `prf` therefore return
//! [`RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE`] instead of silently producing a
//! different circuit. BN254 Poseidon parameters are never reused.

#![allow(dead_code)]

use crate::{RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA, RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE};
use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField};
use sha2::{Digest, Sha256};

pub const MAX_INPUTS: usize = 256;
pub const MAX_NODES: usize = 1024;
pub const MAX_CONSTRAINTS: usize = 32768;
pub const MAX_CIRCUIT_BYTES: usize = 65536;
pub const MAX_KEY_BYTES: usize = 16 * 1024 * 1024;
pub const CIRCUIT_MAGIC: &[u8; 8] = b"RCCIRB1\0";
/// Canonical big-endian scalar length for BLS12-381 `Fr`.
pub const FR_LEN: usize = 32;
/// Upstream canonical compressed G1 length.
pub const G1_COMPRESSED_LEN: usize = 48;
/// Upstream canonical compressed G2 length.
pub const G2_COMPRESSED_LEN: usize = 96;
/// Domain separation for the circuit digest. The digest binds the exact
/// canonical circuit bytes, including the profile marker and version fields.
pub const CIRCUIT_DIGEST_DOMAIN: &[u8] = b"RCG16B1-CIRC-v1\0";
pub const CIRCUIT_DIGEST_LEN: usize = 32;

pub type Result<T> = core::result::Result<T, i32>;
const INVALID: i32 = RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA;

/// Slot index in a circuit definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wire(pub u32);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Op {
    tag: u8,
    aux: u8,
    args: Vec<Wire>,
    constant: [u8; 32],
}

/// Versioned, witness-independent circuit definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Circuit {
    public: usize,
    private: usize,
    ops: Vec<Op>,
    cost: usize,
}

impl Circuit {
    pub fn new(public: usize, private: usize) -> Result<Self> {
        if public == 0 || public > MAX_INPUTS || private > MAX_INPUTS {
            return Err(INVALID);
        }
        Ok(Self {
            public,
            private,
            ops: vec![],
            cost: 0,
        })
    }

    pub fn public_count(&self) -> usize {
        self.public
    }

    pub fn private_count(&self) -> usize {
        self.private
    }

    pub fn public(&self, index: usize) -> Result<Wire> {
        if index >= self.public {
            return Err(INVALID);
        }
        Ok(Wire(index as u32))
    }

    pub fn private(&self, index: usize) -> Result<Wire> {
        if index >= self.private {
            return Err(INVALID);
        }
        Ok(Wire((self.public + index) as u32))
    }

    fn push(&mut self, tag: u8, aux: u8, args: &[Wire], constant: [u8; 32]) -> Result<Wire> {
        if tag == 4 {
            // Poseidon is not defined for this profile revision.
            return Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE);
        }
        let next = self.public + self.private + self.ops.len();
        if self.ops.len() >= MAX_NODES || args.iter().any(|w| w.0 as usize >= next) {
            return Err(INVALID);
        }
        let cost = match (tag, args.len(), aux) {
            (0, 0, 0) => {
                fr_from_be(&constant)?;
                1
            }
            (1 | 2 | 3, 2, 0) => 2,
            (5, 1, 1..=128) => 768,
            (6, 3, 0) => 6,
            _ => return Err(INVALID),
        };
        if self.cost + cost > MAX_CONSTRAINTS {
            return Err(INVALID);
        }
        self.cost += cost;
        self.ops.push(Op {
            tag,
            aux,
            args: args.to_vec(),
            constant,
        });
        Ok(Wire(next as u32))
    }

    pub fn constant(&mut self, value: [u8; 32]) -> Result<Wire> {
        self.push(0, 0, &[], value)
    }

    pub fn add(&mut self, a: Wire, b: Wire) -> Result<Wire> {
        self.push(1, 0, &[a, b], [0; 32])
    }

    pub fn mul(&mut self, a: Wire, b: Wire) -> Result<Wire> {
        self.push(2, 0, &[a, b], [0; 32])
    }

    pub fn equal(&mut self, a: Wire, b: Wire) -> Result<()> {
        self.push(3, 0, &[a, b], [0; 32])?;
        Ok(())
    }

    /// Hash gadgets are not part of profile revision 1.
    pub fn poseidon(&mut self, _inputs: &[Wire]) -> Result<Wire> {
        Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
    }

    pub fn range(&mut self, value: Wire, bits: u8) -> Result<()> {
        self.push(5, bits, &[value], [0; 32])?;
        Ok(())
    }

    /// Enforces selector in {0,1}; 1 selects `yes`, 0 selects `no`.
    pub fn select(&mut self, selector: Wire, yes: Wire, no: Wire) -> Result<Wire> {
        self.push(6, 0, &[selector, yes, no], [0; 32])
    }

    /// Each summand and each running sum is bounded, so field wraparound cannot
    /// satisfy the relation.
    pub fn bounded_sum(&mut self, values: &[Wire], bits: u8) -> Result<Wire> {
        if values.is_empty() {
            return Err(INVALID);
        }
        let mut sum = self.constant([0; 32])?;
        for &value in values {
            self.range(value, bits)?;
            sum = self.add(sum, value)?;
            self.range(sum, bits)?;
        }
        Ok(sum)
    }

    /// Hash-based Merkle paths are not part of profile revision 1.
    pub fn merkle_root(
        &mut self,
        _leaf: Wire,
        _siblings: &[Wire],
        _directions: &[Wire],
    ) -> Result<Wire> {
        Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
    }

    /// Domain-separated PRF is not part of profile revision 1.
    pub fn prf(&mut self, _domain: [u8; 32], _secret: Wire, _context: Wire) -> Result<Wire> {
        Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = CIRCUIT_MAGIC.to_vec();
        for n in [self.public, self.private, self.ops.len()] {
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        for op in &self.ops {
            out.extend_from_slice(&[op.tag, op.aux, op.args.len() as u8]);
            for arg in &op.args {
                out.extend_from_slice(&arg.0.to_be_bytes());
            }
            if op.tag == 0 {
                out.extend_from_slice(&op.constant);
            }
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CIRCUIT_BYTES {
            return Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA);
        }
        let mut r = Reader(bytes);
        if r.take(8)? != CIRCUIT_MAGIC {
            return Err(INVALID);
        }
        let mut circuit = Self::new(r.u32()?, r.u32()?)?;
        let count = r.u32()?;
        if count > MAX_NODES {
            return Err(INVALID);
        }
        for _ in 0..count {
            let header = r.take(3)?;
            let (tag, aux, n) = (header[0], header[1], header[2] as usize);
            if n > 3 {
                return Err(INVALID);
            }
            let mut args = Vec::with_capacity(n);
            for _ in 0..n {
                args.push(Wire(r.u32()? as u32));
            }
            let mut constant = [0; 32];
            if tag == 0 {
                constant.copy_from_slice(r.take(32)?);
            }
            circuit.push(tag, aux, &args, constant)?;
        }
        if !r.0.is_empty() {
            return Err(INVALID);
        }
        Ok(circuit)
    }

    /// SHA-256 over the fixed digest domain followed by the canonical circuit
    /// bytes. The value is bound to the circuit field and gadget revision
    /// because this IR only accepts BLS12-381 `Fr` and profile-revision-1 ops.
    pub fn digest(&self) -> [u8; CIRCUIT_DIGEST_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(CIRCUIT_DIGEST_DOMAIN);
        hasher.update(self.to_bytes());
        hasher.finalize().into()
    }

    pub(crate) fn ops(&self) -> &[Op] {
        &self.ops
    }
}

impl Op {
    pub(crate) fn tag(&self) -> u8 {
        self.tag
    }

    pub(crate) fn aux(&self) -> u8 {
        self.aux
    }

    pub(crate) fn args(&self) -> &[Wire] {
        &self.args
    }

    pub(crate) fn constant(&self) -> &[u8; 32] {
        &self.constant
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(INVALID);
        }
        let (out, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(out)
    }

    fn u32(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| INVALID)?) as usize)
    }
}

/// Parses a canonical 32-byte big-endian BLS12-381 `Fr` value.
///
/// Values greater than or equal to the modulus are rejected; they are never
/// reduced silently.
pub(crate) fn fr_from_be(bytes: &[u8]) -> Result<Fr> {
    if bytes.len() != 32 {
        return Err(crate::RUSTCRYPTO_ERR_INVALID_LENGTH);
    }
    let value = Fr::from_be_bytes_mod_order(bytes);
    if fr_to_be(&value) != bytes {
        return Err(crate::RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT);
    }
    Ok(value)
}

/// Encodes a BLS12-381 `Fr` as canonical 32-byte big-endian bytes.
pub(crate) fn fr_to_be(value: &Fr) -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = value.into_bigint().to_bytes_be();
    debug_assert!(bytes.len() <= 32);
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn circuit_roundtrip_and_digest_are_deterministic() {
        let mut circuit = Circuit::new(1, 1).unwrap();
        let secret = circuit.private(0).unwrap();
        let square = circuit.mul(secret, secret).unwrap();
        circuit.equal(square, circuit.public(0).unwrap()).unwrap();

        let bytes = circuit.to_bytes();
        let decoded = Circuit::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.to_bytes(), bytes);
        assert_eq!(decoded.digest(), circuit.digest());
        assert_eq!(&bytes[..8], CIRCUIT_MAGIC);
    }

    #[test]
    fn poseidon_and_hash_gadgets_are_explicitly_unsupported() {
        let mut circuit = Circuit::new(1, 1).unwrap();
        assert_eq!(
            circuit.poseidon(&[circuit.private(0).unwrap()]),
            Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
        );
        assert_eq!(
            circuit.merkle_root(
                circuit.private(0).unwrap(),
                &[circuit.private(0).unwrap()],
                &[circuit.public(0).unwrap()]
            ),
            Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
        );
        assert_eq!(
            circuit.prf(
                [0u8; 32],
                circuit.private(0).unwrap(),
                circuit.public(0).unwrap()
            ),
            Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
        );

        // A raw definition carrying the legacy Poseidon opcode is rejected by
        // the profile-revision-1 reader before any synthesis.
        let mut encoded = Circuit::new(1, 0).unwrap().to_bytes();
        // Replace the empty op count (last 4 bytes) with one poseidon op.
        let len = encoded.len();
        encoded[len - 4..].copy_from_slice(&1u32.to_be_bytes());
        encoded.extend_from_slice(&[4, 0, 0]);
        assert_eq!(
            Circuit::from_bytes(&encoded),
            Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
        );

        // Unknown opcodes are invalid data, not an unsupported capability.
        let mut unknown = Circuit::new(1, 0).unwrap().to_bytes();
        let len = unknown.len();
        unknown[len - 4..].copy_from_slice(&1u32.to_be_bytes());
        unknown.extend_from_slice(&[7, 0, 0]);
        assert_eq!(
            Circuit::from_bytes(&unknown),
            Err(crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
        );

        // The legacy BN254 container magic is never accepted by RCCIRB1.
        let mut legacy = b"RCCIR01\0".to_vec();
        legacy.extend_from_slice(&1u32.to_be_bytes()); // public slots
        legacy.extend_from_slice(&1u32.to_be_bytes()); // private slots
        legacy.extend_from_slice(&0u32.to_be_bytes()); // operations
        assert_eq!(
            Circuit::from_bytes(&legacy),
            Err(crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
        );
    }

    #[test]
    fn non_canonical_constant_is_rejected() {
        let mut circuit = Circuit::new(1, 0).unwrap();
        assert_eq!(
            circuit.constant([0xff; 32]),
            Err(crate::RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT)
        );
    }

    #[test]
    fn forward_references_and_trailing_bytes_are_rejected() {
        let circuit = Circuit::new(1, 0).unwrap();
        let value = circuit.private(0);
        assert_eq!(value, Err(INVALID));
        let mut bytes = Circuit::new(1, 0).unwrap().to_bytes();
        bytes.push(0);
        assert_eq!(Circuit::from_bytes(&bytes), Err(INVALID));
    }
}
