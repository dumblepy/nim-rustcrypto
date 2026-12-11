//! Canonical `RCCIRB2` circuit IR with hash opcodes.
//!
//! This is the only circuit format accepted by the Groth16/BLS12-381 profile.
//! The deleted revision-1 `RCCIRB1\0` format is never accepted.
//!
//! # Layout
//!
//! ```text
//! magic                8   "RCCIRB2\0"
//! public count         u32 big-endian
//! private count        u32 big-endian
//! operation count      u32 big-endian
//! operations[]         see below
//! ```
//!
//! Every operation is encoded as:
//!
//! ```text
//! tag                  u8
//! aux                  u8
//! argument count       u16 big-endian
//! arguments[]          u32 big-endian wire indices
//! constant             32 bytes (only for tag 0)
//! ```
//!
//! Slot order is public inputs, then private witnesses, then one result slot
//! per operation. Operations may only reference earlier slots. Constants are
//! canonical 32-byte big-endian BLS12-381 `Fr` values and are never reduced
//! modulo the field.
//!
//! # Opcodes
//!
//! | tag | meaning | arity | aux | cost |
//! |-----|---------|-------|-----|------|
//! | 0 | constant | 0 | 0 | 1 |
//! | 1 | add | 2 | 0 | 2 |
//! | 2 | mul | 2 | 0 | 2 |
//! | 3 | equal | 2 | 0 | 2 |
//! | 5 | range | 1 | 1..=128 | 768 |
//! | 6 | select | 3 | 0 | 6 |
//! | 7 | poseidon | 2 | hash profile | 234 |
//! | 8 | merkle32 | 65 | hash profile | 7584 |
//! | 9 | prf | 3 | hash profile | 237 |
//!
//! Tags 7, 8 and 9 execute the pinned Neptune / Filecoin Poseidon profile
//! (BLS12-381 `Fr`, `t = 3`, `R_F = 8`, `R_P = 55`, `alpha = 5`). Tags 7 and 8
//! use the Merkle domain tag `3`; tag 9 is the H3 keyed sponge. Their `aux`
//! byte must be [`HASH_PROFILE_AUX`]; any other selector is rejected as an
//! unsupported hash profile instead of silently using a different parameter
//! set. A single circuit therefore supports exactly one hash profile and
//! cannot mix profile selectors.
//!
//! `poseidon` takes exactly two wires and returns the constrained digest wire.
//! `merkle32` takes exactly 65 wires: the leaf, 32 siblings (`args[1..33]`)
//! and 32 direction bits (`args[33..65]`). Direction `0` means the current node
//! is the left input; direction `1` means it is the right input. Level 0 is
//! adjacent to the leaf.
//!
//! `prf` takes exactly three wires in the order `domain`, `key`, `context` and
//! returns the constrained keyed-sponge digest (`state[1]`). The capacity lane
//! is `key + CAP_TAG`; the key is a canonical `Fr` wire and is not restricted
//! in-circuit. A circuit carrying an unknown tag is rejected as invalid data.
//!
//! # Digest
//!
//! [`Circuit::digest`] is SHA-256 over [`CIRCUIT_DIGEST_DOMAIN`], the pinned
//! hash profile id and revision, and the canonical circuit bytes. The distinct
//! domain binds the revision and the selected hash profile, so an RCCIRB1
//! digest and an RCCIRB2 digest can never collide by construction.

#![allow(dead_code)]

use crate::{RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA, RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE};
use sha2::{Digest, Sha256};

pub use crate::groth16_bls12381_codec::{CIRCUIT_DIGEST_LEN, FR_LEN, MAX_INPUTS};
pub(crate) use crate::groth16_bls12381_codec::{fr_from_be, fr_to_be};
/// Maximum operation count.
pub const MAX_NODES: usize = 1024;
/// Conservative pre-synthesis constraint cap.
pub const MAX_CONSTRAINTS: usize = 32768;
/// Maximum canonical circuit byte length.
pub const MAX_CIRCUIT_BYTES: usize = 65536;
/// Maximum proving-key envelope length.
pub const MAX_KEY_BYTES: usize = 16 * 1024 * 1024;
/// Canonical circuit magic.
pub const CIRCUIT_MAGIC: &[u8; 8] = b"RCCIRB2\0";
/// Domain separation for the circuit digest. The domain names the revision and
/// the pinned hash profile, so it is disjoint from the deleted revision 1.
pub const CIRCUIT_DIGEST_DOMAIN: &[u8] = b"RCG16B2-CIRC-v1-neptune-filecoin-poseidon13\0";

/// Numeric identity of the pinned hash profile carried by the key envelope.
pub const HASH_PROFILE_ID: u32 = 1;
/// Revision of the pinned hash profile carried by the key envelope.
pub const HASH_PROFILE_REVISION: u32 = 1;
/// `aux` selector for tags 7 and 8 (Neptune / Filecoin Poseidon, revision 1).
pub const HASH_PROFILE_AUX: u8 = 1;

/// Poseidon preimage arity of the pinned profile.
pub const POSEIDON_ARITY: usize = 2;
/// Fixed Merkle depth of tag 8.
pub const MERKLE_DEPTH: usize = 32;
/// Tag-8 argument count: leaf + siblings + directions.
pub const MERKLE_ARGC: usize = 1 + MERKLE_DEPTH + MERKLE_DEPTH;
/// Constraint cost of one tag-7 operation (measured gadget core).
pub const POSEIDON_CONSTRAINTS: usize = 234;
/// Constraint cost of one tag-8 operation: 32 * (234 + 2) + 32 booleanity.
pub const MERKLE32_CONSTRAINTS: usize = MERKLE_DEPTH * (POSEIDON_CONSTRAINTS + 2) + MERKLE_DEPTH;
/// Tag-9 argument count: `domain`, `key`, `context`.
pub const PRF_ARGC: usize = 3;
/// Conservative cost of one tag-9 keyed-sponge PRF: `(8 * 3 + 55) * 3`.
///
/// The key-dependent capacity lane prevents the first-round constant folding
/// that saves three constraints for tag 7, so the measured gadget is exactly
/// this value.
pub const PRF_CONSTRAINTS: usize = 237;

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

/// Versioned, witness-independent canonical circuit definition.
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

    /// Accumulated conservative constraint cost of the operations added so far.
    pub fn estimated_constraints(&self) -> usize {
        self.cost
    }

    fn push(&mut self, tag: u8, aux: u8, args: &[Wire], constant: [u8; 32]) -> Result<Wire> {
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
            (7, POSEIDON_ARITY, HASH_PROFILE_AUX) => POSEIDON_CONSTRAINTS,
            (8, MERKLE_ARGC, HASH_PROFILE_AUX) => MERKLE32_CONSTRAINTS,
            (9, PRF_ARGC, HASH_PROFILE_AUX) => PRF_CONSTRAINTS,
            // A hash opcode that names a different (or duplicated) profile is
            // an unsupported capability, not an unknown operation.
            (7 | 8 | 9, _, _) => return Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE),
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

    pub fn range(&mut self, value: Wire, bits: u8) -> Result<()> {
        self.push(5, bits, &[value], [0; 32])?;
        Ok(())
    }

    /// Enforces selector in {0,1}; 1 selects `yes`, 0 selects `no`.
    pub fn select(&mut self, selector: Wire, yes: Wire, no: Wire) -> Result<Wire> {
        self.push(6, 0, &[selector, yes, no], [0; 32])
    }

    /// Each summand and each running sum is range constrained, so field
    /// wraparound cannot satisfy the relation. A failed composite operation
    /// leaves the builder unchanged.
    pub fn bounded_sum(&mut self, values: &[Wire], bits: u8) -> Result<Wire> {
        let next = self.public + self.private + self.ops.len();
        if values.is_empty()
            || !(1..=128).contains(&bits)
            || values.iter().any(|wire| wire.0 as usize >= next)
        {
            return Err(INVALID);
        }
        let original_len = self.ops.len();
        let original_cost = self.cost;
        let result = (|| {
            let mut sum = self.constant([0; 32])?;
            for &value in values {
                self.range(value, bits)?;
                sum = self.add(sum, value)?;
                self.range(sum, bits)?;
            }
            Ok(sum)
        })();
        if result.is_err() {
            self.ops.truncate(original_len);
            self.cost = original_cost;
        }
        result
    }

    /// Constrained pinned-profile Poseidon hash of exactly two wires.
    pub fn poseidon(&mut self, inputs: [Wire; POSEIDON_ARITY]) -> Result<Wire> {
        self.push(7, HASH_PROFILE_AUX, &inputs, [0; 32])
    }

    /// Constrained fixed-depth-32 Merkle root.
    ///
    /// `siblings` and `directions` must both have exactly [`MERKLE_DEPTH`]
    /// entries; `directions[i] == 0` places the current node on the left.
    pub fn merkle_root32(
        &mut self,
        leaf: Wire,
        siblings: &[Wire],
        directions: &[Wire],
    ) -> Result<Wire> {
        if siblings.len() != MERKLE_DEPTH || directions.len() != MERKLE_DEPTH {
            return Err(INVALID);
        }
        let mut args = Vec::with_capacity(MERKLE_ARGC);
        args.push(leaf);
        args.extend_from_slice(siblings);
        args.extend_from_slice(directions);
        self.push(8, HASH_PROFILE_AUX, &args, [0; 32])
    }

    /// Constrained H3 keyed-sponge PRF: `prf(domain, key, context)`.
    ///
    /// The capacity lane is `key + CAP_TAG`, the rate lanes are `domain` and
    /// `context`, and the result is the constrained `state[1]` of one pinned
    /// permutation. The key is an ordinary canonical `Fr` wire; the high-level
    /// zero/negative-capacity-tag key policy is a caller concern.
    pub fn prf(&mut self, domain: Wire, key: Wire, context: Wire) -> Result<Wire> {
        self.push(9, HASH_PROFILE_AUX, &[domain, key, context], [0; 32])
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = CIRCUIT_MAGIC.to_vec();
        for n in [self.public, self.private, self.ops.len()] {
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        for op in &self.ops {
            out.extend_from_slice(&[op.tag, op.aux]);
            out.extend_from_slice(&(op.args.len() as u16).to_be_bytes());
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
            return Err(INVALID);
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
            let tag = r.u8()?;
            let aux = r.u8()?;
            let argc = r.u16()? as usize;
            let expected = match tag {
                0 => 0,
                1 | 2 | 3 => 2,
                5 => 1,
                6 => 3,
                7 => POSEIDON_ARITY,
                8 => MERKLE_ARGC,
                9 => PRF_ARGC,
                _ => return Err(INVALID),
            };
            if argc != expected {
                return Err(INVALID);
            }
            let mut args = Vec::with_capacity(argc);
            for _ in 0..argc {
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

    /// SHA-256 over the canonical digest domain, the pinned hash profile
    /// id/revision and the canonical bytes.
    pub fn digest(&self) -> [u8; CIRCUIT_DIGEST_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(CIRCUIT_DIGEST_DOMAIN);
        hasher.update(HASH_PROFILE_ID.to_be_bytes());
        hasher.update(HASH_PROFILE_REVISION.to_be_bytes());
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

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().map_err(|_| INVALID)?,
        ))
    }

    fn u32(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| INVALID)?) as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::Fr;

    fn header(public: u32, private: u32, ops: u32) -> Vec<u8> {
        let mut bytes = CIRCUIT_MAGIC.to_vec();
        bytes.extend_from_slice(&public.to_be_bytes());
        bytes.extend_from_slice(&private.to_be_bytes());
        bytes.extend_from_slice(&ops.to_be_bytes());
        bytes
    }

    fn canonical(value: u64) -> [u8; 32] {
        fr_to_be(&Fr::from(value))
    }

    #[test]
    fn circuit_roundtrip_and_digest_are_deterministic() {
        let mut circuit = Circuit::new(1, 2).unwrap();
        let a = circuit.private(0).unwrap();
        let b = circuit.private(1).unwrap();
        let five = circuit.constant(canonical(5)).unwrap();
        let sum = circuit.add(a, b).unwrap();
        let product = circuit.mul(sum, five).unwrap();
        let hash = circuit.poseidon([product, b]).unwrap();
        circuit.equal(hash, circuit.public(0).unwrap()).unwrap();

        let bytes = circuit.to_bytes();
        let decoded = Circuit::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, circuit);
        assert_eq!(decoded.to_bytes(), bytes);
        assert_eq!(decoded.digest(), circuit.digest());
        assert_eq!(&bytes[..8], CIRCUIT_MAGIC);
        assert_eq!(circuit.estimated_constraints(), 1 + 2 + 2 + 234 + 2);
    }

    #[test]
    fn merkle32_roundtrip_and_op_layout() {
        let mut circuit = Circuit::new(1, 65).unwrap();
        let leaf = circuit.private(0).unwrap();
        let siblings: Vec<_> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
        let directions: Vec<_> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
        let root = circuit.merkle_root32(leaf, &siblings, &directions).unwrap();
        circuit.equal(root, circuit.public(0).unwrap()).unwrap();

        let bytes = circuit.to_bytes();
        // Header (8 + 4 + 4 + 4) + tag/aux/argc (1 + 1 + 2) + 65 args,
        // followed by the equal operation (tag/aux/argc + 2 args).
        assert_eq!(20 + 4 + 65 * 4 + 12, bytes.len());
        assert_eq!(&bytes[20..22], &[8, HASH_PROFILE_AUX]);
        assert_eq!(&bytes[22..24], &(MERKLE_ARGC as u16).to_be_bytes());

        let decoded = Circuit::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, circuit);
        assert_eq!(decoded.digest(), circuit.digest());
        assert_eq!(circuit.estimated_constraints(), MERKLE32_CONSTRAINTS + 2);
    }

    #[test]
    fn prf_roundtrip_and_op_layout() {
        let mut circuit = Circuit::new(1, 3).unwrap();
        let domain = circuit.private(0).unwrap();
        let key = circuit.private(1).unwrap();
        let context = circuit.private(2).unwrap();
        let digest = circuit.prf(domain, key, context).unwrap();
        circuit.equal(digest, circuit.public(0).unwrap()).unwrap();

        assert_eq!(PRF_ARGC, 3);
        assert_eq!(PRF_CONSTRAINTS, 237);
        assert_eq!(circuit.estimated_constraints(), PRF_CONSTRAINTS + 2);

        let bytes = circuit.to_bytes();
        // Header (20) + tag/aux/argc (4) + 3 args (12) + equal op (12).
        assert_eq!(20 + 4 + 3 * 4 + 12, bytes.len());
        assert_eq!(&bytes[20..22], &[9, HASH_PROFILE_AUX]);
        assert_eq!(&bytes[22..24], &(PRF_ARGC as u16).to_be_bytes());

        let decoded = Circuit::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, circuit);
        assert_eq!(decoded.digest(), circuit.digest());
    }

    #[test]
    fn digest_domain_is_separate_from_revision1() {
        // Frozen empty v1 circuit bytes, not a dependency on the old parser.
        let mut legacy = b"RCCIRB1\0".to_vec();
        legacy.extend_from_slice(&1u32.to_be_bytes());
        legacy.extend_from_slice(&0u32.to_be_bytes());
        legacy.extend_from_slice(&0u32.to_be_bytes());
        let mut hasher = Sha256::new();
        hasher.update(b"RCG16B1-CIRC-v1\0");
        hasher.update(&legacy);
        let legacy_digest: [u8; 32] = hasher.finalize().into();
        let v2 = Circuit::new(1, 0).unwrap();
        assert_ne!(legacy_digest, v2.digest());
        assert_eq!(Circuit::from_bytes(&legacy), Err(INVALID));
    }

    #[test]
    fn wrong_arity_and_unknown_tags_are_rejected() {
        // Poseidon with argc 3 is rejected before any argument is read.
        let mut wrong_arity = header(1, 1, 1);
        wrong_arity.extend_from_slice(&[7, HASH_PROFILE_AUX]);
        wrong_arity.extend_from_slice(&3u16.to_be_bytes());
        for index in 0..3u32 {
            wrong_arity.extend_from_slice(&index.to_be_bytes());
        }
        assert_eq!(Circuit::from_bytes(&wrong_arity), Err(INVALID));

        // Merkle with the wrong argument count.
        let mut wrong_merkle = header(1, 1, 1);
        wrong_merkle.extend_from_slice(&[8, HASH_PROFILE_AUX]);
        wrong_merkle.extend_from_slice(&64u16.to_be_bytes());
        for index in 0..64u32 {
            wrong_merkle.extend_from_slice(&index.to_be_bytes());
        }
        assert_eq!(Circuit::from_bytes(&wrong_merkle), Err(INVALID));

        // The deleted revision-1 Poseidon tag (4) is not an RCCIRB2 opcode.
        let mut legacy_tag = header(1, 1, 1);
        legacy_tag.extend_from_slice(&[4, 0, 0, 0]);
        assert_eq!(Circuit::from_bytes(&legacy_tag), Err(INVALID));

        // PRF with the wrong argument count or profile selector is rejected.
        for (argc, aux) in [(2u16, HASH_PROFILE_AUX), (4, HASH_PROFILE_AUX), (3, 0)] {
            let mut wrong_prf = header(1, 3, 1);
            wrong_prf.extend_from_slice(&[9, aux]);
            wrong_prf.extend_from_slice(&argc.to_be_bytes());
            for index in 0..argc {
                wrong_prf.extend_from_slice(&(index as u32).to_be_bytes());
            }
            let expected = if aux == HASH_PROFILE_AUX {
                Err(INVALID)
            } else {
                Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
            };
            assert_eq!(Circuit::from_bytes(&wrong_prf), expected);
        }

        // An unknown tag is invalid data.
        let mut unknown = header(1, 1, 1);
        unknown.extend_from_slice(&[10, 0, 0, 0]);
        assert_eq!(Circuit::from_bytes(&unknown), Err(INVALID));

        // The builder also rejects the wrong Merkle slice lengths.
        let mut circuit = Circuit::new(1, 65).unwrap();
        let leaf = circuit.private(0).unwrap();
        let siblings: Vec<_> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
        let directions: Vec<_> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
        assert_eq!(
            circuit.merkle_root32(leaf, &siblings[..31], &directions),
            Err(INVALID)
        );
        assert_eq!(
            circuit.merkle_root32(leaf, &siblings, &directions[..31]),
            Err(INVALID)
        );
    }

    #[test]
    fn invalid_hash_profile_selector_is_rejected() {
        let mut bytes = header(1, 1, 1);
        bytes.extend_from_slice(&[7, 2]);
        bytes.extend_from_slice(&2u16.to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&1u32.to_be_bytes());
        assert_eq!(
            Circuit::from_bytes(&bytes),
            Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
        );

        // Zero is also not the pinned selector.
        let mut zero = header(1, 1, 1);
        zero.extend_from_slice(&[8, 0]);
        zero.extend_from_slice(&(MERKLE_ARGC as u16).to_be_bytes());
        for _ in 0..MERKLE_ARGC {
            zero.extend_from_slice(&0u32.to_be_bytes());
        }
        assert_eq!(
            Circuit::from_bytes(&zero),
            Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
        );
    }

    #[test]
    fn forward_references_non_canonical_constants_and_trailing_bytes_are_rejected() {
        // public=1, private=1 => first result slot is 2. Referencing 2 is a
        // forward reference.
        let mut forward = header(1, 1, 1);
        forward.extend_from_slice(&[1, 0]);
        forward.extend_from_slice(&2u16.to_be_bytes());
        forward.extend_from_slice(&0u32.to_be_bytes());
        forward.extend_from_slice(&2u32.to_be_bytes());
        assert_eq!(Circuit::from_bytes(&forward), Err(INVALID));

        let mut constant = header(1, 0, 1);
        constant.extend_from_slice(&[0, 0]);
        constant.extend_from_slice(&0u16.to_be_bytes());
        constant.extend_from_slice(&[0xff; 32]);
        assert_eq!(
            Circuit::from_bytes(&constant),
            Err(crate::RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT)
        );

        let mut trailing = Circuit::new(1, 0).unwrap().to_bytes();
        trailing.push(0);
        assert_eq!(Circuit::from_bytes(&trailing), Err(INVALID));

        // Revision 1 and legacy BN254 magics are never accepted.
        let mut revision1 = b"RCCIRB1\0".to_vec();
        revision1.extend_from_slice(&1u32.to_be_bytes());
        revision1.extend_from_slice(&0u32.to_be_bytes());
        revision1.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(Circuit::from_bytes(&revision1), Err(INVALID));

        let mut legacy_bn254 = b"RCCIR01\0".to_vec();
        legacy_bn254.extend_from_slice(&1u32.to_be_bytes());
        legacy_bn254.extend_from_slice(&0u32.to_be_bytes());
        legacy_bn254.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(Circuit::from_bytes(&legacy_bn254), Err(INVALID));
    }

    #[test]
    fn bounded_sum_is_transactional_and_rejects_forward_wires() {
        let mut circuit = Circuit::new(1, 2).unwrap();
        let a = circuit.private(0).unwrap();
        let b = circuit.private(1).unwrap();
        let before = circuit.clone();
        assert_eq!(circuit.bounded_sum(&[], 8), Err(INVALID));
        assert_eq!(circuit.bounded_sum(&[a], 0), Err(INVALID));
        assert_eq!(circuit.bounded_sum(&[a, Wire(3)], 8), Err(INVALID));
        assert_eq!(circuit.bounded_sum(&[a; 32], 8), Err(INVALID));
        assert_eq!(circuit, before);
        let sum = circuit.bounded_sum(&[a, b], 8).unwrap();
        circuit.equal(sum, circuit.public(0).unwrap()).unwrap();
        assert_eq!(circuit.estimated_constraints(), 1 + 2 * (768 + 2 + 768) + 2);
        assert_eq!(Circuit::from_bytes(&circuit.to_bytes()).unwrap(), circuit);
    }

    #[test]
    fn node_and_constraint_caps_are_enforced() {
        // Operation count above MAX_NODES is rejected from the header.
        let too_many = header(1, 0, (MAX_NODES + 1) as u32);
        assert_eq!(Circuit::from_bytes(&too_many), Err(INVALID));

        // Four Merkle32 operations fit the 32768 constraint cap; the fifth
        // exceeds it and is rejected by the builder.
        let mut circuit = Circuit::new(1, 65).unwrap();
        let leaf = circuit.private(0).unwrap();
        let siblings: Vec<_> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
        let directions: Vec<_> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
        for _ in 0..4 {
            circuit.merkle_root32(leaf, &siblings, &directions).unwrap();
        }
        assert_eq!(circuit.estimated_constraints(), 4 * MERKLE32_CONSTRAINTS);
        assert_eq!(
            circuit.merkle_root32(leaf, &siblings, &directions),
            Err(INVALID)
        );
    }
}
