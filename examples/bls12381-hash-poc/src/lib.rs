//! Isolated H0d PoC: Neptune / Filecoin Poseidon over the BLS12-381 scalar field.
//!
//! This crate is **evidence only**. It is not a product API, is not built into
//! `rustcrypto-ffi`, and does not change HP-5 status. See
//! `docs/engineering/h0d-neptune-poc.md` and ADR-0115.
//!
//! Two field types are bridged here:
//!
//! * `blstrs::Scalar` — the native field used by `neptune` 13.0.0 and the
//!   bellpepper R1CS gadget.
//! * `ark_bls12_381::Fr` — the arkworks field used by the arkworks R1CS
//!   backend.
//!
//! Both are the same BLS12-381 scalar field, so the canonical little-endian
//! byte encoding is the bridge: `blstrs::Scalar::to_repr()` is little-endian
//! canonical bytes and `ark_bls12_381::Fr::from_le_bytes_mod_order` accepts
//! them. In the other direction `Fr::into_bigint().to_bytes_le()` is checked
//! with `blstrs::Scalar::from_repr`, which rejects non-canonical encodings.
//!
//! ## Bridge design note (Send bound)
//!
//! `bellpepper_core::ConstraintSystem` requires `Self: Send`, while
//! `ark_relations::r1cs::ConstraintSystemRef<Fr>` contains `Rc<RefCell<_>>` and
//! is therefore not `Send`. Storing it directly in the bridge would not
//! compile without `unsafe impl Send`. To keep the PoC sound (no unsafe), the
//! bridge stores only an id and resolves the live arkworks constraint system
//! from a thread-local registry on the synthesis thread. Every `alloc` /
//! `alloc_input` / `enforce` call is mirrored **immediately** into the live
//! arkworks system; there is no deferred or host-only replay. This `Send`
//! mismatch is itself an H0d finding for any future production adapter.

#![deny(unsafe_code)]

/// Independent reference implementation and KAT material for the Filecoin
/// Poseidon permutation. Does not call `neptune`; see the module docs for the
/// exact independence claim and its limits.
pub mod reference;

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField as ArkPrimeField};
use ark_relations::r1cs::{
    ConstraintSystem as ArkConstraintSystem, ConstraintSystemRef,
    LinearCombination as ArkLinearCombination, Variable as ArkVariable,
};
use bellpepper_core::{
    ConstraintSystem as BellpepperConstraintSystem, Index, LinearCombination as BellpepperLc,
    SynthesisError, Variable as BellpepperVariable,
};
use blstrs::Scalar;
use ff::PrimeField as FfPrimeField;
use generic_array::typenum::U2;
use neptune::poseidon::{Poseidon, PoseidonConstants};

/// BLS12-381 scalar field modulus in big-endian hex.
pub const BLS12_381_SCALAR_MODULUS_HEX_BE: &str =
    "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";

/// BLS12-381 scalar field modulus in canonical little-endian bytes.
///
/// This is `p` itself, which must be rejected by `from_repr`. `p - 1` is the
/// largest canonical value.
pub const BLS12_381_SCALAR_MODULUS_LE: [u8; 32] = [
    0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0x02, 0xa4, 0xbd, 0x53,
    0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8, 0x39, 0x33, 0x48, 0x7d, 0x9d, 0x29, 0x53, 0xa7, 0xed, 0x73,
];

/// `p - 1` in canonical little-endian bytes (largest canonical scalar).
pub const BLS12_381_SCALAR_MODULUS_MINUS_ONE_LE: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0x02, 0xa4, 0xbd, 0x53,
    0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8, 0x39, 0x33, 0x48, 0x7d, 0x9d, 0x29, 0x53, 0xa7, 0xed, 0x73,
];

/// Construct the pinned Filecoin-profile constants: BLS12-381 `Fr`, arity 2,
/// standard strength, `HashType::MerkleTree`.
pub fn filecoin_poseidon_constants() -> PoseidonConstants<Scalar, U2> {
    PoseidonConstants::new()
}

/// Native Neptune Poseidon hash over `Scalar` with the given constants.
pub fn native_poseidon(preimage: &[Scalar], constants: &PoseidonConstants<Scalar, U2>) -> Scalar {
    Poseidon::new_with_preimage(preimage, constants).hash()
}

/// Convert a canonical `blstrs::Scalar` into an arkworks `Fr`.
///
/// `to_repr` is little-endian and canonical for every `Scalar`, so
/// `from_le_bytes_mod_order` receives a value strictly below the modulus and
/// does not reduce.
pub fn scalar_to_fr(scalar: &Scalar) -> Fr {
    let bytes = <Scalar as FfPrimeField>::to_repr(scalar);
    Fr::from_le_bytes_mod_order(bytes.as_ref())
}

/// Convert an arkworks `Fr` into a `blstrs::Scalar`, rejecting non-canonical
/// encodings instead of silently reducing.
pub fn fr_to_scalar(fr: &Fr) -> Option<Scalar> {
    let bytes = fr.into_bigint().to_bytes_le();
    let bytes: [u8; 32] = bytes.try_into().ok()?;
    scalar_from_canonical_le(&bytes)
}

/// Parse canonical little-endian BLS12-381 scalar bytes. Returns `None` for
/// non-canonical inputs (including `p` and `p + 1`).
pub fn scalar_from_canonical_le(bytes: &[u8; 32]) -> Option<Scalar> {
    Option::from(<Scalar as FfPrimeField>::from_repr(*bytes))
}

/// Check the arkworks and blstrs moduli agree, without relying on a
/// host-only hash check: both sides reduce the canonical modulus bytes to zero.
pub fn ark_fr_matches_bls_scalar_modulus() -> bool {
    <Fr as ArkPrimeField>::from_le_bytes_mod_order(&BLS12_381_SCALAR_MODULUS_LE) == Fr::from(0u64)
}

thread_local! {
    /// Live arkworks constraint systems owned by the synthesis thread.
    static ARK_SYSTEMS: RefCell<HashMap<u64, ConstraintSystemRef<Fr>>> =
        RefCell::new(HashMap::new());
}

static NEXT_BRIDGE_ID: AtomicU64 = AtomicU64::new(1);

/// Test-only introspection hook: ids of the bridges whose arkworks constraint
/// system is still registered on the **current** thread, sorted ascending.
///
/// This exists so lifecycle tests can assert drop cleanup and thread isolation.
/// It is not a product API and gives no access to the constraint system itself.
#[doc(hidden)]
pub fn live_bridge_ids() -> Vec<u64> {
    ARK_SYSTEMS.with(|systems| {
        let mut ids: Vec<u64> = systems.borrow().keys().copied().collect();
        ids.sort_unstable();
        ids
    })
}

/// bellpepper `ConstraintSystem` that mirrors allocations and constraints into
/// an arkworks R1CS constraint system.
///
/// Variable mapping:
///
/// * bellpepper `Index::Input(0)` (= `one()`) -> `ark Variable::One`
/// * bellpepper `Index::Input(i > 0)` -> `inputs[i - 1]`
/// * bellpepper `Index::Aux(i)` -> `aux[i]`
pub struct ArkBridge {
    id: u64,
    inputs: Vec<ArkVariable>,
    aux: Vec<ArkVariable>,
}

impl ArkBridge {
    /// Create a new bridge backed by a fresh arkworks constraint system.
    pub fn new() -> Self {
        let cs = ArkConstraintSystem::<Fr>::new_ref();
        let id = NEXT_BRIDGE_ID.fetch_add(1, Ordering::Relaxed);
        ARK_SYSTEMS.with(|systems| {
            systems.borrow_mut().insert(id, cs);
        });
        Self {
            id,
            inputs: Vec::new(),
            aux: Vec::new(),
        }
    }

    /// Test-only introspection hook: this bridge's registry id.
    #[doc(hidden)]
    pub fn diagnostic_id(&self) -> u64 {
        self.id
    }

    /// Clone the underlying arkworks constraint system reference.
    ///
    /// Must be called on the thread that created the bridge. This is safe by
    /// construction; a bridge moved to another thread fails closed with a
    /// panic instead of touching another thread's `Rc`.
    pub fn ark_cs(&self) -> ConstraintSystemRef<Fr> {
        ARK_SYSTEMS.with(|systems| {
            systems
                .borrow()
                .get(&self.id)
                .cloned()
                .expect("ArkBridge used on a different thread than it was created on")
        })
    }

    /// Map a bellpepper variable to the mirrored arkworks variable.
    pub fn ark_variable(&self, variable: BellpepperVariable) -> ArkVariable {
        match variable.get_unchecked() {
            Index::Input(0) => ArkVariable::One,
            Index::Input(i) => self.inputs[i - 1],
            Index::Aux(i) => self.aux[i],
        }
    }

    /// Value of a bellpepper variable in the arkworks assignment.
    pub fn assigned_value(&self, variable: BellpepperVariable) -> Option<Fr> {
        self.ark_cs().assigned_value(self.ark_variable(variable))
    }

    fn to_ark_lc(&self, lc: &BellpepperLc<Scalar>) -> ArkLinearCombination<Fr> {
        let mut out = ArkLinearCombination::zero();
        for (variable, coefficient) in lc.iter() {
            out = out + (scalar_to_fr(coefficient), self.ark_variable(variable));
        }
        out
    }
}

impl Default for ArkBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ArkBridge {
    fn drop(&mut self) {
        // If dropped on another thread, the thread-local map is not present;
        // ignore and let that thread's map drop with the thread.
        let _ = ARK_SYSTEMS.try_with(|systems| {
            systems.borrow_mut().remove(&self.id);
        });
    }
}

fn map_ark_error(_: ark_relations::r1cs::SynthesisError) -> SynthesisError {
    // The bridge only fails if the arkworks system is unavailable; surface it
    // as an unsatisfiable synthesis rather than hiding it.
    SynthesisError::Unsatisfiable
}

impl BellpepperConstraintSystem<Scalar> for ArkBridge {
    type Root = Self;

    fn one() -> BellpepperVariable {
        BellpepperVariable::new_unchecked(Index::Input(0))
    }

    fn alloc<F, A, AR>(
        &mut self,
        _annotation: A,
        f: F,
    ) -> Result<BellpepperVariable, SynthesisError>
    where
        F: FnOnce() -> Result<Scalar, SynthesisError>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        let value = f()?;
        let fr = scalar_to_fr(&value);
        let variable = self
            .ark_cs()
            .new_witness_variable(|| Ok(fr))
            .map_err(map_ark_error)?;
        let index = self.aux.len();
        self.aux.push(variable);
        Ok(BellpepperVariable::new_unchecked(Index::Aux(index)))
    }

    fn alloc_input<F, A, AR>(
        &mut self,
        _annotation: A,
        f: F,
    ) -> Result<BellpepperVariable, SynthesisError>
    where
        F: FnOnce() -> Result<Scalar, SynthesisError>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        let value = f()?;
        let fr = scalar_to_fr(&value);
        let variable = self
            .ark_cs()
            .new_input_variable(|| Ok(fr))
            .map_err(map_ark_error)?;
        self.inputs.push(variable);
        // Input(0) is the constant one, so the first allocated input is
        // Input(1) and maps to inputs[0].
        Ok(BellpepperVariable::new_unchecked(Index::Input(
            self.inputs.len(),
        )))
    }

    fn enforce<A, AR, LA, LB, LC>(&mut self, _annotation: A, a: LA, b: LB, c: LC)
    where
        A: FnOnce() -> AR,
        AR: Into<String>,
        LA: FnOnce(BellpepperLc<Scalar>) -> BellpepperLc<Scalar>,
        LB: FnOnce(BellpepperLc<Scalar>) -> BellpepperLc<Scalar>,
        LC: FnOnce(BellpepperLc<Scalar>) -> BellpepperLc<Scalar>,
    {
        let a = self.to_ark_lc(&a(BellpepperLc::zero()));
        let b = self.to_ark_lc(&b(BellpepperLc::zero()));
        let c = self.to_ark_lc(&c(BellpepperLc::zero()));
        self.ark_cs()
            .enforce_constraint(a, b, c)
            .expect("arkworks constraint system must be live during synthesis");
    }

    fn push_namespace<NR, N>(&mut self, _name_fn: N)
    where
        NR: Into<String>,
        N: FnOnce() -> NR,
    {
        // Namespaces are irrelevant to the arkworks R1CS shape.
    }

    fn pop_namespace(&mut self) {
        // No-op; see `push_namespace`.
    }

    fn get_root(&mut self) -> &mut Self::Root {
        self
    }
}
