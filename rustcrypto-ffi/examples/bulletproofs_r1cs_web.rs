#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

use rust_crypto_ffi::bulletproofs_r1cs::*;
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

fn status(error: Error) -> JsValue {
    JsValue::from(error as i32)
}

/// Best-effort zeroization that also runs when the operation returns early or
/// unwinds. Nothing here is ever logged: error paths only expose the numeric
/// status code.
struct Wipe<'a>(&'a mut [u8]);

impl Drop for Wipe<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[wasm_bindgen]
pub fn prove(
    circuit: &[u8],
    public: &[u8],
    witness: &mut [u8],
    context: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let witness = Wipe(witness);
    CircuitDefinition::from_bytes(circuit)
        .and_then(|circuit| circuit.prove(PublicInputs(public), Witness(&witness.0[..]), context))
        .map_err(status)
}

#[wasm_bindgen(js_name = proveWithBlindings)]
pub fn prove_with_blindings(
    circuit: &[u8],
    public: &[u8],
    witness: &mut [u8],
    blindings: &mut [u8],
    context: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let witness = Wipe(witness);
    let blindings = Wipe(blindings);
    CircuitDefinition::from_bytes(circuit)
        .and_then(|circuit| {
            circuit.prove_with_blindings(
                PublicInputs(public),
                Witness(&witness.0[..]),
                Blindings(&blindings.0[..]),
                context,
            )
        })
        .map_err(status)
}

#[wasm_bindgen]
pub fn verify(
    circuit: &[u8],
    public: &[u8],
    context: &[u8],
    proof: &[u8],
) -> Result<bool, JsValue> {
    CircuitDefinition::from_bytes(circuit)
        .and_then(|circuit| circuit.verify(PublicInputs(public), context, Proof(proof)))
        .map_err(status)
}

#[wasm_bindgen(js_name = verifyWithCommitments)]
pub fn verify_with_commitments(
    circuit: &[u8],
    public: &[u8],
    context: &[u8],
    proof: &[u8],
    expected: &[u8],
) -> Result<bool, JsValue> {
    CircuitDefinition::from_bytes(circuit)
        .and_then(|circuit| {
            circuit.verify_with_commitments(
                PublicInputs(public),
                context,
                Proof(proof),
                Commitments(expected),
            )
        })
        .map_err(status)
}

/// Returns the canonical 91-byte `BPR1I` inspect blob for a circuit artifact.
#[wasm_bindgen]
pub fn inspect(circuit: &[u8]) -> Result<Vec<u8>, JsValue> {
    CircuitDefinition::from_bytes(circuit)
        .map(|circuit| circuit.inspect().to_bytes())
        .map_err(status)
}

/// Returns the exact proof envelope size required for a circuit artifact.
#[wasm_bindgen(js_name = requiredProofLen)]
pub fn required_proof_len(circuit: &[u8]) -> Result<u32, JsValue> {
    CircuitDefinition::from_bytes(circuit)
        .map_err(status)
        .and_then(|circuit| u32::try_from(circuit.proof_len()).map_err(|_| status(Error::Limit)))
}

#[wasm_bindgen(js_name = proofCommitments)]
pub fn commitments(proof: &[u8]) -> Result<Vec<u8>, JsValue> {
    proof_commitments(Proof(proof))
        .map(|commitments| commitments.0.to_vec())
        .map_err(status)
}
