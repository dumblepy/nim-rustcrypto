//! C ABI for leanVM recursive signature aggregation.
//!
//! Every exported symbol lives in this file (the archive provenance rule in
//! `tools/archives.json` assigns `rustcrypto_lean_vm_*` to this object). The
//! upstream prover is expensive, so the raw entry points are intentionally
//! conservative:
//!
//! - raw signatures are parsed from packed records and verified *before* any
//!   proving work starts;
//! - claims are canonicalized (sorted by public key, then message, deduplicated)
//!   before they are compared with a proof;
//! - proofs and claim lists are bounded in length and count;
//! - handles are tracked in a global registry, so a destroyed or forged handle
//!   returns `RUSTCRYPTO_ERR_INVALID_PARAMETER` instead of dereferencing freed
//!   or foreign memory.
//!
//! Profile/version: see the module documentation in `mod.rs`. Upstream proof
//! bytes carry no profile/version tag, so only the pinned profile is accepted;
//! this module documents that limitation rather than pretending to check bytes
//! that do not exist.

use crate::aead_common::{optional_input, output_buffer};
use crate::{
    LEAN_VM_MAX_CHILDREN, LEAN_VM_MAX_CLAIMS, LEAN_VM_MAX_PROOF_LEN,
    RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
    RUSTCRYPTO_ERR_INVALID_SIGNATURE, RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
    RUSTCRYPTO_ERR_NULL_OUTPUT, RUSTCRYPTO_ERR_RESOURCE_LIMIT, RUSTCRYPTO_ERR_VERIFICATION_FAILED,
    RUSTCRYPTO_OK,
};
use core::ffi::c_int;
use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature};
use lean_vm::{AggregateClaims, AggregateProof, OutputClaims, PROTOCOL_VERSION};
use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;

/// Claim record: `public_key[32] || message[32]`.
const CLAIM_RECORD_LEN: usize = 32 + 32;
/// Raw leanXMSS signed record: `public_key[32] || message[32] || signature[2404]`.
const XMSS_RECORD_LEN: usize = 32 + 32 + 2404;
/// Raw leanSPHINCS signed record: `public_key[32] || message[32] || signature[7740]`.
const SPHINCS_RECORD_LEN: usize = 32 + 32 + 7740;
/// Reed-Solomon code rate exponent used by the upstream Rust bindings. A higher
/// value makes a smaller proof but slower proving.
const LOG_INV_RATE: usize = 2;

/// An opaque proof handle owned by Rust and referenced from Nim only by
/// address. It is stored in [`REGISTRY`] for its whole lifetime.
pub struct LeanVmProofHandle {
    claims: AggregateClaims,
    proof: AggregateProof,
    /// A handle produced by `aggregate`, `merge`, or a successful
    /// `from_bytes`. Only verified handles may be used as merge children.
    verified: bool,
}

/// Live handles, keyed by their stable box address. A linear scan is fine: one
/// process holds a handful of aggregates, and this serializes lifetime changes
/// against in-flight reads.
static REGISTRY: Mutex<Vec<(usize, Box<LeanVmProofHandle>)>> = Mutex::new(Vec::new());

/// Thread count requested at setup, or `None` before the lazy initialization.
/// `Some(0)` means "one per physical core", the upstream default.
static CONFIGURED_THREADS: Mutex<Option<usize>> = Mutex::new(None);

fn registry() -> std::sync::MutexGuard<'static, Vec<(usize, Box<LeanVmProofHandle>)>> {
    REGISTRY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn configured_threads() -> std::sync::MutexGuard<'static, Option<usize>> {
    CONFIGURED_THREADS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn insert_handle(handle: LeanVmProofHandle) -> *mut LeanVmProofHandle {
    let mut boxed = Box::new(handle);
    let address = (&mut *boxed) as *mut LeanVmProofHandle;
    registry().push((address as usize, boxed));
    address
}

/// Runs `read` under the registry lock, rejecting null and unknown handles.
fn with_handle<R>(
    handle: *mut LeanVmProofHandle,
    read: impl FnOnce(&LeanVmProofHandle) -> R,
) -> Result<R, c_int> {
    if handle.is_null() {
        return Err(RUSTCRYPTO_ERR_INVALID_PARAMETER);
    }
    let guard = registry();
    let entry = guard
        .iter()
        .find(|(address, _)| *address == handle as usize)
        .ok_or(RUSTCRYPTO_ERR_INVALID_PARAMETER)?;
    Ok(read(entry.1.as_ref()))
}

/// Collects verified children as owned `(claims, proof)` pairs. The registry
/// lock is released before proving starts.
fn collect_children(
    children: *const *mut LeanVmProofHandle,
    child_count: usize,
) -> Result<Vec<(AggregateClaims, AggregateProof)>, c_int> {
    if child_count > LEAN_VM_MAX_CHILDREN {
        return Err(RUSTCRYPTO_ERR_RESOURCE_LIMIT);
    }
    if child_count == 0 {
        return Ok(Vec::new());
    }
    if children.is_null() {
        return Err(RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA);
    }
    let children = unsafe { core::slice::from_raw_parts(children, child_count) };
    let guard = registry();
    let mut out = Vec::with_capacity(child_count);
    for &child in children {
        if child.is_null() {
            return Err(RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA);
        }
        let entry = guard
            .iter()
            .find(|(address, _)| *address == child as usize)
            .ok_or(RUSTCRYPTO_ERR_INVALID_PARAMETER)?;
        if !entry.1.verified {
            return Err(RUSTCRYPTO_ERR_INVALID_PARAMETER);
        }
        out.push((entry.1.claims.clone(), entry.1.proof.clone()));
    }
    Ok(out)
}

/// Reads `count * record_len` raw bytes. A zero count accepts a null pointer;
/// a non-zero count with a null pointer is rejected before any slicing.
fn read_records<'a>(
    pointer: *const u8,
    count: usize,
    record_len: usize,
) -> Result<&'a [u8], c_int> {
    if count == 0 {
        return Ok(&[]);
    }
    if pointer.is_null() {
        return Err(RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA);
    }
    let len = count
        .checked_mul(record_len)
        .ok_or(RUSTCRYPTO_ERR_RESOURCE_LIMIT)?;
    Ok(unsafe { core::slice::from_raw_parts(pointer, len) })
}

fn claim_from_record(record: &[u8]) -> ([u8; 32], [u8; 32]) {
    let key: [u8; 32] = record[..32].try_into().expect("checked claim record width");
    let message: [u8; 32] = record[32..64]
        .try_into()
        .expect("checked claim record width");
    (key, message)
}

fn parse_xmss_claims(records: &[u8]) -> Vec<(LeanXmssPublicKey, [u8; 32])> {
    records
        .chunks_exact(CLAIM_RECORD_LEN)
        .map(|record| {
            let (key, message) = claim_from_record(record);
            (LeanXmssPublicKey::from_bytes(&key), message)
        })
        .collect()
}

fn parse_sphincs_claims(records: &[u8]) -> Vec<(LeanSphincsPublicKey, [u8; 32])> {
    records
        .chunks_exact(CLAIM_RECORD_LEN)
        .map(|record| {
            let (key, message) = claim_from_record(record);
            (LeanSphincsPublicKey::from_bytes(&key), message)
        })
        .collect()
}

fn parse_xmss_records(records: &[u8]) -> Vec<(LeanXmssPublicKey, [u8; 32], LeanXmssSignature)> {
    records
        .chunks_exact(XMSS_RECORD_LEN)
        .map(|record| {
            let key: [u8; 32] = record[..32].try_into().expect("checked xmss record width");
            let message: [u8; 32] = record[32..64]
                .try_into()
                .expect("checked xmss record width");
            let signature: [u8; 2404] = record[64..].try_into().expect("checked xmss record width");
            (
                LeanXmssPublicKey::from_bytes(&key),
                message,
                LeanXmssSignature::from_bytes(&signature),
            )
        })
        .collect()
}

fn parse_sphincs_records(
    records: &[u8],
) -> Vec<(LeanSphincsPublicKey, [u8; 32], LeanSphincsSignature)> {
    records
        .chunks_exact(SPHINCS_RECORD_LEN)
        .map(|record| {
            let key: [u8; 32] = record[..32]
                .try_into()
                .expect("checked sphincs record width");
            let message: [u8; 32] = record[32..64]
                .try_into()
                .expect("checked sphincs record width");
            let signature: [u8; 7740] = record[64..]
                .try_into()
                .expect("checked sphincs record width");
            (
                LeanSphincsPublicKey::from_bytes(&key),
                message,
                LeanSphincsSignature::from_bytes(&signature),
            )
        })
        .collect()
}

/// Builds the exact statement a proof must attest: both lists sorted by public
/// key then message, with duplicate claims collapsed.
fn parse_expected_claims(
    xmss_claims: *const u8,
    xmss_count: usize,
    sphincs_claims: *const u8,
    sphincs_count: usize,
) -> Result<AggregateClaims, c_int> {
    let total = xmss_count
        .checked_add(sphincs_count)
        .ok_or(RUSTCRYPTO_ERR_RESOURCE_LIMIT)?;
    if total > LEAN_VM_MAX_CLAIMS {
        return Err(RUSTCRYPTO_ERR_RESOURCE_LIMIT);
    }
    let xmss_bytes = read_records(xmss_claims, xmss_count, CLAIM_RECORD_LEN)?;
    let sphincs_bytes = read_records(sphincs_claims, sphincs_count, CLAIM_RECORD_LEN)?;

    let mut lean_xmss = parse_xmss_claims(xmss_bytes);
    let mut lean_sphincs = parse_sphincs_claims(sphincs_bytes);
    lean_xmss.sort_unstable();
    lean_xmss.dedup();
    lean_sphincs.sort_unstable();
    lean_sphincs.dedup();

    Ok(AggregateClaims {
        lean_xmss,
        lean_sphincs,
        da_commitment: None,
    })
}

/// First call wins. `threads = 0` means one per physical core. The upstream
/// prover panics if the pool already runs with a different count, so the
/// configured count is tracked here and mismatches are rejected first.
fn setup_impl(threads: usize) -> c_int {
    let mut configured = configured_threads();
    if let Some(running) = *configured {
        return if running == threads {
            RUSTCRYPTO_OK
        } else {
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        };
    }
    let max = std::thread::available_parallelism().map_or(1, usize::from);
    if threads > max {
        return RUSTCRYPTO_ERR_INVALID_PARAMETER;
    }
    lean_vm::setup(threads);
    *configured = Some(threads);
    RUSTCRYPTO_OK
}

/// Lazily performs the process-wide upstream setup on the first operation that
/// needs the aggregation guest (aggregate, verify, from_bytes).
fn ensure_setup() -> Result<(), c_int> {
    let mut configured = configured_threads();
    if configured.is_none() {
        lean_vm::setup(0);
        *configured = Some(0);
    }
    Ok(())
}

fn proof_input<'a>(proof: *const u8, proof_len: usize) -> Result<&'a [u8], c_int> {
    if proof_len == 0 {
        return Err(RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT);
    }
    if proof_len > LEAN_VM_MAX_PROOF_LEN {
        return Err(RUSTCRYPTO_ERR_RESOURCE_LIMIT);
    }
    optional_input(proof, proof_len).map_err(|_| RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA)
}

fn verified_handle_from_bytes(
    proof: *const u8,
    proof_len: usize,
    xmss_claims: *const u8,
    xmss_count: usize,
    sphincs_claims: *const u8,
    sphincs_count: usize,
) -> Result<LeanVmProofHandle, c_int> {
    let proof_bytes = proof_input(proof, proof_len)?;
    let claims = parse_expected_claims(xmss_claims, xmss_count, sphincs_claims, sphincs_count)?;
    ensure_setup()?;
    let proof =
        AggregateProof::from_bytes(proof_bytes).ok_or(RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT)?;
    if !proof.verify(&claims) {
        return Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED);
    }
    Ok(LeanVmProofHandle {
        claims,
        proof,
        verified: true,
    })
}

fn aggregate_impl(
    children: *const *mut LeanVmProofHandle,
    child_count: usize,
    xmss: *const u8,
    xmss_count: usize,
    sphincs: *const u8,
    sphincs_count: usize,
    out: *mut *mut LeanVmProofHandle,
) -> c_int {
    if out.is_null() {
        return RUSTCRYPTO_ERR_NULL_OUTPUT;
    }
    if child_count == 0 && xmss_count == 0 && sphincs_count == 0 {
        return RUSTCRYPTO_ERR_INVALID_PARAMETER;
    }
    if xmss_count > LEAN_VM_MAX_CLAIMS || sphincs_count > LEAN_VM_MAX_CLAIMS {
        return RUSTCRYPTO_ERR_RESOURCE_LIMIT;
    }
    let children = match collect_children(children, child_count) {
        Ok(children) => children,
        Err(status) => return status,
    };
    let child_claims: usize = match children.iter().try_fold(0usize, |total, (claims, _)| {
        total.checked_add(claims.num_signature_claims())
    }) {
        Some(total) => total,
        None => return RUSTCRYPTO_ERR_RESOURCE_LIMIT,
    };
    let raw_claims = match xmss_count.checked_add(sphincs_count) {
        Some(total) => total,
        None => return RUSTCRYPTO_ERR_RESOURCE_LIMIT,
    };
    match child_claims.checked_add(raw_claims) {
        Some(total) if total <= LEAN_VM_MAX_CLAIMS => {}
        _ => return RUSTCRYPTO_ERR_RESOURCE_LIMIT,
    }

    let xmss_bytes = match read_records(xmss, xmss_count, XMSS_RECORD_LEN) {
        Ok(bytes) => bytes,
        Err(status) => return status,
    };
    let sphincs_bytes = match read_records(sphincs, sphincs_count, SPHINCS_RECORD_LEN) {
        Ok(bytes) => bytes,
        Err(status) => return status,
    };
    let xmss_records = parse_xmss_records(xmss_bytes);
    let sphincs_records = parse_sphincs_records(sphincs_bytes);

    // A bad raw signature is named before the prover spends minutes on it.
    for (public_key, message, signature) in &xmss_records {
        if !lean_xmss::verify(public_key, message, signature) {
            return RUSTCRYPTO_ERR_INVALID_SIGNATURE;
        }
    }
    for (public_key, message, signature) in &sphincs_records {
        if !lean_sphincs::verify(public_key, message, signature) {
            return RUSTCRYPTO_ERR_INVALID_SIGNATURE;
        }
    }

    if let Err(status) = ensure_setup() {
        return status;
    }

    match lean_vm::aggregate(
        &children,
        xmss_records,
        sphincs_records,
        None,
        OutputClaims::All,
        LOG_INV_RATE,
    ) {
        Ok((claims, proof)) => {
            let handle = insert_handle(LeanVmProofHandle {
                claims,
                proof,
                verified: true,
            });
            unsafe { *out = handle };
            RUSTCRYPTO_OK
        }
        Err(lean_vm::AggregateError::InvalidSignature) => RUSTCRYPTO_ERR_INVALID_SIGNATURE,
        Err(lean_vm::AggregateError::InvalidChild) => RUSTCRYPTO_ERR_INVALID_SIGNATURE,
        Err(lean_vm::AggregateError::InvalidInput(_)) => RUSTCRYPTO_ERR_INVALID_PARAMETER,
        // The prover rejects inputs it cannot fit or cannot prove; raw
        // signatures and child proofs passed the checks above, so this is the
        // resource/unsupported boundary we can report without guessing.
        Err(lean_vm::AggregateError::ProvingFailed) => RUSTCRYPTO_ERR_RESOURCE_LIMIT,
    }
}

fn merge_impl(
    children: *const *mut LeanVmProofHandle,
    child_count: usize,
    out: *mut *mut LeanVmProofHandle,
) -> c_int {
    if out.is_null() {
        return RUSTCRYPTO_ERR_NULL_OUTPUT;
    }
    if child_count == 0 {
        return RUSTCRYPTO_ERR_INVALID_PARAMETER;
    }
    let children = match collect_children(children, child_count) {
        Ok(children) => children,
        Err(status) => return status,
    };
    match children.iter().try_fold(0usize, |total, (claims, _)| {
        total.checked_add(claims.num_signature_claims())
    }) {
        Some(total) if total <= LEAN_VM_MAX_CLAIMS => {}
        _ => return RUSTCRYPTO_ERR_RESOURCE_LIMIT,
    }
    if let Err(status) = ensure_setup() {
        return status;
    }
    match lean_vm::aggregate(
        &children,
        Vec::new(),
        Vec::new(),
        None,
        OutputClaims::All,
        LOG_INV_RATE,
    ) {
        Ok((claims, proof)) => {
            let handle = insert_handle(LeanVmProofHandle {
                claims,
                proof,
                verified: true,
            });
            unsafe { *out = handle };
            RUSTCRYPTO_OK
        }
        Err(lean_vm::AggregateError::InvalidInput(_)) => RUSTCRYPTO_ERR_INVALID_PARAMETER,
        Err(lean_vm::AggregateError::InvalidChild) => RUSTCRYPTO_ERR_INVALID_SIGNATURE,
        Err(lean_vm::AggregateError::InvalidSignature) => RUSTCRYPTO_ERR_INVALID_SIGNATURE,
        Err(lean_vm::AggregateError::ProvingFailed) => RUSTCRYPTO_ERR_RESOURCE_LIMIT,
    }
}

fn verify_impl(
    proof: *const u8,
    proof_len: usize,
    xmss_claims: *const u8,
    xmss_count: usize,
    sphincs_claims: *const u8,
    sphincs_count: usize,
) -> c_int {
    match verified_handle_from_bytes(
        proof,
        proof_len,
        xmss_claims,
        xmss_count,
        sphincs_claims,
        sphincs_count,
    ) {
        Ok(handle) => {
            // Only the verdict is needed here; do not leak a proof handle.
            drop(handle);
            RUSTCRYPTO_OK
        }
        Err(status) => status,
    }
}

fn from_bytes_impl(
    proof: *const u8,
    proof_len: usize,
    xmss_claims: *const u8,
    xmss_count: usize,
    sphincs_claims: *const u8,
    sphincs_count: usize,
    out: *mut *mut LeanVmProofHandle,
) -> c_int {
    if out.is_null() {
        return RUSTCRYPTO_ERR_NULL_OUTPUT;
    }
    match verified_handle_from_bytes(
        proof,
        proof_len,
        xmss_claims,
        xmss_count,
        sphincs_claims,
        sphincs_count,
    ) {
        Ok(handle) => {
            let pointer = insert_handle(handle);
            unsafe { *out = pointer };
            RUSTCRYPTO_OK
        }
        Err(status) => status,
    }
}

fn proof_size_impl(handle: *mut LeanVmProofHandle, out: *mut usize) -> c_int {
    if out.is_null() {
        return RUSTCRYPTO_ERR_NULL_OUTPUT;
    }
    match with_handle(handle, |handle| handle.proof.to_bytes().len()) {
        Ok(size) => {
            unsafe { *out = size };
            RUSTCRYPTO_OK
        }
        Err(status) => status,
    }
}

fn proof_to_bytes_impl(handle: *mut LeanVmProofHandle, out: *mut u8, out_len: usize) -> c_int {
    match with_handle(handle, |handle| handle.proof.to_bytes()) {
        Ok(bytes) => {
            let output = match output_buffer(out, out_len, bytes.len()) {
                Ok(output) => output,
                Err(status) => return status,
            };
            output.copy_from_slice(&bytes);
            RUSTCRYPTO_OK
        }
        Err(status) => status,
    }
}

fn xmss_claim_count_impl(handle: *mut LeanVmProofHandle, out: *mut usize) -> c_int {
    if out.is_null() {
        return RUSTCRYPTO_ERR_NULL_OUTPUT;
    }
    match with_handle(handle, |handle| handle.claims.lean_xmss.len()) {
        Ok(count) => {
            unsafe { *out = count };
            RUSTCRYPTO_OK
        }
        Err(status) => status,
    }
}

fn sphincs_claim_count_impl(handle: *mut LeanVmProofHandle, out: *mut usize) -> c_int {
    if out.is_null() {
        return RUSTCRYPTO_ERR_NULL_OUTPUT;
    }
    match with_handle(handle, |handle| handle.claims.lean_sphincs.len()) {
        Ok(count) => {
            unsafe { *out = count };
            RUSTCRYPTO_OK
        }
        Err(status) => status,
    }
}

fn xmss_claims_impl(handle: *mut LeanVmProofHandle, out: *mut u8, out_len: usize) -> c_int {
    match with_handle(handle, |handle| {
        let mut bytes = Vec::with_capacity(handle.claims.lean_xmss.len() * CLAIM_RECORD_LEN);
        for (public_key, message) in &handle.claims.lean_xmss {
            bytes.extend_from_slice(&public_key.to_bytes());
            bytes.extend_from_slice(message);
        }
        bytes
    }) {
        Ok(bytes) => {
            let output = match output_buffer(out, out_len, bytes.len()) {
                Ok(output) => output,
                Err(status) => return status,
            };
            output.copy_from_slice(&bytes);
            RUSTCRYPTO_OK
        }
        Err(status) => status,
    }
}

fn sphincs_claims_impl(handle: *mut LeanVmProofHandle, out: *mut u8, out_len: usize) -> c_int {
    match with_handle(handle, |handle| {
        let mut bytes = Vec::with_capacity(handle.claims.lean_sphincs.len() * CLAIM_RECORD_LEN);
        for (public_key, message) in &handle.claims.lean_sphincs {
            bytes.extend_from_slice(&public_key.to_bytes());
            bytes.extend_from_slice(message);
        }
        bytes
    }) {
        Ok(bytes) => {
            let output = match output_buffer(out, out_len, bytes.len()) {
                Ok(output) => output,
                Err(status) => return status,
            };
            output.copy_from_slice(&bytes);
            RUSTCRYPTO_OK
        }
        Err(status) => status,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_protocol_version() -> u32 {
    PROTOCOL_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_max_children() -> usize {
    LEAN_VM_MAX_CHILDREN
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_max_proof_len() -> usize {
    LEAN_VM_MAX_PROOF_LEN
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_setup(threads: usize) -> c_int {
    catch_unwind(AssertUnwindSafe(|| setup_impl(threads))).unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_set_low_memory(on: c_int) {
    let _ = catch_unwind(AssertUnwindSafe(|| lean_vm::set_low_memory(on != 0)));
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_aggregate(
    children: *const *mut LeanVmProofHandle,
    child_count: usize,
    xmss: *const u8,
    xmss_count: usize,
    sphincs: *const u8,
    sphincs_count: usize,
    out: *mut *mut LeanVmProofHandle,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        aggregate_impl(
            children,
            child_count,
            xmss,
            xmss_count,
            sphincs,
            sphincs_count,
            out,
        )
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_merge(
    children: *const *mut LeanVmProofHandle,
    child_count: usize,
    out: *mut *mut LeanVmProofHandle,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| merge_impl(children, child_count, out)))
        .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_verify(
    proof: *const u8,
    proof_len: usize,
    xmss_claims: *const u8,
    xmss_count: usize,
    sphincs_claims: *const u8,
    sphincs_count: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        verify_impl(
            proof,
            proof_len,
            xmss_claims,
            xmss_count,
            sphincs_claims,
            sphincs_count,
        )
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_from_bytes(
    proof: *const u8,
    proof_len: usize,
    xmss_claims: *const u8,
    xmss_count: usize,
    sphincs_claims: *const u8,
    sphincs_count: usize,
    out: *mut *mut LeanVmProofHandle,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        from_bytes_impl(
            proof,
            proof_len,
            xmss_claims,
            xmss_count,
            sphincs_claims,
            sphincs_count,
            out,
        )
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_proof_size(
    handle: *mut LeanVmProofHandle,
    out: *mut usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| proof_size_impl(handle, out)))
        .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_proof_to_bytes(
    handle: *mut LeanVmProofHandle,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        proof_to_bytes_impl(handle, out, out_len)
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_xmss_claim_count(
    handle: *mut LeanVmProofHandle,
    out: *mut usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| xmss_claim_count_impl(handle, out)))
        .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_sphincs_claim_count(
    handle: *mut LeanVmProofHandle,
    out: *mut usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| sphincs_claim_count_impl(handle, out)))
        .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_xmss_claims(
    handle: *mut LeanVmProofHandle,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| xmss_claims_impl(handle, out, out_len)))
        .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_sphincs_claims(
    handle: *mut LeanVmProofHandle,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        sphincs_claims_impl(handle, out, out_len)
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_vm_destroy(handle: *mut LeanVmProofHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return;
        }
        let mut guard = registry();
        if let Some(position) = guard
            .iter()
            .position(|(address, _)| *address == handle as usize)
        {
            // Drop the box after releasing the lock so a slow deallocation does
            // not block other handle users.
            let (_, boxed) = guard.swap_remove(position);
            drop(guard);
            drop(boxed);
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA, RUSTCRYPTO_ERR_NULL_OUTPUT,
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_RESOURCE_LIMIT,
        RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_OK,
    };
    use core::ptr::{null, null_mut};
    use std::sync::OnceLock;

    const TEST_SEED: [u8; 32] = [7u8; 32];
    const TEST_MESSAGE: [u8; 32] = [9u8; 32];
    const WRONG_MESSAGE: [u8; 32] = [10u8; 32];

    struct ProvedFixture {
        proof: Vec<u8>,
        public_key: [u8; 32],
        message: [u8; 32],
        signature: Vec<u8>,
    }

    fn packed_sphincs_record(
        public_key: &[u8; 32],
        message: &[u8; 32],
        signature: &[u8],
    ) -> Vec<u8> {
        let mut record = Vec::with_capacity(SPHINCS_RECORD_LEN);
        record.extend_from_slice(public_key);
        record.extend_from_slice(message);
        record.extend_from_slice(signature);
        record
    }

    fn claim_record(public_key: &[u8; 32], message: &[u8; 32]) -> Vec<u8> {
        let mut record = Vec::with_capacity(CLAIM_RECORD_LEN);
        record.extend_from_slice(public_key);
        record.extend_from_slice(message);
        record
    }

    /// One expensive proving operation, shared by the cheap tests. Two identical
    /// raw records are passed on purpose: the canonical claim list must collapse
    /// them into one.
    fn fixture() -> &'static ProvedFixture {
        static FIXTURE: OnceLock<ProvedFixture> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            let public_key = lean_sphincs::key_gen(&TEST_SEED).to_bytes();
            let signature = lean_sphincs::sign(&TEST_SEED, &TEST_MESSAGE).to_bytes();
            let record = packed_sphincs_record(&public_key, &TEST_MESSAGE, &signature);
            let mut records = Vec::with_capacity(2 * SPHINCS_RECORD_LEN);
            records.extend_from_slice(&record);
            records.extend_from_slice(&record);

            let mut handle: *mut LeanVmProofHandle = null_mut();
            let proving_started = std::time::Instant::now();
            let status = rustcrypto_lean_vm_aggregate(
                null(),
                0,
                null(),
                0,
                records.as_ptr(),
                2,
                &mut handle,
            );
            let proving_elapsed = proving_started.elapsed();
            assert_eq!(status, RUSTCRYPTO_OK, "aggregate should prove one claim");

            let mut claim_count = 0usize;
            assert_eq!(
                rustcrypto_lean_vm_sphincs_claim_count(handle, &mut claim_count),
                RUSTCRYPTO_OK
            );
            assert_eq!(claim_count, 1, "duplicate claims must collapse");

            let mut proof_len = 0usize;
            assert_eq!(
                rustcrypto_lean_vm_proof_size(handle, &mut proof_len),
                RUSTCRYPTO_OK
            );
            assert!(proof_len > 0);
            assert!(proof_len <= LEAN_VM_MAX_PROOF_LEN);
            let mut proof = vec![0u8; proof_len];
            assert_eq!(
                rustcrypto_lean_vm_proof_to_bytes(handle, proof.as_mut_ptr(), proof.len()),
                RUSTCRYPTO_OK
            );
            eprintln!(
                "lean_vm fixture: proof {proof_len} bytes, aggregate took {proving_elapsed:?}"
            );

            let mut claim_bytes = vec![0u8; CLAIM_RECORD_LEN];
            assert_eq!(
                rustcrypto_lean_vm_sphincs_claims(handle, claim_bytes.as_mut_ptr(), 128),
                RUSTCRYPTO_OK
            );
            assert_eq!(&claim_bytes[..32], public_key.as_slice());
            assert_eq!(&claim_bytes[32..], TEST_MESSAGE.as_slice());

            rustcrypto_lean_vm_destroy(handle);
            ProvedFixture {
                proof,
                public_key,
                message: TEST_MESSAGE,
                signature: signature.to_vec(),
            }
        })
    }

    fn expected_claims() -> Vec<u8> {
        let fixture = fixture();
        claim_record(&fixture.public_key, &fixture.message)
    }

    fn verify_with_claims(proof: &[u8], sphincs_claims: &[u8], count: usize) -> c_int {
        rustcrypto_lean_vm_verify(
            proof.as_ptr(),
            proof.len(),
            null(),
            0,
            sphincs_claims.as_ptr(),
            count,
        )
    }

    #[test]
    fn aggregate_verify_and_bytes_roundtrip() {
        let fixture = fixture();
        assert_eq!(fixture.signature.len(), 7740);

        let claims = expected_claims();
        assert_eq!(
            verify_with_claims(&fixture.proof, &claims, 1),
            RUSTCRYPTO_OK,
            "the produced proof must verify"
        );

        // Upstream interoperability: the same bytes decode and verify with the
        // pinned lean_vm crate directly, not only through this FFI.
        let upstream_proof = AggregateProof::from_bytes(&fixture.proof)
            .expect("upstream must decode the FFI proof bytes");
        let upstream_claims = AggregateClaims {
            lean_xmss: Vec::new(),
            lean_sphincs: vec![(
                lean_sphincs::LeanSphincsPublicKey::from_bytes(&fixture.public_key),
                fixture.message,
            )],
            da_commitment: None,
        };
        assert!(
            upstream_proof.verify(&upstream_claims),
            "upstream must verify the FFI proof"
        );

        // A duplicate expected claim collapses, matching the canonical claim list.
        let mut duplicated = claims.clone();
        duplicated.extend_from_slice(&claims);
        assert_eq!(
            verify_with_claims(&fixture.proof, &duplicated, 2),
            RUSTCRYPTO_OK
        );

        // from_bytes verifies before handing out a verified handle.
        let mut handle: *mut LeanVmProofHandle = null_mut();
        assert_eq!(
            rustcrypto_lean_vm_from_bytes(
                fixture.proof.as_ptr(),
                fixture.proof.len(),
                null(),
                0,
                claims.as_ptr(),
                1,
                &mut handle,
            ),
            RUSTCRYPTO_OK
        );
        let mut count = 0usize;
        assert_eq!(
            rustcrypto_lean_vm_xmss_claim_count(handle, &mut count),
            RUSTCRYPTO_OK
        );
        assert_eq!(count, 0);
        assert_eq!(
            rustcrypto_lean_vm_sphincs_claim_count(handle, &mut count),
            RUSTCRYPTO_OK
        );
        assert_eq!(count, 1);

        // Idempotent destroy, then the stale handle is rejected.
        rustcrypto_lean_vm_destroy(handle);
        rustcrypto_lean_vm_destroy(handle);
        assert_eq!(
            rustcrypto_lean_vm_proof_size(handle, &mut count),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );

        let mut out: *mut LeanVmProofHandle = null_mut();
        assert_eq!(
            rustcrypto_lean_vm_from_bytes(
                fixture.proof.as_ptr(),
                fixture.proof.len(),
                null(),
                0,
                claims.as_ptr(),
                1,
                null_mut(),
            ),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        assert_eq!(
            rustcrypto_lean_vm_from_bytes(
                fixture.proof.as_ptr(),
                fixture.proof.len(),
                null(),
                0,
                claims.as_ptr(),
                1,
                &mut out,
            ),
            RUSTCRYPTO_OK
        );
        rustcrypto_lean_vm_destroy(out);

        // An unproven/oversized claim count is a resource error, not a crash.
        assert_eq!(
            rustcrypto_lean_vm_verify(
                fixture.proof.as_ptr(),
                fixture.proof.len(),
                null(),
                0,
                core::ptr::dangling::<u8>(),
                LEAN_VM_MAX_CLAIMS + 1,
            ),
            RUSTCRYPTO_ERR_RESOURCE_LIMIT
        );
    }

    #[test]
    fn wrong_and_missing_claims_are_rejected() {
        let fixture = fixture();
        let wrong_claim = claim_record(&fixture.public_key, &WRONG_MESSAGE);
        assert_eq!(
            verify_with_claims(&fixture.proof, &wrong_claim, 1),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED,
            "a different message must not verify"
        );

        let claims = expected_claims();
        let mut extra = claims.clone();
        extra.extend_from_slice(&wrong_claim);
        assert_eq!(
            verify_with_claims(&fixture.proof, &extra, 2),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED,
            "an extra claim must not verify"
        );
        assert_eq!(
            verify_with_claims(&fixture.proof, &[], 0),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED,
            "a missing claim must not verify"
        );

        let mut handle: *mut LeanVmProofHandle = null_mut();
        assert_eq!(
            rustcrypto_lean_vm_from_bytes(
                fixture.proof.as_ptr(),
                fixture.proof.len(),
                null(),
                0,
                extra.as_ptr(),
                2,
                &mut handle,
            ),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );
    }

    #[test]
    fn malformed_and_tampered_proofs_are_rejected() {
        let fixture = fixture();
        let claims = expected_claims();

        // Truncated and trailing-byte encodings are malformed.
        assert_eq!(
            verify_with_claims(&fixture.proof[..fixture.proof.len() - 1], &claims, 1),
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
        );
        let mut trailing = fixture.proof.clone();
        trailing.push(0);
        assert_eq!(
            verify_with_claims(&trailing, &claims, 1),
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
        );

        // A forged deferred-point count is rejected by the decoder.
        let mut forged_header = fixture.proof.clone();
        forged_header[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            verify_with_claims(&forged_header, &claims, 1),
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
        );

        // A tampered body either stops decoding or fails verification; both are
        // rejections of a proof that no longer attests the claims.
        let mut tampered = fixture.proof.clone();
        let index = tampered.len() / 2;
        tampered[index] ^= 0x01;
        let status = verify_with_claims(&tampered, &claims, 1);
        assert!(
            status == RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
                || status == RUSTCRYPTO_ERR_VERIFICATION_FAILED,
            "tampered proof returned {status}"
        );

        // Null and zero-length proof handling.
        assert_eq!(
            rustcrypto_lean_vm_verify(null(), 0, null(), 0, claims.as_ptr(), 1),
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
        );
        assert_eq!(
            rustcrypto_lean_vm_verify(null(), 1, null(), 0, claims.as_ptr(), 1),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
        assert_eq!(
            rustcrypto_lean_vm_verify(
                core::ptr::dangling::<u8>(),
                LEAN_VM_MAX_PROOF_LEN + 1,
                null(),
                0,
                claims.as_ptr(),
                1,
            ),
            RUSTCRYPTO_ERR_RESOURCE_LIMIT
        );
    }

    #[test]
    fn aggregate_rejects_empty_null_and_oversized_inputs() {
        let mut out: *mut LeanVmProofHandle = null_mut();
        assert_eq!(
            rustcrypto_lean_vm_aggregate(null(), 0, null(), 0, null(), 0, &mut out),
            RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "an empty aggregate is rejected"
        );
        assert_eq!(
            rustcrypto_lean_vm_aggregate(null(), 0, null(), 0, null(), 0, null_mut()),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        assert_eq!(
            rustcrypto_lean_vm_aggregate(null(), 0, null(), 1, null(), 0, &mut out),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
        // A structurally sized but all-zero input fails signature pre-check.
        let zero_record = vec![0u8; XMSS_RECORD_LEN];
        assert_eq!(
            rustcrypto_lean_vm_aggregate(null(), 0, zero_record.as_ptr(), 1, null(), 0, &mut out,),
            RUSTCRYPTO_ERR_INVALID_SIGNATURE,
            "all-zero signatures are not valid"
        );
        assert_eq!(
            rustcrypto_lean_vm_aggregate(
                core::ptr::dangling::<*mut LeanVmProofHandle>(),
                LEAN_VM_MAX_CHILDREN + 1,
                null(),
                0,
                null(),
                0,
                &mut out,
            ),
            RUSTCRYPTO_ERR_RESOURCE_LIMIT
        );
        // A non-null but unknown child handle is rejected without dereferencing it.
        let foreign: *mut LeanVmProofHandle =
            core::ptr::NonNull::<LeanVmProofHandle>::dangling().as_ptr();
        assert_eq!(
            rustcrypto_lean_vm_aggregate(&foreign, 1, null(), 0, null(), 0, &mut out,),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
    }

    #[test]
    fn merge_children_bounds_and_lifecycle() {
        let fixture = fixture();
        let claims = expected_claims();

        let mut children = [null_mut::<LeanVmProofHandle>(); 2];
        for child in children.iter_mut() {
            assert_eq!(
                rustcrypto_lean_vm_from_bytes(
                    fixture.proof.as_ptr(),
                    fixture.proof.len(),
                    null(),
                    0,
                    claims.as_ptr(),
                    1,
                    child,
                ),
                RUSTCRYPTO_OK
            );
        }

        let mut merged: *mut LeanVmProofHandle = null_mut();
        assert_eq!(
            rustcrypto_lean_vm_merge(children.as_ptr(), 2, &mut merged),
            RUSTCRYPTO_OK
        );
        let mut count = 0usize;
        assert_eq!(
            rustcrypto_lean_vm_sphincs_claim_count(merged, &mut count),
            RUSTCRYPTO_OK
        );
        assert_eq!(count, 1, "two identical child claims collapse");

        let mut proof_len = 0usize;
        assert_eq!(
            rustcrypto_lean_vm_proof_size(merged, &mut proof_len),
            RUSTCRYPTO_OK
        );
        let mut proof = vec![0u8; proof_len];
        assert_eq!(
            rustcrypto_lean_vm_proof_to_bytes(merged, proof.as_mut_ptr(), proof.len()),
            RUSTCRYPTO_OK
        );
        assert_eq!(verify_with_claims(&proof, &claims, 1), RUSTCRYPTO_OK);

        // Claim buffers: a short output is reported, a null output is refused.
        assert_eq!(
            rustcrypto_lean_vm_sphincs_claims(merged, null_mut(), 0),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        let mut short = [0u8; 63];
        assert_eq!(
            rustcrypto_lean_vm_sphincs_claims(merged, short.as_mut_ptr(), short.len()),
            RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
        );

        assert_eq!(
            rustcrypto_lean_vm_merge(null(), 0, &mut merged),
            RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "merge needs at least one child"
        );
        assert_eq!(
            rustcrypto_lean_vm_merge(
                core::ptr::dangling::<*mut LeanVmProofHandle>(),
                LEAN_VM_MAX_CHILDREN + 1,
                &mut merged,
            ),
            RUSTCRYPTO_ERR_RESOURCE_LIMIT
        );
        assert_eq!(
            rustcrypto_lean_vm_merge(null(), 1, &mut merged),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
        let foreign: *mut LeanVmProofHandle =
            core::ptr::NonNull::<LeanVmProofHandle>::dangling().as_ptr();
        assert_eq!(
            rustcrypto_lean_vm_merge(&foreign, 1, &mut merged),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );

        for child in children {
            rustcrypto_lean_vm_destroy(child);
        }
        rustcrypto_lean_vm_destroy(merged);
    }

    #[test]
    fn setup_is_idempotent_and_rejects_a_different_count() {
        assert_eq!(rustcrypto_lean_vm_setup(0), RUSTCRYPTO_OK);
        assert_eq!(rustcrypto_lean_vm_setup(0), RUSTCRYPTO_OK);
        assert_eq!(
            rustcrypto_lean_vm_setup(1),
            RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "a different thread count must not reconfigure the pool"
        );
        let max = std::thread::available_parallelism().map_or(1, usize::from);
        assert_eq!(
            rustcrypto_lean_vm_setup(max + 1),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert_eq!(rustcrypto_lean_vm_protocol_version(), PROTOCOL_VERSION);
        assert_eq!(rustcrypto_lean_vm_max_children(), LEAN_VM_MAX_CHILDREN);
        assert_eq!(rustcrypto_lean_vm_max_proof_len(), LEAN_VM_MAX_PROOF_LEN);
        // This only flips a prover setting; it must never panic across the ABI.
        rustcrypto_lean_vm_set_low_memory(0);
        rustcrypto_lean_vm_set_low_memory(1);
        rustcrypto_lean_vm_set_low_memory(0);
    }
}
