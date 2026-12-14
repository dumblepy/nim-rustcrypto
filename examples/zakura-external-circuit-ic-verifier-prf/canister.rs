//! Verify-only ICP canister for the P2 single-PRF circuit (`0x2_0004`).
//!
//! The canister is compiled freestanding for `wasm32-unknown-unknown` and
//! linked against the consumer staticlib built with `--features verify-only`.
//! `canister_init` prepares the deterministic verifying key once at the pinned
//! `k = 8` (handles are process-local, and upstream has no VK wire format);
//! `verify` then reuses that handle.  The Candid whitelist pins circuit id
//! `0x2_0004` and version 1.
//!
//! This is deliberately a **separate** canister from the composite
//! `0x2_0003` verifier: the two profiles have different circuit ids, witness
//! layouts and instance counts, and a handle prepared for one is rejected by
//! the other.
#![no_std]

use core::arch::wasm32::memory_size;

const CANDID_BLOB: [u8; 9] = *b"DIDL\x01\x6d\x7b\x01\x00";
const CIRCUIT_ID: u32 = 0x2_0004;
const CIRCUIT_VERSION: u32 = 1;
const MIN_K: u32 = 8;
const MAX_PROOF: usize = 1 << 20;
const MAX_PUBLIC: usize = 36 + 32;
const MAX_INPUT: usize = MAX_PROOF + MAX_PUBLIC;
const HEADER: usize = 16;
const PREFIX: usize = CANDID_BLOB.len() + 3 + HEADER;
const INVALID_ARGUMENT: i32 = -100;

// A canister update runs synchronously until it replies. These exports do not
// yield or call another canister, so the scratch buffer has one owner.
static mut INPUT: [u8; MAX_INPUT] = [0; MAX_INPUT];
static mut HANDLE: u64 = 0;

#[link(wasm_import_module = "ic0")]
unsafe extern "C" {
    fn msg_arg_data_size() -> i32;
    fn msg_arg_data_copy(dst: i32, offset: i32, size: i32);
    fn msg_reply_data_append(src: i32, size: i32);
    fn msg_reply();
    fn performance_counter(which: i32) -> u64;
}

unsafe extern "C" {
    fn zakura_external_prf_unit_prepare(k: u32, handle_out: *mut u64) -> i32;
    fn zakura_external_prf_unit_verify(
        handle: u64,
        proof: *const u8,
        proof_len: usize,
        instances: *const u8,
        instances_len: usize,
    ) -> i32;
    fn rustcrypto_zakura_release(handle: u64) -> i32;
}

fn blob_body(prefix: &[u8], total: usize) -> Option<usize> {
    if !prefix.starts_with(&CANDID_BLOB) {
        return None;
    }
    let mut len = 0;
    for (i, &byte) in prefix[CANDID_BLOB.len()..].iter().take(3).enumerate() {
        len |= usize::from(byte & 127) << (7 * i);
        if byte < 128 {
            let start = CANDID_BLOB.len() + 1 + i;
            return ((i == 0 || byte != 0) && len == total - start).then_some(start);
        }
    }
    None
}

fn read_le(header: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        header.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn argument(max: usize) -> Option<(usize, [u8; PREFIX], usize)> {
    let total = unsafe { msg_arg_data_size() };
    if total < CANDID_BLOB.len() as i32 + 1 || total as usize > max {
        return None;
    }
    let total = total as usize;
    let mut prefix = [0; PREFIX];
    let copied = total.min(prefix.len());
    unsafe { msg_arg_data_copy(prefix.as_mut_ptr() as i32, 0, copied as i32) };
    let body = blob_body(&prefix[..copied], total)?;
    Some((total, prefix, body))
}

fn verify() -> Option<(i32, u64)> {
    let (total, prefix, body) = argument(MAX_INPUT + PREFIX)?;
    let payload_start = body + HEADER;
    if total < payload_start {
        return None;
    }
    let circuit_id = read_le(&prefix, body)?;
    let circuit_version = read_le(&prefix, body + 4)?;
    let proof_len = read_le(&prefix, body + 8)? as usize;
    let public_len = read_le(&prefix, body + 12)? as usize;
    if circuit_id != CIRCUIT_ID
        || circuit_version != CIRCUIT_VERSION
        || !(1..=MAX_PROOF).contains(&proof_len)
        || !(1..=MAX_PUBLIC).contains(&public_len)
        || proof_len + public_len != total - payload_start
    {
        return None;
    }
    let handle = unsafe { HANDLE };
    if handle == 0 {
        return None;
    }
    let base = (&raw mut INPUT).cast::<u8>();
    unsafe {
        msg_arg_data_copy(
            base as i32,
            payload_start as i32,
            (total - payload_start) as i32,
        );
        let start = performance_counter(0);
        let status = zakura_external_prf_unit_verify(
            handle,
            base,
            proof_len,
            base.add(proof_len),
            public_len,
        );
        Some((status, performance_counter(0) - start))
    }
}

fn reply_blob(payload: &[u8]) {
    let mut prefix = [0; CANDID_BLOB.len() + 1];
    prefix[..CANDID_BLOB.len()].copy_from_slice(&CANDID_BLOB);
    prefix[CANDID_BLOB.len()] = payload.len() as u8;
    unsafe {
        msg_reply_data_append(prefix.as_ptr() as i32, prefix.len() as i32);
        if !payload.is_empty() {
            msg_reply_data_append(payload.as_ptr() as i32, payload.len() as i32);
        }
        msg_reply();
    }
}

fn reply_status(status: i32, verifier_instructions: u64, entry_instructions: u64) {
    let mut payload = [0; 24];
    payload[..4].copy_from_slice(&status.to_le_bytes());
    payload[4..12].copy_from_slice(&verifier_instructions.to_le_bytes());
    payload[12..20].copy_from_slice(&entry_instructions.to_le_bytes());
    payload[20..].copy_from_slice(&(memory_size(0) as u32).to_le_bytes());
    reply_blob(&payload);
}

// IC init must not call `msg_reply*`. A prepare failure leaves `HANDLE = 0`,
// and every `verify` then fails closed with `INVALID_ARGUMENT` (-100).
#[unsafe(export_name = "canister_init")]
pub extern "C" fn init() {
    let mut handle = 0u64;
    unsafe {
        if zakura_external_prf_unit_prepare(MIN_K, &mut handle) == 0 {
            HANDLE = handle;
        }
    }
}

#[unsafe(export_name = "canister_update verify")]
pub extern "C" fn verify_update() {
    let entry = unsafe { performance_counter(0) };
    let (status, verifier_instructions) = verify().unwrap_or((INVALID_ARGUMENT, 0));
    reply_status(
        status,
        verifier_instructions,
        unsafe { performance_counter(0) } - entry,
    );
}

#[unsafe(export_name = "canister_update release")]
pub extern "C" fn release_update() {
    let handle = unsafe { HANDLE };
    let status = if handle == 0 {
        INVALID_ARGUMENT
    } else {
        unsafe {
            HANDLE = 0;
            rustcrypto_zakura_release(handle)
        }
    };
    reply_status(status, 0, 0);
}
