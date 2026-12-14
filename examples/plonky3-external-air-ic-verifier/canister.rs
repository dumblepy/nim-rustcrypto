//! Verify-only canister entry points for the experimental external AIR fixture.
#![no_std]

use core::arch::wasm32::memory_size;

const CANDID_BLOB: [u8; 9] = *b"DIDL\x01\x6d\x7b\x01\x00";
const MAX_PROOF: usize = 1 << 20;
const MAX_PUBLIC: usize = 62 + 128 * 8;
const MAX_INPUT: usize = MAX_PROOF + MAX_PUBLIC;
const HEADER: usize = 16;
const PREFIX: usize = CANDID_BLOB.len() + 3 + HEADER;
const MAX_HASH: usize = 65_536;
const INVALID_ARGUMENT: i32 = -100;

// A canister update runs synchronously until it replies. These exports do not
// yield or call another canister, so the scratch buffer has one owner.
static mut INPUT: [u8; MAX_INPUT] = [0; MAX_INPUT];

#[link(wasm_import_module = "ic0")]
unsafe extern "C" {
    fn msg_arg_data_size() -> i32;
    fn msg_arg_data_copy(dst: i32, offset: i32, size: i32);
    fn msg_reply_data_append(src: i32, size: i32);
    fn msg_reply();
    fn performance_counter(which: i32) -> u64;
}

unsafe extern "C" {
    fn rustcrypto_plonky3_app_verify(
        air: u32,
        revision: u32,
        proof: *const u8,
        proof_len: usize,
        expected: *const u8,
        expected_len: usize,
    ) -> i32;
    fn rustcrypto_sha256(input: *const u8, input_len: usize, output: *mut u8, cap: usize) -> i32;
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
    let air = read_le(&prefix, body)?;
    let revision = read_le(&prefix, body + 4)?;
    let proof_len = read_le(&prefix, body + 8)? as usize;
    let expected_len = read_le(&prefix, body + 12)? as usize;
    if !matches!(air, 3 | 4 | 6 | 8 | 9)
        || !matches!(revision, 1 | 2)
        || !(1..=MAX_PROOF).contains(&proof_len)
        || !(1..=MAX_PUBLIC).contains(&expected_len)
        || proof_len + expected_len != total - payload_start
    {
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
        let status = rustcrypto_plonky3_app_verify(
            air,
            revision,
            base,
            proof_len,
            base.add(proof_len),
            expected_len,
        );
        Some((status, performance_counter(0) - start))
    }
}

fn reply_blob(payload: &[u8]) {
    // All replies fit in one Candid length byte.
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

#[unsafe(export_name = "canister_update verify")]
pub extern "C" fn verify_update() {
    let entry = unsafe { performance_counter(0) };
    let (status, verifier_instructions) = verify().unwrap_or((INVALID_ARGUMENT, 0));
    let mut payload = [0; 24];
    payload[..4].copy_from_slice(&status.to_le_bytes());
    payload[4..12].copy_from_slice(&verifier_instructions.to_le_bytes());
    payload[20..].copy_from_slice(&(memory_size(0) as u32).to_le_bytes());
    payload[12..20].copy_from_slice(&(unsafe { performance_counter(0) } - entry).to_le_bytes());
    reply_blob(&payload);
}

#[unsafe(export_name = "canister_update sha256")]
pub extern "C" fn sha256_update() {
    if let Some((total, _, body)) = argument(MAX_HASH + CANDID_BLOB.len() + 3) {
        let len = total - body;
        if len <= MAX_HASH {
            let base = (&raw mut INPUT).cast::<u8>();
            let mut digest = [0u8; 32];
            let status = unsafe {
                if len != 0 {
                    msg_arg_data_copy(base as i32, body as i32, len as i32);
                }
                rustcrypto_sha256(base, len, digest.as_mut_ptr(), digest.len())
            };
            if status == 0 {
                reply_blob(&digest);
                return;
            }
        }
    }
    reply_blob(&[]);
}
