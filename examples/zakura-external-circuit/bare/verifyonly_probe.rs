//! Freestanding Bare Wasm final-link probe for the three consumer-owned
//! Zakura external circuits built with `--features verify-only`.
//!
//! This deliberately references only verifier-side C ABI roots (prepare,
//! verify, verify_pinned, instances, and the shared release root). The module
//! is linked for `wasm32-unknown-unknown` and statically validated only; it is
//! never executed in Browser/Node/Wasmer/PocketIC.

#![no_std]

unsafe extern "C" {
    fn zakura_external_two_path_u128_prepare(k: u32, handle_out: *mut u64) -> i32;
    fn zakura_external_two_path_u128_verify(
        handle: u64,
        proof: *const u8,
        proof_len: usize,
        instances: *const u8,
        instances_len: usize,
    ) -> i32;
    fn zakura_external_two_path_u128_verify_pinned(
        handle: u64,
        vk_digest: *const u8,
        vk_digest_len: usize,
        proof: *const u8,
        proof_len: usize,
        instances: *const u8,
        instances_len: usize,
    ) -> i32;
    fn zakura_external_two_path_u128_instances(
        k: u32,
        values: *const u8,
        values_len: usize,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32;

    fn zakura_external_prf_prepare(k: u32, handle_out: *mut u64) -> i32;
    fn zakura_external_prf_verify(
        handle: u64,
        proof: *const u8,
        proof_len: usize,
        instances: *const u8,
        instances_len: usize,
    ) -> i32;
    fn zakura_external_prf_verify_pinned(
        handle: u64,
        vk_digest: *const u8,
        vk_digest_len: usize,
        proof: *const u8,
        proof_len: usize,
        instances: *const u8,
        instances_len: usize,
    ) -> i32;
    fn zakura_external_prf_instances(
        k: u32,
        values: *const u8,
        values_len: usize,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32;

    fn zakura_external_prf_unit_prepare(k: u32, handle_out: *mut u64) -> i32;
    fn zakura_external_prf_unit_verify(
        handle: u64,
        proof: *const u8,
        proof_len: usize,
        instances: *const u8,
        instances_len: usize,
    ) -> i32;
    fn zakura_external_prf_unit_verify_pinned(
        handle: u64,
        vk_digest: *const u8,
        vk_digest_len: usize,
        proof: *const u8,
        proof_len: usize,
        instances: *const u8,
        instances_len: usize,
    ) -> i32;
    fn zakura_external_prf_unit_instances(
        k: u32,
        values: *const u8,
        values_len: usize,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32;

    fn rustcrypto_zakura_release(handle: u64) -> i32;
}

#[unsafe(no_mangle)]
pub extern "C" fn verifyonly_external_probe(
    proof: *const u8,
    proof_len: usize,
    instances: *const u8,
    instances_len: usize,
    digest: *const u8,
    digest_len: usize,
) -> i32 {
    let mut two_handle = 0u64;
    let mut composite_handle = 0u64;
    let mut unit_handle = 0u64;
    let mut out_len = 0usize;

    let mut acc = 0i32;

    // 0x2_0002 two-path-u128 (k=14).
    acc = acc.wrapping_add(unsafe {
        zakura_external_two_path_u128_prepare(14, &mut two_handle)
    });
    acc = acc.wrapping_add(unsafe {
        zakura_external_two_path_u128_verify(
            two_handle,
            proof,
            proof_len,
            instances,
            instances_len,
        )
    });
    acc = acc.wrapping_add(unsafe {
        zakura_external_two_path_u128_verify_pinned(
            two_handle,
            digest,
            digest_len,
            proof,
            proof_len,
            instances,
            instances_len,
        )
    });
    acc = acc.wrapping_add(unsafe {
        zakura_external_two_path_u128_instances(
            14,
            core::ptr::null(),
            0,
            core::ptr::null_mut(),
            0,
            &mut out_len,
        )
    });

    // 0x2_0003 two-path-u128-prf (k=14).
    acc = acc.wrapping_add(unsafe {
        zakura_external_prf_prepare(14, &mut composite_handle)
    });
    acc = acc.wrapping_add(unsafe {
        zakura_external_prf_verify(
            composite_handle,
            proof,
            proof_len,
            instances,
            instances_len,
        )
    });
    acc = acc.wrapping_add(unsafe {
        zakura_external_prf_verify_pinned(
            composite_handle,
            digest,
            digest_len,
            proof,
            proof_len,
            instances,
            instances_len,
        )
    });
    acc = acc.wrapping_add(unsafe {
        zakura_external_prf_instances(
            14,
            core::ptr::null(),
            0,
            core::ptr::null_mut(),
            0,
            &mut out_len,
        )
    });

    // 0x2_0004 single PRF (k=8).
    acc = acc.wrapping_add(unsafe {
        zakura_external_prf_unit_prepare(8, &mut unit_handle)
    });
    acc = acc.wrapping_add(unsafe {
        zakura_external_prf_unit_verify(
            unit_handle,
            proof,
            proof_len,
            instances,
            instances_len,
        )
    });
    acc = acc.wrapping_add(unsafe {
        zakura_external_prf_unit_verify_pinned(
            unit_handle,
            digest,
            digest_len,
            proof,
            proof_len,
            instances,
            instances_len,
        )
    });
    acc = acc.wrapping_add(unsafe {
        zakura_external_prf_unit_instances(
            8,
            core::ptr::null(),
            0,
            core::ptr::null_mut(),
            0,
            &mut out_len,
        )
    });

    acc = acc.wrapping_add(unsafe { rustcrypto_zakura_release(two_handle) });
    acc = acc.wrapping_add(unsafe { rustcrypto_zakura_release(composite_handle) });
    acc = acc.wrapping_add(unsafe { rustcrypto_zakura_release(unit_handle) });
    acc = acc.wrapping_add((out_len & 0xff) as i32);
    acc
}
