//! Freestanding Bare Wasm final-link probe for the two consumer-owned Pasta/IPA
//! migration circuits built with `--features verify-only`.
//!
//! This deliberately references only verifier-side C ABI roots (prepare,
//! verify, verify_pinned, instances for single/multi) plus the shared release
//! root.  It never references either `_prove` root.  The module is linked for
//! `wasm32-unknown-unknown` and statically validated only; it is never executed
//! in Browser/Node/Wasmer/PocketIC.

#![no_std]

unsafe extern "C" {
    fn zakura_halo2_kzg_single_prepare(k: u32, handle_out: *mut u64) -> i32;
    fn zakura_halo2_kzg_single_verify(
        handle: u64,
        proof: *const u8,
        proof_len: usize,
        instances: *const u8,
        instances_len: usize,
    ) -> i32;
    fn zakura_halo2_kzg_single_verify_pinned(
        handle: u64,
        vk_digest: *const u8,
        vk_digest_len: usize,
        proof: *const u8,
        proof_len: usize,
        instances: *const u8,
        instances_len: usize,
    ) -> i32;
    fn zakura_halo2_kzg_single_instances(
        k: u32,
        values: *const u8,
        values_len: usize,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32;

    fn zakura_halo2_kzg_multi_prepare(k: u32, handle_out: *mut u64) -> i32;
    fn zakura_halo2_kzg_multi_verify(
        handle: u64,
        proof: *const u8,
        proof_len: usize,
        instances: *const u8,
        instances_len: usize,
    ) -> i32;
    fn zakura_halo2_kzg_multi_verify_pinned(
        handle: u64,
        vk_digest: *const u8,
        vk_digest_len: usize,
        proof: *const u8,
        proof_len: usize,
        instances: *const u8,
        instances_len: usize,
    ) -> i32;
    fn zakura_halo2_kzg_multi_instances(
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
pub extern "C" fn verifyonly_halo2_kzg_probe(
    proof: *const u8,
    proof_len: usize,
    instances: *const u8,
    instances_len: usize,
    digest: *const u8,
    digest_len: usize,
) -> i32 {
    let mut single_handle = 0u64;
    let mut multi_handle = 0u64;
    let mut out_len = 0usize;
    let mut acc = 0i32;

    // 0x2_1001 single (k=8..=10).
    acc = acc.wrapping_add(unsafe { zakura_halo2_kzg_single_prepare(8, &mut single_handle) });
    acc = acc.wrapping_add(unsafe {
        zakura_halo2_kzg_single_verify(single_handle, proof, proof_len, instances, instances_len)
    });
    acc = acc.wrapping_add(unsafe {
        zakura_halo2_kzg_single_verify_pinned(
            single_handle,
            digest,
            digest_len,
            proof,
            proof_len,
            instances,
            instances_len,
        )
    });
    acc = acc.wrapping_add(unsafe {
        zakura_halo2_kzg_single_instances(
            8,
            core::ptr::null(),
            0,
            core::ptr::null_mut(),
            0,
            &mut out_len,
        )
    });

    // 0x2_1002 multi (k=10..=12).
    acc = acc.wrapping_add(unsafe { zakura_halo2_kzg_multi_prepare(10, &mut multi_handle) });
    acc = acc.wrapping_add(unsafe {
        zakura_halo2_kzg_multi_verify(multi_handle, proof, proof_len, instances, instances_len)
    });
    acc = acc.wrapping_add(unsafe {
        zakura_halo2_kzg_multi_verify_pinned(
            multi_handle,
            digest,
            digest_len,
            proof,
            proof_len,
            instances,
            instances_len,
        )
    });
    acc = acc.wrapping_add(unsafe {
        zakura_halo2_kzg_multi_instances(
            10,
            core::ptr::null(),
            0,
            core::ptr::null_mut(),
            0,
            &mut out_len,
        )
    });

    acc = acc.wrapping_add(unsafe { rustcrypto_zakura_release(single_handle) });
    acc = acc.wrapping_add(unsafe { rustcrypto_zakura_release(multi_handle) });
    acc = acc.wrapping_add((out_len & 0xff) as i32);
    acc
}
