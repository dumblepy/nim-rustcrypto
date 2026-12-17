//! Freestanding Bare Wasm final-link probe for the three consumer-owned
//! PLONK/BN254 migration circuits built with `--features verify-only`.
//!
//! Link-only compatibility: this module is linked for wasm32-unknown-unknown
//! and statically validated; it is never executed in Browser/Node/Wasmer.

#![no_std]

unsafe extern "C" {
    fn zakura_plonk_bn254_add_prepare(k: u32, handle_out: *mut u64) -> i32;
    fn zakura_plonk_bn254_add_verify(
        handle: u64, proof: *const u8, proof_len: usize,
        instances: *const u8, instances_len: usize,
    ) -> i32;
    fn zakura_plonk_bn254_add_verify_pinned(
        handle: u64, vk_digest: *const u8, vk_digest_len: usize,
        proof: *const u8, proof_len: usize,
        instances: *const u8, instances_len: usize,
    ) -> i32;
    fn zakura_plonk_bn254_add_instances(
        k: u32, values: *const u8, values_len: usize,
        out: *mut u8, out_cap: usize, out_len: *mut usize,
    ) -> i32;

    fn zakura_plonk_bn254_mul_add_prepare(k: u32, handle_out: *mut u64) -> i32;
    fn zakura_plonk_bn254_mul_add_verify(
        handle: u64, proof: *const u8, proof_len: usize,
        instances: *const u8, instances_len: usize,
    ) -> i32;
    fn zakura_plonk_bn254_mul_add_verify_pinned(
        handle: u64, vk_digest: *const u8, vk_digest_len: usize,
        proof: *const u8, proof_len: usize,
        instances: *const u8, instances_len: usize,
    ) -> i32;
    fn zakura_plonk_bn254_mul_add_instances(
        k: u32, values: *const u8, values_len: usize,
        out: *mut u8, out_cap: usize, out_len: *mut usize,
    ) -> i32;

    fn zakura_plonk_bn254_u128_prepare(k: u32, handle_out: *mut u64) -> i32;
    fn zakura_plonk_bn254_u128_verify(
        handle: u64, proof: *const u8, proof_len: usize,
        instances: *const u8, instances_len: usize,
    ) -> i32;
    fn zakura_plonk_bn254_u128_verify_pinned(
        handle: u64, vk_digest: *const u8, vk_digest_len: usize,
        proof: *const u8, proof_len: usize,
        instances: *const u8, instances_len: usize,
    ) -> i32;
    fn zakura_plonk_bn254_u128_instances(
        k: u32, values: *const u8, values_len: usize,
        out: *mut u8, out_cap: usize, out_len: *mut usize,
    ) -> i32;

    fn rustcrypto_zakura_release(handle: u64) -> i32;
}

#[unsafe(no_mangle)]
pub extern "C" fn verifyonly_plonk_bn254_probe() -> i32 {
    let mut acc = 0i32;
    let mut out_len = 0usize;
    for (kind, k) in [(0u8, 8u32), (1, 8), (2, 9)] {
        let mut handle = 0u64;
        let prepare = match kind {
            0 => unsafe { zakura_plonk_bn254_add_prepare(k, &mut handle) },
            1 => unsafe { zakura_plonk_bn254_mul_add_prepare(k, &mut handle) },
            _ => unsafe { zakura_plonk_bn254_u128_prepare(k, &mut handle) },
        };
        let verify = match kind {
            0 => unsafe { zakura_plonk_bn254_add_verify(handle, core::ptr::null(), 0, core::ptr::null(), 0) },
            1 => unsafe { zakura_plonk_bn254_mul_add_verify(handle, core::ptr::null(), 0, core::ptr::null(), 0) },
            _ => unsafe { zakura_plonk_bn254_u128_verify(handle, core::ptr::null(), 0, core::ptr::null(), 0) },
        };
        let pinned = match kind {
            0 => unsafe { zakura_plonk_bn254_add_verify_pinned(handle, core::ptr::null(), 0, core::ptr::null(), 0, core::ptr::null(), 0) },
            1 => unsafe { zakura_plonk_bn254_mul_add_verify_pinned(handle, core::ptr::null(), 0, core::ptr::null(), 0, core::ptr::null(), 0) },
            _ => unsafe { zakura_plonk_bn254_u128_verify_pinned(handle, core::ptr::null(), 0, core::ptr::null(), 0, core::ptr::null(), 0) },
        };
        let instances = match kind {
            0 => unsafe { zakura_plonk_bn254_add_instances(k, core::ptr::null(), 0, core::ptr::null_mut(), 0, &mut out_len) },
            1 => unsafe { zakura_plonk_bn254_mul_add_instances(k, core::ptr::null(), 0, core::ptr::null_mut(), 0, &mut out_len) },
            _ => unsafe { zakura_plonk_bn254_u128_instances(k, core::ptr::null(), 0, core::ptr::null_mut(), 0, &mut out_len) },
        };
        let release = unsafe { rustcrypto_zakura_release(handle) };
        acc = acc
            .wrapping_add(prepare)
            .wrapping_add(verify)
            .wrapping_add(pinned)
            .wrapping_add(instances)
            .wrapping_add(release);
    }
    acc.wrapping_add((out_len & 0xff) as i32)
}
