/*
 * field-profiles.h — canonical field-element codec C ABI
 *
 * 0.4.0 breaking cutover (Branch 129 / #129):
 *   - `field_profile` (rustcrypto_field_profile_*) is a pure canonical codec in
 *     the standard bundle. It is BN254-independent: it must not import, link, or
 *     call the BN254 backend, and it supports BN254 legacy profile ID=1 for
 *     codec validation only (not a proof, curve, or hash backend).
 *   - `bn254_field` (rustcrypto_bn254_field_*) is part of the independent
 *     BN254 opt-in bundle only: Cargo feature `bn254` (minimal,bn254 minimal),
 *     Nim define `rustcryptoBn254` (NOT `rustcryptoBn254FieldOnly` or
 *     `rustcryptoBn254Legacy`, which are removed and fail compilation), Nimble
 *     `fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`, profile label
 *     `bn254`, and archives `bn254`, `bn254_field` (plus shared `field_profile`
 *     and `common`).
 *   - Retired BN254 proof/hash archives and C ABI roots (poseidon, poseidon2,
 *     groth16, groth16_prover, plonk_bn254, halo2_kzg, halo2_ipa) are removed.
 *     Old proof/hash IDs, wire formats, and status codes are not reassigned.
 */
#ifndef RUSTCRYPTO_FIELD_PROFILES_H
#define RUSTCRYPTO_FIELD_PROFILES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* BN254 Fr standalone roots (optional `bn254` feature / `bn254_field` archive).
 * These do not require the BN254 G1/G2 curve archive. */
int rustcrypto_bn254_field_fr_validate(const uint8_t *input, size_t input_len);
uint32_t rustcrypto_bn254_field_profile_id(void);     /* always 1 */
uint32_t rustcrypto_bn254_field_codec_version(void);  /* always 1 */

/* Multi-field profile codec (standard bundle; pure codec, no BN254 backend).
 * Profiles: 1 = BN254 Fr (32B BE, codec validation only),
 *           2 = Pasta Fp (32B BE),
 *           3 = BLS12-381 scalar (32B BE),
 *           4 = Goldilocks (8B LE).
 * Returns 0 for unsupported profile IDs. */
size_t rustcrypto_field_profile_canonical_len(uint32_t profile_id);

/* Returns RustCryptoOk (0) for canonical input, or a status error:
 *   RUSTCRYPTO_ERR_INVALID_LENGTH (9),
 *   RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT (20),
 *   RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE (27),
 *   RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
 *   RUSTCRYPTO_ERR_PANIC (-1).
 * Values >= modulus are rejected; never reduced implicitly. */
int rustcrypto_field_profile_validate(
    uint32_t profile_id, const uint8_t *input, size_t input_len);

#ifdef __cplusplus
}
#endif

#endif /* RUSTCRYPTO_FIELD_PROFILES_H */
