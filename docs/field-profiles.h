/*
 * BN254 field-only canonical codec and field-profile C ABI.
 *
 * Branch 123 / ADR-0111, updated for release 0.4.0 (Stage C / ADR-0114).
 * This header is documentation for the stable C ABI owned by the `bn254_field`
 * and `field_profile` archives. It does not require the BN254 G1/G2 curve
 * archive or any proof backend.
 *
 * 0.4.0 distribution contract:
 *   - `field_profile` (rustcrypto_field_profile_*) is in the standard bundle.
 *     It is a pure canonical codec and supports BN254 legacy profile ID 1 for
 *     codec validation only. It is NOT a proof or curve backend, and does not
 *     require any BN254 archive.
 *   - `bn254_field` (rustcrypto_bn254_field_*) is optional / opt-in and is NOT
 *     in the standard bundle. Together with `poseidon` / `poseidon2` it is
 *     available only through explicit opt-in (Cargo `bn254-field-only` /
 *     `full,bn254-field-only` or legacy opt-in; Nim `-d:rustcryptoBn254FieldOnly`
 *     / `-d:rustcryptoBn254Legacy` plus the matching opt-in asset / fetch task).
 *   - The BN254 curve and proof archives are also opt-in only. Legacy BN254 is
 *     deprecated for new assets and is retained for historical verification
 *     during the 0.4.x migration window. Stage D is not complete.
 *
 * All inputs are caller-owned, read-only byte buffers. No function allocates
 * memory returned to the caller and no function reduces a value modulo the
 * field modulus. A value greater than or equal to the modulus, a wrong length,
 * a wrong byte order, or an unknown profile is rejected. Old digests / roots /
 * proofs / keys / SRS must not be cast or reduced into another profile.
 *
 * Status codes are the existing RUSTCRYPTO_* values from status.rs:
 *   0  RUSTCRYPTO_OK
 *   3  RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
 *   9  RUSTCRYPTO_ERR_INVALID_LENGTH
 *  20  RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
 *  27  RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
 *  -1  RUSTCRYPTO_ERR_PANIC (panic caught at the ABI boundary)
 */

#ifndef RUSTCRYPTO_FIELD_PROFILES_H
#define RUSTCRYPTO_FIELD_PROFILES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Field profile identifiers.
 * ID 1 is the deprecated BN254 legacy codec. It is supported by the standard
 * `field_profile` archive for canonical codec validation only; it does not
 * imply BN254 curve, proof, or hash availability (those are opt-in). */
#define RUSTCRYPTO_FIELD_PROFILE_BN254_FR_LEGACY 1u  /* 32-byte big-endian */
#define RUSTCRYPTO_FIELD_PROFILE_PASTA_FP 2u         /* 32-byte big-endian */
#define RUSTCRYPTO_FIELD_PROFILE_BLS12_381_SCALAR 3u /* 32-byte big-endian */
#define RUSTCRYPTO_FIELD_PROFILE_GOLDILOCKS 4u       /* 8-byte little-endian */

/* BN254 Fr field-only codec (optional `bn254_field` archive, opt-in since 0.4.0). */
int rustcrypto_bn254_field_fr_validate(const uint8_t *input, size_t input_len);
uint32_t rustcrypto_bn254_field_profile_id(void);     /* always 1 */
uint32_t rustcrypto_bn254_field_codec_version(void);  /* always 1 */

/* Explicit field-profile codec (standard `field_profile` archive; pure codec). */
size_t rustcrypto_field_profile_canonical_len(uint32_t profile_id);
int rustcrypto_field_profile_validate(
    uint32_t profile_id,
    const uint8_t *input,
    size_t input_len);

#ifdef __cplusplus
}
#endif

#endif /* RUSTCRYPTO_FIELD_PROFILES_H */
