/*
 * BN254 field-only canonical codec and field-profile C ABI.
 *
 * Branch 123 / ADR-0111. This header is documentation for the stable C ABI
 * owned by the `bn254_field` and `field_profile` archives. It does not require
 * the BN254 G1/G2 curve archive or any proof backend.
 *
 * All inputs are caller-owned, read-only byte buffers. No function allocates
 * memory returned to the caller and no function reduces a value modulo the
 * field modulus. A value greater than or equal to the modulus, a wrong length,
 * a wrong byte order, or an unknown profile is rejected.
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

/* Field profile identifiers. */
#define RUSTCRYPTO_FIELD_PROFILE_BN254_FR_LEGACY 1u  /* 32-byte big-endian */
#define RUSTCRYPTO_FIELD_PROFILE_PASTA_FP 2u         /* 32-byte big-endian */
#define RUSTCRYPTO_FIELD_PROFILE_BLS12_381_SCALAR 3u /* 32-byte big-endian */
#define RUSTCRYPTO_FIELD_PROFILE_GOLDILOCKS 4u       /* 8-byte little-endian */

/* BN254 Fr field-only codec. */
int rustcrypto_bn254_field_fr_validate(const uint8_t *input, size_t input_len);
uint32_t rustcrypto_bn254_field_profile_id(void);     /* always 1 */
uint32_t rustcrypto_bn254_field_codec_version(void);  /* always 1 */

/* Explicit field-profile codec. */
size_t rustcrypto_field_profile_canonical_len(uint32_t profile_id);
int rustcrypto_field_profile_validate(
    uint32_t profile_id,
    const uint8_t *input,
    size_t input_len);

#ifdef __cplusplus
}
#endif

#endif /* RUSTCRYPTO_FIELD_PROFILES_H */
