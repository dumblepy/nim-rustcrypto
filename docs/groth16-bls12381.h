#ifndef RUSTCRYPTO_GROTH16_BLS12381_H
#define RUSTCRYPTO_GROTH16_BLS12381_H
/*
 * C ABI for the experimental Groth16 / BLS12-381 profile (RCG16B1, profile 1).
 *
 * STATUS: EXPERIMENTAL. NOT PRODUCTION-APPROVED. NOT AUDITED.
 * BLS12-381 is not claimed to satisfy a strict 128-bit target or PQ safety.
 * Legacy Groth16/BN254 is a separate deprecated profile. There is no silent
 * migration and no wire compatibility between the two.
 *
 * Point encoding is arkworks' checked compressed encoding (G1 48 bytes,
 * G2 96 bytes). It is NOT the Zcash/blst encoding used by
 * rustcrypto/algorithm/bls; never mix the two.
 *
 * Buffer convention: Rust panics are contained at the ABI boundary, and every
 * function uses caller-owned buffers. No ownership is transferred to or from
 * Rust. Output pointers are written only on success (except setup, which writes
 * required lengths before returning RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT so the
 * caller can retry).
 *
 * Trust convention: the verifier NEVER treats an embedded key or digest as
 * approved. The caller must obtain and pin an independently approved VK (for
 * example at build time). A proof binds to a VK by digest; it does not make an
 * arbitrary VK trustworthy.
 *
 * See docs/groth16-bls12381.md, docs/groth16-bls12381-prover.md and
 * docs/adr/ADR-0110-groth16-bls12381.md.
 */
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* Profile / wire constants.                                                 */
/* ------------------------------------------------------------------------- */
#define RUSTCRYPTO_GROTH16_BLS12381_PROFILE_ID 1u
#define RUSTCRYPTO_GROTH16_BLS12381_CODEC_VERSION 1u

/* Envelope magics. Proof/VK/PK magics are exactly 8 bytes with no NUL byte.
 * The circuit IR magic is 8 bytes including its trailing NUL byte; the C
 * string literal below is 8 bytes including the implicit terminator. */
#define RUSTCRYPTO_GROTH16_BLS12381_PROOF_MAGIC "RCG16B1P"
#define RUSTCRYPTO_GROTH16_BLS12381_VK_MAGIC "RCG16B1V"
#define RUSTCRYPTO_GROTH16_BLS12381_PK_MAGIC "RCG16B1K"
#define RUSTCRYPTO_GROTH16_BLS12381_CIRCUIT_DIGEST_DOMAIN "RCG16B1-CIRC-v1"

/* Canonical 32-byte big-endian BLS12-381 Fr scalar. */
#define RUSTCRYPTO_GROTH16_BLS12381_FR_LEN 32u
/* SHA-256 circuit / VK digest length. */
#define RUSTCRYPTO_GROTH16_BLS12381_DIGEST_LEN 32u
/* Upstream canonical compressed point lengths. */
#define RUSTCRYPTO_GROTH16_BLS12381_G1_COMPRESSED_LEN 48u
#define RUSTCRYPTO_GROTH16_BLS12381_G2_COMPRESSED_LEN 96u

/* Proof envelope: magic(8) + version(4) + profile(4) + circuit digest(32)
 * + vk digest(32) + body length(4) = 84-byte header, then
 * A:G1(48) || B:G2(96) || C:G1(48) = 192-byte body. Total 276 bytes. */
#define RUSTCRYPTO_GROTH16_BLS12381_PROOF_HEADER_LEN 84u
#define RUSTCRYPTO_GROTH16_BLS12381_PROOF_BODY_LEN 192u
#define RUSTCRYPTO_GROTH16_BLS12381_PROOF_V1_LEN 276u

/* VK envelope: 388 fixed bytes (magic 8 + version 4 + profile 4
 * + circuit digest 32 + alpha 48 + beta/gamma/delta G2 3*96 + ic count 4)
 * plus 48 * ic_count bytes. ic_count must be 1..=4096. */
#define RUSTCRYPTO_GROTH16_BLS12381_VK_FIXED_LEN 388u
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_IC_LEN 4096u
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_PUBLIC_INPUTS \
  (RUSTCRYPTO_GROTH16_BLS12381_MAX_IC_LEN - 1u)
#define RUSTCRYPTO_GROTH16_BLS12381_VK_MAX_LEN \
  (RUSTCRYPTO_GROTH16_BLS12381_VK_FIXED_LEN + \
   RUSTCRYPTO_GROTH16_BLS12381_MAX_IC_LEN * \
     RUSTCRYPTO_GROTH16_BLS12381_G1_COMPRESSED_LEN)

/* Circuit IR RCCIRB1 limits (prover side). */
#define RUSTCRYPTO_GROTH16_BLS12381_CIRCUIT_MAGIC "RCCIRB1" /* 8th byte is NUL */
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_INPUTS 256u
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_NODES 1024u
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_CONSTRAINTS 32768u
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_CIRCUIT_BYTES 65536u
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_KEY_BYTES (16u * 1024u * 1024u)
/* Maximum live prepared-key handles per process. */
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_PREPARED_KEYS 8u

/* ------------------------------------------------------------------------- */
/* Status codes used by this profile (frozen copies from status.rs).         */
/* ------------------------------------------------------------------------- */
#define RUSTCRYPTO_OK 0
#define RUSTCRYPTO_ERR_NULL_OUTPUT 1
#define RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT 2
#define RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA 3
#define RUSTCRYPTO_ERR_VERIFICATION_FAILED 8
#define RUSTCRYPTO_ERR_INVALID_LENGTH 9
#define RUSTCRYPTO_ERR_INVALID_PARAMETER 15
#define RUSTCRYPTO_ERR_RANDOM_FAILED 19
#define RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT 20
#define RUSTCRYPTO_ERR_INVALID_CURVE_POINT 21
#define RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT 22
#define RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY 23
#define RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT 24
#define RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA 25
#define RUSTCRYPTO_ERR_INVALID_WITNESS 26
#define RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE 27
#define RUSTCRYPTO_ERR_RESOURCE_LIMIT 28
#define RUSTCRYPTO_ERR_VERSION_MISMATCH 32
#define RUSTCRYPTO_ERR_PANIC (-1)

/* ------------------------------------------------------------------------- */
/* Verifier ABI (archive: groth16_bls12381, feature: groth16-bls12381).      */
/*                                                                           */
/* verify returns RUSTCRYPTO_OK only when the proof is valid. A structurally */
/* valid proof that does not verify returns RUSTCRYPTO_ERR_VERIFICATION_FAILED */
/* (8). Malformed envelopes, wrong version/profile/key/circuit bindings and  */
/* non-canonical Fr values return their own codes.                           */
/*                                                                           */
/* inputs is input_count packed 32-byte canonical big-endian Fr values;       */
/* inputs_len must equal input_count * 32. vk is a complete RCG16B1V         */
/* envelope and must be independently approved by the caller.                */
/* ------------------------------------------------------------------------- */
int rustcrypto_groth16_bls12381_verify(
    const uint8_t *vk, size_t vk_len,
    const uint8_t *proof, size_t proof_len,
    const uint8_t *inputs, size_t inputs_len,
    size_t input_count);

/* Structural validation without a pairing check. */
int rustcrypto_groth16_bls12381_vk_validate(
    const uint8_t *vk, size_t vk_len);
int rustcrypto_groth16_bls12381_proof_validate(
    const uint8_t *proof, size_t proof_len);

/* Writes the 32-byte SHA-256 digest of the complete VK envelope. This is an
 * identity helper, not proof of key provenance or ceremony approval. */
int rustcrypto_groth16_bls12381_vk_digest(
    const uint8_t *vk, size_t vk_len,
    uint8_t *out_digest, size_t out_len);

/* Runtime profile introspection. */
uint32_t rustcrypto_groth16_bls12381_profile_id(void);
uint32_t rustcrypto_groth16_bls12381_codec_version(void);

/* ------------------------------------------------------------------------- */
/* PROVER ONLY / EXPERIMENTAL.                                               */
/*                                                                           */
/* These symbols exist only in the optional groth16_bls12381_prover archive  */
/* built with feature groth16-bls12381-prover. A verify-only deployment must */
/* not link them. setup is a DEVELOPMENT SINGLE-PARTY operation: it is not a */
/* production ceremony, has no participant transcript and no approved key    */
/* provenance. Never use it for real assets.                                 */
/* ------------------------------------------------------------------------- */

/* Must fill the entire requested buffer and return 0 on success. Use OS
 * getrandom / Web Crypto. Fixed seeds, wall-clock time and Math.random are
 * forbidden. A missing or failing callback returns RANDOM_FAILED (19). */
typedef int (*rustcrypto_groth16_bls12381_random_cb)(
    uint8_t *out, size_t len);

/* Development setup. Writes PK and VK to caller-owned buffers.
 *
 * On success returns 0 and writes actual lengths to *key_len / *vk_len.
 * If either capacity is too small, writes the required lengths and returns
 * RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT (2); the caller must retry with a fresh
 * setup. key_len / vk_len must be non-NULL (NULL_OUTPUT, 1). */
int rustcrypto_groth16_bls12381_setup(
    const uint8_t *circuit, size_t circuit_len,
    rustcrypto_groth16_bls12381_random_cb random,
    uint8_t *key, size_t key_cap, size_t *key_len,
    uint8_t *vk, size_t vk_cap, size_t *vk_len);

/* Proves a circuit-defined statement. circuit is a canonical RCCIRB1
 * definition; key is a complete RCG16B1K envelope; public_inputs and witness
 * are packed canonical 32-byte big-endian Fr values. output must have room
 * for PROOF_V1_LEN (276) bytes. On failure no partial proof is written.
 * All buffers are caller-owned and must be valid and non-overlapping. */
int rustcrypto_groth16_bls12381_prove(
    const uint8_t *circuit, size_t circuit_len,
    const uint8_t *key, size_t key_len,
    const uint8_t *public_inputs, size_t public_len,
    const uint8_t *witness, size_t witness_len,
    rustcrypto_groth16_bls12381_random_cb random,
    uint8_t *output, size_t output_len);

/* Prepares a checked proving key once and returns an opaque process-local
 * handle bound to the circuit digest. Handles are never reused and at most
 * RUSTCRYPTO_GROTH16_BLS12381_MAX_PREPARED_KEYS may be live. A full registry
 * returns RESOURCE_LIMIT (28); a NULL out_handle returns NULL_OUTPUT (1). */
int rustcrypto_groth16_bls12381_key_prepare(
    const uint8_t *circuit, size_t circuit_len,
    const uint8_t *key, size_t key_len,
    uint64_t *out_handle);

/* Releases a prepared key. Unknown or already-released handles return
 * INVALID_PARAMETER (15). */
int rustcrypto_groth16_bls12381_key_release(uint64_t handle);

/* Proves with a prepared key. The circuit is taken from the handle, so a
 * caller cannot mix it with a different circuit definition. */
int rustcrypto_groth16_bls12381_prove_prepared(
    uint64_t handle,
    const uint8_t *public_inputs, size_t public_len,
    const uint8_t *witness, size_t witness_len,
    rustcrypto_groth16_bls12381_random_cb random,
    uint8_t *output, size_t output_len);

/* ------------------------------------------------------------------------- */
/* REVISION-2 PROVER ONLY / EXPERIMENTAL.                                    */
/*                                                                           */
/* These additive symbols exist only in the groth16_bls12381_prover archive  */
/* built with feature groth16-bls12381-hash. They do not change revision-1   */
/* semantics or the verifier archive. setup is a DEVELOPMENT SINGLE-PARTY    */
/* operation: it is not a production ceremony and has no approved key        */
/* provenance. Never use it for real assets.                                 */
/*                                                                           */
/* The circuit is a canonical RCCIRB2 definition ("RCCIRB2" plus a NUL 8th   */
/* byte). The proving key uses the distinct RCG16B2K envelope. The proof and */
/* verifying key keep the existing RCG16B1P/RCG16B1V envelopes, so a v2      */
/* proof/VK pair can be checked with rustcrypto_groth16_bls12381_verify.     */
/* ------------------------------------------------------------------------- */
#define RUSTCRYPTO_GROTH16_BLS12381_PK_V2_MAGIC "RCG16B2K"
#define RUSTCRYPTO_GROTH16_BLS12381_CIRCUIT_V2_MAGIC "RCCIRB2" /* 8th byte is NUL */

/* Development setup for a revision-2 circuit. Writes the RCG16B2K key and
 * RCG16B1V VK to caller-owned buffers. On success returns 0 and writes the
 * actual lengths to *key_len / *vk_len. If either capacity is too small, the
 * required lengths are still written and OUTPUT_TOO_SHORT (2) is returned;
 * the caller must retry with a fresh setup. key_len / vk_len must be non-NULL
 * (NULL_OUTPUT, 1). */
int rustcrypto_groth16_bls12381_v2_setup(
    const uint8_t *circuit, size_t circuit_len,
    rustcrypto_groth16_bls12381_random_cb random,
    uint8_t *key, size_t key_cap, size_t *key_len,
    uint8_t *vk, size_t vk_cap, size_t *vk_len);

/* Proves a revision-2 statement. circuit is a canonical RCCIRB2 definition;
 * key is a complete RCG16B2K envelope; public_inputs and witness are packed
 * canonical 32-byte big-endian Fr values. proof must have room for
 * PROOF_V1_LEN (276) bytes. On failure no partial proof is written. All
 * buffers are caller-owned and must be valid and non-overlapping. */
int rustcrypto_groth16_bls12381_v2_prove(
    const uint8_t *circuit, size_t circuit_len,
    const uint8_t *key, size_t key_len,
    const uint8_t *public_inputs, size_t public_len,
    const uint8_t *witness, size_t witness_len,
    rustcrypto_groth16_bls12381_random_cb random,
    uint8_t *proof, size_t proof_cap);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* RUSTCRYPTO_GROTH16_BLS12381_H */
