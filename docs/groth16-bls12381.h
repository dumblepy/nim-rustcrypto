#ifndef RUSTCRYPTO_GROTH16_BLS12381_H
#define RUSTCRYPTO_GROTH16_BLS12381_H
/*
 * C ABI for the experimental Groth16 / BLS12-381 profile.
 *
 * This is the canonical v2-only interface: circuit IR RCCIRB2, proving key
 * RCG16B2K, proof RCG16B2P and verifying key RCG16B2V (profile 2, codec
 * version 2). Revision 1 (RCCIRB1, RCG16B1K/P/V) is deleted. There is no
 * compatibility alias, runtime fallback or automatic conversion; every entry
 * point rejects old magic/version bytes fail-closed.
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
 * docs/adr/ADR-0110-groth16-bls12381.md. The prepared-key ABI and its
 * lifecycle/caps are specified by docs/adr/ADR-0121-groth16-prepared-key-c-abi.md
 * and docs/engineering/groth16-prepared-key-ffi.md.
 */
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* Profile / wire constants.                                                 */
/* ------------------------------------------------------------------------- */
#define RUSTCRYPTO_GROTH16_BLS12381_PROFILE_ID 2u
#define RUSTCRYPTO_GROTH16_BLS12381_CODEC_VERSION 2u

/* Envelope magics. Proof/VK/PK magics are exactly 8 bytes with no NUL byte.
 * The circuit IR magic is 8 bytes including its trailing NUL byte; the C
 * string literal below is 8 bytes including the implicit terminator. */
#define RUSTCRYPTO_GROTH16_BLS12381_PROOF_MAGIC "RCG16B2P"
#define RUSTCRYPTO_GROTH16_BLS12381_VK_MAGIC "RCG16B2V"
#define RUSTCRYPTO_GROTH16_BLS12381_PK_MAGIC "RCG16B2K"
#define RUSTCRYPTO_GROTH16_BLS12381_CIRCUIT_DIGEST_DOMAIN \
  "RCG16B2-CIRC-v1-neptune-filecoin-poseidon13"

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
#define RUSTCRYPTO_GROTH16_BLS12381_PROOF_LEN 276u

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

/* Canonical circuit IR RCCIRB2 limits (prover side). */
#define RUSTCRYPTO_GROTH16_BLS12381_CIRCUIT_MAGIC "RCCIRB2" /* 8th byte is NUL */
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_INPUTS 256u
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_NODES 1024u
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_CONSTRAINTS 32768u
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_CIRCUIT_BYTES 65536u
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_KEY_BYTES (16u * 1024u * 1024u)

/* RCCIRB2 opcode table. `aux` is the hash profile selector (1) for tags 7-9.
 * Tags 10+ and any wrong argc/aux are rejected fail-closed.
 *
 *   tag  meaning   argc  aux            cost
 *   0    constant  0     0              1
 *   1    add       2     0              2
 *   2    mul       2     0              2
 *   3    equal     2     0              2
 *   5    range     1     1..=128        768
 *   6    select    3     0              6
 *   7    poseidon  2     hash profile   234
 *   8    merkle32  65    hash profile   7584
 *   9    prf       3     hash profile   237   (domain, key, context)
 */
#define RUSTCRYPTO_GROTH16_BLS12381_PRF_ARGC 3u
#define RUSTCRYPTO_GROTH16_BLS12381_PRF_CONSTRAINTS 237u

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
/* non-canonical Fr values return their own codes. The proof must be an      */
/* RCG16B2P envelope and vk must be an RCG16B2V envelope; RCG16B1P/RCG16B1V  */
/* or version-1 bytes are rejected.                                          */
/*                                                                           */
/* inputs is input_count packed 32-byte canonical big-endian Fr values;       */
/* inputs_len must equal input_count * 32. vk must be independently approved  */
/* by the caller.                                                            */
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
/* not link them. The prepared-key functions below are the v2-only API; the  */
/* deleted revision-1 `_key_prepare` / `_key_release` / `_prove_prepared`    */
/* symbols are intentionally absent and are not coming back. setup is a      */
/* DEVELOPMENT SINGLE-PARTY operation: it is not a production ceremony, has  */
/* no participant transcript and no approved key provenance. Never use it    */
/* for real assets.                                                          */
/* ------------------------------------------------------------------------- */

/* Must fill the entire requested buffer and return 0 on success. Use OS
 * getrandom / Web Crypto. Fixed seeds, wall-clock time and Math.random are
 * forbidden. A missing or failing callback returns RANDOM_FAILED (19). */
typedef int (*rustcrypto_groth16_bls12381_random_cb)(
    uint8_t *out, size_t len);

/* Development setup for a canonical RCCIRB2 circuit. Writes an RCG16B2K
 * proving key and an RCG16B2V verifying key to caller-owned buffers.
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

/* Proves a canonical RCCIRB2 statement. key is a complete RCG16B2K envelope;
 * public_inputs and witness are packed canonical 32-byte big-endian Fr values.
 * output must have room for PROOF_LEN (276) bytes; on success it receives an
 * RCG16B2P proof. On failure no partial proof is written. All buffers are
 * caller-owned and must be valid and non-overlapping. */
int rustcrypto_groth16_bls12381_prove(
    const uint8_t *circuit, size_t circuit_len,
    const uint8_t *key, size_t key_len,
    const uint8_t *public_inputs, size_t public_len,
    const uint8_t *witness, size_t witness_len,
    rustcrypto_groth16_bls12381_random_cb random,
    uint8_t *output, size_t output_len);

/* ------------------------------------------------------------------------- */
/* v2 PREPARED PROVING KEY (PROVER ONLY / EXPERIMENTAL).                     */
/*                                                                           */
/* This is a new v2-only API. It is not the deleted revision-1 prepared-key  */
/* ABI: the old _key_prepare / _key_release / _prove_prepared symbols and    */
/* their opaque-handle contract do not exist and are not accepted as        */
/* aliases. Existing setup/prove/verify behavior, status codes and          */
/* RCG16B2P/RCG16B2V envelopes are unchanged.                               */
/*                                                                           */
/* Purpose: parse a canonical RCG16B2K envelope once and reuse the checked  */
/* key across proofs. `prepare` performs the same validation as `prove`'s   */
/* checked key decode (magic, codec/profile/revision, circuit digest and    */
/* bytes, query lengths, point decoding and one batched on-curve/subgroup   */
/* check). `prepared_prove` then only checks the circuit digest before      */
/* generating the same 276-byte proof as `prove`.                           */
/*                                                                           */
/* Handle lifecycle:                                                        */
/*   - `prepare` writes a non-zero handle on success. Handle 0 is invalid.  */
/*   - `prepared_prove` may be called any number of times while the handle  */
/*     is live, including concurrently from multiple threads.               */
/*   - `prepared_release` must be called exactly once per handle. Double    */
/*     release, released/cleared handles and handle 0 return               */
/*     RUSTCRYPTO_ERR_INVALID_PARAMETER (15).                               */
/*   - `prepared_clear` drops every live handle. Handles become invalid;    */
/*     already running prepared proofs still finish safely.                 */
/*                                                                           */
/* Memory caps (per process): at most 8 live handles and at most 64 MiB of  */
/* total canonical RCG16B2K envelope bytes. `prepare` checks both before    */
/* the expensive decode and again under the registry lock; exceeding either */
/* cap returns RUSTCRYPTO_ERR_RESOURCE_LIMIT (28) and stores nothing.       */
/* `prepared_count` / `prepared_bytes` are observation helpers. The parsed  */
/* key is public material and is not zeroized.                              */
/*                                                                           */
/* Concurrency: an in-flight `prepared_prove` clones the parsed key before  */
/* releasing the registry lock, so releasing or clearing its handle from    */
/* another thread cannot invalidate the call or cause a use-after-free.     */
/* Different handles may prove concurrently. Rust panics never cross the    */
/* ABI boundary.                                                            */
/*                                                                           */
/* Output/error contract: `prepared_prove` validates buffers and entropy    */
/* exactly like `prove`, writes the 276-byte proof only on success, and     */
/* returns the same status codes (INVALID_CIRCUIT_DATA 25, RANDOM_FAILED    */
/* 19, INVALID_WITNESS 26, VERIFICATION_FAILED 8, ...). A circuit/key       */
/* binding mismatch returns VERSION_MISMATCH (32). Invalid handles return    */
/* INVALID_PARAMETER (15).                                                  */
/* ------------------------------------------------------------------------- */
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_PREPARED_KEYS 8u
#define RUSTCRYPTO_GROTH16_BLS12381_MAX_PREPARED_BYTES \
  (64u * 1024u * 1024u)

/* Parses an RCG16B2K key once for the canonical RCCIRB2 circuit. Writes the
 * non-zero handle to *handle_out only on success. handle_out must be non-NULL
 * (NULL_OUTPUT, 1). Returns RESOURCE_LIMIT (28) when the count/byte caps would
 * be exceeded, and the same INVALID/UNSUPPORTED/VERSION codes as prove for a
 * malformed circuit or key. */
int rustcrypto_groth16_bls12381_prepare(
    const uint8_t *circuit, size_t circuit_len,
    const uint8_t *key, size_t key_len,
    uint64_t *handle_out);

/* Proves with a live prepared handle. Same inputs/output contract as prove.
 * Unknown/released/cleared handles return INVALID_PARAMETER (15). */
int rustcrypto_groth16_bls12381_prepared_prove(
    uint64_t handle,
    const uint8_t *circuit, size_t circuit_len,
    const uint8_t *public_inputs, size_t public_len,
    const uint8_t *witness, size_t witness_len,
    rustcrypto_groth16_bls12381_random_cb random,
    uint8_t *output, size_t output_len);

/* Releases one handle. Returns OK (0) once, INVALID_PARAMETER (15) otherwise. */
int rustcrypto_groth16_bls12381_prepared_release(uint64_t handle);

/* Live handle count / total canonical key bytes held. */
size_t rustcrypto_groth16_bls12381_prepared_count(void);
size_t rustcrypto_groth16_bls12381_prepared_bytes(void);

/* Drops every live handle. Returns OK (0) (panics are contained). */
int rustcrypto_groth16_bls12381_prepared_clear(void);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* RUSTCRYPTO_GROTH16_BLS12381_H */
