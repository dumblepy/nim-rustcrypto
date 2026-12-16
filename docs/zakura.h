#ifndef RUSTCRYPTO_ZAKURA_H
#define RUSTCRYPTO_ZAKURA_H
/*
 * C ABI for the opt-in `rustcrypto_zakura_*` namespace.
 *
 * This is the low-level boundary of the Zakura transparent ZKP profile.
 * Field elements are canonical 32-byte big-endian Pasta `Fp` encodings;
 * proofs and public instances are opaque `RCZKURPF` / `RCZKURIN` envelopes.
 * Prepared keys are process-local `uint64_t` handles, never wire artifacts.
 * The process-local handle table bounds live + pending reservations to 64:
 * prepare reserves its slot before params generation/keygen, publishes the
 * handle only on success, and releases the reservation on error or unwind.
 * A 65th concurrent/held handle returns RUSTCRYPTO_ERR_RESOURCE_LIMIT (28);
 * stale/released/unknown handles return RUSTCRYPTO_ERR_INVALID_PARAMETER (15).
 * Retained key snapshots stay alive for an operation already in progress.
 * Verify-only builds share the same handle bound and expose no prover RNG.
 *
 * Prover entropy failure (OS/WASI CSPRNG unavailable) fails closed with
 * RUSTCRYPTO_ERR_RANDOM_FAILED (19); no fixed-seed/clock fallback is used.
 * Verify-only calls do not require entropy.  T15 executes the Native and
 * wasm32-wasip1 cfg(test) seed-failure seam (3 entropy tests + 3 verify-only
 * tests) and verifies no test-only fault-injection symbol is present in the
 * product/verify-only archives.  No production backdoor or environment toggle
 * is exposed.
 *
 * T19 weighted admission: a process-wide deterministic budget of 1024 units
 * (k_weight(k)=1<<(k-8), prepared prover 4x / verify-only 1x, transient params
 * work 1x, in-flight prove 2x / verify 1x) rejects over-budget requests with
 * RUSTCRYPTO_ERR_RESOURCE_LIMIT (28).  The 64-handle bound and the 4-entry /
 * 16 MiB serialized-body params cache cap remain separate limits.  Budget units
 * are relative admission units and do NOT guarantee RSS, key bytes, allocator
 * headroom, or immunity from Rust allocator abort / OS OOM / Wasm guest grow
 * traps.  The limit and cost model are trusted build constants and cannot be
 * changed through this C ABI.
 *
 * T14 transcript canonicality: verification consumes the complete upstream
 * transcript payload (`CountingReader`).  A structurally valid envelope whose
 * internal transcript has trailing bytes (even with a correctly updated
 * proof_len) is rejected as invalid proof (VERIFICATION_FAILED, 8); malformed
 * envelopes keep their existing distinct error statuses.  `proof_validate`
 * checks envelope structure only and does not perform cryptographic transcript
 * verification or full-consumption enforcement.
 *
 * T17-Native default uses the upstream multicore/rayon pool; the
 * single-worker control is `RAYON_NUM_THREADS=1` in a fresh process.  WASI is
 * a serial build executed by Wasmer; Bare wasm32-unknown-unknown is build/link
 * validation only and is never an execution PASS.  T18 external k=14 profiles
 * (`0x2_0002` / `0x2_0003`) are heavy opt-in profiles (ADR-0129); the 5 s warm
 * p95 reference is not an SLO and is exceeded by single-worker/WASI paths.
 *
 * See docs/zakura.md for the profile, wire format and lifecycle rules.
 *
 * Buffer convention: every entry point has a panic guard and caller-owned
 * buffers.  Functions taking `out`/`out_cap`/`out_len` write the required
 * byte count to `*out_len`, return RUSTCRYPTO_ERR_NULL_OUTPUT when `out` is
 * NULL, and return RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT when `out_cap` is too
 * small.  The two-call sizing pattern is therefore:
 *
 *   status = rustcrypto_zakura_foo(..., NULL, 0, &len);   // sizes only
 *   buffer = malloc(len);
 *   status = rustcrypto_zakura_foo(..., buffer, len, &len);
 *
 * `rustcrypto_zakura_prove` is a special case: with `proof_out == NULL` it
 * writes exactly ZAKURA_PROOF_SIZING_LEN (MAX_PROOF_LEN + 64) to
 * `*proof_len` and returns RUSTCRYPTO_ERR_NULL_OUTPUT without running the
 * prover.
 */
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* Frozen RustCrypto status codes (copy of rustcrypto-ffi/src/status.rs).    */
/* ------------------------------------------------------------------------- */
#define RUSTCRYPTO_OK 0
#define RUSTCRYPTO_ERR_NULL_OUTPUT 1
#define RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT 2
#define RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA 3
#define RUSTCRYPTO_ERR_INVALID_SECRET_KEY 4
#define RUSTCRYPTO_ERR_INVALID_PUBLIC_KEY_FORMAT 5
#define RUSTCRYPTO_ERR_INVALID_MESSAGE_DIGEST 6
#define RUSTCRYPTO_ERR_INVALID_SIGNATURE 7
#define RUSTCRYPTO_ERR_VERIFICATION_FAILED 8
#define RUSTCRYPTO_ERR_INVALID_LENGTH 9
#define RUSTCRYPTO_ERR_INVALID_PRK_LENGTH 10
#define RUSTCRYPTO_ERR_AUTHENTICATION_FAILED 11
#define RUSTCRYPTO_ERR_INVALID_KEY_LENGTH 12
#define RUSTCRYPTO_ERR_INVALID_NONCE_LENGTH 13
#define RUSTCRYPTO_ERR_INVALID_TAG_LENGTH 14
#define RUSTCRYPTO_ERR_INVALID_PARAMETER 15
#define RUSTCRYPTO_ERR_INVALID_PASSWORD_HASH_FORMAT 16
#define RUSTCRYPTO_ERR_INVALID_CERTIFICATE 17
#define RUSTCRYPTO_ERR_DECRYPTION_FAILED 18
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
#define RUSTCRYPTO_ERR_LEAF_REUSE 29
#define RUSTCRYPTO_ERR_LEAF_EXHAUSTED 30
#define RUSTCRYPTO_ERR_STATE_PERSISTENCE 31
#define RUSTCRYPTO_ERR_VERSION_MISMATCH 32
#define RUSTCRYPTO_ERR_PANIC (-1)

/* ------------------------------------------------------------------------- */
/* Profile and circuit identifiers.                                          */
/* ------------------------------------------------------------------------- */
/* Zakura Vesta/IPA profile (Pasta `Fp`, Blake2b transcript, IPA PCS). */
#define ZAKURA_PROFILE_VESTA_IPA 1u
/* Current proof/instances/params envelope revision. */
#define ZAKURA_CODEC_VERSION 1u

/* Built-in circuit ids (1..=12).  Ids >= ZAKURA_EXTERNAL_CIRCUIT_ID_BASE
 * are reserved for compile-time external adapters and are rejected as
 * RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE (27) in this build. */
#define ZAKURA_CIRCUIT_CUBIC 1u
#define ZAKURA_CIRCUIT_POSEIDON_PREIMAGE 2u
#define ZAKURA_CIRCUIT_RANGE_U64 3u
#define ZAKURA_CIRCUIT_VALUE_CONSERVATION 4u
#define ZAKURA_CIRCUIT_MERKLE_MEMBERSHIP 5u
#define ZAKURA_CIRCUIT_RANGE_U128 6u
#define ZAKURA_CIRCUIT_CONDITIONAL_SELECT 7u
#define ZAKURA_CIRCUIT_EQUALITY_NONZERO 8u
#define ZAKURA_CIRCUIT_NOTE_COMMITMENT 9u
#define ZAKURA_CIRCUIT_NULLIFIER 10u
#define ZAKURA_CIRCUIT_ARBITRARY_DEPTH_MERKLE 11u
/* u128 2-in/2-out conservation with domain-bound Poseidon commitment (v1).
 * Note: this commitment is deterministic (no blinding) and alone does not
 * guarantee hiding of low-entropy amounts.  The Pasta Poseidon P128Pow5T3
 * arity-2 independent local KAT scope covers ConstantLength<2> only; ID9
 * note-commitment ConstantLength<4>, ID10 nullifier ConstantLength<3>, and
 * external PRF profiles remain separate experimental profiles and are not
 * approved by that arity-2 KAT.  ID4 `value-conservation-2x2` still does NOT
 * constrain its `domain_tag` public input in-circuit. */
#define ZAKURA_CIRCUIT_U128_CONSERVATION 12u
#define ZAKURA_EXTERNAL_CIRCUIT_ID_BASE 0x10000u

/* ------------------------------------------------------------------------- */
/* Bounds and encoding lengths.                                              */
/* ------------------------------------------------------------------------- */
#define ZAKURA_MIN_K 8u
#define ZAKURA_MAX_K 15u
#define ZAKURA_MAX_WITNESS_LEN (1024u * 1024u)
#define ZAKURA_MAX_PROOF_LEN (1024u * 1024u)
#define ZAKURA_MAX_INSTANCE_COLUMNS 8u
#define ZAKURA_MAX_INSTANCE_VALUES 4096u
/* Canonical external field encoding size (big-endian `Fp`). */
#define ZAKURA_FIELD_LEN 32u
/* SHA-256 digest length used for pinned artifact identities. */
#define ZAKURA_DIGEST_LEN 32u
/* Value reported by `rustcrypto_zakura_prove` when `proof_out == NULL`. */
#define ZAKURA_PROOF_SIZING_LEN (ZAKURA_MAX_PROOF_LEN + 64u)

/* `rustcrypto_zakura_handle_digest` kind selector. */
#define ZAKURA_DIGEST_KIND_PARAMS 0u
#define ZAKURA_DIGEST_KIND_VK 1u
#define ZAKURA_DIGEST_KIND_PK 2u

/* ------------------------------------------------------------------------- */
/* Capability bits reported by `rustcrypto_zakura_profile_info`.             */
/* ------------------------------------------------------------------------- */
#define ZAKURA_CAP_PREPARE (1u << 0)
#define ZAKURA_CAP_PROVE (1u << 1)
#define ZAKURA_CAP_VERIFY (1u << 2)
#define ZAKURA_CAP_VERIFY_PINNED (1u << 3)
/* Prepared key artifacts are not available in the first integration. */
#define ZAKURA_CAP_KEY_ARTIFACTS (1u << 4)
/* Strict public params artifact encode/validate/load. */
#define ZAKURA_CAP_PARAMS_ARTIFACT (1u << 5)

/* ------------------------------------------------------------------------- */
/* `#[repr(C)]` introspection structures (native-endian uint32_t fields).    */
/* Not a wire format.                                                        */
/* ------------------------------------------------------------------------- */
typedef struct ZakuraProfileInfo {
    uint32_t profile_id;
    uint32_t codec_version;
    uint32_t min_k;
    uint32_t max_k;
    uint32_t max_witness_len;
    uint32_t max_proof_len;
    uint32_t capabilities;
} ZakuraProfileInfo;

typedef struct ZakuraCircuitInfo {
    uint32_t circuit_id;
    uint32_t circuit_version;
    uint32_t min_k;
    uint32_t max_k;
    uint32_t witness_len;
    uint32_t instance_columns;
    uint32_t instance_values;
} ZakuraCircuitInfo;

/* ------------------------------------------------------------------------- */
/* Introspection.                                                            */
/* ------------------------------------------------------------------------- */
int rustcrypto_zakura_profile_info(ZakuraProfileInfo *out);
int rustcrypto_zakura_circuit_info(uint32_t circuit_id, ZakuraCircuitInfo *out);
uint32_t rustcrypto_zakura_circuit_count(void);
int rustcrypto_zakura_circuit_info_at(uint32_t index, ZakuraCircuitInfo *out);

/* ------------------------------------------------------------------------- */
/* Prepared-key handles (process-local, release explicitly; 64 live+pending).*/
/* ------------------------------------------------------------------------- */
int rustcrypto_zakura_prepare(uint32_t circuit_id, uint32_t circuit_version,
                              uint32_t k, uint64_t *handle_out);
int rustcrypto_zakura_release(uint64_t handle);
/* kind: ZAKURA_DIGEST_KIND_{PARAMS,VK,PK}; writes ZAKURA_DIGEST_LEN bytes. */
int rustcrypto_zakura_handle_digest(uint64_t handle, uint32_t kind,
                                    uint8_t *out, size_t out_cap,
                                    size_t *out_len);
int rustcrypto_zakura_params_digest(uint32_t k, uint8_t *out, size_t out_cap,
                                    size_t *out_len);
/*
 * Strict public params artifact (`RCZKURPS`): a 64-byte header
 * (magic/version/profile/derivation/upstream-encoding/k/body_len/sha256(body))
 * followed by the upstream `Params::write` body.  The canonical trust anchor
 * is the pinned deterministic upstream `Params::new(k)` digest for k=8..15:
 * `validate` checks header/length/body SHA-256 and that pinned canonical digest
 * before curve point decoding, then re-decodes and re-serializes canonically.
 * A syntactically self-consistent non-generator point sequence/permutation is
 * rejected with RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA (25) and writes the 32-byte
 * params digest only on success.  `load` also requires the caller's
 * independently trusted expected digest/length to match before any cache
 * mutation; wrong pins/length return RUSTCRYPTO_ERR_INVALID_PARAMETER (15) or
 * RUSTCRYPTO_ERR_INVALID_LENGTH (9), and failed loads leave the bounded
 * (count 4 / 16 MiB serialized-body bytes) params cache unchanged.  The
 * 16 MiB cap bounds serialized body bytes only and is not an RSS/PK/VK
 * guarantee; params decode/validate/load/serialize work is also subject to
 * the T19 weighted admission budget (RESOURCE_LIMIT, 28).
 */
int rustcrypto_zakura_params_artifact(uint32_t k, uint8_t *out,
                                      size_t out_cap, size_t *out_len);
int rustcrypto_zakura_params_artifact_validate(const uint8_t *input,
                                               size_t input_len,
                                               uint8_t *out_digest,
                                               size_t out_digest_cap,
                                               size_t *out_digest_len);
int rustcrypto_zakura_params_artifact_load(const uint8_t *input,
                                           size_t input_len,
                                           const uint8_t *expected_digest,
                                           size_t expected_digest_len);
/* Returns 1 if prepared, 0 if upstream declined/no-op, negative on error. */
int rustcrypto_zakura_prepare_zero_checks(uint64_t handle);

/* ------------------------------------------------------------------------- */
/* Prove / verify.                                                           */
/* ------------------------------------------------------------------------- */
/* T19: prove/verify in-flight work also consumes weighted admission budget
 * (2x / 1x respectively); overflow or exhaustion returns RESOURCE_LIMIT (28)
 * before the expensive operation starts.  T15: entropy failure returns
 * RANDOM_FAILED (19) and produces no proof.  T14: verify/verify_pinned
 * enforce complete transcript consumption and return VERIFICATION_FAILED (8)
 * for an invalid/extra-payload proof; malformed envelopes return their
 * existing specific error status. */
int rustcrypto_zakura_prove(uint64_t handle, const uint8_t *witness,
                            size_t witness_len, const uint8_t *instances,
                            size_t instances_len, uint8_t *proof_out,
                            size_t proof_cap, size_t *proof_len);
int rustcrypto_zakura_verify(uint64_t handle, const uint8_t *proof,
                             size_t proof_len, const uint8_t *instances,
                             size_t instances_len);
int rustcrypto_zakura_verify_pinned(uint64_t handle,
                                    const uint8_t *vk_digest,
                                    size_t vk_digest_len,
                                    const uint8_t *proof, size_t proof_len,
                                    const uint8_t *instances,
                                    size_t instances_len);
int rustcrypto_zakura_vk_validate_pinned(uint64_t handle,
                                         const uint8_t *vk_digest,
                                         size_t vk_digest_len);

/* ------------------------------------------------------------------------- */
/* Envelope validation.                                                      */
/* ------------------------------------------------------------------------- */
/* Structural envelope validation only.  It does not decrypt/verify the proof
 * transcript and therefore does not enforce T14 complete transcript payload
 * consumption; use verify/verify_pinned for cryptographic acceptance. */
int rustcrypto_zakura_proof_validate(const uint8_t *proof, size_t proof_len);
int rustcrypto_zakura_instances_validate(const uint8_t *instances,
                                         size_t instances_len);

/* ------------------------------------------------------------------------- */
/* Canonical instances and field encodings.                                  */
/* ------------------------------------------------------------------------- */
/* `values` is `instance_value_count` packed 32-byte big-endian elements. */
int rustcrypto_zakura_encode_instances(uint32_t circuit_id,
                                       uint32_t circuit_version, uint32_t k,
                                       const uint8_t *values,
                                       size_t values_len, uint8_t *out,
                                       size_t out_cap, size_t *out_len);
int rustcrypto_zakura_field_reencode(const uint8_t *input, size_t input_len,
                                     uint8_t *out, size_t out_cap);
uint32_t rustcrypto_zakura_field_len(void);
uint32_t rustcrypto_zakura_digest_len(void);

/* ------------------------------------------------------------------------- */
/* Statement-building helpers.                                               */
/* ------------------------------------------------------------------------- */
int rustcrypto_zakura_cubic_output(const uint8_t *input, size_t input_len,
                                   uint8_t *out);
int rustcrypto_zakura_poseidon_preimage_digest(const uint8_t *input,
                                               size_t input_len,
                                               uint8_t *out);
int rustcrypto_zakura_merkle_root(const uint8_t *leaf, size_t leaf_len,
                                  const uint8_t *siblings,
                                  size_t siblings_len,
                                  const uint8_t *directions,
                                  size_t directions_len, uint8_t *out);
int rustcrypto_zakura_u128_to_field(const uint8_t *input, size_t input_len,
                                    uint8_t *out);
int rustcrypto_zakura_note_commitment(const uint8_t *domain,
                                      size_t domain_len, uint64_t amount,
                                      const uint8_t *owner, size_t owner_len,
                                      const uint8_t *randomness,
                                      size_t randomness_len, uint8_t *out);
int rustcrypto_zakura_nullifier(const uint8_t *domain, size_t domain_len,
                                const uint8_t *commitment,
                                size_t commitment_len,
                                const uint8_t *owner_secret,
                                size_t owner_secret_len, uint8_t *out);
int rustcrypto_zakura_arbitrary_merkle_root(
    const uint8_t *leaf, size_t leaf_len, const uint8_t *siblings,
    size_t siblings_len, const uint8_t *directions, size_t directions_len,
    uint32_t depth, uint8_t *out);
int rustcrypto_zakura_u64_to_field(uint64_t value, uint8_t *out);
int rustcrypto_zakura_field_to_u64(const uint8_t *input, size_t input_len,
                                   uint64_t *out);

/* ------------------------------------------------------------------------- */
/* Diagnostics.                                                              */
/* ------------------------------------------------------------------------- */
/* Valid = 1, invalid = 0, other = negative status. */
int rustcrypto_zakura_verify_bool(uint64_t handle, const uint8_t *proof,
                                  size_t proof_len, const uint8_t *instances,
                                  size_t instances_len);
/* Returns a static NUL-terminated string; the caller must not free it. */
const uint8_t *rustcrypto_zakura_status_name(int status);

#ifdef __cplusplus
}
#endif
#endif /* RUSTCRYPTO_ZAKURA_H */
