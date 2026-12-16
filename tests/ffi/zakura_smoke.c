/*
 * C compile/link/run smoke test for docs/zakura.h.
 *
 * Exercises the opt-in `rustcrypto_zakura_*` C ABI against the per-algorithm
 * bundle archives: introspection, prepare, canonical cubic instances, prove,
 * verify (including negative paths), pinned verification, handle lifecycle and
 * invalid-argument handling.
 *
 * Build and run through `bash ci/test_zakura_c_header.sh`; the link step needs
 * `rustcrypto-ffi/dist/<target>/release/librust_crypto_ffi_*.a`.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../docs/zakura.h"

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            goto cleanup;                                                    \
        }                                                                    \
    } while (0)

#define CHECK_STATUS(expr, expected)                                         \
    do {                                                                     \
        int check_status_ = (expr);                                          \
        if (check_status_ != (expected)) {                                   \
            fprintf(stderr, "FAIL %s:%d: %s = %d, expected %d\n", __FILE__,  \
                    __LINE__, #expr, check_status_, (expected));             \
            goto cleanup;                                                    \
        }                                                                    \
    } while (0)

static void set_be_field(uint8_t out[ZAKURA_FIELD_LEN], uint8_t value) {
    memset(out, 0, ZAKURA_FIELD_LEN);
    out[ZAKURA_FIELD_LEN - 1] = value;
}

static int read_binary_file(const char *path, uint8_t **out, size_t *out_len) {
    FILE *file = fopen(path, "rb");
    long size;
    uint8_t *buffer;
    size_t read_len;

    if (file == NULL) {
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return -1;
    }
    size = ftell(file);
    if (size <= 0) {
        fclose(file);
        return -1;
    }
    if (fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return -1;
    }
    buffer = (uint8_t *)malloc((size_t)size);
    if (buffer == NULL) {
        fclose(file);
        return -1;
    }
    read_len = fread(buffer, 1, (size_t)size, file);
    fclose(file);
    if (read_len != (size_t)size) {
        free(buffer);
        return -1;
    }
    *out = buffer;
    *out_len = read_len;
    return 0;
}

static int hex_nibble(char value) {
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    if (value >= 'A' && value <= 'F') {
        return value - 'A' + 10;
    }
    return -1;
}

static int read_hex_digest_file(const char *path, uint8_t out[ZAKURA_DIGEST_LEN]) {
    FILE *file = fopen(path, "rb");
    char text[ZAKURA_DIGEST_LEN * 2 + 2];
    size_t length;
    size_t index;

    if (file == NULL) {
        return -1;
    }
    length = fread(text, 1, sizeof(text), file);
    fclose(file);
    if (length < ZAKURA_DIGEST_LEN * 2) {
        return -1;
    }
    for (index = 0; index < ZAKURA_DIGEST_LEN; ++index) {
        int hi = hex_nibble(text[2 * index]);
        int lo = hex_nibble(text[2 * index + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[index] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/*
 * Encodes one canonical public instance with the documented two-call sizing
 * convention.  Returns a RustCrypto status; -100/-101 mean allocation or
 * bound violations inside this helper.
 */
static int encode_one_instance(uint32_t circuit_id, uint32_t circuit_version,
                               uint32_t k,
                               const uint8_t value[ZAKURA_FIELD_LEN],
                               uint8_t **out, size_t *out_len) {
    const size_t max_envelope =
        (size_t)ZAKURA_MAX_INSTANCE_VALUES * ZAKURA_FIELD_LEN + 64u;
    size_t needed = 0;
    uint8_t *buf;
    int status;

    status = rustcrypto_zakura_encode_instances(
        circuit_id, circuit_version, k, value, ZAKURA_FIELD_LEN, NULL, 0,
        &needed);
    if (status != RUSTCRYPTO_ERR_NULL_OUTPUT) {
        return status;
    }
    if (needed == 0 || needed > max_envelope) {
        return -100;
    }
    buf = (uint8_t *)malloc(needed);
    if (buf == NULL) {
        return -101;
    }
    status = rustcrypto_zakura_encode_instances(
        circuit_id, circuit_version, k, value, ZAKURA_FIELD_LEN, buf, needed,
        &needed);
    if (status != RUSTCRYPTO_OK) {
        free(buf);
        return status;
    }
    *out = buf;
    *out_len = needed;
    return RUSTCRYPTO_OK;
}

int main(void) {
    int rc = 1;
    int status;
    ZakuraProfileInfo profile;
    ZakuraCircuitInfo circuit;
    uint64_t handle = 0;
    uint64_t bad_handle = 0;
    uint8_t witness[ZAKURA_FIELD_LEN];
    uint8_t witness4[ZAKURA_FIELD_LEN];
    uint8_t expected[ZAKURA_FIELD_LEN];
    uint8_t cubic_out[ZAKURA_FIELD_LEN];
    uint8_t wrong_out[ZAKURA_FIELD_LEN];
    uint8_t digest[ZAKURA_DIGEST_LEN];
    size_t digest_len = 0;
    uint8_t params_digest[ZAKURA_DIGEST_LEN];
    size_t params_digest_len = 0;
    uint8_t artifact_digest[ZAKURA_DIGEST_LEN];
    size_t artifact_digest_len = 0;
    uint8_t wrong_params_digest[ZAKURA_DIGEST_LEN];
    uint8_t *artifact = NULL;
    size_t artifact_len = 0;
    size_t artifact_written = 0;
    uint8_t *reordered_artifact = NULL;
    size_t reordered_len = 0;
    uint8_t reordered_digest[ZAKURA_DIGEST_LEN];
    uint8_t *instances = NULL;
    uint8_t *wrong_instances = NULL;
    uint8_t *proof = NULL;
    size_t instances_len = 0;
    size_t wrong_instances_len = 0;
    size_t proof_cap = 0;
    size_t proof_len = 0;

    /* 1. Profile introspection: Vesta/IPA id 1 with all expected caps. */
    memset(&profile, 0, sizeof(profile));
    CHECK_STATUS(rustcrypto_zakura_profile_info(&profile), RUSTCRYPTO_OK);
    CHECK(profile.profile_id == ZAKURA_PROFILE_VESTA_IPA);
    CHECK(profile.codec_version == ZAKURA_CODEC_VERSION);
    CHECK(profile.min_k == ZAKURA_MIN_K);
    CHECK(profile.max_k == ZAKURA_MAX_K);
    CHECK(profile.max_witness_len == ZAKURA_MAX_WITNESS_LEN);
    CHECK(profile.max_proof_len == ZAKURA_MAX_PROOF_LEN);
    CHECK((profile.capabilities & ZAKURA_CAP_PREPARE) != 0);
    CHECK((profile.capabilities & ZAKURA_CAP_PROVE) != 0);
    CHECK((profile.capabilities & ZAKURA_CAP_VERIFY) != 0);
    CHECK((profile.capabilities & ZAKURA_CAP_VERIFY_PINNED) != 0);
    CHECK((profile.capabilities & ZAKURA_CAP_PARAMS_ARTIFACT) != 0);
    CHECK((profile.capabilities & ZAKURA_CAP_KEY_ARTIFACTS) == 0);
    CHECK(rustcrypto_zakura_field_len() == ZAKURA_FIELD_LEN);
    CHECK(rustcrypto_zakura_digest_len() == ZAKURA_DIGEST_LEN);
    CHECK(rustcrypto_zakura_circuit_count() >= ZAKURA_CIRCUIT_ARBITRARY_DEPTH_MERKLE);

    /* 2. Cubic shape: one 32-byte witness, one instance value. */
    memset(&circuit, 0, sizeof(circuit));
    CHECK_STATUS(rustcrypto_zakura_circuit_info(ZAKURA_CIRCUIT_CUBIC, &circuit),
                 RUSTCRYPTO_OK);
    CHECK(circuit.circuit_id == ZAKURA_CIRCUIT_CUBIC);
    CHECK(circuit.circuit_version == 1u);
    CHECK(circuit.witness_len == ZAKURA_FIELD_LEN);
    CHECK(circuit.instance_columns == 1u);
    CHECK(circuit.instance_values == 1u);

    /* 3. Deterministic prepare at the minimum k. */
    CHECK_STATUS(rustcrypto_zakura_prepare(ZAKURA_CIRCUIT_CUBIC, 1u,
                                           ZAKURA_MIN_K, &handle),
                 RUSTCRYPTO_OK);
    CHECK(handle != 0);

    /* 4. Canonical big-endian Fp x = 3. */
    set_be_field(witness, 3);

    /* 5. cubic(3) = 3^3 + 3 + 5 = 35, then canonical instances. */
    CHECK_STATUS(rustcrypto_zakura_cubic_output(witness, ZAKURA_FIELD_LEN,
                                                cubic_out),
                 RUSTCRYPTO_OK);
    set_be_field(expected, 35);
    CHECK(memcmp(cubic_out, expected, ZAKURA_FIELD_LEN) == 0);
    CHECK_STATUS(encode_one_instance(ZAKURA_CIRCUIT_CUBIC, 1u, ZAKURA_MIN_K,
                                     cubic_out, &instances, &instances_len),
                 RUSTCRYPTO_OK);
    CHECK(instances_len > 0);

    /* 6. One-shot sizing must not run the prover. */
    proof_cap = 0;
    CHECK_STATUS(rustcrypto_zakura_prove(
                     handle, witness, ZAKURA_FIELD_LEN, instances,
                     instances_len, NULL, 0, &proof_cap),
                 RUSTCRYPTO_ERR_NULL_OUTPUT);
    CHECK(proof_cap == (size_t)ZAKURA_PROOF_SIZING_LEN);
    proof = (uint8_t *)malloc(proof_cap);
    CHECK(proof != NULL);
    proof_len = 0;
    CHECK_STATUS(rustcrypto_zakura_prove(
                     handle, witness, ZAKURA_FIELD_LEN, instances,
                     instances_len, proof, proof_cap, &proof_len),
                 RUSTCRYPTO_OK);
    CHECK(proof_len > 0);
    CHECK(proof_len <= proof_cap);

    /* 7. Verify, then tampered proof and wrong instance both fail. */
    CHECK_STATUS(rustcrypto_zakura_verify(handle, proof, proof_len, instances,
                                          instances_len),
                 RUSTCRYPTO_OK);
    proof[proof_len - 1] ^= 0x01u;
    CHECK_STATUS(rustcrypto_zakura_verify(handle, proof, proof_len, instances,
                                          instances_len),
                 RUSTCRYPTO_ERR_VERIFICATION_FAILED);
    proof[proof_len - 1] ^= 0x01u;

    set_be_field(witness4, 4);
    CHECK_STATUS(rustcrypto_zakura_cubic_output(witness4, ZAKURA_FIELD_LEN,
                                                wrong_out),
                 RUSTCRYPTO_OK);
    set_be_field(expected, 73); /* cubic(4), not the proven cubic(3). */
    CHECK(memcmp(wrong_out, expected, ZAKURA_FIELD_LEN) == 0);
    CHECK_STATUS(encode_one_instance(ZAKURA_CIRCUIT_CUBIC, 1u, ZAKURA_MIN_K,
                                     wrong_out, &wrong_instances,
                                     &wrong_instances_len),
                 RUSTCRYPTO_OK);
    CHECK_STATUS(rustcrypto_zakura_verify(handle, proof, proof_len,
                                          wrong_instances,
                                          wrong_instances_len),
                 RUSTCRYPTO_ERR_VERIFICATION_FAILED);

    /* 8. Pinned VK digest, validate-only and verify-pinned. */
    memset(digest, 0, sizeof(digest));
    digest_len = 0;
    CHECK_STATUS(rustcrypto_zakura_handle_digest(handle,
                                                 ZAKURA_DIGEST_KIND_VK,
                                                 digest, sizeof(digest),
                                                 &digest_len),
                 RUSTCRYPTO_OK);
    CHECK(digest_len == ZAKURA_DIGEST_LEN);
    CHECK_STATUS(rustcrypto_zakura_vk_validate_pinned(handle, digest,
                                                      digest_len),
                 RUSTCRYPTO_OK);
    CHECK_STATUS(rustcrypto_zakura_verify_pinned(
                     handle, digest, digest_len, proof, proof_len, instances,
                     instances_len),
                 RUSTCRYPTO_OK);

    /* 9. Strict public params artifact: encode, validate, pin and load. */
    artifact_len = 0;
    CHECK_STATUS(rustcrypto_zakura_params_artifact(
                     ZAKURA_MIN_K, NULL, 0, &artifact_len),
                 RUSTCRYPTO_ERR_NULL_OUTPUT);
    CHECK(artifact_len > 64u);
    artifact = (uint8_t *)malloc(artifact_len);
    CHECK(artifact != NULL);
    artifact_written = 0;
    CHECK_STATUS(rustcrypto_zakura_params_artifact(
                     ZAKURA_MIN_K, artifact, artifact_len, &artifact_written),
                 RUSTCRYPTO_OK);
    CHECK(artifact_written == artifact_len);

    artifact_digest_len = 0;
    CHECK_STATUS(rustcrypto_zakura_params_artifact_validate(
                     artifact, artifact_written, NULL, 0, &artifact_digest_len),
                 RUSTCRYPTO_ERR_NULL_OUTPUT);
    CHECK(artifact_digest_len == ZAKURA_DIGEST_LEN);
    artifact_digest_len = 0;
    CHECK_STATUS(rustcrypto_zakura_params_artifact_validate(
                     artifact, artifact_written, artifact_digest,
                     sizeof(artifact_digest), &artifact_digest_len),
                 RUSTCRYPTO_OK);
    CHECK(artifact_digest_len == ZAKURA_DIGEST_LEN);
    memset(params_digest, 0, sizeof(params_digest));
    params_digest_len = 0;
    CHECK_STATUS(rustcrypto_zakura_handle_digest(
                     handle, ZAKURA_DIGEST_KIND_PARAMS, params_digest,
                     sizeof(params_digest), &params_digest_len),
                 RUSTCRYPTO_OK);
    CHECK(params_digest_len == ZAKURA_DIGEST_LEN);
    CHECK(memcmp(artifact_digest, params_digest, ZAKURA_DIGEST_LEN) == 0);

    CHECK_STATUS(rustcrypto_zakura_params_artifact_load(
                     artifact, artifact_written, artifact_digest,
                     artifact_digest_len),
                 RUSTCRYPTO_OK);
    memcpy(wrong_params_digest, artifact_digest, ZAKURA_DIGEST_LEN);
    wrong_params_digest[0] ^= 0x01u;
    CHECK_STATUS(rustcrypto_zakura_params_artifact_load(
                     artifact, artifact_written, wrong_params_digest,
                     ZAKURA_DIGEST_LEN),
                 RUSTCRYPTO_ERR_INVALID_PARAMETER);

    artifact[artifact_written - 1] ^= 0x01u;
    CHECK(rustcrypto_zakura_params_artifact_validate(
              artifact, artifact_written, digest, sizeof(digest),
              &digest_len) != RUSTCRYPTO_OK);
    CHECK(rustcrypto_zakura_params_artifact_load(
              artifact, artifact_written, artifact_digest,
              artifact_digest_len) != RUSTCRYPTO_OK);
    artifact[artifact_written - 1] ^= 0x01u;

    /* Syntactically self-consistent non-generator artifact (points swapped,
     * body SHA-256 and self-digest recomputed) must be rejected even when the
     * caller supplies its recomputed digest. */
    CHECK(read_binary_file("tests/fixtures/zakura/cubic.params_reordered.artifact",
                           &reordered_artifact, &reordered_len) == 0);
    CHECK(read_hex_digest_file(
              "tests/fixtures/zakura/cubic.params_reordered_digest",
              reordered_digest) == 0);
    CHECK(reordered_len == artifact_len);
    CHECK(memcmp(reordered_digest, artifact_digest, ZAKURA_DIGEST_LEN) != 0);
    digest_len = 0;
    CHECK_STATUS(rustcrypto_zakura_params_artifact_validate(
                     reordered_artifact, reordered_len, digest,
                     sizeof(digest), &digest_len),
                 RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA);
    CHECK_STATUS(rustcrypto_zakura_params_artifact_load(
                     reordered_artifact, reordered_len, reordered_digest,
                     ZAKURA_DIGEST_LEN),
                 RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA);
    CHECK_STATUS(rustcrypto_zakura_params_artifact_load(
                     reordered_artifact, reordered_len, artifact_digest,
                     ZAKURA_DIGEST_LEN),
                 RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA);
    /* The rejected artifact did not disturb the cached canonical artifact. */
    digest_len = 0;
    CHECK_STATUS(rustcrypto_zakura_params_artifact_validate(
                     artifact, artifact_written, digest, sizeof(digest),
                     &digest_len),
                 RUSTCRYPTO_OK);
    CHECK(memcmp(digest, artifact_digest, ZAKURA_DIGEST_LEN) == 0);

    /* 10. Upstream zero-check arming is opt-in: 1 armed, 0 declined. */
    status = rustcrypto_zakura_prepare_zero_checks(handle);
    CHECK(status == 0 || status == 1);
    printf("zakura smoke: prepare_zero_checks=%d\n", status);

    /* 11. Explicit release makes the handle unusable. */
    CHECK_STATUS(rustcrypto_zakura_release(handle), RUSTCRYPTO_OK);
    CHECK_STATUS(rustcrypto_zakura_verify(handle, proof, proof_len, instances,
                                          instances_len),
                 RUSTCRYPTO_ERR_INVALID_PARAMETER);
    handle = 0;

    /* 12. Invalid arguments are rejected before keygen. */
    CHECK_STATUS(rustcrypto_zakura_prepare(ZAKURA_CIRCUIT_CUBIC, 2u,
                                           ZAKURA_MIN_K, &bad_handle),
                 RUSTCRYPTO_ERR_VERSION_MISMATCH);
    CHECK_STATUS(rustcrypto_zakura_prepare(ZAKURA_CIRCUIT_CUBIC, 1u, 7u,
                                           &bad_handle),
                 RUSTCRYPTO_ERR_INVALID_PARAMETER);
    CHECK_STATUS(rustcrypto_zakura_prepare(ZAKURA_EXTERNAL_CIRCUIT_ID_BASE, 1u,
                                           ZAKURA_MIN_K, &bad_handle),
                 RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE);

    printf("PASS: zakura C ABI smoke (profile=%u, circuits=%u, proof_bytes=%zu)\n",
           (unsigned)profile.profile_id,
           (unsigned)rustcrypto_zakura_circuit_count(), proof_len);
    rc = 0;

cleanup:
    free(reordered_artifact);
    free(artifact);
    free(wrong_instances);
    free(instances);
    free(proof);
    return rc;
}
