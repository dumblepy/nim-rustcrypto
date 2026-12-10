/*
 * C ABI smoke test for the field-only / field-profile surface documented in
 * docs/field-profiles.h. It intentionally uses only fixed-size buffers and no
 * dynamic allocation.
 */

#include "field-profiles.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum smoke_status {
  SMOKE_OK = 0,
  SMOKE_NULL_INPUT_WITH_DATA = 3,
  SMOKE_INVALID_LENGTH = 9,
  SMOKE_INVALID_FIELD_ELEMENT = 20,
  SMOKE_UNSUPPORTED_PROFILE = 27
};

typedef struct {
  uint32_t id;
  const char *name;
  size_t len;
  int little_endian;
  const char *modulus_hex;
} profile_spec;

static const profile_spec profiles[] = {
    {RUSTCRYPTO_FIELD_PROFILE_BN254_FR_LEGACY,
     "BN254 Fr",
     32,
     0,
     "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"},
    {RUSTCRYPTO_FIELD_PROFILE_PASTA_FP,
     "Pasta Fp",
     32,
     0,
     "40000000000000000000000000000000224698fc094cf91b992d30ed00000001"},
    {RUSTCRYPTO_FIELD_PROFILE_BLS12_381_SCALAR,
     "BLS12-381 scalar",
     32,
     0,
     "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"},
    {RUSTCRYPTO_FIELD_PROFILE_GOLDILOCKS,
     "Goldilocks",
     8,
     1,
     "ffffffff00000001"},
};

static int failures = 0;

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

static int decode_hex(const char *hex, uint8_t *out, size_t out_len) {
  size_t i;
  if (strlen(hex) != out_len * 2) {
    return 0;
  }
  for (i = 0; i < out_len; i++) {
    int hi = hex_nibble(hex[i * 2]);
    int lo = hex_nibble(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) {
      return 0;
    }
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return 1;
}

static void be_sub_one(uint8_t *value, size_t len) {
  size_t i;
  for (i = len; i > 0; i--) {
    if (value[i - 1] == 0) {
      value[i - 1] = 0xff;
    } else {
      value[i - 1]--;
      break;
    }
  }
}

static void be_add_one(uint8_t *value, size_t len) {
  size_t i;
  for (i = len; i > 0; i--) {
    if (value[i - 1] == 0xff) {
      value[i - 1] = 0;
    } else {
      value[i - 1]++;
      break;
    }
  }
}

static void le_sub_one(uint8_t *value, size_t len) {
  size_t i;
  for (i = 0; i < len; i++) {
    if (value[i] == 0) {
      value[i] = 0xff;
    } else {
      value[i]--;
      break;
    }
  }
}

static void le_add_one(uint8_t *value, size_t len) {
  size_t i;
  for (i = 0; i < len; i++) {
    if (value[i] == 0xff) {
      value[i] = 0;
    } else {
      value[i]++;
      break;
    }
  }
}

static void expect_u32(const char *what, uint32_t actual, uint32_t expected) {
  if (actual != expected) {
    fprintf(stderr, "FAIL %s: expected %u, got %u\n", what, expected, actual);
    failures++;
  }
}

static void expect_size(const char *what, size_t actual, size_t expected) {
  if (actual != expected) {
    fprintf(stderr, "FAIL %s: expected %zu, got %zu\n", what, expected, actual);
    failures++;
  }
}

static void expect_profile_status(const char *what, uint32_t profile_id,
                                  const uint8_t *input, size_t input_len,
                                  int expected) {
  int actual = rustcrypto_field_profile_validate(profile_id, input, input_len);
  if (actual != expected) {
    fprintf(stderr, "FAIL %s: expected %d, got %d\n", what, expected, actual);
    failures++;
  }
}

static void expect_bn254_status(const char *what, const uint8_t *input,
                                size_t input_len, int expected) {
  int actual = rustcrypto_bn254_field_fr_validate(input, input_len);
  if (actual != expected) {
    fprintf(stderr, "FAIL %s: expected %d, got %d\n", what, expected, actual);
    failures++;
  }
}

int main(void) {
  uint8_t zero[32] = {0};
  uint8_t padded[40] = {0};
  size_t i;

  expect_u32("bn254 profile_id", rustcrypto_bn254_field_profile_id(), 1);
  expect_u32("bn254 codec_version", rustcrypto_bn254_field_codec_version(), 1);

  expect_size("canonical_len(0)",
              rustcrypto_field_profile_canonical_len(0), 0);
  expect_size("canonical_len(1)",
              rustcrypto_field_profile_canonical_len(
                  RUSTCRYPTO_FIELD_PROFILE_BN254_FR_LEGACY),
              32);
  expect_size("canonical_len(2)",
              rustcrypto_field_profile_canonical_len(
                  RUSTCRYPTO_FIELD_PROFILE_PASTA_FP),
              32);
  expect_size("canonical_len(3)",
              rustcrypto_field_profile_canonical_len(
                  RUSTCRYPTO_FIELD_PROFILE_BLS12_381_SCALAR),
              32);
  expect_size("canonical_len(4)",
              rustcrypto_field_profile_canonical_len(
                  RUSTCRYPTO_FIELD_PROFILE_GOLDILOCKS),
              8);
  expect_size("canonical_len(99)",
              rustcrypto_field_profile_canonical_len(99), 0);

  for (i = 0; i < sizeof(profiles) / sizeof(profiles[0]); i++) {
    const profile_spec *spec = &profiles[i];
    uint8_t one[32] = {0};
    uint8_t modulus[32] = {0};
    uint8_t p_minus_one[32] = {0};
    uint8_t p_plus_one[32] = {0};
    char label[96];

    if (!decode_hex(spec->modulus_hex, modulus, spec->len)) {
      fprintf(stderr, "FAIL %s: bad modulus hex in test\n", spec->name);
      failures++;
      continue;
    }
    if (spec->little_endian) {
      /* The modulus constants are written as numeric hex; storage is LE. */
      size_t lo = 0;
      size_t hi = spec->len - 1;
      while (lo < hi) {
        uint8_t tmp = modulus[lo];
        modulus[lo] = modulus[hi];
        modulus[hi] = tmp;
        lo++;
        hi--;
      }
      one[0] = 1;
    } else {
      one[spec->len - 1] = 1;
    }
    memcpy(p_minus_one, modulus, spec->len);
    memcpy(p_plus_one, modulus, spec->len);
    if (spec->little_endian) {
      le_sub_one(p_minus_one, spec->len);
      le_add_one(p_plus_one, spec->len);
    } else {
      be_sub_one(p_minus_one, spec->len);
      be_add_one(p_plus_one, spec->len);
    }

    snprintf(label, sizeof(label), "%s zero", spec->name);
    expect_profile_status(label, spec->id, zero, spec->len, SMOKE_OK);
    snprintf(label, sizeof(label), "%s one", spec->name);
    expect_profile_status(label, spec->id, one, spec->len, SMOKE_OK);
    snprintf(label, sizeof(label), "%s p-1", spec->name);
    expect_profile_status(label, spec->id, p_minus_one, spec->len, SMOKE_OK);
    snprintf(label, sizeof(label), "%s p", spec->name);
    expect_profile_status(label, spec->id, modulus, spec->len,
                          SMOKE_INVALID_FIELD_ELEMENT);
    snprintf(label, sizeof(label), "%s p+1", spec->name);
    expect_profile_status(label, spec->id, p_plus_one, spec->len,
                          SMOKE_INVALID_FIELD_ELEMENT);

    if (spec->len == 32) {
      snprintf(label, sizeof(label), "%s length 31", spec->name);
      expect_profile_status(label, spec->id, padded, 31,
                            SMOKE_INVALID_LENGTH);
      snprintf(label, sizeof(label), "%s length 33", spec->name);
      expect_profile_status(label, spec->id, padded, 33,
                            SMOKE_INVALID_LENGTH);
    } else {
      snprintf(label, sizeof(label), "%s length 7", spec->name);
      expect_profile_status(label, spec->id, padded, 7, SMOKE_INVALID_LENGTH);
      snprintf(label, sizeof(label), "%s length 9", spec->name);
      expect_profile_status(label, spec->id, padded, 9, SMOKE_INVALID_LENGTH);
    }

    if (spec->id == RUSTCRYPTO_FIELD_PROFILE_BN254_FR_LEGACY) {
      snprintf(label, sizeof(label), "%s bn254 zero", spec->name);
      expect_bn254_status(label, zero, spec->len, SMOKE_OK);
      snprintf(label, sizeof(label), "%s bn254 one", spec->name);
      expect_bn254_status(label, one, spec->len, SMOKE_OK);
      snprintf(label, sizeof(label), "%s bn254 p-1", spec->name);
      expect_bn254_status(label, p_minus_one, spec->len, SMOKE_OK);
      snprintf(label, sizeof(label), "%s bn254 p", spec->name);
      expect_bn254_status(label, modulus, spec->len,
                          SMOKE_INVALID_FIELD_ELEMENT);
      snprintf(label, sizeof(label), "%s bn254 p+1", spec->name);
      expect_bn254_status(label, p_plus_one, spec->len,
                          SMOKE_INVALID_FIELD_ELEMENT);
      snprintf(label, sizeof(label), "%s bn254 NULL with data", spec->name);
      expect_bn254_status(label, NULL, spec->len,
                          SMOKE_NULL_INPUT_WITH_DATA);
      snprintf(label, sizeof(label), "%s bn254 NULL empty", spec->name);
      expect_bn254_status(label, NULL, 0, SMOKE_INVALID_LENGTH);
    }
  }

  expect_profile_status("unknown profile 99", 99, zero, 32,
                        SMOKE_UNSUPPORTED_PROFILE);
  expect_profile_status("NULL with data", RUSTCRYPTO_FIELD_PROFILE_BN254_FR_LEGACY,
                        NULL, 32, SMOKE_NULL_INPUT_WITH_DATA);
  expect_profile_status("NULL empty", RUSTCRYPTO_FIELD_PROFILE_BN254_FR_LEGACY,
                        NULL, 0, SMOKE_INVALID_LENGTH);

  if (failures != 0) {
    fprintf(stderr, "field profiles C ABI smoke: %d failure(s)\n", failures);
    return 1;
  }

  printf("field profiles C ABI smoke: ok\n");
  return 0;
}
