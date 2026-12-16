#ifndef RUSTCRYPTO_WASM_STDLIB_H
#define RUSTCRYPTO_WASM_STDLIB_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void exit(int status) __attribute__((noreturn));
void abort(void) __attribute__((noreturn));
void *malloc(size_t n);
void *calloc(size_t n, size_t size);
void *realloc(void *ptr, size_t n);
void free(void *ptr);

#ifdef __cplusplus
}
#endif

#endif
