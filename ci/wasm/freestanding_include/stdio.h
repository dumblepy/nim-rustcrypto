#ifndef RUSTCRYPTO_WASM_STDIO_H
#define RUSTCRYPTO_WASM_STDIO_H

#include <stddef.h>

typedef struct __rustcrypto_wasm_file FILE;

extern FILE *stdin;
extern FILE *stdout;
extern FILE *stderr;

#ifdef __cplusplus
extern "C" {
#endif

size_t fwrite(const void *ptr, size_t size, size_t n, FILE *stream);
int fflush(FILE *stream);
FILE *fdopen(int fd, const char *mode);
int fputc(int c, FILE *stream);
int fputs(const char *s, FILE *stream);

#ifdef __cplusplus
}
#endif

#endif
