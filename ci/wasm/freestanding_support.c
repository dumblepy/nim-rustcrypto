/*
 * Minimal freestanding C support for Nim's generated runtime units.
 *
 * S3 links with --no-entry and does not provide libc/WASI.  These stubs keep
 * every symbol local/defined inside the Wasm module (zero external imports);
 * allocation and stdio are deliberately unavailable because the link probe
 * only exercises fixed-buffer crypto paths during static validation.  Any
 * accidental dependency on an unavailable host facility traps instead of
 * silently importing a host/WASI/JS function.
 */

#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>

struct __rustcrypto_wasm_file {
  int unused;
};

static struct __rustcrypto_wasm_file rustcrypto_wasm_stdin;
static struct __rustcrypto_wasm_file rustcrypto_wasm_stdout;
static struct __rustcrypto_wasm_file rustcrypto_wasm_stderr;

FILE *stdin = &rustcrypto_wasm_stdin;
FILE *stdout = &rustcrypto_wasm_stdout;
FILE *stderr = &rustcrypto_wasm_stderr;

void *memcpy(void *dst, const void *src, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  const unsigned char *s = (const unsigned char *)src;
  for (size_t i = 0; i < n; ++i) {
    d[i] = s[i];
  }
  return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  const unsigned char *s = (const unsigned char *)src;
  if (d <= s) {
    for (size_t i = 0; i < n; ++i) {
      d[i] = s[i];
    }
  } else {
    for (size_t i = n; i > 0; --i) {
      d[i - 1] = s[i - 1];
    }
  }
  return dst;
}

void *memset(void *dst, int c, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  for (size_t i = 0; i < n; ++i) {
    d[i] = (unsigned char)c;
  }
  return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
  const unsigned char *x = (const unsigned char *)a;
  const unsigned char *y = (const unsigned char *)b;
  for (size_t i = 0; i < n; ++i) {
    if (x[i] != y[i]) {
      return x[i] < y[i] ? -1 : 1;
    }
  }
  return 0;
}

size_t strlen(const char *s) {
  size_t n = 0;
  while (s[n] != '\0') {
    ++n;
  }
  return n;
}

int strcmp(const char *a, const char *b) {
  while (*a != '\0' && *a == *b) {
    ++a;
    ++b;
  }
  return (unsigned char)*a - (unsigned char)*b;
}

char *strcpy(char *dst, const char *src) {
  char *d = dst;
  while ((*d++ = *src++) != '\0') {
  }
  return dst;
}

void exit(int status) {
  (void)status;
  __builtin_trap();
}

void abort(void) {
  __builtin_trap();
}

void *malloc(size_t n) {
  (void)n;
  return NULL;
}

void *calloc(size_t n, size_t size) {
  (void)n;
  (void)size;
  return NULL;
}

void *realloc(void *ptr, size_t n) {
  (void)ptr;
  (void)n;
  return NULL;
}

void free(void *ptr) {
  (void)ptr;
}

size_t fwrite(const void *ptr, size_t size, size_t n, FILE *stream) {
  (void)ptr;
  (void)size;
  (void)n;
  (void)stream;
  return 0;
}

int fflush(FILE *stream) {
  (void)stream;
  return 0;
}

FILE *fdopen(int fd, const char *mode) {
  (void)fd;
  (void)mode;
  return NULL;
}

int fputc(int c, FILE *stream) {
  (void)c;
  (void)stream;
  return -1;
}

int fputs(const char *s, FILE *stream) {
  (void)s;
  (void)stream;
  return -1;
}

sighandler_t signal(int signum, sighandler_t handler) {
  (void)signum;
  (void)handler;
  return SIG_DFL;
}

int raise(int signum) {
  (void)signum;
  return 0;
}

int setjmp(jmp_buf env) {
  (void)env;
  return 0;
}

void longjmp(jmp_buf env, int val) {
  (void)env;
  (void)val;
  __builtin_trap();
}

void *mmap(void *addr, size_t length, int prot, int flags, int fd, long offset) {
  (void)addr;
  (void)length;
  (void)prot;
  (void)flags;
  (void)fd;
  (void)offset;
  return (void *)-1;
}

int munmap(void *addr, size_t length) {
  (void)addr;
  (void)length;
  return -1;
}
