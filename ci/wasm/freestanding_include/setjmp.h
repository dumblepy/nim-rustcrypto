#ifndef RUSTCRYPTO_WASM_SETJMP_H
#define RUSTCRYPTO_WASM_SETJMP_H

#ifdef __cplusplus
extern "C" {
#endif

typedef int jmp_buf[8];

int setjmp(jmp_buf env);
void longjmp(jmp_buf env, int val) __attribute__((noreturn));

#ifdef __cplusplus
}
#endif

#endif
