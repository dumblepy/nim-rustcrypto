#ifndef RUSTCRYPTO_WASM_SIGNAL_H
#define RUSTCRYPTO_WASM_SIGNAL_H

typedef int sig_atomic_t;
typedef void (*sighandler_t)(int);

#define SIG_DFL ((sighandler_t)0)
#define SIG_IGN ((sighandler_t)1)
#define SIGINT 2
#define SIGILL 4
#define SIGABRT 6
#define SIGFPE 8
#define SIGSEGV 11
#define SIGPIPE 13

#ifdef __cplusplus
extern "C" {
#endif

sighandler_t signal(int signum, sighandler_t handler);
int raise(int signum);

#ifdef __cplusplus
}
#endif

#endif
