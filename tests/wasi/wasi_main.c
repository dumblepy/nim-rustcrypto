/*
 * WASI command entry shim for Nim --noMain test binaries.
 *
 * Nim 2.2 emits main(int, char**, char**).  wasi-libc's command CRT expects
 * main(void) or main(int, char**); with the 3-argument signature wasm-ld
 * leaves an undefined-weak main stub and _start traps.  Build tests with
 * `--noMain` and link this object instead.  It also provides the
 * cmdCount/cmdLine/gEnv globals referenced by std/cmdline and propagates
 * Nim's nim_program_result (including std/unittest check failures) as the
 * process exit status.
 */
int cmdCount;
char** cmdLine;
char** gEnv;
extern char** environ;
extern void NimMain(void);
extern int nim_program_result;

int main(int argc, char** argv) {
  cmdCount = argc;
  cmdLine = argv;
  gEnv = environ;
  NimMain();
  return nim_program_result;
}
