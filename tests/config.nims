# Shared by the Native and WASI test builds. `thisDir()` is the directory
# containing this config file, so nested test modules (tests/algorithm/*,
# tests/wasi/*) resolve the same src tree regardless of the entrypoint cwd.
# Target-specific compiler flags stay explicit (for WASI: --os:linux
# --cpu:wasm32, WASI SDK clang/sysroot, -d:rustcryptoWasi, --mm:arc,
# --threads:off, --exceptions:goto, -d:useMalloc, -d:noSignalHandler).
switch("path", thisDir() & "/../src")