# Package

version       = "0.3.0"
author        = "Anonymous"
description   = "A new awesome nimble package"
license       = "MIT"
srcDir        = "src"
installDirs   = @["rustcrypto"]
installFiles  = @["rustcrypto.nim"]


# Dependencies

requires "nim >= 2.0.0"

proc fetchRustFfiCommand(): string =
  "nim r --hints:off --warnings:off src/rustcrypto/tools/fetch_rustcrypto_ffi.nim"

proc syncLocalRustFfiCommand(): string =
  "nim r --hints:off --warnings:off src/rustcrypto/tools/sync_local_rustcrypto_ffi.nim"

proc buildArchivesCommand(target: string): string =
  "python3 rustcrypto-ffi/tools/build_archives.py --target " & target

proc hostTargetId(): string =
  when defined(linux) and defined(amd64):
    "linux-x86_64"
  elif defined(macosx) and defined(arm64):
    "macos-arm64"
  else:
    ""

proc localArchiveTargets(): seq[string] =
  result = @[hostTargetId()]
  when defined(linux) and defined(amd64):
    result.add "wasm32-unknown-unknown"
    result.add "wasm32-wasip1"

task fetchRustFfi, "Download the per-algorithm Rust FFI bundle from GitHub Release":
  exec fetchRustFfiCommand()

when (defined(linux) and defined(amd64)) or (defined(macosx) and defined(arm64)):
  before install:
    exec fetchRustFfiCommand()

task buildRustFfiArchives, "Split the built Rust FFI staticlib into per-algorithm archives":
  for target in localArchiveTargets():
    exec buildArchivesCommand(target)

task buildRustFfiLocal, "Build per-algorithm Rust FFI archives locally and sync them":
  exec "rustup target add wasm32-unknown-unknown wasm32-wasip1"
  when defined(macosx) and defined(arm64):
    # Xcode's nm/ar may be older than rustc's LLVM and cannot read the staging
    # Mach-O objects; install the matching LLVM tools used by build_archives.py.
    exec "rustup component add llvm-tools-preview"
    # build_archives.py looks for target/aarch64-apple-darwin/release. Build
    # the host target explicitly so the staticlib lands in that directory.
    exec "cd rustcrypto-ffi && cargo build --locked --release --lib --target aarch64-apple-darwin"
  else:
    exec "cd rustcrypto-ffi && cargo build --locked --release --lib"
  when defined(linux) and defined(amd64):
    exec "cd rustcrypto-ffi && cargo build --locked --release --lib --target wasm32-unknown-unknown"
    exec "cd rustcrypto-ffi && cargo build --locked --release --lib --target wasm32-wasip1"
  for target in localArchiveTargets():
    exec buildArchivesCommand(target)
  exec syncLocalRustFfiCommand()

task buildPlonky3AppBundle, "Build the example/consumer Plonky3 application bundle (not a standard library distribution)":
  exec "bash ci/build_plonky3_application_bundle.sh wasm32-unknown-unknown verify-only"
  exec "bash ci/build_plonky3_application_bundle.sh linux-x86_64 prover"

task buildPlonky3ExampleBundle, "Build the example/consumer Plonky3 bundle via the explicit example wrapper":
  exec "bash ci/build_plonky3_example_bundle.sh wasm32-unknown-unknown verify-only"
  exec "bash ci/build_plonky3_example_bundle.sh linux-x86_64 prover"

task testLean, "Build the opt-in leanSPHINCS/leanXMSS/leanVM archives and run the Nim tests":
  exec "bash ci/test_lean.sh"
