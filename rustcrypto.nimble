# Package

version       = "0.4.0"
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

task fetchRustFfiZakura, "Download the opt-in Zakura Rust FFI bundle from GitHub Release":
  exec "nim r --hints:off --warnings:off src/rustcrypto/tools/fetch_zakura_ffi.nim"

task fetchRustFfiBn254Legacy, "Download the opt-in legacy BN254 Rust FFI bundle from GitHub Release":
  exec "nim r --hints:off --warnings:off src/rustcrypto/tools/fetch_bn254_ffi.nim legacy"

task fetchRustFfiBn254FieldOnly, "Download the opt-in BN254 field/hash-only Rust FFI bundle from GitHub Release":
  exec "nim r --hints:off --warnings:off src/rustcrypto/tools/fetch_bn254_ffi.nim field-only"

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

task buildPlonky3ExampleBundle, "Build the example/consumer Plonky3 bundle via the explicit example wrapper":
  exec "bash ci/build_plonky3_example_bundle.sh wasm32-unknown-unknown verify-only"
  exec "bash ci/build_plonky3_example_bundle.sh linux-x86_64 prover"

task testPlonky3ApplicationWeb, "Run the strict Plonky3 external AIR Chromium Worker + Node + WASI gate":
  exec "bash ci/test_plonky3_application_web.sh"

task testPlonky3ApplicationIc, "Run the strict Plonky3 external AIR Rust/Nim PocketIC gate":
  exec "bash ci/test_plonky3_application_ic.sh"

task testLean, "Build the opt-in leanSPHINCS/leanXMSS/leanVM archives and run the Nim tests":
  exec "bash ci/test_lean.sh"

task testZakura, "Build the opt-in Zakura/Pasta archive and run the Rust/Nim tests":
  exec "bash ci/test_zakura.sh"

task testZakuraExternalCircuit, "Run the standalone Pasta external-circuit example":
  exec "cd examples/zakura-external-circuit && cargo test --locked"

task testStrictGateContract, "Run the fail-closed contract test for the strict CI runtime gates":
  exec "bash ci/test_strict_gate_contract.sh"

task testFeatureContract, "Run the Cargo required-features / feature-closure contract (M02/M03 regression)":
  exec "bash ci/test_feature_contract.sh"

task testZakuraExternalRuntime, "Run the strict P2 external-circuit runtime matrix (C ABI/Nim/Node/Chromium Worker/WASI/ICP)":
  exec "bash ci/test_zakura_external_runtime.sh"

task testZakuraExternalRuntimeDev, "Run the P2 external-circuit runtime matrix with optional local runtimes allowed":
  exec "ZAKURA_EXTERNAL_ALLOW_OPTIONAL=1 bash ci/test_zakura_external_runtime.sh"

task testZakuraIsolation, "Verify the minimal zakura-only archive is isolated from other ZK backends":
  exec "bash ci/test_zakura_isolation.sh"

task testZakuraVerifyOnly, "Build the zakura verify-only archive and check its prover symbol closure":
  exec "bash ci/test_zakura_verifyonly.sh"

task testZakuraWasmArchive, "Build and split the wasm32 zakura archive (compile/archive check only)":
  exec "bash ci/test_zakura_wasm_archive.sh"
  exec "ZAKURA_WASM_TARGET=wasm32-wasip1 bash ci/test_zakura_wasm_archive.sh"

task testZakuraOrbits, "Run the Zakura tests with the experimental upstream orbit/MSM feature":
  exec "cd rustcrypto-ffi && cargo test --locked --release --no-default-features --features zakura-orbits-experimental --lib zakura::"

task testZakuraWeb, "Build the wasm-bindgen adapter and run the Node/WASM smoke (not a Browser Worker test)":
  exec "bash ci/test_zakura_web.sh"

task testZakuraReleaseTarball, "Stage the built zakura bundle through the release tarball contract":
  exec "bash ci/test_zakura_release_tarball.sh"

task testZakuraConsumer, "Compile and run a standalone Zakura consumer against the vendor bundle":
  exec "bash ci/test_zakura_consumer.sh"

task testZakuraCHeader, "Compile/link/run the C header smoke and compare it to the archive manifest":
  exec "bash ci/test_zakura_c_header.sh"

task testZakuraBrowser, "Run the single-thread Browser Web Worker smoke (no MT/COOP/SharedArrayBuffer)":
  exec "bash ci/test_zakura_browser.sh"

task benchZakuraMatrix, "Run the cold/warm/k and params-cache matrix probe":
  exec "bash ci/bench_zakura_matrix.sh"

task testZakuraBento, "Run the Bento Pod layout/embedding PoC for Udon values":
  exec "cd rustcrypto-ffi && cargo run --locked --release --no-default-features --features zakura-bento-poc --example zakura_bento_poc"

# Experimental Groth16/BLS12-381 profile. This bundle is opt-in and overwrites
# the default native/wasm vendor bundle under src/rustcrypto/vendor. Restore the
# default bundle afterwards with `nimble fetchRustFfi` or
# `nimble buildRustFfiLocal` when needed.
task testGroth16Bls12381, "Run the opt-in Groth16/BLS12-381 isolation and Rust/Nim test gate":
  exec "bash ci/test_groth16_bls12381.sh"

task testGroth16Bls12381Web, "Run the strict Groth16/BLS12-381 Node/Chromium Worker/WASI/PocketIC gate":
  exec "bash ci/test_groth16_bls12381_web.sh"

task testGroth16Bls12381PrfWeb, "Run the strict H3 PRF/T10 Groth16/BLS12-381 web/WASI/ICP 3x3 matrix gate":
  exec "bash ci/test_groth16_bls12381_prf_web.sh"

task testGroth16Bls12381Fuzz, "Run the RCCIRB2/PRF deterministic fuzz and robustness gate":
  exec "bash ci/test_groth16_bls12381_fuzz.sh"

task benchGroth16Bls12381Opt, "Run the native Groth16/BLS12-381 PK-cache / parallel-MSM bench (PRF, serial + parallel)":
  exec "cd rustcrypto-ffi && cargo run --locked --release --no-default-features --features groth16-bls12381-prover --example groth16_bls12381_opt_bench -- --case prf --runs 20 --warmup 2"
  exec "cd rustcrypto-ffi && cargo run --locked --release --no-default-features --features groth16-bls12381-prover,groth16-bls12381-parallel --example groth16_bls12381_opt_bench -- --case prf --runs 20 --warmup 2"

task benchGroth16Bls12381PkDecode, "Run the native Groth16/BLS12-381 PK decode (batch check) bench (PRF + T10, serial + parallel)":
  exec "cd rustcrypto-ffi && cargo run --locked --release --no-default-features --features groth16-bls12381-prover --example groth16_bls12381_pk_decode_bench -- --case prf --runs 20 --warmup 2"
  exec "cd rustcrypto-ffi && cargo run --locked --release --no-default-features --features groth16-bls12381-prover,groth16-bls12381-parallel --example groth16_bls12381_pk_decode_bench -- --case prf --runs 20 --warmup 2"
  exec "cd rustcrypto-ffi && cargo run --locked --release --no-default-features --features groth16-bls12381-prover --example groth16_bls12381_pk_decode_bench -- --case t10 --runs 3 --warmup 1"
  exec "cd rustcrypto-ffi && cargo run --locked --release --no-default-features --features groth16-bls12381-prover,groth16-bls12381-parallel --example groth16_bls12381_pk_decode_bench -- --case t10 --runs 3 --warmup 1"

task testBls12381HashPoc, "Run the isolated H0d Neptune/Filecoin Poseidon R1CS bridge PoC":
  exec "cd examples/bls12381-hash-poc && cargo test --locked"

task testHmacSha256Poc, "Run the H3 HMAC-SHA-256 native/R1CS PoC":
  exec "cd examples/hmac-sha256-poc && cargo test --locked"

task benchP1P2Composites, "Run the P1/P2 native prove/verify benchmark":
  exec "cd examples/plonky3-external-air && cargo run --locked --release --example bench_spend_u128"
  exec "cd examples/zakura-external-circuit && cargo run --locked --release --example bench_two_path_u128"

task benchP1P2PrfComposites, "Run the P1/P2 PRF composite benchmark (RUNS=20 WARMUP=2)":
  exec "cd examples/plonky3-external-air && RUNS=20 WARMUP=2 cargo run --locked --release --example bench_spend_u128_prf"
  exec "cd examples/zakura-external-circuit && RUNS=20 WARMUP=2 cargo run --locked --release --example bench_two_path_u128_prf"

task benchBrowserPrepared, "Run the Browser/PK-cache decode benchmark (Node WASM, 20 samples)":
  exec "cd web/groth16-bls12381-prover && node bench-decode.mjs --runs 20"

task benchGroth16Bls12381NimHash, "Run the Nim BLS PRF and native Poseidon/Merkle32 microbench (20 samples)":
  exec "cd rustcrypto-ffi && RUNS=20 WARMUP=2 cargo run --locked --release --no-default-features --features groth16-bls12381-prover --example groth16_bls12381_hash_bench"
  exec "RUNS=20 WARMUP=2 nim r --hints:off --warnings:off --path:src ci/groth16_bls12381_prf_bench.nim"

task testMigrationPriority, "Run the ADR-0114 BN254 boundary / preferred-profile gate":
  exec "bash ci/test_migration_priority.sh"

task buildRustFfiGroth16Bls12381, "Build and sync the opt-in Groth16/BLS12-381 native/wasm bundle (overwrites the default vendor bundle)":
  exec "rustup target add wasm32-unknown-unknown wasm32-wasip1"
  exec "cd rustcrypto-ffi && cargo build --locked --release --lib --features full,groth16-bls12381-prover"
  when defined(linux) and defined(amd64):
    exec "cd rustcrypto-ffi && cargo build --locked --release --lib --features full,groth16-bls12381-prover --target wasm32-unknown-unknown"
    exec "cd rustcrypto-ffi && cargo build --locked --release --lib --features full,groth16-bls12381-prover --target wasm32-wasip1"
  for target in localArchiveTargets():
    exec buildArchivesCommand(target)
  exec syncLocalRustFfiCommand()
