# leanPQ benchmarks (branch 106)

Measured on Linux x86_64, 8 vCPU, 23 GiB RAM, Rust 1.99.1, Nim 2.2.12,
`-d:release`, upstream leanEthereum/leanVM `bindings-v0.20.0`
(`22bd46aead59bfc675d197624bd05dc44e4f3200`), stable prover, one proof at a
time, `LOG_INV_RATE = 2`.

Reproduce:

```sh
bash ci/test_lean.sh
nim c -r -d:release --path:src -d:rustcryptoLean ci/bench_lean.nim
nim c -r -d:release --path:src -d:rustcryptoLean -d:AggregateCount=16 ci/bench_lean.nim
```

`ci/bench_lean.nim` reports p50/p95 over 4 samples for key generation,
signing, and verification. Aggregation is reported for one run because each
proof is expensive and serialized per process.

## Signature schemes

| Operation | n | mean | p50 | p95 | output |
|---|---:|---:|---:|---:|---:|
| leanSPHINCS keygen + public key | 4 | 153 ms | 148 ms | 183 ms | 32 B pk |
| leanSPHINCS sign | 4 | 309 ms | 316 ms | 320 ms | 7740 B |
| leanSPHINCS verify | 4 | 0.39 ms | 0.32 ms | 0.69 ms | bool |
| leanXMSS sign, first tree (cold) | 1 | 3.4 s | 3.4 s | 3.4 s | 2404 B |
| leanXMSS sign, same bottom tree (warm) | 3 | 0.35 s | 0.35 s | 0.35 s | 2404 B |
| leanXMSS verify | 4 | 0.08 ms | 0.08 ms | 0.12 ms | bool |

leanXMSS key generation builds the two-layer top tree; the first signature in
a bottom tree builds that tree. The per-signature cost is dominated by the
cold tree build, not Keccak verification. The tree cache (`cacheToBytes`) can
avoid rebuilding bottom trees after a restart; it does not record used leaves.

## leanVM aggregation

| Inputs | prove | verify | proof bytes | peak RSS |
|---:|---:|---:|---:|---:|
| 1 leanSPHINCS | 9.0 s | 45 ms | 149,336 | 214 MiB |
| 16 leanSPHINCS | 30.1 s | 45 ms | 163,552 | 428 MiB |
| 128 leanSPHINCS | 157.4 s | 54 ms | 206,316 | 1.86 GiB |
| 512 leanSPHINCS (low memory) | 329.6 s | 53 ms | 213,748 | 3.53 GiB |

`peakRssKiB` comes from Linux `/proc/self/status` `VmHWM` at the end of the
benchmark. The 512-input run uses `set_low_memory(true)`; the smaller runs
leave it off. Proof sizes depend on the protocol/profile and the canonical
claim set; the bytes are the upstream encoding, not a custom envelope.
Proving throughput scales roughly with the input count, and the 512-input run
finishes in 5m30s on 8 vCPU within a 4 GiB memory budget.

## Distribution sizes

| Artifact | Bytes |
|---|---:|
| `librust_crypto_ffi_lean_sphincs.a` | 8,936 |
| `librust_crypto_ffi_lean_xmss.a` | 43,128 |
| `librust_crypto_ffi_lean_vm.a` | 50,562 |
| lean bundle `common` | 58,922,890 |
| default bundle `common` | 48,956,996 |
| `test_lean_sphincs` executable | 4.6 MiB |
| `test_lean_xmss` executable | 4.8 MiB |
| `test_lean_vm` executable | 8.6 MiB |
| SHA-256-only consumer from the lean bundle | 4.4 MiB |

The lean bundle's `common` is larger because its shared Rust runtime includes
the upstream prover dependency graph. Section GC keeps that out of consumers
that only import standard algorithms: `nm` on the SHA-256-only binary and on
`test_lean_sphincs` reports no `rustcrypto_lean_vm_*` symbols. The default
(no lean features) bundle remains 31 algorithms plus `common`; its measured
`common` size is within build-to-build noise of the pre-branch baseline.

## Not measured

- Recursive merge above two levels; the API accepts up to 16 verified children.
- macOS arm64 and non-AVX2 hosts; the pinned crates document their own CPU
  requirements. WASM is unsupported for leanPQ in this release.
- Production PQAI security or consensus compatibility. This branch is
  experimental and upstream does not consider leanVM production-ready.
