# H3 cross-runtime verification matrix (T10 / Poseidon keyed-sponge PRF)

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


Status: experimental evidence for the canonical v2 Groth16/BLS12-381 profile
(`RCCIRB2` circuit, `RCG16B2K` proving key, `RCG16B2P` proof, `RCG16B2V`
verifying key). This is not a ceremony, audit, production approval, or mainnet
ICP measurement.

Profile: `rccirb2-h3-poseidon-keyed-sponge-prf`, 5 public inputs, fixed depth-32
Merkle memberships (2), keyed-sponge PRF outputs (2), u128 range and 2-in/2-out
conservation. See [ADR-0119](../adr/ADR-0119-h3-poseidon-keyed-sponge-prf.md)
and the H3-C5 entry in the branch rule.

The matrix verifies the **same proof bytes from each producer** with three
independent verifier runtimes (native binary, WASI module under Node, PocketIC
canister). It does **not** claim that the three proof producers generate proofs
independently: the fixture proof is produced by the native fixed-seed example,
and the Node and Chromium Worker producers use the same Rust prover core in two
different hosts. It also does not claim that the three verifier runtimes have
independent implementations: native and WASI run the same Rust binary, and the
ICP canister reuses the same verify-only Rust path. What is exercised is the
cross-runtime **execution and pinned-key acceptance** of identical proof bytes.

## 1. Matrix (valid proofs)

Run of `bash ci/test_groth16_bls12381_prf_web.sh` on 2026-12-11 (working tree at
base `738f956` plus the uncommitted H3 changes). All 9 available combinations
passed. No timing value is inferred from another runtime.

| proof source | native verify | WASI verify | PocketIC `verify` update |
|---|---|---|---|
| fixture (native fixed-seed) | PASS 18.175 ms | PASS 59.315 ms | PASS 1,957.220 ms process / 326,851,881 instructions |
| Node WASM (`node-proof.bin`) | PASS 16.822 ms | PASS 32.340 ms | PASS 1,932.126 ms process / 326,860,822 instructions |
| Chromium Worker (`browser-proof.bin`) | PASS 20.526 ms | PASS 32.932 ms | PASS 1,893.906 ms process / 326,886,110 instructions |

`measuredValidCombinations = 9 / 9`.

PocketIC per-source figures:

| source | verifier instructions | update cycles debited | linear memory |
|---|---|---|---|
| fixture | 326,851,881 | 334,666,937 | 1,310,720 B |
| Node | 326,860,822 | 334,675,878 | 1,310,720 B |
| Chromium Worker | 326,886,110 | 334,701,166 | 1,310,720 B |

The PocketIC `ms` column is the wall time of the `ic-smoke.cjs` subprocess for
that source (PocketIC server start/install/calls/teardown), not a per-call
verifier latency. The instruction and cycle numbers are the measured update
cost and are not a mainnet quote or an isolated per-verifier tariff.

The WASI `ms` column measures `wasi.start(instance)` only; module compilation and
instantiation happen before the timer. The native `ms` column includes process
spawn. These are single-sample smoke values, not p50/p95 distributions.

## 2. Negative checks

Each verifier rejected a one-bit tampered proof and a one-bit wrong public input
from the fixture source (same fixed-length framing, so the rejection comes from
proof/statement validation, not a length pre-check).

| verifier | tampered proof | wrong public input | evidence |
|---|---|---|---|
| native | REJECTED | REJECTED | exit 1 / 9.665 ms; exit 1 / 19.110 ms |
| WASI | REJECTED | REJECTED | exit 1 / 10.538 ms; exit 1 / 34.656 ms |
| PocketIC | REJECTED | REJECTED | status != 0 for all three sources |

PocketIC additionally rejected a truncated request before verification for all
three sources. `ic-smoke.cjs` also reports `wrongPublicInputRejected` for its
historical single-source mode.

## 3. Artifacts and sizes (measured)

| item | value |
|---|---|
| circuit | 836 B |
| proof | 276 B (`RCG16B2P`, profile 2) |
| verifying key | 676 B (`RCG16B2V`, profile 2) |
| proving key | 6,203,284 B (`RCG16B2K`, profile 2) |
| public inputs | 5 × 32 B = 160 B |
| witness | 4,480 B (test-only) |
| constraints estimated | 21,808 |
| constraints actual | 21,212 (`<= MAX_CONSTRAINTS = 32,768`) |
| browser prover WASM | 1,501,195 B |
| WASI verifier WASM | 500,454 B |
| ICP canister WASM | 428,456 B |

Pinned VK used by native/WASI/ICP in this run:

```text
bytes  = 676
sha256 = 29b9aa2e84df41e05cfb658547d03f6966d93ed48c289a00249a52b1927bec72
```

The native and WASI verifiers read the same envelope from
`artifacts/verifying-key.bin`. The canister pins the same file at build time via
`GROTH16_BLS12381_APPROVED_VK`. Pinning records the chosen key; it is not
ceremony/key-provenance evidence.

Per-producer proof hashes from this run (Node/Worker proofs are regenerated with
fresh entropy on every run, so their hashes are run-specific):

| source | proof sha256 |
|---|---|
| fixture | `ec7b4992dde9de4dfa6a75d12d836026d5b695be5ebca1a71fc60493409e2a1c` |
| Node | `93e967a6ac456e5b6932980b77e974eda04f1dfd2bd0672b00be0de0f25d6490` |
| Chromium Worker | `01fdef704a3ec334780705d9f832855f69b9f6a03ff6132f37c63b9e8f0a3f92` |

All three proofs use the same 5 public inputs as the fixture.

Producer-side measurements from the same run (the pipeline's own
`h3-prf-web-evidence.json`): Node WASM prove 72,985.657 ms, peak RSS
157,408 KiB, linear memory 89,325,568 B; Chromium Worker prove
74,190.300 ms / 75,547.100 ms, linear memory 89,325,568 B; WASI verify
52.615 ms (Node proof) / 65.802 ms (Worker proof). These are single-sample
smoke values, not p50/p95.

## 4. Proof sources

| source | generated by | notes |
|---|---|---|
| fixture | `rustcrypto-ffi` example `groth16_bls12381_prf_fixture` | Fixed-seed development setup and proof. Deterministic; not a ceremony and not for real assets. |
| Node | `web/groth16-bls12381-prover/node-prove.cjs` | Node WASM prover over the fixture circuit/witness, fresh Web Crypto entropy. Writes `node-proof.bin`. |
| Chromium Worker | `web/groth16-bls12381-prover/smoke.mjs` | Single-thread module Worker in headless Chromium, fresh Web Crypto entropy. Writes `browser-proof.bin` before later assertions so the matrix can consume it. |

## 5. Verifier runtimes

| verifier | command / target | key |
|---|---|---|
| native | `examples/groth16-bls12381-ic-verifier` bin `groth16_bls12381_verify_stdin` built for the host target | pinned at build time from `GROTH16_BLS12381_APPROVED_VK` |
| WASI | the same bin built for `wasm32-wasip1`, run with Node `node:wasi` preview1 | same pinned VK |
| ICP | `groth16_bls12381_ic_verifier.wasm` canister `verify` update in local PocketIC (`@dfinity/pic` 0.25.0) | same pinned VK |

Native and WASI stdin framing is two hex lines: the 276-byte `RCG16B2P` proof,
then the ordered canonical 32-byte big-endian Fr inputs. The canister framing is
`proof || inputs` in the update argument.

## 6. Commands

```sh
bash -n ci/test_groth16_bls12381_prf_web.sh
bash ci/test_groth16_bls12381_prf_web.sh
```

The PRF script keeps the existing pipeline (fixture generation →
`fixture_keygen` → WASI/ICP builds → WASM prover build → Node smoke → Browser
Worker smoke → ICP smoke → `h3-prf-web-evidence.json`) and then builds the
native verifier and runs:

```sh
GROTH16_BLS12381_APPROVED_VK=<artifacts>/verifying-key.bin \
  CARGO_TARGET_DIR=<cargo-target> \
  cargo build --locked --release \
  --manifest-path examples/groth16-bls12381-ic-verifier/Cargo.toml \
  --bin groth16_bls12381_verify_stdin

node web/groth16-bls12381-prover/ic-matrix.cjs \
  --artifacts <artifacts> \
  --fixture <artifacts>/fixture.hex \
  --native <cargo-target>/release/groth16_bls12381_verify_stdin \
  --wasi <cargo-target>/wasm32-wasip1/release/groth16_bls12381_verify_stdin.wasm \
  --ic <cargo-target>/wasm32-unknown-unknown/release/groth16_bls12381_ic_verifier.wasm \
  --report <work-dir>/cross-runtime-matrix.json
```

Individual PocketIC source checks can also be run directly:

```sh
node web/groth16-bls12381-prover/ic-smoke.cjs \
  <artifacts> <canister.wasm> --proof-source node --report /tmp/ic-node.json
```

`--proof-source fixture|node|browser` is explicit and fail-closed when the
requested proof file is missing. Without the flag, the historical precedence
`browser-proof.bin → node-proof.bin → fixture PROOF` is preserved.

Square fixture regression (unchanged pipeline, not the matrix):

```sh
bash ci/test_groth16_bls12381_web.sh
```

## 7. Reproduce / environment

- Base commit `738f956`; H3 matrix changes uncommitted at measurement time.
- rustc/cargo 1.99.1, Node v24.22.1, Chromium 158.0.8127.18, `@dfinity/pic`
  0.25.0, Playwright 1.65.0, wasm32-unknown-unknown / wasm32-wasip1 targets.
- Single Linux x86_64 machine; hardware not pinned.
- Fixture setup/prove is a fixed-seed development path. The matrix JSON is
  written as `cross-runtime-matrix.json` next to `h3-prf-web-evidence.json`;
  the latter is not modified or replaced.

## 8. NOT MEASURED

- Mainnet ICP instructions/cycles, ingress costs, and canister state limits.
- Mobile browsers and non-Chromium browsers; the matrix browser row is headless
  Chromium only.
- p50/p95 distributions; these are single smoke samples.
- Independence of the three proof producers or of the three verifier
  implementations (they share Rust code paths as described above).
- Any ceremony, auditing, or key-provenance claim for the pinned VK.
- Multi-threaded Workers / SharedArrayBuffer (the Worker is single-thread and
  the page has no COOP/COEP).

## 9. Residual risk / gate

Gate D remains: external audit, independent cryptographic review, ceremony/key
provenance, and release approval. The matrix demonstrates that the same proof
envelope is accepted by the native, WASI, and PocketIC verify-only paths and
that tampered/wrong statements are rejected; it does not upgrade the
experimental profile to production use.
