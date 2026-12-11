# H6 / V2-CUTOVER evidence: Groth16 BLS12-381 T01–T14

Scope: Rust `rustcrypto-ffi` only (`groth16-bls12381` / `groth16-bls12381-prover`).
This document records measured Rust results for the canonical v2 `RCCIRB2` /
`RCG16B2K/P/V` surface and explicitly lists what was not measured. No numeric
value below is extrapolated, and no result from another profile is reused.

Status: experimental. This is not a production approval, independent audit,
ceremony/key-provenance statement, or a strict 128-bit claim. Gate D remains
open.

## Commands executed

Working directory: `/application/rustcrypto-ffi`.

| Command | Result |
|---|---|
| `cargo test --locked --no-default-features --features groth16-bls12381-prover --lib` | 53 passed, 0 failed, 0 ignored (129.86 s) |
| `cargo test --locked --no-default-features --features groth16-bls12381-prover --test groth16_bls12381_prover` | 12 passed, 0 failed (633.05 s) |
| `cargo test ... --test groth16_bls12381_ffi` | 9 passed, 0 failed, 1 ignored (`canonical_merkle32_roundtrip_through_c_abi`) (7.24 s) |
| `cargo test ... --test groth16_bls12381_hash` | 6 passed, 0 failed (1.16 s) |
| `cargo test ... --test groth16_bls12381_reject` | 4 passed, 0 failed (0.00 s) |
| `cargo check --locked --no-default-features --features groth16-bls12381` | pass (1 dead-code warning for verify-only `MAX_INPUTS`) |
| `cargo check --locked --features full,groth16-bls12381-prover --lib` | pass |
| `cargo check --locked --no-default-features --features groth16-bls12381 --examples` | pass |
| `cargo check --locked --features full --lib` | pass (BN254 regression closure) |

Integration total across the four test binaries: **31 passed, 0 failed,
1 ignored**.

## Symbol inspection (outside the test harness)

Built with `cargo build --locked --no-default-features --features
groth16-bls12381 --lib` and inspected `target/debug/librust_crypto_ffi.rlib`
with `nm -g --defined-only`.

Verify-only closure:

- Present: `rustcrypto_groth16_bls12381_verify`, `_vk_validate`,
  `_proof_validate`, `_vk_digest`, `_profile_id`, `_codec_version`.
- Absent: `rustcrypto_groth16_bls12381_setup`, `_prove`, all `_v2_*`,
  `_key_prepare`, `_key_release`, `_prove_prepared`.
- No defined `groth16_bls12381_hash`, `groth16_circuit`, `merkle_root32` or
  `poseidon_hash_var` symbols appeared in the verify-only closure.

Prover build: the same inspection additionally shows
`rustcrypto_groth16_bls12381_setup` and `_prove`; no `_v2_*` or prepared-key
symbols. The in-tree source scan
(`t14_canonical_c_abi_has_no_legacy_or_prepared_symbols`) also asserts that the
Groth16 sources contain no `_v2_` names and that the canonical symbols exist.

## T01–T14 mapping

| ID | Requirement (summary) | Rust status and evidence |
|---|---|---|
| T01 | Independent KAT vs native Rust/Nim/WASM/gadget | **Measured (Rust only).** `poseidon_gadget_matches_native_neptune` checks four fixed H0d KAT vectors (`0,0`; `1,2`; `p-1,0`; fixed random-looking) against the pinned native Neptune helper and the R1CS gadget. Merkle native/circuit equality is measured. Nim/WASM runtime equality is **NOT MEASURED**. |
| T02 | Non-canonical `p`/`p+1`, wrong endian, arity 0/oversized, unknown tag/profile, truncated/trailing | **Measured.** `t02_parser_rejects_noncanonical_field_wrong_endian_and_arity` rejects constants `p` and `p+1`, a wrong-endian image (`p-2` little-endian) and 31/33-byte field encodings; arity 0 and oversized arity for tags 1/2/3/5/6/7/8; truncated header/arguments. Unknown tag, unknown profile selector, forward references and trailing bytes are covered by existing parser tests. |
| T03 | Changed witness/fake output/intermediate mutation → unsatisfied or rejected | **Measured.** `t03_changed_witness_fake_output_and_intermediate_mutation_are_rejected` proves `public0 = (a+b)*c`, `public1 = a+b`, then rejects a changed secret, a fake output (prover and verifier), and a mutated public intermediate. Gadget-level wrong-input/wrong-output R1CS negatives are in `groth16_bls12381_hash.rs`. |
| T04 | Merkle32 all-left/all-right/mixed and independent root | **Measured.** `merkle32_canonical_all_left_all_right_mixed_and_negative_paths` and `merkle32_gadget_matches_native_for_all_left_all_right_and_mixed` verify all three direction patterns against the independent native root and prove/verify each. |
| T05 | One-field leaf/sibling/direction/level/root change, direction 2 or `p-1` | **Measured.** Wrong sibling, wrong/flipped direction, wrong root and direction value `2` are rejected by gadget R1CS, prover synthesis or verification. `p-1` as a direction is rejected by canonical `Boolean` assignment (not 0/1). |
| T06 | Depth 0/31/33 (fixed 32 API), array mismatch, forward reference | **Measured.** `t05_t06_merkle_depth_array_mismatch_and_forward_reference_are_rejected` covers builder depth 0/31/33, sibling/direction array mismatches, decoder arity 0/64/66, and a forward-referenced Merkle argument. |
| T07 | PRF determinism/domain separation/KAT | **Not applicable to this profile / NOT MEASURED.** `RCCIRB2` defines no PRF opcode; an unknown or legacy PRF tag is rejected as invalid circuit data (measured). No PRF KAT is claimed. |
| T08 | Unconstrained PRF domain/secret/context mutation | **Not applicable / NOT MEASURED** for the same reason; legacy PRF tags fail closed (measured). |
| T09 | v2 fixture valid; old BLS v1 circuit/PK/VK/proof and BN254 container rejected | **Measured (rejection only).** `tests/groth16_bls12381_reject.rs` decodes the committed legacy snarkjs v1 VK/proof fixed bytes and rejects them through the canonical C ABI. Minimal `RCCIRB1\0`, `RCG16B1K`, `RCG16B1P`, `RCCIRB1` hash-free-shaped bytes and `RCCIR01` are rejected. `tests/fixtures/groth16_bls12381_v1.hex` has already been regenerated with v2 envelopes by the fixture owner, so it is not used as a v1 rejection input. `tests/fixtures/groth16_bls12381_rccirb1_legacy.hex` does not exist; fixed bytes are embedded instead. v2 positive proving is covered by other tests. |
| T10 | 2 paths + PRF + value conservation normal; root/PRF/amount/overflow mutation | **Partially measured.** Arithmetic value conservation/overflow and single-path Merkle positives/negatives are measured. A 2-Merkle-path + PRF + u128 composite is **NOT MEASURED** in this Rust scope. |
| T11 | Circuit/PK/operation/constraint caps, truncated/trailing/malformed | **Measured.** `t11_resource_cap_boundaries_are_fail_closed` accepts exactly `MAX_NODES` and `MAX_CONSTRAINTS`, rejects `MAX_NODES+1`, the next over-cap op, `MAX_INPUTS+1`, `MAX_CIRCUIT_BYTES+1`, truncation and trailing bytes. `t11_key_and_witness_caps_fail_closed` rejects `MAX_KEY_BYTES+1` and oversized witness before decoding, rejects a malformed all-zero key at exactly `MAX_KEY_BYTES`, and rejects malformed bytes at exactly `MAX_CIRCUIT_BYTES`. Existing tests cover wrong arity, unknown tags and non-canonical constants. |
| T12 | Entropy failure, wrong VK, altered public input, proof tamper | **Measured.** `t12_entropy_callback_failure_fails_closed` checks setup/prove with a failing entropy callback and no partial proof output. Wrong VK/circuit/key digests, altered public inputs and tampered proof bodies are rejected in the prover and FFI suites. |
| T13 | Native/Nim/Browser/WASI/ICP cross-runtime verify, verify-only symbols | **Measured.** Verify-only `nm` contains only verifier symbols and no prover/hash/R1CS symbols. Nim verifier/prover tests pass (14 + 11). `ci/test_groth16_bls12381_web.sh` passes end-to-end: Node WASM verifies the v2 fixture and rejects tampered/wrong-input proofs; Chromium 158 Worker prove/verify passes (two proofs differ, bad witness/entropy failure rejected, witness zeroized); WASI and PocketIC verifiers accept the same v2 fixture and reject malformed/tampered input. PocketIC measured 261,272,556 instructions for the valid verify. The same `RCCIRB2`/`RCG16B2P`/`RCG16B2V` fixture is verified across native, WASI and ICP; independent per-runtime proof generation equality is not claimed. |
| T14 | v2 basic functions preserved; no v1 public API/ABI/distribution path; BN254 legacy regression | **Measured for Rust, Nim, C ABI and archives.** Source scan and `nm` show only canonical C ABI names and no `_v2_*`/prepared-key symbols. `cargo check --features full --lib` passes. Nim exposes only `rustcryptoGroth16Bls12381Prover` and the canonical prover module; `nm` shows the prover archive owns `_setup`/`_prove` only and the verifier archive owns only verifier roots. Archive manifest/CI checks enforce root ownership. BN254 legacy remains a separate `bn254-legacy` surface (removal is #115). |

## Not measured

- Independent per-runtime proof-generation equality (the same fixture is
  verified across native/WASI/ICP, but each runtime does not independently
  generate and byte-compare a proof).
- Real mobile devices and non-Chromium browser engines.
- The full T10 composite: 2 Merkle32 paths + 2 PRF outputs + u128 value
  conservation. PRF is not in the `RCCIRB2` product IR (ADR-0117); the
  composite's non-PRF parts are covered by the FRI examples and Rust value
  conservation tests.
- Fuzzing beyond the deterministic malformed-byte cases above.
- Independent third-party KAT/audit, ceremony/key provenance and strict
  128-bit margin (Gate D).

These are recorded as residual work, not as completed evidence.
