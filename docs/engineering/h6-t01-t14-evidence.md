# H6 / V2-CUTOVER evidence: Groth16 BLS12-381 T01–T14

> **0.4.0 breaking cutover（#129、2026-12-18）追記 — Historical / superseded:**
> 本書は Groth16/BLS12-381 v2 cutover evidence 記録 である。本文中の BN254 `bn254-legacy` / `bn254-field-only`、
> `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly`、旧 modules / C ABI / archives /
> fixtures / test counts、"BN254 legacy remains" 等の記述は、0.4.0 で退役 backend が
> 完全削除されたため現行仕様ではない。現行契約・実行結果は
> [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md) /
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) と
> [v0.4.0 release notes](../releases/v0.4.0.md) を参照する。

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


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
| `cargo test --locked --no-default-features --features groth16-bls12381-prover --lib` | 53 passed, 0 failed, 0 ignored (129.86 s; prior pass, not re-run in the H3 PRF pass) |
| `cargo test --locked --no-default-features --features groth16-bls12381-prover --test groth16_bls12381_prover` | 12 passed, 0 failed (633.05 s; prior pass, not re-run in the H3 PRF pass. T10 is quoted from the core measurement) |
| `cargo test ... --test groth16_bls12381_ffi` | **13 passed, 0 failed, 1 ignored** (`canonical_merkle32_roundtrip_through_c_abi`) (29.47 s) |
| `cargo test ... --test groth16_bls12381_hash` | **9 passed, 0 failed** (1.40 s) |
| `cargo test ... --test groth16_bls12381_reject` | **5 passed, 0 failed** (0.01 s) |
| `cargo check --locked --no-default-features --features groth16-bls12381` | pass (1 dead-code warning for verify-only `MAX_INPUTS`) |
| `cargo check --locked --features full,groth16-bls12381-prover --lib` | pass |
| `cargo check --locked --no-default-features --features groth16-bls12381 --examples` | pass |
| `cargo check --locked --features full --lib` | pass (BN254 regression closure) |

Counts measured in the H3 PRF pass: hash 9, ffi 13 (+1 ignored), reject 5. The
`--lib` and prover binaries were not re-run in that pass; their prior counts are
kept and labelled. T10 is quoted from the core measurement below.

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
| T01 | Independent KAT vs native Rust/Nim/WASM/gadget | **Measured (Rust native + R1CS gadget, Nim direct KAT, WASM direct KAT).** `poseidon_gadget_matches_native_neptune` checks four fixed H0d KAT vectors (`0,0`; `1,2`; `p-1,0`; fixed random-looking) against the pinned native Neptune helper and the R1CS gadget. Merkle native/circuit equality is measured. **R06** re-confirmed the P3 four-way (`native` / independent reference / R1CS gadget) and the **R07** direct KAT adds the missing runtime legs: the WASM `prf_digest_hex` diagnostic export is exercised by Node and by a real Chromium Worker on 2 cases (`5085…` / `2d76…`) and matches the Rust KAT digest exactly, while Nim has direct KATs (`Poseidon12Hex`, `PrfKatHex`, `PrfZeroKatHex`, canonical big-endian re-encodings of the Rust LE vectors) in addition to its proof roundtrip. See [t01-cross-runtime-kat.md](t01-cross-runtime-kat.md) and [prf-independent-kat.md](prf-independent-kat.md). **S09b (2026-12-12)** extends the canonical KAT to BLS PRF 7 vectors, Poseidon arity-2 3 vectors (`0`, `1`, `p-1`) and the Merkle32 reference root across Rust native / R1CS gadget, Nim canonical C ABI, Node WASM and a real Chromium Worker. Nim binds the expected digest/root to public inputs and runs real prove/verify (7 PRF + 3 Poseidon + 1 Merkle); Node/Worker execute the diagnostic direct exports. Those are direct native-helper comparisons and are distinct from proof-bound public verification; neither is external validation. See [s09b-bls-kat.md](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s09b-bls-kat.md). **Third-party KAT is still NOT FOUND**, and cross-runtime proof verification alone does not satisfy T01; the KAT consistency is same-repository independent-implementation evidence, not external validation. |
| T02 | Non-canonical `p`/`p+1`, wrong endian, arity 0/oversized, unknown tag/profile, truncated/trailing | **Measured.** `t02_parser_rejects_noncanonical_field_wrong_endian_and_arity` rejects constants `p` and `p+1`, a wrong-endian image (`p-2` little-endian) and 31/33-byte field encodings; arity 0 and oversized arity for tags 1/2/3/5/6/7/8; truncated header/arguments. Unknown tag, unknown profile selector, forward references and trailing bytes are covered by existing parser tests. |
| T03 | Changed witness/fake output/intermediate mutation → unsatisfied or rejected | **Measured.** `t03_changed_witness_fake_output_and_intermediate_mutation_are_rejected` proves `public0 = (a+b)*c`, `public1 = a+b`, then rejects a changed secret, a fake output (prover and verifier), and a mutated public intermediate. Gadget-level wrong-input/wrong-output R1CS negatives are in `groth16_bls12381_hash.rs`. |
| T04 | Merkle32 all-left/all-right/mixed and independent root | **Measured.** `merkle32_canonical_all_left_all_right_mixed_and_negative_paths` and `merkle32_gadget_matches_native_for_all_left_all_right_and_mixed` verify all three direction patterns against the independent native root and prove/verify each. |
| T05 | One-field leaf/sibling/direction/level/root change, direction 2 or `p-1` | **Measured.** Wrong sibling, wrong/flipped direction, wrong root and direction value `2` are rejected by gadget R1CS, prover synthesis or verification. `p-1` as a direction is rejected by canonical `Boolean` assignment (not 0/1). |
| T06 | Depth 0/31/33 (fixed 32 API), array mismatch, forward reference | **Measured.** `t05_t06_merkle_depth_array_mismatch_and_forward_reference_are_rejected` covers builder depth 0/31/33, sibling/direction array mismatches, decoder arity 0/64/66, and a forward-referenced Merkle argument. |
| T07 | PRF determinism/domain separation/KAT | **Measured（PRF 実装済み）.** `prf_gadget_matches_native_kat_and_constraints` (`tests/groth16_bls12381_hash.rs`) checks seven self-generated regression vectors (zero inputs, key 1, key p-1, small key/domain/context, negative values, fixed random-looking, `-CAP_TAG` key) against `native_prf` and the R1CS gadget, asserts `PRF_CONSTRAINTS == 237` and measured 237 constraints. Determinism is also asserted. These are not third-party KAT vectors. **S09b cross-runtime (BLS):** the same 7 vectors are reproduced by Nim (expected digest bound to a public input with real prove/verify), Node WASM and a real Chromium Worker (direct diagnostic export), alongside Poseidon 3 vectors and the Merkle32 reference root; see [s09b-bls-kat.md](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s09b-bls-kat.md). The Node/Worker runs are direct native-helper KATs, not proof-bound verification, and the third-party KAT status remains NOT FOUND. P1 revision 3 / P2 `0x2_0004` PRF KATs are separate profiles (S09a/S09b) and do not replace BLS T07. |
| T08 | Unconstrained PRF domain/secret/context mutation | **Measured（PRF 実装済み）.** `prf_gadget_rejects_key_domain_context_and_output_mutation` mutates key/domain/context/output and observes `R1CS unsatisfied`; `prf_key_policy_is_caller_side` fixes zero / `-CAP_TAG` as caller-side policy while the circuit accepts canonical keys. The C ABI test `canonical_prf_wrong_key_domain_and_context_witnesses_are_rejected` rejects wrong private witnesses (key/domain/context and a swap) through `prove`. **Related S-series evidence (does not change BLS T08):** S01 adds AIR 8 full-digest key/domain/context/output mutation rejection for the P1 composite; S05 records the P2 `0x2_0003` key/domain/context/sibling/direction/amount/carry mutation matrix; S09a adds P1 AIR 9 / P2 `0x2_0004` unit-PRF key/domain/context/output and descriptor/VK/proof negatives. S02 records that P1 key policy is API/caller-side while canonical keys are allowed in-circuit. These are separate profiles, not additional BLS T08 vectors. |
| T09 | v2 fixture valid; old BLS v1 circuit/PK/VK/proof and BN254 container rejected | **Measured (rejection only).** `tests/groth16_bls12381_reject.rs` decodes the committed legacy snarkjs v1 VK/proof fixed bytes and rejects them through the canonical C ABI. Minimal `RCCIRB1\0`, `RCG16B1K`, `RCG16B1P`, `RCCIRB1` hash-free-shaped bytes and `RCCIR01` are rejected. `tests/fixtures/groth16_bls12381_v1.hex` has already been regenerated with v2 envelopes by the fixture owner, so it is not used as a v1 rejection input. `tests/fixtures/groth16_bls12381_rccirb1_legacy.hex` does not exist; fixed bytes are embedded instead. v2 positive proving is covered by other tests. |
| T10 | 2 paths + PRF + value conservation normal; root/PRF/amount/overflow mutation | **Measured（PRF 含む単一 proof、actual 21,212）.** `t10_two_merkle_two_prf_u128_conservation_single_proof` builds 5 public / 140 private wires: 2 real Merkle32 memberships, 2 PRF outputs, and two u128 `bounded_sum` operations bound to one public total. Builder estimate is 21,808 and measured synthesis is 21,212 (both <= 32,768). Honest setup/prove/verify passes; root public/witness, PRF output, key, domain, context, amount, u128 overflow, root swap and domain/key swap are rejected. This value is the core measurement quoted by the H3 PRF pass (the prover binary was not re-run here). **Prepared-key / performance follow-ups (do not change the T10 constraint or size values above):** R05 adds `estimate_prepared_memory` and a 384 MiB native / 64 MiB Browser reservation budget ([ADR-0123](../adr/ADR-0123-groth16-prepared-key-memory-budget.md), [prepared-key memory](groth16-prepared-key-memory.md)); R09 separates cold/warm decode and decode share ([PK decode profiling](groth16-pk-decode-profiling.md)); R11 records the formal 20-sample serial/parallel series ([R11 performance matrix](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/r11-performance-matrix.md)). **S08** re-measures the BLS T10 path with all honest samples verified: R11 n=20 is reused where source/lock match, and S08 adds Nim n=20, Browser T10 prove n=20, WASI/PocketIC square n=20, and P1/P2 composite n=20 as separate series. The T10 estimated 21,808 / actual 21,212 constraints, PK 6,203,284 B and proof 276 B are unchanged; prepared remains the recommended path because canonical decode is NOT MET for the 5 s target. S09b's BLS PRF/Poseidon/Merkle KATs are cross-runtime digest evidence and do not replace the T10 composition proof. See [s08-statistical-gaps.md](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s08-statistical-gaps.md). |
| T11 | Circuit/PK/operation/constraint caps, truncated/trailing/malformed | **Measured.** `t11_resource_cap_boundaries_are_fail_closed` accepts exactly `MAX_NODES` and `MAX_CONSTRAINTS`, rejects `MAX_NODES+1`, the next over-cap op, `MAX_INPUTS+1`, `MAX_CIRCUIT_BYTES+1`, truncation and trailing bytes. `t11_key_and_witness_caps_fail_closed` rejects `MAX_KEY_BYTES+1` and oversized witness before decoding, rejects a malformed all-zero key at exactly `MAX_KEY_BYTES`, and rejects malformed bytes at exactly `MAX_CIRCUIT_BYTES`. Existing tests cover wrong arity, unknown tags and non-canonical constants. |
| T12 | Entropy failure, wrong VK, altered public input, proof tamper | **Measured.** `t12_entropy_callback_failure_fails_closed` checks setup/prove with a failing entropy callback and no partial proof output. Wrong VK/circuit/key digests, altered public inputs and tampered proof bodies are rejected in the prover and FFI suites. |
| T13 | Native/Nim/Browser/WASI/ICP cross-runtime verify, verify-only symbols | **Measured.** Verify-only `nm` contains only verifier symbols and no prover/hash/R1CS symbols. Nim verifier/prover tests pass (15 + 15, including the PRF builder/KAT/cap tests). `ci/test_groth16_bls12381_web.sh` (square regression) passes end-to-end: Node WASM prove 117.9 ms / WASI verify 63.1 ms; Chromium 158 Worker prove 132.2 / 77.6 ms / WASI verify 47.9 ms; PocketIC measured 261,289,555 instructions and 1,310,720 B memory for the valid verify; tampered/wrong-input/malformed inputs are rejected and the Worker confirms bad-witness/entropy rejection and witness zeroization. **H3 PRF cross-runtime: Measured.** `ci/test_groth16_bls12381_prf_web.sh` passes with the T10/PRF fixture (CIRCUIT 836 B / VK 676 B / PROOF 276 B / PK 6,203,284 B / INPUTS 160 B / WITNESS 4,480 B; **estimated 21,808**; the native Rust **actual 21,212** is separate). Node WASM prove 72,404 ms / RSS 157,180 KiB / linear memory 89,325,568 B; Node WASI verify 49.3 ms / linear memory 1,310,720 B; Chromium 158 Worker prove 71,135 / 69,432 ms / memory 89,325,568 B with bad-witness and entropy-failure rejection plus witness zeroize; PocketIC verify 326,844,556 instructions / cycles 334,659,612 / memory 1,310,720 B with malformed/tampered rejection. WASM bytes: browser prover 1,501,198 B / WASI verifier 500,454 B / canister 428,456 B. Chromium/Playwright and `@dfinity/pic` were available (0 NOT MEASURED items in the script). The cross-runtime verification matrix (fixture/Node/Worker × native/WASI/PocketIC) is **9/9 PASS**, with tampered/wrong-input rejected by every verifier ([matrix](h3-cross-runtime-matrix.md)). Native PRF/T10 p50/p95 is measured in [h3-prf-benchmarks](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h3-prf-benchmarks.md); WASM/Worker p50/p95 is not measured (single/2 samples). **S08/S09b update:** S08 supplies BLS Nim n=20 (canonical/prepared/verify separated), Browser square n=20, Chromium Worker square n=20, WASI square n=20 and PocketIC square n=20, with all honest proofs verified; T10 Worker/WASI/ICP n=20 remain NOT MEASURED. S09b re-confirms the cross-runtime PRF/Poseidon/Merkle KATs and the 9/9 verify matrix, and adds P1 AIR 9 / P2 `0x2_0004` runtime evidence; the P1/P2 target integrations are recorded in [p1-prf-target-runtime.md](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/p1-prf-target-runtime.md) and [pasta-prf-target-runtime.md](pasta-prf-target-runtime.md) and do not change this BLS row. |
| T14 | v2 basic functions preserved; no v1 public API/ABI/distribution path; BN254 legacy regression | **Measured for Rust, Nim, C ABI and archives.** Source scan and `nm` show only canonical C ABI names and no `_v2_*`/prepared-key symbols. `cargo check --features full --lib` passes. Nim exposes only `rustcryptoGroth16Bls12381Prover` and the canonical prover module; `nm` shows the prover archive owns `_setup`/`_prove` only and the verifier archive owns only verifier roots. Archive manifest/CI checks enforce root ownership. BN254 legacy remains a separate `bn254-legacy` surface (removal is #115). |

## Not measured

- H3 PRF/T10 **WASM/Worker** p50/p95 distribution: the web/ICP measurements are
  single or two samples, so they are not statistical p50/p95 values. Native
  PRF/T10 p50/p95 is measured in [h3-prf-benchmarks](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h3-prf-benchmarks.md).
- Real mobile devices / desktop hardware and non-Chromium browser engines.
- mainnet ICP (PocketIC is a local replica, not mainnet).
- Independent per-runtime proof-generation equality (the same fixture is verified
  across native/WASI/ICP, but each runtime does not independently generate and
  byte-compare a proof).
- Independent third-party PRF KAT/audit, ceremony/key provenance and strict
  128-bit margin (Gate D). The seven PRF vectors are cross-checked by an
  independent reference implementation, the Neptune native permutation and the
  R1CS gadget, but they are not third-party KATs.
- Fuzzing beyond the deterministic malformed-byte cases above.

These are recorded as residual work, not as completed evidence.
