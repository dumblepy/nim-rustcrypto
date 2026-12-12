# H3 / RCCIRB2 / PRF / T10 fuzz and robustness corpus

Status: experimental evidence for the `RCCIRB2` Groth16/BLS12-381 profile.
This is a deterministic regression corpus, **not** coverage-guided fuzzing, not
an independent audit, and not a production approval. Gate D and the separate
cryptographic profile approval remain open.

## Scope

The corpus targets the H3 keyed-sponge PRF and the T10 composite, plus the
shared parser/codec/C-ABI surface that carries them:

- canonical `RCCIRB2` circuit parser (`Circuit::from_bytes`);
- canonical BLS12-381 `Fr` codec (`parse_field`, the exported equivalent of the
  internal `fr_from_be` used by the v2 proving/verifying paths);
- C ABI roots `rustcrypto_groth16_bls12381_proof_validate`,
  `rustcrypto_groth16_bls12381_vk_validate` and
  `rustcrypto_groth16_bls12381_verify`;
- structural mutations of a valid tag-9 PRF circuit;
- proof generation with randomized canonical PRF private witnesses;
- the unchanged `MAX_CONSTRAINTS = 32768` resource cap for PRF and T10.

Out of scope: the Merkle-only H2 paths beyond their use inside T10, browser /
WASM / ICP transports, and any claim that the corpus reaches the coverage of a
coverage-guided fuzzer.

## Implementation

Test file: `rustcrypto-ffi/tests/groth16_bls12381_fuzz.rs` (feature-gated with
`#![cfg(feature = "groth16-bls12381-prover")]`).

The PRNG is a fixed-seed xorshift64 implemented in the test with no external
dependency. The base seed is `0x9e3779b97f4a7c15`; the other corpora XOR fixed
constants into it so they are reproducible independently:

| corpus | seed |
|---|---|
| all (base) | `0x9e3779b97f4a7c15` |
| circuit parser | `0x9e3779b97f4a7c15` |
| field codec | `0x9e3779b97f4a7c44` (`^ 0x51`) |
| C ABI | `0x9e3779b97f4a7cb0` (`^ 0xa5`) |
| randomized prove | `0x9e3779b97f4a7c62` (`^ 0x77`) |

## Corpus and results

Recorded from a local run on Linux x86_64 (AMD EPYC), `rustc`/`cargo` 1.99.1,
debug test profile, at commit `738f9567bb7ddea0db149a75acb07b5b5767be5b`.
Numbers are printed by the tests (`--nocapture`) and are deterministic for the
seeds above.

| case | corpus | result |
|---|---|---|
| `Circuit::from_bytes` random bytes, length 0..=1024 | 10,000 | accepted 0, rejected 10,000, panic 0 |
| `parse_field` random 32-byte / non-32-byte | 10,000 | canonical accepted 2,986; non-canonical rejected 3,680; wrong length rejected 3,334; all 32-byte `Ok` round-trip exactly and all `Err` were non-canonical |
| C ABI random + null/short/oversized | 2,000 inputs × 3 roots = 6,000 calls | accepted 0, rejected 6,000, panic 0 |
| PRF circuit structural mutations | 62 | rejected 62 (baseline valid: 48 bytes) |
| randomized canonical PRF private witnesses | 20 `prove` calls | rejected 20, valid 0, panic 0 |
| PRF resource cap | — | 138 ops accepted; 139th rejected |
| T10 resource cap (`circuit_constraint_count`) | — | estimated 21,808; actual 21,212; cap 32,768 |

The field corpus's accepted count is expected: a random 32-byte string is
canonical `Fr` with probability roughly `p / 2^256`. The test does not treat
that as a weakness; it asserts that every accepted value re-encodes to the same
bytes and that every rejected value is bytewise `>= p`.

The circuit corpus is expected to accept almost nothing because random bytes do
not start with the `RCCIRB2\0` magic. Valid parse/prove paths are covered by the
structural-mutation baseline and the existing PRF tests, not by accidental
hits in this corpus.

Structural mutations include every proper prefix (including full length minus
one), a trailing byte, public/private/operation count changes (including
`MAX_NODES + 1`), tag `9 -> 10`, `argc 3 -> 2/4`, `aux 1 -> 0/2`, forward wire
references (index 4 and `u32::MAX`), and a non-canonical tag-0 constant payload
(`0xff` × 32). All fail closed.

### Randomized proving

A valid one-PRF statement is set up once, then 20 private witnesses are drawn
from canonical 32-byte values (`Fr::from_be_bytes_mod_order` followed by
`field_bytes`, re-parsed with `parse_field` to assert canonical encoding). Each
`prove` call is allowed to either reject or return a proof; a returned proof is
verified. On this run all 20 were rejected before proof production, which is the
expected result because the public digest is fixed to the honest output.

A full honest proof is intentionally not generated inside this corpus: in an
unoptimized debug test a real Groth16 proof for this circuit takes tens of
seconds, which would dominate the runtime. Honest setup/prove/verify already has
dedicated coverage in `rustcrypto-ffi/tests/groth16_bls12381_prover.rs` and
`rustcrypto-ffi/tests/groth16_bls12381_ffi.rs`.

### Runtime

The complete test binary reports `finished in 56.86s` (wall clock including
compilation of the already-warm test: about 58s). Most of the time is the 20
`prove` calls re-loading and validating the 6 MB proving key in a debug build;
the parser, codec and C ABI corpora together take well under one second.

## Commands

From the repository root:

```sh
cargo test --locked --no-default-features --features groth16-bls12381-prover \
  --test groth16_bls12381_fuzz
```

To reproduce the printed counts:

```sh
cd rustcrypto-ffi
cargo test --locked --no-default-features --features groth16-bls12381-prover \
  --test groth16_bls12381_fuzz -- --nocapture
```

CI wrapper (syntax-checked with `bash -n`, no `git add`/`git commit`):

```sh
bash -n ci/test_groth16_bls12381_fuzz.sh
bash ci/test_groth16_bls12381_fuzz.sh
```

## Coverage limits / NOT RUN

- Coverage-guided fuzzing was **NOT RUN**. On this host
  `cargo fuzz --version` returns
  `error: no such command: 'fuzz'`; libFuzzer is not part of the CI image.
- No `cargo fuzz` crate, `fuzz/` target, or new dependency was added. The
  deterministic test is the source of truth so CI remains reproducible.
- The corpus is fixed-seed and therefore cannot discover inputs outside the
  generated distributions or the hand-written mutation list. In particular it
  does not systematically explore combinations of parser state, and it does not
  measure code coverage.
- The C ABI corpus asserts "no success and no panic" for random inputs and
  exercises the documented null/short/oversized contract. It does not prove the
  absence of undefined behaviour for arbitrary out-of-contract caller pointers
  (for example a non-null pointer shorter than its declared length); such
  pointers are outside the documented ABI contract.
- Passing this corpus does not show that no panic, silent accept, or resource
  exhaustion exists. It is regression evidence, not an audit replacement.

## Non-claims

- Not production approval, not a trusted-setup ceremony, not a strict 128-bit
  security claim, and not an independent cryptographic audit.
- The H3 PRF remains experimental with the residual risks in ADR-0119 and the
  H3 specification. Gate D remains open.
- No claim is made about coverage-guided fuzz equivalence, and no coverage
  percentage is reported.
