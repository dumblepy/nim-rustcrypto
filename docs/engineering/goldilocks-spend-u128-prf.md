# Goldilocks spend_u128 + PRF×2 external AIR

Status: **experimental**. This is the R02 consumer AIR. It is not independently
audited, not a production approval and not a strict-128-bit claim. Gate D,
cross-runtime R08, performance R11 and the remaining R04 evidence stay open.

Implementation:
`examples/plonky3-external-air/src/spend_u128_prf.rs` (AIR id `7`, revision `1`).
Tests: `examples/plonky3-external-air/tests/spend_u128_prf.rs`.

## Scope

The AIR keeps the existing `spend_u128` relations unchanged and adds two
revision-2 Goldilocks PRFs to the same AIR and the same proof:

- two real depth-32 ordered Merkle paths,
- one shared public root,
- u128 amount range checks and 2-in/2-out conservation,
- two `PRF(key_i, PRF_DOMAIN, context_i)` evaluations with typed three-element
  `PrfKey` values,
- one public `context` absorbed by both leaf hashes.

The existing `spend_u128` AIR (`6 / 1`) is not edited or relabeled. The new AIR
has its own descriptor, schema and descriptor digest.

## Statement

Public values (33 fields, exactly one field column):

| index | field | encoding | count |
|---:|---|---|---:|
| 0 | `context` | `Field` | 1 |
| 1 | `root` | `Digest4` | 4 |
| 5 | `total_input` | `U128` | 8 |
| 13 | `total_output` | `U128` | 8 |
| 21 | `fee` | `U64` | 4 |
| 25 | `prf_0` | `Digest4` | 4 |
| 29 | `prf_1` | `Digest4` | 4 |

`PUBLIC_COUNT = 1 + 4 + 8 + 8 + 4 + 4 + 4 = 33`,
`public_bytes = 62 + 33 * 8 = 326`.

In-AIR relations:

- `leaf_i = sponge(LEAF_DOMAIN, context || owner_i || rho_i || amount_i)`,
  `LEAF_DOMAIN = 0x1020`, and `leaf_i` is the first node of path `i`.
- For all 32 levels:
  `direction_i` is boolean, `left/right` are selected from the current node and
  sibling, and `node' = merkle_compress(left, right)`.
- Both terminal digests equal the shared public `root`.
- `in0 + in1 = total_input`, `out0 + out1 = total_output` and
  `total_output + fee = total_input` with 8-limb checked-add carry chains.
- Every amount/total is range checked as eight 16-bit limbs.
- `context_i = leaf_i[0] + B*leaf_i[1] + B^2*leaf_i[2] + B^3*leaf_i[3]` with
  the fixed public constant `B = 2^32` (`CONTEXT_BASE = 1 << 32`). In the
  Goldilocks field `B^2 = 2^32 - 1` and `B^3 = -1`.
- `prf_i = PRF(key_i, PRF_DOMAIN, context_i)` using
  `application_prf::eval_prf`, and its four digest limbs equal public `prf_i`.

`PRF_DOMAIN = 0x5052_4632` and `PRF_KEY_ELEMS = 3` come from
`application_prf`. The key is secret witness; the domain is fixed public
application data; the context is an in-circuit expression over the leaf columns.

## Witness layout

`WITNESS_BYTES = 2256`, exactly the existing `spend_u128` witness prefix
(`2208` bytes) plus two 24-byte keys:

| offset | bytes | item |
|---:|---:|---|
| 0 | 32 | `input_0_owner` (8) + `input_0_rho` (8) + `input_0_amount` u128 LE (16) |
| 32 | 32 | `input_1_owner` + `input_1_rho` + `input_1_amount` |
| 64 | 16 | `output_0_amount` u128 LE |
| 80 | 16 | `output_1_amount` u128 LE |
| 96 | 1024 | `path0_00..31`, each four canonical LE Goldilocks limbs |
| 1120 | 32 | `path0_directions` (32 bytes, each 0/1) |
| 1152 | 1024 | `path1_00..31` |
| 2176 | 32 | `path1_directions` |
| 2208 | 24 | `prf_key0_0..2` canonical LE Goldilocks |
| 2232 | 24 | `prf_key1_0..2` canonical LE Goldilocks |

The descriptor witness schema ends with six `Field` entries:
`prf_key0_0`, `prf_key0_1`, `prf_key0_2`, `prf_key1_0`, `prf_key1_1`,
`prf_key1_2`. `decode_witness` rejects a wrong total length with
`InvalidLength` and a non-canonical key limb (`>= p`) with `InvalidWitness`.
The host descriptor validator applies the same canonical checks.

## Row schedule

128 rows, width 657:

| rows | content |
|---:|---|
| 0 | first-row amount binding and the three checked additions |
| 1..=7 | one 128-bit range row per amount group (7 groups) |
| 8..=9 | leaf hash 0 and leaf hash 1 (`LEAF_DOMAIN`) |
| 10..=73 | 64 ordered Merkle compressions, two lanes interleaved |
| 74..=75 | PRF lane 0 and lane 1 (`PRF_DOMAIN`) |
| 76..=127 | padding; control, range, hash, Merkle, PRF and key cells zero |

Hash selectors are four one-hot booleans: leaf 0, leaf 1, Merkle, PRF. Their
schedule is fixed by transition constraints because
`application::registration` rejects periodic columns. A separate boolean
`PRF_STEP` is 0 on row 74 and 1 on row 75. The Merkle terminal transition
forces the first PRF row to have `PRF_STEP = 0`, and each PRF row forces
`next(PRF_STEP) = 1 - PRF_STEP`, so exactly two PRF rows exist.

## PRF×2 binding

The trace places both key sets and both leaf contexts in dedicated columns.
On the PRF rows, the selected key/context are

```text
key_i[limb] = key0[limb] + step * (key1[limb] - key0[limb])
context_i   = context0   + step * (context1   - context0)
```

and `eval_prf` is gated by the degree-one PRF selector. The unselected lane's
key/context columns are forced to zero. The PRF context is separately bound to
the in-circuit leaf digest:

```text
context_i = leaf_i[0] + B*leaf_i[1] + B^2*leaf_i[2] + B^3*leaf_i[3]
```

The returned digest limbs are bound to the corresponding public `prf_i` limbs
on the lane row. This is a gated per-row binding rather than a global
`when_first_row` binding: the PRF rows are 74/75, so a first-row constraint
cannot observe their digests. The property enforced is stronger for the actual
statement (both lane digests are bound where they are computed); the deviation
from the suggested `when_first_row` wording is intentional.

Because `eval_prf` is gated by a degree-one selector, the Poseidon2 S-box
constraint stays at `7 + 1 = 8`; the descriptor keeps
`max_constraint_degree = 8` and `quotient_chunks = 16`.

## Identity and measured shape

| item | value |
|---|---|
| `AIR_ID` | `7` |
| `AIR_REVISION` | `1` |
| `TRACE_ROWS` | `128` |
| `TRACE_WIDTH` | `657` |
| `PUBLIC_COUNT` | `33` |
| `WITNESS_BYTES` | `2256` |
| `public_bytes` | `326` |
| `max_constraint_degree` | `8` |
| `quotient_chunks` | `16` |
| `constraint_count_bound` | `8192` (descriptor upper bound) |
| measured symbolic constraints | `2435` |
| measured honest proof bytes | `522155` |
| measured descriptor digest | `d012700987e12a355370ba942713cb0a7c63a09463960875ef64a7e2b3e67277` |

The symbolic count is measured with `p3_air::get_symbolic_constraints` in the
test; the proof length is one honest debug-build proof from that test run. These
are single measurements, not p95 or a performance claim.

`source_digest` and `dependency_digest` are compile-time domain-separated
derivations of the build-generated `SOURCE_DIGEST` / `DEPENDENCY_DIGEST`
(`^ 0xa5` and `^ 0x5a`), so they still track source changes while differing from
the existing composite. `layout_digest` and `context_digest` are fixed 32-byte
labels (`p3-spend-u128-prf-layout-v1-0001`,
`rustcrypto-p3-spend-u128-prf01v1`).

Note: the crate's `build.rs` hashes every `src/**/*.rs` file into
`SOURCE_DIGEST`. Adding this module therefore changes the recomputed
`SOURCE_DIGEST`, and consequently the descriptor digest of existing descriptors
in this example crate. The existing `spend_u128` AIR id, revision, schema and
relations are unchanged; only its build-derived provenance/digest value is
recomputed by the existing build rule.

## Tests and negative coverage

`cargo test --locked --test spend_u128_prf`: **7 passed**.

Covered:

- honest fixture: `validate_public`, `prove`, `verify`, `validate_proof`, direct
  `check_all_constraints` on the trace, symbolic constraint count/degree;
- every one of the 33 public positions mutated individually → verify rejects
  (`VerificationFailed`), plus schema-name offsets for `context`, `root`,
  `total_input`, `total_output`, `fee`, `prf_0`, `prf_1`;
- each of the six key limbs mutated → proving rejects (`InvalidWitness`);
- owner, rho, both input amounts, an output amount, a path sibling and a path
  direction mutated → proving rejects;
- non-canonical key bytes, short witness and long witness → `InvalidWitness` /
  `InvalidLength`;
- direct trace mutation of the PRF key column, PRF context column and PRF lane
  step → AIR constraints reject;
- descriptor identity/schema/shape and independence from `spend_u128`.

Existing regressions were run and pass:

- `cargo test --locked --test spend_u128`: **7 passed**
  (the u128 composite, not a u64 variant);
- `cargo test --locked --test prf`: **3 passed**.

Build/feature checks run:

```text
cargo check --locked --lib
cargo check --locked --lib --features verify-only
cargo check --locked --target wasm32-unknown-unknown --lib
cd /application && git diff --check
```

## Residual risks and non-claims

- No independent KAT and no external audit. The PRF vectors are self-generated
  regression material from the pinned upstream permutation.
- The leaf-to-context map is a fixed linear compression from four Goldilocks
  limbs to one element. Every leaf limb affects the PRF context, but the map is
  not injective (256 bits → 64 bits), so it is not a collision-resistant
  commitment by itself. The leaf remains bound to the shared root by the Merkle
  path; this limitation is recorded rather than hidden.
- No cross-profile claim: this is P1 Goldilocks/Plonky3 only.
- R04 still needs its dedicated real prove/verify evidence package; R08
  cross-runtime (Nim/FFI, Node/WASM, real Worker, WASI, ICP verify-only), R11
  performance measurement and Gate D remain open.
- The parameters (depth 32, u128 range, 2-in/2-out, four-lane capacity, PRF
  domain and key profile) are not weakened by this example.
