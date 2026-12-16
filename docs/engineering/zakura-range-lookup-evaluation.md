# Zakura/Pasta range-lookup gadget evaluation (T10)

Status: **local prototype evaluation only** (2026-12-16). The gadget in
`rustcrypto-ffi/src/zakura/range_lookup.rs` is experimental/unaudited and is
**not** wired into any built-in circuit id, the profile registry, the C ABI or
Nim. Existing boolean-decomposition range circuits remain the default. No
production or independent-audit claim is made.

## Scope and environment

- Repository `/application`, branch `122`, base HEAD
  `efbaa2b72925fc1f0b57e94dd30e5a69a63e1424`.
- `rustcrypto-ffi/Cargo.lock` SHA-256:
  `ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672`.
- Host: Linux `7.0.0-42-generic` x86_64 container, 8 logical CPUs
  (`AMD EPYC Processor (with IBPB)`), shared container without CPU pinning.
- Toolchain: `rustc 1.99.1 (58cf8f9c3 2026-10-13)`,
  `cargo 1.99.1 (5f94df478 2026-08-27)`.
- Features for all runs in this report:
  `--locked --release --no-default-features --features zakura` (or
  `zakura-verify-only` for the compile-only check). No `Cargo.toml`/lock,
  BN254 or `halo2-axiom` dependency was added or used.

## Upstream API audit (Zakura 4.0.0)

Audited
`/root/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/zakura-halo2-gadgets-4.0.0/src/utilities/lookup_range_check.rs`
and `zakura-halo2-proofs-4.0.0` lookup/table APIs.

- `LookupRangeCheckConfig<F: PrimeFieldBits, const K: usize>` implements the
  `LookupRangeCheck<F, K>` trait. Its lookup equation is
  `q_lookup * (q_running * (z_cur - 2^K * z_next) + (1 - q_running) * z_cur)`
  against `table_idx`; `q_lookup`/`q_running` are complex selectors and
  `q_bitshift` gates the short-check shift.
- The trait exposes `configure(meta, running_sum, table_idx)`,
  `copy_check`, `witness_check`, `range_check`, `short_range_check`,
  `copy_short_check` and `witness_short_check`.
- `PallasLookupRangeCheckConfig` is the Pallas/Pasta alias with
  `K = sinsemilla::K = 10`. `PallasLookupRangeCheck4_5BConfig` additionally
  uses a 4/5-bit tag table and requires a loaded Sinsemilla generator table
  (`GeneratorTableConfig`; 1072 table rows: 1024 + 16 + 32). Its
  `load_range_check_table` helper is `#[cfg(test)]` only.
- The generic `LookupRangeCheckConfig<F, K>` can be instantiated with `K = 4`
  or `8`, and `configure` is public, but:
  - the production `load` path is tied to `GeneratorTableConfig`/Sinsemilla
    rows rather than a simple `0..2^W` range table; the test table loader is
    not part of the public API;
  - `running_sum`, `table_idx` and all selectors are private, so an
    integration-test adversary cannot inject excess limbs, wrong running
    sums, or selector manipulations through that API.
- `halo2_proofs` 4.0.0 provides `ConstraintSystem::lookup` (single closure
  argument), `lookup_table_column`, `TableColumn`, `Layouter::assign_table`
  (table row 0 is the default value used to fill unused table rows),
  `complex_selector`, `constrain_constant` and `enable_constant`. It does not
  expose column-count accessors on `ConstraintSystem`.

The old `rustcrypto-ffi/src/halo2_range_lookup.rs` (BN254/`halo2-axiom`) was
used only as a capability comparison: it demonstrates the same 4/8-bit table,
running-sum, strict-zero and table-row-0-default contract with 17/33 (W=4) and
9/17 (W=8) rows. No code or dependency from that BN254 module is imported.

### Prototype choice and table contract

The prototype keeps the upstream running-sum/short-lookup equations but owns
an explicit Pasta `Fp`, 4/8-bit table configuration and public raw columns so
the contract and adversarial witnesses can be tested directly:

- `RangeLookupConfig<const W: usize>` (`W = 4` or `8`) creates one
  equality-enabled running-sum advice column, two fixed columns
  (`constants` with `enable_constant`, and `inv_coeff`), one lookup table
  column, and four selectors (`q_lookup`, `q_running`, `q_bitshift`,
  `q_zero`).
- `load_table` assigns exactly `2^W` rows `0 .. 2^W-1` once. Row 0 must be
  canonical zero (also the default fill for rows beyond the table length).
  A second load of the same table column fails in the layouter.
- Running-sum rows use `q_lookup = q_running = 1` and lookup the limb
  `z_i - 2^W z_{i+1}` into the table.
- Exact multiple widths (`u64`, `u128`) constrain final `z_m = 0` via
  `constrain_constant` and mark the disabled final row with `q_zero`
  (`q_zero * z_cur = 0`).
- Remainder bits `r = bits % W` use `q_lookup = 1, q_running = 0` on `z_m`
  and on `shifted = z_m * 2^(W-r)`, with `q_bitshift` enabling
  `word * 2^W * 2^-r - shifted = 0`. The `2^-r` value is a fixed column.
- Disabled rows contribute lookup input zero (table row 0) and rows owned by
  the gadget that are disabled use `q_zero` to require canonical zero.
- Selectors are fixed circuit configuration columns, not witness values.
  Callers using the raw public columns must enable the contract selectors;
  the high-level methods (`range_check_u64`, `range_check_u128`,
  `range_check_bits`, `witness_check`, `copy_check`) do this automatically.
  Row overlap between calls remains caller responsibility.

Exposed constants: `RANGE_LOOKUP_WIDTH_4 = 4`, `RANGE_LOOKUP_WIDTH_8 = 8`,
`RANGE_LOOKUP_4BIT_TABLE_LEN = 16`, `RANGE_LOOKUP_8BIT_TABLE_LEN = 256`,
`RANGE_CHECK_U64_BITS = 64`, `RANGE_CHECK_U128_BITS = 128`; layout helpers
`words_for_bits`, `remainder_bits`, `rows_for_bits`, `rows_u64`,
`rows_u128`, `table_len`.

## Tests and validation

Commands run from `/application/rustcrypto-ffi`:

```sh
cargo test --locked --release --no-default-features --features zakura \
  --test zakura_range_lookup
cargo test --locked --release --no-default-features --features zakura \
  --lib zakura::
cargo test --locked --release --no-default-features --features zakura-verify-only \
  --lib zakura:: --no-run
```

Results:

- Integration test `zakura_range_lookup`: **12 passed, 0 failed, 1 ignored**
  (the ignored test is the explicit comparison benchmark). Covers:
  - 4/8-bit layout constants, row counts, unsupported width panic;
  - MockProver positives for u64 boundaries (`0, 1, 15, 2^63, 2^64-1`) and
    u128 boundaries (`0, 1, 2^64, 2^127, 2^128-1`);
  - remainder-bit ranges (4-bit bits=6/10; 8-bit bits=11/70), running-sum
    cell values, and recomposition of little-endian base-`2^W` limbs;
  - MockProver negatives for u64 `2^64`, `2^64+1`, `p-1` and u128 `2^128`,
    `2^128+1`, `p-1`;
  - canonical field/codec rejection of non-canonical 32-byte field input and
    malformed u64/u128 witness lengths;
  - constraint-level adversarial raw witnesses: excess limb 16 (W=4) and
    256 (W=8) for a claimed `2^64` with otherwise consistent recomposition,
    field-sized limb `p-1`, intermediate running-sum tamper, public instance
    copy mismatch, wrong remainder shifted value, remainder overflow
    `2^10`, disabled-row non-zero with `q_zero`, skipped `q_lookup` on a
    marked disabled row, `q_running` manipulation, table missing zero,
    double table load;
  - secret witness privacy: one public instance value constrained; a second
    secret range-checked value is rejected if substituted as the instance;
  - real proof roundtrip at `k = 9` for both W=4 and W=8: positive proof
    verifies, wrong public instance and tampered proof fail, and proofs for
    out-of-range `2^64` (u64) and `2^128` (u128) verify false.
- `zakura::` lib tests: **111 passed, 0 failed, 1 ignored** (includes the new
  `zakura::range_lookup::tests::constants_and_rows_are_stable`).
- `zakura-verify-only` lib test compile (`--no-run`): **success**. The new
  module compiles under verify-only; it adds no C ABI symbols and no prover
  root.

No decoder helper is included in `range_lookup.rs`; canonical field decoding
remains in the codec layer (`codec::decode_field` / circuit decoders), which
the non-canonical test exercises separately.

## Benchmark: boolean decomposition vs lookup prototype

Reproduction (runs >= 20, warmup >= 3; env overrides
`ZAKURA_RANGE_BENCH_RUNS` / `ZAKURA_RANGE_BENCH_WARMUP` are rejected below
20/2):

```sh
cd /application/rustcrypto-ffi
cargo test --locked --release --no-default-features --features zakura \
  --test zakura_range_lookup -- --ignored --nocapture
```

Measured 2026-12-16 in the container above: `runs=20`, `warmup=3`, `k=9`,
raw upstream transcript proof bytes, every positive proof verified, every
invalid proof rejected. Keygen is `keygen_vk + keygen_pk` with shared
`Params::<VestaAffine>::new(9)` (`params_new_ms=48.559`, excluded from
keygen). `k_min` is the first `MockProver`-accepted k in 5..=10; note the
existing boolean profiles keep their own profile floors (u64 min k=8,
u128 min k=9). `VmHWM` is process-wide for the whole benchmark process, not
per-circuit.

| circuit | statement | rows | table rows | k_min (MockProver) | k bench | proof bytes | keygen ms | prove p50/p95 ms | verify p50/p95 ms | invalid verify p50/p95 ms |
|---|---|---:|---:|---:|---:|---:|---:|---|---|---|
| boolean-u64 | u64 | 65 | 0 | 7 | 9 | 1696 | 18.124 | 54.825 / 60.786 | 3.321 / 7.818 | 3.584 / 8.507 |
| lookup-w4-u64 | u64 | 17 | 16 | 5 | 9 | 1856 | 14.268 | 77.067 / 120.443 | 4.627 / 9.619 | 3.496 / 6.618 |
| lookup-w8-u64 | u64 | 9 | 256 | 9 | 9 | 1856 | 14.782 | 82.976 / 183.826 | 4.460 / 13.713 | 3.624 / 8.600 |
| boolean-u128 | u128 | 129 | 0 | 8 | 9 | 1696 | 13.125 | 43.972 / 74.236 | 3.421 / 7.095 | 2.944 / 6.611 |
| lookup-w4-u128 | u128 | 33 | 16 | 6 | 9 | 1856 | 11.657 | 58.726 / 75.667 | 2.804 / 5.669 | 3.179 / 8.654 |
| lookup-w8-u128 | u128 | 17 | 256 | 9 | 9 | 1856 | 21.991 | 59.217 / 75.089 | 3.127 / 9.894 | 2.405 / 4.373 |

Process-wide `/proc/self/status` at benchmark end: `VmRSS=15460 kB`,
`VmHWM=16344 kB` (includes test binary/params/keys; not an isolated
per-circuit RSS). Invalid proof rejection timing is included as a separate
measurement and never counted as a valid proof.

### Observations

- The lookup gadget uses far fewer logical circuit rows than boolean
  decomposition (W=4: 17 vs 65 rows for u64, 33 vs 129 for u128; W=8: 9/17
  rows) and can fit in a lower MockProver k for W=4. However the 8-bit table
  adds 256 fixed rows, forcing k >= 9; W=4 still needs at least k=9 to compare
  against the same u64/u128 statements at the same k.
- At the same statement/security/k=9, **both lookup widths are slower to
  prove** (roughly 1.3-1.5x p50; p95 noisier) and **larger** (1856 vs 1696
  transcript bytes) than boolean decomposition in this local run. Verify
  times are comparable/noisy; no clear improvement is demonstrated.
- Fewer logical rows did not translate to smaller proofs or faster proofs at
  equal k, likely because the lookup argument/PCS cost and fixed table
  columns dominate this small range-check statement.

## Decision

**Do not adopt the lookup gadget as a built-in/default range implementation
in T10.** Keep the existing boolean decomposition (`RangeU64Circuit` /
`RangeU128Circuit`) unchanged. The prototype remains opt-in/reusable for
external `ApprovedCircuit` evaluation only; it is not registered as a
circuit id, has no C ABI/Nim surface, and does not replace any built-in
circuit.

Adoption criteria for a future change: a reproducible same-statement,
same-security, same-k improvement (prove/verify p50/p95 and proof size)
large enough to justify a new circuit ID/revision and public descriptor/wire
contract, plus constraint-level negative coverage and independent review.
Any adoption would require a new ID/revision and explicit migration contract,
never a silent replacement of existing circuits.

## Limitations / caveats

- Experimental unaudited prototype; no independent audit or third-party KAT.
- Only canonical `Fp` values enter the gadget; witness byte decoding and
  canonical field checks remain caller/codec responsibility.
- `bits` is limited to `1..=128`; arbitrary ranges/limb widths are out of
  scope.
- Row overlap detection is not implemented; callers own layout offsets.
- Selectors are circuit-owned fixed columns; raw users must enable them per
  the documented contract. A circuit author who omits `q_lookup`,
  `q_bitshift` or `q_zero` removes the corresponding constraint.
- Table loading is exactly once per circuit and table row 0 must be zero;
  reusing a table column or omitting zero is rejected by the layouter/lookup.
- Benchmark is Native Linux x86_64 only; no WASI, cross-process, or per-circuit
  RSS measurement was performed.
- Existing production blockers (no canonical upstream VK/PK serialization,
  independent audit pending) are unchanged; profile remains experimental and
  production-blocked.
