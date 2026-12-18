# rustcrypto — Cryptography for Nim

> **Release 0.4.0 breaking change — BN254 Stage C.** BN254 proof/curve profiles
> (Groth16/BN254, PLONK/BN254, Halo2 KZG/BN254, Halo2 IPA/BN254, Poseidon/Poseidon2
> BN254) are **deprecated legacy and no longer part of the default `full` / standard
> release bundle**. They are available only as explicit opt-in during the 0.4.x
> migration window (Cargo features, Nim defines, separate assets, and fetch tasks;
> see [v0.4.0 release notes](docs/releases/v0.4.0.md) and the
> [migration guide](docs/migration-bn254-field-profiles.md)). Stage D (full removal)
> is **not complete** (earliest 0.5.0, after consumer migration evidence of at least
> 90 days / one release cycle). No profile is production-approved or independently
> audited; BN254 security warnings apply, and no AI-proof / PQ-safe claim is made.
> For new hash-dependent or transparent statements prefer **Goldilocks / Plonky3**,
> then **Pasta / Zakura**; **BLS12-381 / Groth16** is an experimental opt-in fallback.
>
> **#124 policy (2026-12-11):** [ADR-0115](docs/adr/ADR-0115-bls12381-hash-profile-review.md) authorizes experimental Hash/Merkle32/PRF implementation and integration without individual maintainer/audit waiting. P0–P3 and audited > widely used/maintained > technically suitable library priority apply. The Groth16/BLS12-381 profile is **v2-only** ([ADR-0118](docs/adr/ADR-0118-groth16-bls12381-v2-cutover.md)): revision 1 and the old `_v2`/prepared-key APIs are removed with no compatibility alias. Current unsupported APIs remain unsupported until implemented and tested. Production is not approved. Older blocked statements below describe previous status.


Nim bindings to RustCrypto through a small Rust FFI static library. High-level APIs cover common protocols; low-level modules expose one primitive per file under `rustcrypto/algorithm/`.

- **Upstream**: [RustCrypto](https://github.com/RustCrypto)
- **License**: Dual-licensed (MIT / Apache-2.0)

## Features (summary)

Hashing (SHA-256, SHA3-256, Keccak-256, BLAKE2; **deprecated legacy opt-in Poseidon1/BN254 and Poseidon2/BN254**), HMAC, HKDF, PBKDF2, scrypt, Argon2id, bcrypt, AEAD (ChaCha20-Poly1305, AES-256-GCM, AES-256-GCM-SIV), secp256k1 (ECDSA, Schnorr, recoverable ECDSA), Ed25519, NIST P-256 / P-384 ECDSA, **BLS12-381** (low-level curve/pairing via [`blst`](https://github.com/supranational/blst), `bls-signatures`-compatible minimal-pk-size signing, and minimal-signature-size G2-pk / G1-sig AUG hash-to-G1 verification), RSA (sign/verify, OAEP, PKCS#1 v1.5), X.509 minimal parsing, PKCS#8 / SPKI / PEM for supported keys, plus **Bitcoin**, **Lightning (BOLT-11 signing)**, **Ethereum**, **JWT** helpers, and **zero-knowledge proof verifiers**. Preferred migration targets are **Goldilocks / Plonky3** (experimental opt-in) and **Pasta / Zakura** (experimental opt-in). **Deprecated legacy opt-in only (not in the default 0.4.0 bundle):** Groth16/BN254, fixed PLONK/BN254, Halo2 KZG/BN254, transparent Halo2 IPA/BN254, Poseidon/Poseidon2 BN254. Standard non-BN254 verifier included: Plonky2/Goldilocks; standard codec: `field_profile` (pure canonical field codec, supports BN254 legacy profile ID 1 validation only — not a proof/curve backend).

## Installation

```sh
nimble add "https://github.com/itsumura-h/nim-rustcrypto"
```

Or in your `.nimble` file:

```nim
requires "https://github.com/itsumura-h/nim-rustcrypto"
```

On Linux x86_64, `nimble add` / `nimble install` automatically downloads and unpacks the per-algorithm Rust FFI archive bundle from GitHub Release, so normal consumers do not need Rust installed. The 0.4.0 standard bundle contains `librust_crypto_ffi_<id>.a` for the 24 standard algorithms (including `field_profile`, `bls`, `plonky2`; **no BN254 archive**), `librust_crypto_ffi_common.a`, and `manifest.json`; importing a Nim algorithm module registers only its manifest closure, and no manual `--passL` is needed. Use `nimble fetchRustFfi` to refresh the bundle, or `nimble buildRustFfiLocal` to build and sync it locally during development. BN254 legacy / field-only are separate opt-in assets and fetch tasks: `nimble fetchRustFfiBn254Legacy` / `nimble fetchRustFfiBn254FieldOnly` (with `-d:rustcryptoBn254Legacy` / `-d:rustcryptoBn254FieldOnly`). The old aggregate `librust_crypto_ffi.a` is not distributed.

### Release consumer install check

`bash ci/test_release_consumer.sh` builds the per-algorithm bundles for the native,
`wasm32-unknown-unknown`, and `wasm32-wasip1` targets, syncs them into the package
vendor tree, installs the package into an isolated temporary `NIMBLE_DIR`, and
builds/runs `example/` against that installation. It prints the manifest and archive
checksums and sizes. The release assets themselves are not published or committed by
this check; see [release artifacts](docs/release-artifacts.md) for the exact commands,
the current measured sizes, the manifest schema, and how to pin a future release by
version + SHA-256. The archive layout and ownership model are documented in
[ADR 0097](docs/adr/ADR-0097-per-algorithm-ffi-archives.md).

Halo2 IPA artifacts use one canonical envelope per kind: VK `RCH2IPVK`, PK
`RCH2IPPK`, proof `RCH2IPPF`, instances `RCH2IPIN`. The installed archives must
contain this canonical format. There is no per-circuit magic and no alternate
envelope path: only the canonical magic is accepted.

## Target support

Linux x86_64, macOS arm64, `wasm32-unknown-unknown`, and `wasm32-wasip1` ship Rust FFI
static archives. Current test/CI coverage is Native Nim tests, Wasmer/WASI execution
for supported tests, and Bare Wasm build/link validation only (see
[Test platform and support contract](#test-platform-and-support-contract)).
The **legacy opt-in** Halo2 KZG/BN254 verifier is available on both wasm targets when
built with `full,bn254-legacy` and fetched/linked with the legacy opt-in asset/define.
Since 0.4.0 `halo2_kzg` is not in the standard bundle. New use is **abolished** and
legacy verification is historical-only ([ADR-0130](docs/adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md));
migrate circuit statements to Pasta/Zakura IPA (`examples/halo2-kzg-migration`) or
Goldilocks/Plonky3 AIR. See the
[external producer migration guide](docs/engineering/halo2-kzg-migration-guide.md) and
[evidence](docs/engineering/halo2-kzg-migration-evidence.md); external legacy
BLS12-381 KZG is NOT ADOPTED / unsupported and rollback to BN254 is prohibited.
Older Node `WebAssembly` / Node WASI C ABI fixture measurements are **historical,
superseded by [ADR-0126](docs/adr/ADR-0126-nim-centered-test-platform.md)** and are not
a current test-platform guarantee; current capability status is recorded in
[`docs/engineering/wasi-capability-table.md`](docs/engineering/wasi-capability-table.md).
The current opt-in migration examples (`examples/halo2-kzg-migration` single v1 / multi v2,
and `examples/plonky3-external-air` Hiding FRI AIR `(10,2)` rev2) are consumer-owned and
not part of the standard bundle or default task inventory. They are verified by
`ci/test_halo2_kzg_migration.sh`, `ci/test_halo2_kzg_migration_fri.sh`, and
`ci/test_halo2_kzg_migration_legacy.sh` (Nimble tasks `testHalo2KzgMigration`,
`testHalo2KzgMigrationFri`, `benchHalo2KzgMigration`); current local results are in
[evidence §7](docs/engineering/halo2-kzg-migration-evidence.md) (the former v1/rev1
results in §6 are historical). Native/WASI execution and Bare link-only are the verified
scope; everything remains experimental / unaudited / production-blocked and BN254
opt-in/standard-bundle policy is unchanged (25 archives / 129 roots, no BN254).
See [Halo2 KZG docs](docs/halo2-kzg.md) for the legacy v1 K0 profile, vendored
`halo2-axiom` feature patch, and security notes.

The legacy fixed PLONK/BN254 profile (`PlonkBn254`, `genshi-core` / `genshi-math` 0.3.0,
KZG SRS / Keccak transcript / `RCPLK1` v1) is likewise **deprecated legacy opt-in only** and
**abolished for new use** ([ADR-0131](docs/adr/ADR-0131-plonk-bn254-genshi-kzg-abolition-pasta-fri-migration.md)).
`plonk_bn254` is not in the default `full` / standard bundle; explicit opt-in requires Cargo
`full,bn254-legacy` and Nim `-d:rustcryptoBn254Legacy` + `nimble fetchRustFfiBn254Legacy`.
Standard/default builds must contain no genshi / KZG / plonk symbols, and old proof
verification is historical-only, never new-asset authorization. The consumer-owned migration
examples are [`examples/plonk-bn254-migration`](examples/plonk-bn254-migration) (Pasta/Zakura
IPA circuits `0x2_2001`–`0x2_2003`) and
`examples/plonky3-external-air/src/plonk_bn254_migration.rs` (Goldilocks Hiding FRI AIR
`(11,1)`–`(13,1)`); they are not part of the standard bundle. New BLS12-381 KZG is **NOT
ADOPTED / unsupported** (no consumer interop evidence), and rollback to BN254 is prohibited.
See the [migration guide](docs/engineering/plonk-bn254-migration-guide.md) and
[evidence](docs/engineering/plonk-bn254-migration-evidence.md). The 2026-12-18 re-audit
completed T09–T14: FRI AIR `(11,1)`–`(13,1)` Native↔WASI fresh proof exchange (9 cases each
direction), verify-only public-only fixtures + Native/WASI 9-case suites (deterministic),
FRI verify-only Bare final link 2,492,749 B (link-only), and Native/WASI benchmark v2
12 records (IPA 6 + FRI 6, validator PASS; old v1 JSONL unchanged). Local Gate A–D results
are recorded in the branch rule/evidence; the examples remain experimental / unaudited /
production-blocked (Browser/JS/Node/ICP/macOS/GitHub Actions are out of scope).

The **Plonky3** profile is an optional Cargo feature (`plonky3`, or
`plonky3-verify-only`). The normal `plonky3` feature provides only the generic
AIR framework; fixed v1 AIRs, legacy wire and the legacy registry live in the
independent `examples/plonky3-legacy-air` package and are never part of the
library package or standard release. Example/consumer archives
(`plonky3_app`, `plonky3_fresh_consumer`) are built explicitly with their own
scripts. The generic Nim API uses a compile-time FFI provider selected by the
consumer. The obsolete Nim application compatibility API
(`plonky3_app_compat`, `ffi/plonky3_app`, `AppPlonky3Stark`,
`Plonky3AppCompatProvider`, `AppCompatBackend`) and the
`-d:rustcryptoPlonky3App` auto-link define were removed in 0.3.0. This is a
source-breaking removal; there are no known external users and no compatibility
alias is provided. Fixed example raw declarations, the archive link and provider
hooks now live under `examples/plonky3-external-air/nim/`. Its library builds on
native, `wasm32-unknown-unknown` and `wasm32-wasip1`. The old headless-Chromium /
PocketIC gates are **historical and superseded by
[ADR-0126](docs/adr/ADR-0126-nim-centered-test-platform.md)**; current tests use
the Nim-centered platform and Bare Wasm is build/link validation only. It is
experimental and not enabled for mainnet asset custody. See
[Plonky3 docs](docs/plonky3.md), [ADR-0091](docs/adr/ADR-0091-plonky3.md),
[ADR-0108](docs/adr/ADR-0108-plonky3-air-framework-boundary.md), and
[ADR-0109](docs/adr/ADR-0109-plonky3-air-framework-ownership.md).

The **leanSPHINCS / leanXMSS / leanVM** post-quantum surface is opt-in
(`lean-sphincs`, `lean-xmss`, `lean-vm` Cargo features; `-d:rustcryptoLean` for
the Nim umbrella) and pinned to leanEthereum/leanVM `bindings-v0.20.0`
(`22bd46a`). It is experimental and upstream does not consider leanVM
production-ready. XMSS signing requires a durable state store. Native Linux
x86_64 and macOS arm64 are the initial targets; wasm is not claimed. See
[leanSPHINCS](docs/lean-sphincs.md), [leanXMSS](docs/lean-xmss.md),
[leanVM](docs/lean-vm.md), and
[ADR-0106](docs/adr/0106-lean-pq-signatures.md).

The **Halo2 IPA/BN254** profile (no trusted setup) and **Poseidon2/BN254** are
**deprecated legacy opt-in** since 0.4.0 and are **not in the standard bundle**;
the existing wasm verification records below apply only to explicit legacy/field-only
opt-in builds (`full,bn254-legacy` / `bn254-field-only` + fetch task/define) and are
**historical measurements superseded by
[ADR-0126](docs/adr/ADR-0126-nim-centered-test-platform.md)**. Those records
include Node `WebAssembly` / Node WASI smokes, Browser Web Worker proving (cubic
id 1 and Poseidon2 arity 3 id `0x103`), verify-only ICP canisters with an IPA params
cache (PocketIC-measured, including VK pinning but not in-canister proving), a
registered Poseidon2 hash circuit (arity `0..=12`, ids `0x100 + n`), and a Poseidon2
Halo2 custom-gate `wasm32-wasip1` prove/verify run. They are **not** current test
instructions or continuing Browser/Web Crypto/ICP execution guarantees. Current
guarantees are Native Nim tests, Wasmer/WASI for supported tests, and Bare Wasm
build/link validation only; Wasmer/WASI does not guarantee Browser, Web Crypto, or
ICP host API execution. The historical Poseidon2 cdylib zero host-import check and
throwing-stub IPA verifier check are retained as legacy evidence only. These are
legacy historical-compatibility paths, not new-asset recommendations; old
proofs/roots/PK/VK/SRS must not be reused or cast.

> **Single canonical format.** All Halo2 IPA circuits (cubic id `1`, Poseidon2
> `0x100 + arity`, and external circuits `>= 0x10000`) use the same envelopes:
> VK `RCH2IPVK`, PK `RCH2IPPK`, proof `RCH2IPPF`, instances `RCH2IPIN`.
> Poseidon2 uses only `0x100 + arity`; arity 3 is the 3-input circuit at `0x103`,
> and the fixed 3-input id `2` is reserved and rejected. See the
> [Halo2 IPA docs](docs/halo2-ipa.md) for the wire format, keygen, proof,
> verification, VK pinning, and params details.

An **independent, opt-in Zakura/Pasta namespace** (`zakura-halo2-proofs` 4.0.0,
Vesta/IPA, Pasta Poseidon) is available as `rustcrypto/algorithm/zakura` with
`-d:rustcryptoZakura` and a separately built `zakura` archive. Its fields,
proofs, keys and wire magic are not interchangeable with the BN254 Halo2 IPA
profile. The namespace provides **12 built-in circuits** (IDs 1–12, including
u128 range/conservation and ID12 u128 2-in/2-out domain-bound commitment),
gadget circuits, a Rust compile-time `ApprovedCircuit` external adapter, and an
experimental **external example with 3 profiles** (`0x2_0002` two-path-u128,
`0x2_0003` two-path-u128-prf, `0x2_0004` prf) exposing **15 C ABI roots** on
Native and wasm32-wasip1. Prepared keys are bounded process-local handles;
public params artifacts (`RCZKURPS`) support strict load/pin; canonical VK/PK
artifacts remain blocked because upstream 4.0.0 has no public key
serialization. A C header is provided at [`docs/zakura.h`](docs/zakura.h);
`nimble fetchRustFfiZakura` installs the separately published opt-in bundle.

Current local verification entrypoints are `ci/test_zakura.sh` (Rust core
prover/verify-only integration targets, external parser with 9 required
targets, Nim prover suite 13 cases, T15 entropy gate), `ci/test_zakura_verifyonly.sh`
(Native/WASI verify-only suite 9 cases over all 12 fixtures / 60 public files +
manifest, external 3-profile verify-only 63 checks×Native/WASI, external Bare
link-only), `ci/test_proof_interop.sh --profile zakura` (12 cases each
direction), `ci/test_zakura_external_nim.sh`, `ci/test_zakura_external_verifyonly.sh`,
and `ci/test_zakura_entropy_fault.sh` (Native/WASI entropy failure fail-closed
with status 19; verify-only prove status 27). T14 rejects trailing internal
transcript payload with status 8; T17 keeps Native default multicore with
`RAYON_NUM_THREADS=1` single-worker control and WASI serial; T18 k=14 external
profiles are heavy opt-in profiles (ADR-0129, 5 s warm p95 is not an SLO);
T19 weighted admission is 1024 units with a separate 64-handle bound and is not
an RSS guarantee. Bare Wasm is build/link-only (verify-only probe 19 roots,
1,819,567 bytes) and is not an execution PASS. Older Node/Browser/ICP and
external-example "Nim not supported" records are historical/superseded by
ADR-0126 and the current Nim/Native/WASI gates. Everything remains
**experimental / un-audited / production-blocked**. See
[Zakura docs](docs/zakura.md), [ADR-0105](docs/adr/ADR-0105-zakura.md),
[ADR-0127 / #122 migration docs](docs/adr/ADR-0127-zakura-pasta-migration.md),
[ADR-0128](docs/adr/ADR-0128-zakura-hardening-and-u128-conservation.md),
[ADR-0129](docs/adr/ADR-0129-zakura-highload-optin-profile.md),
[capability audit](docs/engineering/zakura-capability-audit.md),
[security review](docs/engineering/zakura-security-review.md),
[migration guide](docs/engineering/zakura-migration-guide.md),
[evidence](docs/engineering/zakura-evidence-122.md),
[verify-only coverage](docs/engineering/zakura-verifyonly-coverage-122.md),
[Native execution modes](docs/engineering/zakura-native-execution-modes.md),
[high-load profiling](docs/engineering/zakura-profiling-optimization-122.md),
[resource admission](docs/engineering/zakura-resource-admission.md).

The same profile now exposes a reusable **`Poseidon2Chip`** (pass already-assigned
cells, copy-constrain them, publish only caller-selected cells) and a compile-time
**external-circuit adapter** (`rustcrypto-ffi/src/halo2_ipa_registry.rs`) with
`CircuitProfile` / `ApprovedCircuit`, generic prepare/prove/verify, VK/params
digest helpers, and the `halo2_ipa_export_circuit!` /
`halo2_ipa_export_circuit_verifier!` macros. A 17-public-value composite example
lives in `examples/halo2-ipa-external-circuit/`. Registration is compile-time only;
there is no runtime circuit descriptor or arbitrary code loading. Everything here
is still **un-audited**; see
[Halo2 IPA docs](docs/halo2-ipa.md) and [Poseidon2 docs](docs/poseidon2-bn254.md).

An **experimental Groth16/BLS12-381** profile is opt-in via the Cargo features
`groth16-bls12381` (verify-only) and `groth16-bls12381-prover`. It is **v2-only**:
circuit IR `RCCIRB2`, proving key `RCG16B2K`, proof `RCG16B2P`, VK `RCG16B2V`.
Revision 1 (`RCCIRB1` / `RCG16B1K` / `RCG16B1P` / `RCG16B1V`), the `_v2_*` C ABI,
the prepared-key API, the `groth16-bls12381-hash` feature, and the
`rustcryptoGroth16Bls12381ProverV2` Nim define are removed and rejected
fail-closed. This is a breaking change with no alias or fallback: consumers must
rebuild, run a fresh setup to obtain new PK/VK, regenerate manifests/fixtures, and
re-prove every statement ([ADR-0118](docs/adr/ADR-0118-groth16-bls12381-v2-cutover.md),
[v2 cutover](docs/engineering/v2-cutover.md)). Neither feature is part of `full`, so
the default archive bundle does not contain them. The verifier uses arkworks checked
compressed G1/G2 encoding, which is **not** interchangeable with `bls.nim`/`blst`
signatures. Legacy Groth16/BN254 remains available only as explicit opt-in during the
0.4.x migration window; it is deprecated and not in the standard bundle. There is no
silent or implicit BN254→BLS12-381 migration, and old proofs/keys/SRS must not be
reused, converted, or cast. The v2 prover includes the Poseidon / Merkle32
gadgets plus an experimental Poseidon keyed-sponge PRF (opcode 9, 237 constraints;
T10 estimated 21,808 / actual 21,212 in one proof; Node WASM / Chromium Worker /
WASI / PocketIC measurements are historical, superseded by ADR-0126 and not current
test guarantees) implemented per
[ADR-0119](docs/adr/ADR-0119-h3-poseidon-keyed-sponge-prf.md)
([ADR-0117](docs/adr/ADR-0117-h3-hmac-constraint-cap.md)).
The profile is un-audited and not production-approved. See
[verifier](docs/groth16-bls12381.md),
[prover / circuit IR](docs/groth16-bls12381-prover.md), and
[ADR-0110](docs/adr/ADR-0110-groth16-bls12381.md).

**Migration priority:** BN254 abolition is the highest priority. For new
hash-dependent or transparent statements, prefer **Goldilocks / Plonky3** first,
then **Pasta / Zakura**, and use **BLS12-381 / Groth16 only as the experimental
opt-in fallback** when neither fits. New BN254 coupling is blocked by CI.
Stage A/B and fail-closed regression are integrated in main/current branch
(#124/#125/#126/#127). **Stage C is implemented in this branch as the 0.4.0
breaking release:** `default = ["full"]` is maintained, but `full` excludes both
`bn254-legacy` and `bn254-field-only`, the standard bundle contains no BN254
curve/field/proof archives, and legacy BN254 is explicit opt-in only during the
0.4.x migration window (`full,bn254-legacy` / `minimal,bn254-legacy`,
`bn254-field-only` / `full,bn254-field-only`, Nim `-d:rustcryptoBn254Legacy` /
`-d:rustcryptoBn254FieldOnly`, separate opt-in assets, and
`nimble fetchRustFfiBn254Legacy` / `nimble fetchRustFfiBn254FieldOnly`). **Stage D
is not complete** (earliest 0.5.0, only after consumer migration evidence of at
least 90 days / one release cycle). `field_profile` remains in the standard bundle
as a pure codec supporting BN254 legacy profile ID 1 validation only (not a proof
or curve backend). Existing API/wire semantics are not implicitly changed; legacy
verification is historical-only and old proof/root/PK/VK/SRS reuse, conversion, or
casting is forbidden. See [v0.4.0 release notes](docs/releases/v0.4.0.md),
[migration guide](docs/migration-bn254-field-profiles.md),
[ADR-0114](docs/adr/ADR-0114-migration-priority.md),
[BN254 Stage C–D plan](docs/engineering/bn254-stage-c-d-plan.md), and
[migration-priority evidence](docs/engineering/migration-priority-evidence.md);
there is no claim of production approval, audit completion, AI-proof, or PQ safety.
**Halo2 KZG/BN254 SHPLONK（#121）** は新規用途で廃止し、Pasta/Zakura IPA または
Goldilocks/Plonky3 Hiding FRI の external AIR へ statement を再設計・再証明する。
data-only 外部 VK import は新 profile で再現せず、外部 legacy BLS12-381 KZG は
NOT ADOPTED / unsupported、BN254 への rollback は禁止する。2026-12-17 再監査で
T01–T08 を実装・検証し Gate A–D をローカル完了と再判定（現行は IPA multi v2 / FRI
AIR `(10,2)` rev2、historical v1/rev1 は拒否。外部監査・本番承認・公開 release・
Browser/JS/ICP/macOS は対象外・未実施で PASS ではない）。詳細は
[ADR-0130](docs/adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md)、
[migration guide](docs/engineering/halo2-kzg-migration-guide.md)、
[evidence](docs/engineering/halo2-kzg-migration-evidence.md) §7、
[Pasta IPA example](examples/halo2-kzg-migration)。
H0a/H0b evaluated the preferred profiles and BLS
hash candidates; ADR-0116 selects **Neptune / Filecoin Poseidon (BLS12-381
Fr)** as an experimental profile (L2, audit mapping pending). The H0d PoC now
includes an independent reference KAT (Grain LFSR / MDS / 7 vectors) and
lifecycle/parallel tests. The P1 Goldilocks `SpendU128` AIR and P2 Pasta
`TwoPathU128Circuit` implement 2-path Merkle32 + u128 2-in/2-out composites.
The H1/H2 gadget core (234 Poseidon constraints, Merkle32 7584 constraints) is
part of the v2 prover feature (`RCCIRB2`, `groth16-bls12381-prover`); the v2-only
implementation status and evidence are tracked in the
[v2 cutover guide](docs/engineering/v2-cutover.md). H3's HMAC-SHA-256 PoC remains
a separate profile and is not integrated; the field-native PRF is implemented as
experimental opcode 9
([ADR-0117](docs/adr/ADR-0117-h3-hmac-constraint-cap.md)). Gate D (third-party
audit, audit mapping, production approval) remains separate. See
[ADR-0114](docs/adr/ADR-0114-migration-priority.md),
[ADR-0115](docs/adr/ADR-0115-bls12381-hash-profile-review.md),
[ADR-0116](docs/adr/ADR-0116-experimental-hash-profile-selection.md),
[H0d PoC](docs/engineering/h0d-neptune-poc.md) /
[independent KAT](docs/engineering/h0d-independent-kat.md), and
[H3](docs/engineering/h3-prf-construction-evaluation.md).

公開鍵による非対話暗号化: [RFC 9180 HPKE Base mode](docs/hpke.md) (`Hpke.generateSecretKey/publicKey/seal/open`)。

## Documentation

See the [documentation index](docs/README.md) for all per-primitive and
per-protocol guides. Per-primitive and per-protocol guides (English):

### Hashing and MAC

- [SHA-256](docs/sha256.md)
- [SHA3-256 and Keccak-256](docs/sha3-keccak.md)
- [BLAKE2b-512 / BLAKE2s-256](docs/blake2.md)
- [HMAC-SHA256](docs/hmac.md)

### Key derivation and passwords

- [HKDF-SHA256](docs/hkdf.md)
- [PBKDF2-HMAC-SHA256](docs/pbkdf2.md)
- [scrypt](docs/scrypt.md)
- [Argon2id](docs/argon2.md)
- [bcrypt](docs/bcrypt.md)
- [PHC string validate / canonicalize](docs/password-hash-phc.md)

### AEAD

- [ChaCha20-Poly1305](docs/chacha20-poly1305.md)
- [AES-256-GCM](docs/aes-256-gcm.md)
- [AES-256-GCM-SIV](docs/aes-256-gcm-siv.md)

### Elliptic-curve signatures and encodings

- [secp256k1 ECDSA](docs/secp256k1-ecdsa.md)
- [secp256k1 ECDSA (DER)](docs/secp256k1-ecdsa-der.md)
- [secp256k1 Schnorr (BIP340-style)](docs/secp256k1-schnorr.md)
- [leanSPHINCS (stateless PQ)](docs/lean-sphincs.md)
- [leanXMSS (stateful PQ)](docs/lean-xmss.md)
- [leanVM (PQ aggregation)](docs/lean-vm.md)
- [Ed25519](docs/ed25519.md)
- [P-256 ECDSA](docs/p256-ecdsa.md)
- [P-384 ECDSA](docs/p384-ecdsa.md)
- [BLS12-381 (curve / pairing / minimal BLS)](docs/bls12-381.md)

### RSA and certificates

- [RSA signatures and encryption](docs/rsa-signatures-and-encryption.md)
- [X.509 (minimal)](docs/x509-certificates.md)
- [PKCS#8, SPKI, PEM (keys)](docs/key-encoding-pkcs8-pem.md)

### Zero-knowledge proof verifiers

- [Release notes 0.4.0 (breaking: BN254 legacy opt-in)](docs/releases/v0.4.0.md)
- [BN254 migration guide (field/hash + opt-in)](docs/migration-bn254-field-profiles.md)
- [ADR-0114: migration priority](docs/adr/ADR-0114-migration-priority.md)
- [BN254 Stage C–D plan (Stage C implemented, Stage D pending)](docs/engineering/bn254-stage-c-d-plan.md)
- [Migration priority evidence](docs/engineering/migration-priority-evidence.md)
- [BN254 fields and curve encodings](docs/bn254.md)（deprecated legacy opt-in）
- [Field profiles (canonical codec)](docs/field-profiles.md) / [Hash profiles](docs/hash-profiles.md)
- [Poseidon / BN254](docs/poseidon-bn254.md)（deprecated legacy opt-in, field-only）
- [Poseidon2 / BN254 (Noir/Barretenberg-compatible)](docs/poseidon2-bn254.md)（deprecated legacy opt-in, field-only）
- [Groth16 / BN254 verifier](docs/groth16-bn254.md)（deprecated legacy opt-in）
- [Groth16 / BLS12-381 verifier (experimental, opt-in)](docs/groth16-bls12381.md) — [ADR-0110](docs/adr/ADR-0110-groth16-bls12381.md), [ADR-0118](docs/adr/ADR-0118-groth16-bls12381-v2-cutover.md)
- [Groth16 / BLS12-381 prover / circuit IR RCCIRB2 (experimental, opt-in, v2-only)](docs/groth16-bls12381-prover.md) — [ADR-0118: v2 cutover / v1 removal](docs/adr/ADR-0118-groth16-bls12381-v2-cutover.md), [v2 cutover guide](docs/engineering/v2-cutover.md)
- [PLONK / BN254 verifier (genshi-core profile)](docs/plonk-bn254.md)（deprecated legacy opt-in / abolished for new use）— [migration guide](docs/engineering/plonk-bn254-migration-guide.md) / [evidence](docs/engineering/plonk-bn254-migration-evidence.md) / [ADR-0131](docs/adr/ADR-0131-plonk-bn254-genshi-kzg-abolition-pasta-fri-migration.md)（experimental / production-blocked）
- [Plonky2 / Goldilocks / FRI verifier](docs/plonky2.md)
- [Halo2 KZG / BN254 verifier (PSE/Axiom SHPLONK profile)](docs/halo2-kzg.md)（deprecated legacy opt-in / abolished for new use）
- [Halo2 KZG/BN254 migration guide](docs/engineering/halo2-kzg-migration-guide.md) / [evidence](docs/engineering/halo2-kzg-migration-evidence.md) / [ADR-0130](docs/adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md)（experimental / production-blocked）
- [Halo2 IPA / BN254 (transparent, no trusted setup; circuits, Poseidon gates, params, benchmarks; historical wasm/Browser/ICP records)](docs/halo2-ipa.md)（deprecated legacy opt-in）
- [Zakura / Pasta transparent ZKP namespace (opt-in; Vesta IPA, 12 built-in circuits, Poseidon preimage, u64/u128 range, value conservation, ID12 u128 domain-bound conservation, depth-32/arbitrary-depth Merkle, conditional/equality, note commitment/nullifier, compile-time external circuits with 3-profile example; experimental; preferred Pasta migration path)](docs/zakura.md) — [ADR-0105](docs/adr/ADR-0105-zakura.md), [ADR-0127 migration](docs/adr/ADR-0127-zakura-pasta-migration.md), [ADR-0128 hardening/u128 conservation](docs/adr/ADR-0128-zakura-hardening-and-u128-conservation.md), [ADR-0129 high-load opt-in profile](docs/adr/ADR-0129-zakura-highload-optin-profile.md), [capability audit](docs/engineering/zakura-capability-audit.md), [security review](docs/engineering/zakura-security-review.md), [migration guide](docs/engineering/zakura-migration-guide.md), [evidence 122](docs/engineering/zakura-evidence-122.md), [verify-only coverage](docs/engineering/zakura-verifyonly-coverage-122.md), [Native execution modes](docs/engineering/zakura-native-execution-modes.md), [high-load profiling](docs/engineering/zakura-profiling-optimization-122.md), [resource admission](docs/engineering/zakura-resource-admission.md), [expanded Native/WASI benchmark](docs/engineering/zakura-benchmark-122-expanded.md), [memory/lifecycle](docs/engineering/zakura-memory-lifecycle-measurement.md), [Poseidon verification](docs/engineering/zakura-poseidon-verification.md), [optimization evaluation](docs/engineering/zakura-optimization-evaluation.md), [Udon PoC](docs/engineering/zakura-udon-poc.md), [Sinsemilla evaluation](docs/engineering/zakura-sinsemilla-evaluation.md)
- [Plonky3 generic AIR framework / application profile / independent fixed v1 legacy package (experimental; Goldilocks, Poseidon2, Merkle/u128 AIRs, native benchmarks, real WASM gate; preferred Goldilocks migration path)](docs/plonky3.md) — [ADR-0108](docs/adr/ADR-0108-plonky3-air-framework-boundary.md), [ADR-0109](docs/adr/ADR-0109-plonky3-air-framework-ownership.md)
- [ZKP verifier dependencies, licenses, and target matrix](docs/zkp-dependencies.md)
- [Bulletproofs R1CS / Ristretto255 single experimental profile (u128 composite circuits)](docs/bulletproofs-r1cs.md) — [ADR](docs/adr/ADR-0095-bulletproofs-r1cs.md), [benchmarks](docs/engineering/benchmarks-bulletproofs-r1cs.md)

### High-level protocol helpers

- [Bitcoin](docs/bitcoin.md)
- [Lightning (invoice signing)](docs/lightning.md)
- [Ethereum](docs/ethereum.md)
- [JWT (JWS compact)](docs/jwt-json-web-tokens.md)

### FFI

- [Low-level `algorithm/ffi`](docs/ffi-low-level.md)

## Development

Build and test Rust from `rustcrypto-ffi`, Nim from the repository root (see project rules for exact commands). The Nim-centered test platform is defined by
[ADR-0126](docs/adr/ADR-0126-nim-centered-test-platform.md); see the
[test platform runbook](docs/engineering/test-platform-runbook.md) for pinned
toolchain versions, install/reproduce steps, profile selection, fixtures, failure
diagnosis, and environment variables.

### Test platform and support contract

| Scenario | Entrypoint | Scope |
|---|---|---|
| S1 Native | `nimble test -y` (prepared native archives); CI runs `ci/test_native.sh` | Same Nim tests on Linux x86_64 / macOS arm64 |
| S2 WASI | `nimble testWasi` (canonical entrypoint; calls `ci/test_wasi.sh`) | Shared Nim tests compiled to `wasm32-wasip1` and executed by Wasmer 7.6.0 |
| S3 Bare Wasm | `nimble buildWasm` (canonical entrypoint; calls `ci/build_wasm.sh`) | `wasm32-unknown-unknown` build/link validation **only**, not execution PASS |
| Bare archive coverage | `nimble testBareArchiveCoverage` (`ci/test_bare_archive_coverage.sh`) | All applicable Bare profiles, 100% archive/probe coverage, still link-only (never executed) |
| Proof interop | `nimble testProofInterop` (`ci/test_proof_interop.sh --profile all`) | Fresh Native↔WASI proof exchange with negative cases; see [proof interop coverage](docs/engineering/proof-interop-coverage.md) |
| #121 Halo2 KZG migration (opt-in) | `nimble testHalo2KzgMigration` / `nimble testHalo2KzgMigrationFri` / `nimble benchHalo2KzgMigration` | Consumer-owned IPA single v1/multi v2 and FRI AIR `(10,2)` rev2 examples; not in standard `nimble test`/bundle; Native/WASI run + Bare link-only, experimental/unaudited/production-blocked ([evidence §7](docs/engineering/halo2-kzg-migration-evidence.md)) |
| Archive build | `ci/build_test_archives.sh --target ... --profile ... --profile-label ...` | Per-target/per-profile archives, split/validate/vendor sync |

- WASI uses the pinned **Wasmer 7.6.0** runner and **WASI SDK 35**; Node WASI is not used.
- `ci/toolchain.env` is the canonical pin set; `python3 ci/check_toolchain.py` and `ci/test_toolchain_contract.sh` validate Rust/Cargo/Nim/SDK/Wasmer/host-tool consistency across workflows and Dockerfile.
- `ci/build_test_archives.sh` builds/splits/validates/syncs per-algorithm archives for each target. The aggregate `librust_crypto_ffi.a` is staging input only and is never linked or distributed.
- Missing runner/toolchain/target/archive/fixture, 0 tests/suites, skips, timeouts, checksum mismatch, and unexpected imports fail closed.
- `WASI_ARTIFACT_DIR`, `NATIVE_ARTIFACT_DIR`, `BARE_ARTIFACT_DIR`, and `PROOF_INTEROP_ARTIFACT_DIR` save success/failure/timeout diagnostics in unique directories without witnesses/PK/secrets; CI uploads them with `if: always()`.
- CI aggregation drivers are `ci/test_native_profiles.sh`, `ci/test_wasi_profiles.sh`, `ci/build_bare_wasm_profiles.sh`, and `ci/test_contract.sh`. Normal PR runs 6 logical jobs: `s1-native-linux` (matrix `core`/`zkp-a`/`zkp-b`), `macos-arm64-smoke`, `s2-wasi`, `s3-bare-wasm`, `contract`, and `linux-x86_64-docker-compose`, plus manual `zkp-benchmarks`.
- Prepared-bundle reuse validates an out-of-bundle identity sidecar (source revision, target, profile, features, policy, version, checksums); `ci/test_release_consumer.sh --no-prepare-archives` reuses verified bundles and fails closed on missing/stale/wrong-profile/tamper inputs. The Docker smoke is minimal.
- R10.5 profile delta suite: release standard runs 240 cases on both Native and WASI (WASI: `algorithm` 220 + `roots` 20); BN254 field-only delta is 40 tests on Native/WASI, and BN254 legacy delta is Native 114 / WASI 110 tests (Native-only prover 4 excluded on wasm); unchanged common assertions use the release-standard 240-case run as evidence. See the [CI consolidation coverage ledger](docs/engineering/ci-consolidation-ledger.md) for details and unmeasured items.
- **This platform does not guarantee Browser, Web Crypto, ICP host API, or PocketIC canister execution.** Wasmer/WASI success is not a substitute for those; Bare Wasm is build/link only. See the
  [WASI capability table](docs/engineering/wasi-capability-table.md) for per-profile support and non-support.
- Existing experimental / NOT PRODUCTION / un-audited warnings remain in force.

## License

Use under **MIT** or **Apache-2.0**, at your option.

Legacy opt-in Groth16/BN254 の回路構築と proof 生成:
[Groth16 prover](docs/groth16-prover.md)（deprecated legacy opt-in。標準 bundle 外、
履歴検証のみ。旧 PK / VK / proof を再利用・変換・cast しない）。
