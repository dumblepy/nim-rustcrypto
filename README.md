# rustcrypto — Cryptography for Nim

> **#124 policy (2026-12-11):** [ADR-0115](docs/adr/ADR-0115-bls12381-hash-profile-review.md) authorizes experimental Hash/Merkle32/PRF implementation and integration without individual maintainer/audit waiting. P0–P3 and audited > widely used/maintained > technically suitable library priority apply. The Groth16/BLS12-381 profile is **v2-only** ([ADR-0118](docs/adr/ADR-0118-groth16-bls12381-v2-cutover.md)): revision 1 and the old `_v2`/prepared-key APIs are removed with no compatibility alias. Current unsupported APIs remain unsupported until implemented and tested. Production is not approved. Older blocked statements below describe previous status.


Nim bindings to RustCrypto through a small Rust FFI static library. High-level APIs cover common protocols; low-level modules expose one primitive per file under `rustcrypto/algorithm/`.

- **Upstream**: [RustCrypto](https://github.com/RustCrypto)
- **License**: Dual-licensed (MIT / Apache-2.0)

## Features (summary)

Hashing (SHA-256, SHA3-256, Keccak-256, BLAKE2, Poseidon1/BN254, **Poseidon2/BN254**), HMAC, HKDF, PBKDF2, scrypt, Argon2id, bcrypt, AEAD (ChaCha20-Poly1305, AES-256-GCM, AES-256-GCM-SIV), secp256k1 (ECDSA, Schnorr, recoverable ECDSA), Ed25519, NIST P-256 / P-384 ECDSA, **BLS12-381** (low-level curve/pairing via [`blst`](https://github.com/supranational/blst), `bls-signatures`-compatible minimal-pk-size signing, and minimal-signature-size G2-pk / G1-sig AUG hash-to-G1 verification), RSA (sign/verify, OAEP, PKCS#1 v1.5), X.509 minimal parsing, PKCS#8 / SPKI / PEM for supported keys, plus **Bitcoin**, **Lightning (BOLT-11 signing)**, **Ethereum**, **JWT** helpers, and **zero-knowledge proof verifiers** (Groth16/BN254, a fixed PLONK/BN254 profile, Plonky2/Goldilocks, a fixed Halo2 KZG/BN254 profile, a **transparent Halo2 IPA/BN254 profile with no trusted setup**, and an **experimental transparent Plonky3 hiding-FRI profile**).

## Installation

```sh
nimble add "https://github.com/itsumura-h/nim-rustcrypto"
```

Or in your `.nimble` file:

```nim
requires "https://github.com/itsumura-h/nim-rustcrypto"
```

On Linux x86_64, `nimble add` / `nimble install` automatically downloads and unpacks the per-algorithm Rust FFI archive bundle from GitHub Release, so normal consumers do not need Rust installed. The bundle contains `librust_crypto_ffi_<id>.a` for each algorithm, `librust_crypto_ffi_common.a`, and `manifest.json`; importing a Nim algorithm module registers only its manifest closure, and no manual `--passL` is needed. Use `nimble fetchRustFfi` to refresh the bundle, or `nimble buildRustFfiLocal` to build and sync it locally during development. The old aggregate `librust_crypto_ffi.a` is not distributed.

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
static archives. The Halo2 KZG/BN254 verifier is now available on both wasm targets:
the committed v1 fixture is verified through the C ABI under Node `WebAssembly`
(`wasm32-unknown-unknown`) and Node WASI (`wasm32-wasip1`), while native targets keep
the parallel verification path. See [Halo2 KZG docs](docs/halo2-kzg.md) for the exact tested
runtimes, the vendored `halo2-axiom` feature patch, and security notes.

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
native, `wasm32-unknown-unknown` and `wasm32-wasip1`; the fresh consumer has a
real headless-Chromium WASM gate. It is experimental and not enabled for
mainnet asset custody. See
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

The **Halo2 IPA/BN254** profile (no trusted setup) and **Poseidon2/BN254** are also
verified on both wasm targets. Their wasm smokes execute the committed KATs/fixture
under Node. The Poseidon2 cdylib has zero host imports; the IPA verifier is executed
with every imported host function replaced by a throwing stub, proving the verify
path does not request RNG or OS services. Browser Web Worker proving (cubic id 1
and Poseidon2 arity 3 id `0x103`), verify-only ICP canisters with an IPA params
cache (PocketIC-measured, including VK pinning but not in-canister proving), a
registered Poseidon2 hash circuit (arity `0..=12`, ids `0x100 + n`), and a
Poseidon2 Halo2 custom-gate `wasm32-wasip1` prove/verify run are included.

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
profile. Prepared keys are bounded process-local handles in this release; the
canonical VK/PK artifact format is not implemented because upstream 4.0.0 has
no public key serialization. A C header is provided at
[`docs/zakura.h`](docs/zakura.h); `nimble fetchRustFfiZakura` installs the
separately published opt-in bundle. The namespace also provides gadget circuits
(conditional select, equality/non-zero, note commitment, nullifier,
arbitrary-depth Merkle) and a Rust compile-time `ApprovedCircuit` external
adapter. See [Zakura docs](docs/zakura.md) and
[ADR-0105](docs/adr/ADR-0105-zakura.md).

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
signatures. Legacy Groth16/BN254 remains available but is deprecated; there is no
silent BN254→BLS12-381 migration. The v2 prover includes the Poseidon / Merkle32
gadgets plus an experimental Poseidon keyed-sponge PRF (opcode 9, 237 constraints;
T10 estimated 21,808 / actual 21,212 in one proof; Node WASM / Chromium Worker /
WASI / PocketIC measured) implemented per
[ADR-0119](docs/adr/ADR-0119-h3-poseidon-keyed-sponge-prf.md)
([ADR-0117](docs/adr/ADR-0117-h3-hmac-constraint-cap.md)).
The profile is un-audited and not production-approved. See
[verifier](docs/groth16-bls12381.md),
[prover / circuit IR](docs/groth16-bls12381-prover.md), and
[ADR-0110](docs/adr/ADR-0110-groth16-bls12381.md).

**Migration priority:** BN254 abolition is the highest priority. For new
hash-dependent or transparent statements, prefer **Goldilocks / Plonky3** first,
then **Pasta / Zakura**, and use **BLS12-381 / Groth16 only as the fallback** when
neither fits. New BN254 coupling is blocked by CI. Stage A/B of the staged
removal are implemented; removing BN254 from the default `full` bundle is a
separate major-release step. The Stage C–D execution plan (preconditions,
rollback, verification matrix, open decisions) is tracked in the
[BN254 Stage C–D plan](docs/engineering/bn254-stage-c-d-plan.md); it does not
claim removal is complete. H0a/H0b evaluated the preferred profiles and BLS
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

- [BN254 fields and curve encodings](docs/bn254.md)
- [Poseidon / BN254](docs/poseidon-bn254.md)
- [Poseidon2 / BN254 (Noir/Barretenberg-compatible)](docs/poseidon2-bn254.md)
- [Groth16 / BN254 verifier](docs/groth16-bn254.md)（deprecated legacy）
- [Groth16 / BLS12-381 verifier (experimental, opt-in)](docs/groth16-bls12381.md) — [ADR-0110](docs/adr/ADR-0110-groth16-bls12381.md), [ADR-0118](docs/adr/ADR-0118-groth16-bls12381-v2-cutover.md)
- [Groth16 / BLS12-381 prover / circuit IR RCCIRB2 (experimental, opt-in, v2-only)](docs/groth16-bls12381-prover.md) — [ADR-0118: v2 cutover / v1 removal](docs/adr/ADR-0118-groth16-bls12381-v2-cutover.md), [v2 cutover guide](docs/engineering/v2-cutover.md)
- [PLONK / BN254 verifier (genshi-core profile)](docs/plonk-bn254.md)
- [Plonky2 / Goldilocks / FRI verifier](docs/plonky2.md)
- [Halo2 KZG / BN254 verifier (PSE/Axiom SHPLONK profile)](docs/halo2-kzg.md)
- [Halo2 IPA / BN254 (transparent, no trusted setup; circuits, Poseidon gates, wasm/Browser/ICP, params, benchmarks)](docs/halo2-ipa.md)
- [Zakura / Pasta transparent ZKP namespace (opt-in; Vesta IPA, Poseidon preimage, u64/u128 range, value conservation, depth-32/arbitrary-depth Merkle, conditional/equality, note commitment/nullifier, compile-time external circuits; experimental)](docs/zakura.md) — [ADR-0105](docs/adr/ADR-0105-zakura.md), [native benchmark](docs/engineering/zakura-performance.md), [Udon PoC](docs/engineering/zakura-udon-poc.md), [Sinsemilla evaluation](docs/engineering/zakura-sinsemilla-evaluation.md)
- [Plonky3 generic AIR framework / application profile / independent fixed v1 legacy package (experimental; Goldilocks, Poseidon2, Merkle/u128 AIRs, native benchmarks, real WASM gate)](docs/plonky3.md) — [ADR-0108](docs/adr/ADR-0108-plonky3-air-framework-boundary.md), [ADR-0109](docs/adr/ADR-0109-plonky3-air-framework-ownership.md)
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

Build and test Rust from `rustcrypto-ffi`, Nim from the repository root (see project rules for exact commands). On GitHub, CI exercises the Nim test suite with the prebuilt per-algorithm archive bundle workflow.

## License

Use under **MIT** or **Apache-2.0**, at your option.

Groth16/BN254 の回路構築と proof 生成: [Groth16 prover](docs/groth16-prover.md)。
