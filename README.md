# rustcrypto — Cryptography for Nim

> **Release 0.4.0 breaking change — BN254 independent opt-in / full backend removal.**
> BN254 standalone Fr canonical codec and G1/G2 validation are retained **only** as an
> independent opt-in module (Cargo feature `bn254` / `minimal,bn254`, Nim define
> `-d:rustcryptoBn254`, archives `bn254` + `bn254_field`, independent bundle
> `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz`, Nimble `fetchRustFfiBn254` /
> `buildRustFfiBn254` / `testBn254`). The standard `default` / `full` build, standard
> bundle (25 archives: 24 algorithms + `common`), and default `import rustcrypto` contain
> **no BN254 archive and no BN254 backend**.
>
> **Removed entirely in 0.4.0 (no legacy shim, fallback, or old asset):** Groth16/BN254
> and its prover, PLONK/BN254 (genshi KZG), Halo2 KZG/BN254 SHPLONK, Halo2 IPA/BN254,
> Poseidon/BN254, Poseidon2/BN254, all related circuits/gadgets/Merkle/PRF helpers;
> Cargo features `bn254-legacy` / `bn254-field-only` / `halo2-ipa-*`; Nim defines
> `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly` (now warning + explicit compile
> error); retired Nim modules (removed diagnostic + compile fail); retired C ABI roots;
> and archive IDs `poseidon`, `poseidon2`, `groth16`, `groth16_prover`, `plonk_bn254`,
> `halo2_kzg`, `halo2_ipa`. Old proof/hash IDs, wire, and status are not reassigned.
> `field_profile` ID=1 remains in the standard bundle as a pure canonical codec with no
> BN254 backend. See [v0.4.0 release notes](docs/releases/v0.4.0.md) and the
> [migration guide](docs/migration-bn254-field-profiles.md).
>
> New canonical migration APIs: **Goldilocks / Plonky3 HP-4** `Plonky3Backend[P]`
> external AIR (sponge/Merkle/preimage), **Pasta / Zakura HP-3** `Zakura` marker
> namespace (12 circuits, poseidon preimage digest), and experimental **Groth16 /
> BLS12-381 v2** `Groth16Bls12381` / `Groth16Bls12381Prover`. Migration examples:
> `examples/plonky3-external-air`, `examples/zakura-external-circuit`,
> `examples/plonk-bn254-migration`, `examples/halo2-kzg-migration`. No profile is
> production-approved or independently audited; **FRI is not automatically PQ-safe**,
> single-field Poseidon is ~127.5-bit generic collision, BLS hash gadget is experimental,
> and no AI-proof / PQ-safe / 128-bit guarantee is claimed.
>
> Current design decisions are indexed in [ADR](docs/adr/README.md); experimental status, non-support, and migration boundaries are summarized in [proof-system documentation](docs/engineering/proof-systems.md).

Nim bindings to RustCrypto through a small Rust FFI static library. High-level APIs cover common protocols; low-level modules expose one primitive per file under `rustcrypto/algorithm/`.

- **Upstream**: [RustCrypto](https://github.com/RustCrypto)
- **License**: Dual-licensed (MIT / Apache-2.0)

## Features (summary)

Hashing (SHA-256, SHA3-256, Keccak-256, BLAKE2), HMAC, HKDF, PBKDF2, scrypt, Argon2id, bcrypt, AEAD (ChaCha20-Poly1305, AES-256-GCM, AES-256-GCM-SIV), secp256k1 (ECDSA, Schnorr, recoverable ECDSA), Ed25519, NIST P-256 / P-384 ECDSA, **BLS12-381** (low-level curve/pairing via [`blst`](https://github.com/supranational/blst), `bls-signatures`-compatible minimal-pk-size signing, and minimal-signature-size G2-pk / G1-sig AUG hash-to-G1 verification), RSA (sign/verify, OAEP, PKCS#1 v1.5), X.509 minimal parsing, PKCS#8 / SPKI / PEM for supported keys, plus **Bitcoin**, **Lightning (BOLT-11 signing)**, **Ethereum**, **JWT** helpers, and **zero-knowledge proof capabilities**. Canonical ZKP APIs are **Goldilocks / Plonky3** (experimental opt-in, HP-4: `Plonky3Backend[P]` external AIR, sponge/Merkle/preimage), **Pasta / Zakura** (experimental opt-in, HP-3: `Zakura` namespace, 12 circuits, poseidon preimage digest, compile-time external circuits), and experimental opt-in **Groth16 / BLS12-381 v2** (`Groth16Bls12381` / `Groth16Bls12381Prover`). Standard non-BN254 verifier included: Plonky2/Goldilocks; standard codec: `field_profile` (pure canonical field codec, supports BN254 profile ID 1 validation only — not a proof/curve/hash backend). BN254 standalone G1/G2 validation and Fr codec are available only through the independent opt-in (`-d:rustcryptoBn254`). Removed in 0.4.0: Groth16/BN254, PLONK/BN254, Halo2 KZG/BN254, Halo2 IPA/BN254, Poseidon/BN254, Poseidon2/BN254.

## Installation

```sh
nimble add "https://github.com/itsumura-h/nim-rustcrypto"
```

Or in your `.nimble` file:

```nim
requires "https://github.com/itsumura-h/nim-rustcrypto"
```

On Linux x86_64, `nimble add` / `nimble install` automatically downloads and unpacks the per-algorithm Rust FFI archive bundle from GitHub Release, so normal consumers do not need Rust installed. The 0.4.0 standard bundle contains `librust_crypto_ffi_<id>.a` for the 24 standard algorithms (including `field_profile`, `bls`, `plonky2`; **no BN254 archive**), `librust_crypto_ffi_common.a`, and `manifest.json`; importing a Nim algorithm module registers only its manifest closure, and no manual `--passL` is needed. Use `nimble fetchRustFfi` to refresh the bundle, or `nimble buildRustFfiLocal` to build and sync it locally during development.

**Independent BN254 opt-in:** BN254 Fr codec and G1/G2 validation live in the separate bundle `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz` (plus `.sha256`, profile label `bn254`) with archives `bn254`, `bn254_field` and shared `field_profile`/`common` only. Fetch it with `nimble fetchRustFfiBn254`, build locally with `nimble buildRustFfiBn254`, and test standalone with `nimble testBn254`; compile with `-d:rustcryptoBn254` (Cargo: `--no-default-features --features minimal,bn254`). The old `fetchRustFfiBn254Legacy` / `fetchRustFfiBn254FieldOnly` tasks, `rustcrypto-ffi-bn254-legacy-*` / `-field-only-*` assets, and `-d:rustcryptoBn254Legacy` / `-d:rustcryptoBn254FieldOnly` defines are removed. The old aggregate `librust_crypto_ffi.a` is not distributed.

See the [BN254 standalone guide](docs/bn254.md) and [migration guide](docs/migration-bn254-field-profiles.md) for the removed proof/hash APIs and canonical replacements.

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

## Target support

Linux x86_64, macOS arm64, `wasm32-unknown-unknown`, and `wasm32-wasip1` ship Rust FFI
static archives. Current test/CI coverage is Native Nim tests, Wasmer/WASI execution
for supported tests, and Bare Wasm build/link validation only (see
[test and support contract](docs/engineering/testing.md)).
**Browser, JS/Node, Web Crypto, and PocketIC canister execution are not current test
guarantees.** Current coverage and unsupported targets are documented in [`testing.md`](docs/engineering/testing.md) and [`capabilities.md`](docs/engineering/capabilities.md).

**BN254 removals in 0.4.0:** The former Halo2 KZG/BN254, PLONK/BN254, Halo2 IPA/BN254,
Groth16/BN254, and Poseidon/Poseidon2 BN254 modules, archives, C ABI roots, fixtures,
and opt-in assets are completely removed. Their docs remain only as removal/migration
notices: [Halo2 KZG/BN254](docs/halo2-kzg.md), [PLONK/BN254](docs/plonk-bn254.md),
[Halo2 IPA/BN254](docs/halo2-ipa.md), [Groth16/BN254](docs/groth16-bn254.md),
[Poseidon/BN254](docs/poseidon-bn254.md), [Poseidon2/BN254](docs/poseidon2-bn254.md).
There is no legacy shim, silent fallback, or BN254 rollback path. Migrate statements
to Pasta/Zakura IPA (`examples/halo2-kzg-migration`, `examples/plonk-bn254-migration`,
`examples/zakura-external-circuit`) or Goldilocks/Plonky3 AIR
(`examples/plonky3-external-air`). External legacy BLS12-381 KZG is
NOT ADOPTED / unsupported. See the [BN254 migration guide](docs/migration-bn254-field-profiles.md) and [proof-system boundaries](docs/engineering/proof-systems.md). Migration examples are consumer-owned, experimental, unaudited, and production-blocked; they are outside the standard bundle.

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
`-d:rustcryptoPlonky3App` auto-link define were removed in 0.3.0. Fixed example raw
declarations, the archive link and provider hooks now live under
`examples/plonky3-external-air/nim/`. Its library builds on native,
`wasm32-unknown-unknown` and `wasm32-wasip1`. The old headless-Chromium /
PocketIC gates are historical and superseded by ADR-0126; current tests use
the Nim-centered platform and Bare Wasm is build/link validation only. It is
experimental and not enabled for mainnet asset custody. The canonical HP-4 hash /
Merkle / preimage API is exposed through `Plonky3Backend[P]` and its provider contract;
FRI is not automatically PQ-safe. See
[Plonky3 docs](docs/plonky3.md), [ADR-0091](docs/adr/ADR-0091-plonky3.md),
[ADR-0091](docs/adr/ADR-0091-plonky3.md).

The **leanSPHINCS / leanXMSS / leanVM** post-quantum surface is opt-in
(`lean-sphincs`, `lean-xmss`, `lean-vm` Cargo features; `-d:rustcryptoLean` for
the Nim umbrella) and pinned to leanEthereum/leanVM `bindings-v0.20.0`
(`22bd46a`). It is experimental and upstream does not consider leanVM
production-ready. XMSS signing requires a durable state store. Native Linux
x86_64 and macOS arm64 are the initial targets; wasm is not claimed. See
[leanSPHINCS](docs/lean-sphincs.md), [leanXMSS](docs/lean-xmss.md),
[leanVM](docs/lean-vm.md), and
[ADR-0106](docs/adr/0106-lean-pq-signatures.md).

An **independent, opt-in Zakura/Pasta namespace** (`zakura-halo2-proofs` 4.0.0,
Vesta/IPA, Pasta Poseidon) is available as `rustcrypto/algorithm/zakura` with
`-d:rustcryptoZakura` and a separately built `zakura` archive. Its fields,
proofs, keys and wire magic are not interchangeable with the removed BN254 Halo2 IPA
profile. The namespace provides **12 built-in circuits** (IDs 1–12, including
u128 range/conservation and ID12 u128 2-in/2-out domain-bound commitment),
gadget circuits, `Zakura.poseidonPreimageDigest` (HP-3, fixed arity 2),
a Rust compile-time `ApprovedCircuit` external adapter, typed
`ZakuraPreparedKeys` / `ZakuraProof` / `ZakuraInstances` / `ZakuraDigest`, and an
experimental **external example with 3 profiles** (`0x2_0002` two-path-u128,
`0x2_0003` two-path-u128-prf, `0x2_0004` prf) exposing **15 C ABI roots** on
Native and wasm32-wasip1. Prepared keys are bounded process-local handles;
public params artifacts (`RCZKURPS`) support strict load/pin; canonical VK/PK
artifacts remain blocked because upstream 4.0.0 has no public key
serialization. A C header is provided at [`docs/zakura.h`](docs/zakura.h);
`nimble fetchRustFfiZakura` installs the separately published opt-in bundle.
Zakura/Pasta IPA is a canonical migration target (P2), experimental / unaudited /
production-blocked; it relies on classical assumptions and is not PQ-safe. See
[Zakura docs](docs/zakura.md), [ADR-0105](docs/adr/ADR-0105-zakura.md), and
current [safety boundaries](docs/engineering/proof-systems.md).

An **experimental Groth16/BLS12-381** profile is opt-in via the Cargo features
`groth16-bls12381` (verify-only) and `groth16-bls12381-prover`. It is **v2-only**:
circuit IR `RCCIRB2`, proving key `RCG16B2K`, proof `RCG16B2P`, VK `RCG16B2V`, with a
prepared-key lifecycle (`key_prepare` / `key_release` / `prove_prepared`) and
`Groth16Bls12381` / `Groth16Bls12381Prover`. Revision 1 and the old `_v2` C ABI are
removed and rejected fail-closed ([ADR-0118](docs/adr/ADR-0118-groth16-bls12381-v2-cutover.md),
[prover profile](docs/groth16-bls12381-prover.md)). Neither feature is part of `full`. The
verifier uses arkworks checked compressed G1/G2 encoding, which is **not**
interchangeable with `bls.nim`/`blst` signatures. Old BN254 proofs/keys/SRS are not
accepted and there is no implicit BN254→BLS12-381 migration. The v2 prover includes
experimental Poseidon / Merkle32 gadgets and an experimental Poseidon keyed-sponge PRF;
BLS hash gadget is experimental, the profile is unaudited, not production-approved,
and not PQ-safe. See [verifier](docs/groth16-bls12381.md),
[prover / circuit IR](docs/groth16-bls12381-prover.md), and
[ADR-0110](docs/adr/ADR-0110-groth16-bls12381.md).

**Migration priority:** BN254 abolition is complete for proof/hash backends in 0.4.0.
For new hash-dependent or transparent statements, prefer **Goldilocks / Plonky3** first,
then **Pasta / Zakura**, and use **BLS12-381 / Groth16 only as the experimental
opt-in fallback** when neither fits. New BN254 coupling is blocked by CI. Independent
BN254 opt-in is limited to Fr canonical codec and G1/G2 validation; `field_profile`
ID=1 remains a pure standard codec with no BN254 backend. See
[v0.4.0 release notes](docs/releases/v0.4.0.md),
[migration guide](docs/migration-bn254-field-profiles.md),
[ADR-0114](docs/adr/ADR-0114-migration-priority.md),
[current proof-system boundaries](docs/engineering/proof-systems.md). No profile is
production-approved or independently audited; no AI-proof / PQ-safe claim is made.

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

### Zero-knowledge proof systems

- [BN254 standalone module](docs/bn254.md) and [field/hash profiles](docs/field-profiles.md) / [hash profiles](docs/hash-profiles.md)
- [Groth16/BLS12-381](docs/groth16-bls12381.md) / [prover](docs/groth16-bls12381-prover.md) (experimental, opt-in)
- [Plonky3](docs/plonky3.md), [Zakura](docs/zakura.md), [Plonky2](docs/plonky2.md), [Bulletproofs R1CS](docs/bulletproofs-r1cs.md), [Spartan/WHIR](docs/spartan-whir.md)
- Removed backend notices: [Groth16/BN254](docs/groth16-bn254.md), [PLONK/BN254](docs/plonk-bn254.md), [Halo2 KZG/BN254](docs/halo2-kzg.md), [Halo2 IPA/BN254](docs/halo2-ipa.md), [Poseidon/BN254](docs/poseidon-bn254.md), [Poseidon2/BN254](docs/poseidon2-bn254.md)
- [Migration boundaries](docs/migration-bn254-field-profiles.md) · [Dependencies](docs/zkp-dependencies.md) · [Current safety and verification documents](docs/engineering/README.md)

### High-level protocol helpers

- [Bitcoin](docs/bitcoin.md)
- [Lightning (invoice signing)](docs/lightning.md)
- [Ethereum](docs/ethereum.md)
- [JWT (JWS compact)](docs/jwt-json-web-tokens.md)

### FFI

- [Low-level `algorithm/ffi`](docs/ffi-low-level.md)

## Development

Build and test Rust from `rustcrypto-ffi`, Nim from the repository root (see project rules for exact commands). The Nim-centered test platform is defined by [ADR-0126](docs/adr/ADR-0126-nim-centered-test-platform.md).

### Test platform and support contract

The current verification contract is documented in [testing.md](docs/engineering/testing.md); per-profile support and exclusions are in [`capabilities.md`](docs/engineering/capabilities.md). The entrypoints are `nimble test -y`, `nimble testWasi`, and `nimble buildWasm`. Native and Wasmer/WASI run the shared Nim suite; Bare Wasm is build/final-link/static validation only. Rust tests and build-time gates retain checks that the Nim API cannot observe. CI and local runs use the same scripts under `ci/`.

## License

Use under **MIT** or **Apache-2.0**, at your option.

Groth16/BN254 の回路構築と proof 生成は 0.4.0 で **削除済み** である
（[Groth16/BN254 prover（REMOVED）](docs/groth16-prover.md)）。置換先は Plonky3
external AIR、Zakura、または experimental な Groth16/BLS12-381 v2。旧 PK / VK /
proof を再利用・変換・cast しない。
