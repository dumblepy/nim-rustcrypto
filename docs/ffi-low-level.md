# Low-level FFI (`algorithm/ffi`)

Module: `rustcrypto/algorithm/ffi`

This module binds the Rust FFI static archives and exposes `importc` C ABI
functions (`*Raw` suffix in many call sites inside the library). High-level Nim
wrappers in `rustcrypto/algorithm/*` are preferred: they pack buffers, translate
status codes into `ValueError`, and use fixed-size types.

The distribution is split per algorithm. The Rust facade is built once, and
`rustcrypto-ffi/tools/build_archives.py` assigns each Rust object to exactly one
of `librust_crypto_ffi_<id>.a` or `librust_crypto_ffi_common.a`. Nim links only
the manifest closure of the raw modules it imports. See
[ADR 0097](adr/ADR-0097-per-algorithm-ffi-archives.md) and
[release artifacts](release-artifacts.md).

## Module layout

```text
src/rustcrypto/algorithm/
  ffi.nim                 # compatibility umbrella: re-exports raw declarations
  ffi/
    types.nim             # constants, status codes, ABI types; no link
    link.nim              # manifest resolver and link registration
    sha256.nim            # sha256Raw + linkRustCryptoArchive("sha256")
    sha3.nim
    secp256k1.nim
    ...
```

- `ffi/types.nim` never registers an archive. It is safe to import for constants
  and status codes without pulling Rust code into the link.
- `ffi/<id>.nim` declares the raw procs for one algorithm and calls
  `linkRustCryptoArchive("<id>")`.
- `ffi.nim` imports and re-exports standard raw modules (including `field_profile`),
  so importing it registers standard archives. Since 0.4.0 it does not register or
  re-export BN254 modules unless `-d:rustcryptoBn254` is set, and never exposes the
  retired BN254 proof/hash modules. New code should import `ffi/types` plus only the
  raw modules it calls, so the link closure and the resulting symbol set stay explicit.
- Optional algorithms (`plonky3`, `bulletproofs_r1cs`, lean PQ, independent BN254
  standalone `bn254` / `bn254_field`) are separate bundles / opt-in paths; see
  [Optional profiles](#optional-profiles).

### lean PQ raw modules

`ffi/lean_sphincs.nim`, `ffi/lean_xmss.nim`, and `ffi/lean_vm.nim` declare the
`rustcrypto_lean_*` C ABI and register the optional `lean_sphincs`,
`lean_xmss`, and `lean_vm` archives. They are not imported by `ffi.nim` unless
`-d:rustcryptoLean` is set. XMSS and leanVM expose opaque Rust handles; the Nim
side must always release them with the matching destroy entry point and must
never free Rust-owned memory itself. The high-level modules add durable leaf
reservation, canonical claim handling, and `ValueError` mapping.

`ffi.nim` and the high-level wrappers do not expose Rust ownership, Rust types,
or exceptions. The C ABI names, argument order, return codes, and buffer
ownership are unchanged from the aggregate-archive era.

## Platform

Supported target IDs are defined by the resolver and by the archive build:

| Nim definition | target ID |
|---|---|
| Linux x86_64 | `linux-x86_64` |
| macOS arm64 | `macos-arm64` |
| `wasm32-unknown-unknown` | `wasm32-unknown-unknown` |
| `wasm32-wasip1` (or `-d:rustcryptoWasi`) | `wasm32-wasip1` |

Other combinations fail at compile time. macOS x86_64 is not supported.
`rustCryptoProfile` is a `strdefine` and defaults to `"release"`; use
`-d:rustCryptoProfile=debug` only when a matching debug bundle exists.

## Link registration and the manifest resolver

A raw module contains only declarations plus one registration call:

```nim
import ./types
import ./link

linkRustCryptoArchive("sha256")

proc sha256Raw*(
    input: ptr uint8,
    inputLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_sha256".}
```

`linkRustCryptoArchive` is a template in `ffi/link.nim`. At compile time,
`link.nim` runs `src/rustcrypto/tools/resolve_rustcrypto_ffi.nim` with
`staticExec` and receives a link table keyed by algorithm ID. The resolver:

1. selects the target from the Nim defines and the profile from
   `rustCryptoProfile`;
2. finds `manifest.json` in the package vendor tree, then the versioned cache,
   then the repository `rustcrypto-ffi/dist` tree;
3. validates `schemaVersion` and the manifest `target`;
4. emits the dependency closure and `linkOrder` of the requested ID, with
   `common` last;
5. emits the manifest `systemLinkFlags` and the required section-GC flags.

Only imported raw modules register archives. Duplicate registration of the same
ID is harmless: the linker extracts an archive member at most once. The
umbrella `ffi.nim` registers standard archives (including `field_profile`), but
ordinary archive extraction plus section GC means unused algorithm roots do not
reach the final binary. Direct imports are still preferred because they make the
intended closure visible and avoid relying on GC for unrelated algorithms.

The 0.4.0 standard bundle has **24 algorithm archives + `common` (25 archives)**.
It contains no BN254 archive. The retired archive IDs (`poseidon`, `poseidon2`,
`groth16`, `groth16_prover`, `plonk_bn254`, `halo2_kzg`, `halo2_ipa`) are removed
from `archives.json` and distributions. The independent BN254 opt-in bundle contains
only `bn254`, `bn254_field`, `field_profile`, and `common` (profile label `bn254`,
asset `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz` + `.sha256`). `field_profile`
remains standard as a pure codec (BN254 profile ID 1 validation only; not a
proof/curve/hash backend and does not link BN254).

A missing manifest, a missing archive file, an empty archive, a schema
mismatch, or a target mismatch is a compile-time error. With an opt-in define but
only a standard bundle (no matching opt-in archive), the resolver fails closed;
it does not silently ignore the define or fall back to another archive. BN254
modules require `-d:rustcryptoBn254` (Cargo `bn254` / `minimal,bn254`); retired
modules (`groth16`, `groth16_prover`, `plonk`, `halo2`, `halo2_ipa`, `poseidon`,
`poseidon2`) emit a removed diagnostic and fail compilation. Retired defines
(`rustcryptoBn254Legacy`, `rustcryptoBn254FieldOnly`) warn and fail compilation.
The legacy aggregate `librust_crypto_ffi.a` / `librust_crypto_ffi-<target>.a` is
rejected with a migration error; it is not a fallback.

The resolver can be inspected directly:

```sh
nim r src/rustcrypto/tools/resolve_rustcrypto_ffi.nim \
  --link-table linux-x86_64
nim r src/rustcrypto/tools/resolve_rustcrypto_ffi.nim \
  --algorithm=sha256 linux-x86_64
nim r src/rustcrypto/tools/resolve_rustcrypto_ffi.nim \
  --manifest-path linux-x86_64
```

`--archive-path` / `--all-link-args` print the full link argument string rather
than a single archive path. Diagnostics go to stderr.

## Link order and section GC

`manifest.json` records `linkOrder` for each algorithm: dependency archives
first, `common` last. Archive-level dependencies can be cyclic because shared
generic objects in `common` reference several algorithm archives. The resolver
therefore handles strongly connected components rather than assuming a DAG.

- ELF and wasm: `-Wl,--gc-sections` plus
  `-Wl,--start-group ... -Wl,--end-group` around the archive list.
- macOS (ld64): `-Wl,-dead_strip` plus a dependency-first list followed by the
  reverse list, because ld64 has no archive groups.
- Nim-generated C: `-ffunction-sections -fdata-sections` on non-wasm targets.
- System libraries: `systemLinkFlags` from the manifest, followed by `-lm`
  where needed. Put them after the archives.

Section GC is part of the distribution contract, not an optional optimization.
Objects shared by several algorithms live in `common`; without GC, the sections
those objects reference can keep unused code in the final executable. Do not
use `-Wl,--whole-archive`, `-force_load`, or linker flags that permit duplicate
definitions. `linkOrder` may mention archives that the imported API does not
call directly, because it is a conservative closure over `common`. That is safe
for ordinary archives: only referenced members are extracted, and unreferenced
sections are dropped. Verify the result with `nm` on the final binary, not by
counting the archive paths on the link line.

## Adding a new algorithm

1. Add the Rust C ABI implementation under `rustcrypto-ffi/src/` with
   `#[no_mangle] pub extern "C" fn rustcrypto_<name>...`. Keep the function in
   one module whose public roots belong to one algorithm only. If two
   algorithms would share an object, split the module physically.
2. Add an entry to `rustcrypto-ffi/tools/archives.json`:
   `id`, `title`, `files`, `optional`, `forbiddenSymbolPrefixes`, and
   `systemLinkFlags`.
3. Add `src/rustcrypto/algorithm/ffi/<id>.nim`, import `types` and `link`,
   call `linkRustCryptoArchive("<id>")`, and declare the raw `cdecl,
   importc` procs with the same names as the Rust exports.
4. Add the high-level Nim wrapper if this is a public algorithm, and export it
   from the umbrella only for standard algorithms.
5. Build the staging staticlib and run `build_archives.py`. Inspect
   `symbolOwners`, `archives.<id>.symbols`, `dependencies`, and `linkOrder` in
   the generated manifest. Confirm that the new archive owns every new root and
   that `common` did not silently absorb algorithm-specific objects.
6. Test a known vector and a failure path through the C ABI, then verify with
   `nm` that a consumer of another algorithm does not acquire the new root.
7. For an optional algorithm, set `optional: true`, guard the registration with
   a `when defined(...)` switch, build it as a separate bundle/profile, and do
   not add it to the standard bundle.

A `root` is a `#[no_mangle] pub extern "C" fn rustcrypto_*` found in the files
listed for the ID. The build fails if a root is missing from a required staging
build, if two IDs declare the same root, if an object defines roots from two
IDs, if an archive has an unresolved `rustcrypto_*` symbol, or if a forbidden
symbol prefix appears in the physical archive.

## Optional profiles

Optional algorithms are not part of the 0.4.0 standard bundle (24 algorithm
archives + `common`).

- **Independent BN254 standalone (opt-in):** archives `bn254` (G1/G2 + Fr
  validation) and `bn254_field` (Fr canonical codec) with shared `field_profile`
  and `common` only. Cargo: `--no-default-features --features minimal,bn254`.
  Nim: `-d:rustcryptoBn254` and `nimble fetchRustFfiBn254` /
  `buildRustFfiBn254` / `testBn254`, asset
  `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz` (+ `.sha256`, profile label
  `bn254`). Existing Fr 32B BE codec, G1/G2 encoding, point-at-infinity,
  on-curve/subgroup, and error contracts are unchanged; no new arithmetic,
  pairing, signature, proof, or hash API is added. The old features
  `bn254-legacy` / `bn254-field-only`, defines `rustcryptoBn254Legacy` /
  `rustcryptoBn254FieldOnly`, modules `groth16` / `plonk` / `halo2` / `halo2_ipa` /
  `poseidon` / `poseidon2`, archive IDs (7 retired), and old assets are removed.
  Old proof/hash IDs, wires, and statuses are not reassigned. See
  [bn254.md](bn254.md) and [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md).
- **Plonky3:** build with the `plonky3` Cargo feature (or
  `plonky3-verify-only`) as a separate bundle. The raw module registers its
  archive only under `-d:rustcryptoPlonky3`. The old
  `-d:rustCryptoPlonky3Archive=<path>` flag is a compile-time error in
  `ffi/link.nim`.
- **Bulletproofs R1CS:** build the experimental feature as a separate bundle.
  The umbrella imports `ffi/bulletproofs_r1cs` only under
  `-d:rustcryptoBulletproofsR1csPoc`. The old
  `-d:rustCryptoBulletproofsArchive=<path>` flag is a compile-time error.
- **Zakura / Pasta:** separate `zakura` bundle under `-d:rustcryptoZakura`
  (`nimble fetchRustFfiZakura`), not part of the standard bundle.
- **Groth16/BLS12-381 v2:** separate optional bundles (`groth16_bls12381`,
  `groth16_bls12381_prover`), not part of the standard bundle.

For all optional cases, a missing opt-in asset fails closed when the module is
imported/linked (no silent fallback or aggregate archive fallback). Feature-set
and verify-only mismatches are build/profile selection errors, not an ABI
fallback.

## BLS12-381 (`rustcrypto_bls12_381_*`)

Length constants are exported from `ffi/types.nim` as `Bls12381ScalarLen` (32),
`Bls12381G1CompressedLen` (48), `Bls12381G2CompressedLen` (96), and the
corresponding uncompressed sizes. Curve points use `BlsPointFormatCompressed` /
`BlsPointFormatUncompressed` with the `*_g1_*` / `*_g2_*` functions. Signature
helpers use the `rustcrypto_bls12_381_signature_*` prefix.

Minimal-pk-size (G1 public key, G2 signature/hash, NUL DST):
`signature_hash`, `signature_sign`, `signature_verify`,
`signature_verify_messages`, and related key helpers.

Minimal-signature-size + message augmentation (G2 public key, G1
signature/hash, AUG DST over `publicKey || message`):

- `rustcrypto_bls12_381_signature_hash_g1_aug`
- `rustcrypto_bls12_381_signature_verify_g1_aug_hash`
- `rustcrypto_bls12_381_signature_verify_g1_aug_message`

These symbols are owned by `librust_crypto_ffi_bls.a`. Prefer the high-level
`rustcrypto/algorithm/bls` module when possible.

## Zero-knowledge proof verifier families

**0.4.0 breaking cutover:** the former BN254 proof/hash families (`groth16`,
`groth16_prover`, `plonk_bn254`, `halo2_kzg`, `halo2_ipa`, `poseidon`,
`poseidon2`) and their C ABI roots are **REMOVED** from the current tree and
distributions. Old C ABI roots fail to link; old modules emit a removed
diagnostic; old defines fail compilation. Old proof / hash IDs, wire formats,
and statuses are not reassigned. The remaining BN254 standalone roots are
`rustcrypto_bn254_fr_validate` / `_g1_validate` / `_g2_validate` (archive
`bn254`) and `rustcrypto_bn254_field_fr_validate` / `_profile_id` /
`_codec_version` (archive `bn254_field`), available only with the independent
BN254 bundle.

- **Plonky2 (standard bundle):** `rustcrypto_plonky2_verify`,
  `rustcrypto_plonky2_verifier_validate`, `rustcrypto_plonky2_common_validate`.
- **Field profile codec (standard bundle):** `rustcrypto_field_profile_canonical_len`,
  `rustcrypto_field_profile_validate`. Pure codec; BN254 profile ID 1 validation
  only, not a proof/curve/hash backend and no BN254 dependency.
- **Groth16/BLS12-381 (experimental opt-in, not standard):**
  `rustcrypto_groth16_bls12381_*` (v2-only). See
  [groth16-bls12381.md](groth16-bls12381.md).
- **Zakura / Pasta (opt-in, not standard):** `rustcrypto_zakura_*`. See
  [zakura.md](zakura.md).
- **Plonky3 (opt-in, not standard):** generic AIR / application roots are
  separate from the standard bundle. See [plonky3.md](plonky3.md).

All verifier entry points return `RustCryptoOk` on success,
`RustCryptoErrVerificationFailed` for a well-formed but invalid proof, and a
distinct error code for malformed inputs. See the per-algorithm documents for
wire formats and compatibility profiles. Archive ownership is summarized in
[zkp-dependencies.md](zkp-dependencies.md).

## Typical pattern

1. Allocate output buffers with correct lengths (see `*Len` constants in
   `ffi/types.nim`).
2. Pass pointers via `bytesPtr` from `rustcrypto/algorithm/common` for `string`
   and `openArray[byte]`.
3. Check the returned `cint` status against `RustCryptoOk`.

```nim
import rustcrypto/algorithm/ffi/types
import rustcrypto/algorithm/ffi/sha256
import rustcrypto/algorithm/common

var outDigest: array[SHA256DigestLen, byte]
let st = sha256Raw(
  bytesPtr("abc"),
  csize_t(3),
  cast[ptr uint8](addr outDigest[0]),
  csize_t(outDigest.len),
)
if st != RustCryptoOk:
  raise newException(ValueError, "sha256Raw failed: " & $st)
```

`common.raiseRustCryptoStatus` is a small helper that throws on non-zero status.
Importing only `ffi/sha256` is enough to register `librust_crypto_ffi_sha256.a`
and its manifest closure; no application-level `--passL` is required.

## Status codes (subset)

The following are used across primitives (see `ffi/types.nim` for the full
list):

| Constant | Meaning |
|----------|---------|
| `RustCryptoOk` | Success |
| `RustCryptoErrNullOutput` | Required output pointer was nil |
| `RustCryptoErrOutputTooShort` | Output buffer too small |
| `RustCryptoErrNullInputWithData` | Nil pointer with non-zero length |
| `RustCryptoErrAuthenticationFailed` | AEAD tag verification failed |
| `RustCryptoErrVerificationFailed` | Signature or proof verification failed |
| `RustCryptoErrInvalidFieldElement` (20) | Non-canonical BN254 field element |
| `RustCryptoErrInvalidCurvePoint` (21) | Off-curve / wrong-subgroup point |
| `RustCryptoErrInvalidProofFormat` (22) | Malformed proof encoding |
| `RustCryptoErrInvalidVerifyingKey` (23) | Malformed verifying key |
| `RustCryptoErrInvalidPublicInputCount` (24) | Public-input count mismatch |
| `RustCryptoErrInvalidCircuitData` (25) | Malformed Plonky2 common circuit data |
| `RustCryptoErrLeafReuse` (29) | XMSS leaf index was already reserved |
| `RustCryptoErrLeafExhausted` (30) | XMSS key lifetime exhausted |
| `RustCryptoErrStatePersistence` (31) | Durable XMSS state could not be read/written |
| `RustCryptoErrVersionMismatch` (32) | Pinned profile/protocol version mismatch |
| `RustCryptoErrPanic` | Rust side caught a panic at the FFI boundary |

Prefer the typed wrappers (`sha256`, `aes256gcmEncrypt`, ...) unless you are
extending the library.
