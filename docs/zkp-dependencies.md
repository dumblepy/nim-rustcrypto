# ZKP verifier dependencies and licenses

> **2026-12-11 policy:** [ADR-0115](adr/ADR-0115-bls12381-hash-profile-review.md) authorizes #124 experimental implementation: audited relevant version/scope > widely used and maintained > technically suitable upstream/standard implementation. Unsupported refers to current runtime, not a development stop. Missing evidence remains open; production is not approved. Older blocked statements below describe previous status.


> **テスト基盤の履歴注記（ADR-0126 / 2026-12-15）:** 本書の Node / Node WASI /
> Chromium Worker / Playwright / wasm-bindgen / PocketIC の実行結果・テスト手順・
> 対応表は、記録時点の歴史的証跡であり、現在のテスト実行経路・継続保証としては
> superseded である。現在の検証は Native Nim tests、Wasmer/WASI（対応範囲は
> capability table）、Bare Wasm build/link validation only で行う。Wasmer/WASI は
> Browser / Web Crypto / ICP host API の実行を保証しない。現在の手順は
> [test-platform-runbook.md](engineering/test-platform-runbook.md)、対応は
> [wasi-capability-table.md](engineering/wasi-capability-table.md) を参照する。

This repository adds independent proof-verification backends. They do not share
proof formats. The versions below are pinned in `rustcrypto-ffi/Cargo.lock`.
The `zakura` namespace is opt-in (`--features zakura`) and is not part of the
default `full` build or default release bundle. The experimental
`groth16-bls12381` / `groth16-bls12381-prover` profile is also opt-in and is not
part of `full`. It is **v2-only** (`RCCIRB2` / `RCG16B2K` / `RCG16B2P` /
`RCG16B2V`); revision 1 and the old `_v2` / prepared-key APIs are removed and
rejected fail-closed. See [ADR-0110](adr/ADR-0110-groth16-bls12381.md) and
[ADR-0118](adr/ADR-0118-groth16-bls12381-v2-cutover.md).

> **0.4.0（Stage C / ADR-0114）:** BN254 は deprecated legacy であり、標準 default
> bundle / `full` から BN254 の curve / field / proof archive（`bn254`, `bn254_field`,
> `poseidon`, `poseidon2`, `groth16`, `groth16_prover`, `plonk_bn254`, `halo2_kzg`,
> `halo2_ipa`）を除外した。利用には明示 opt-in が必要:
> Cargo `full,bn254-legacy` / `minimal,bn254-legacy`（legacy 全体）または
> `bn254-field-only` / `full,bn254-field-only`（field/hash のみ）、Nim
> `-d:rustcryptoBn254Legacy` / `-d:rustcryptoBn254FieldOnly` + `nimble
> fetchRustFfiBn254Legacy` / `nimble fetchRustFfiBn254FieldOnly`、または専用 asset
> `rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz` /
> `rustcrypto-ffi-bn254-field-only-v<version>-<target>.tar.gz`（各 `.sha256` 付き）。
> 標準 bundle に残る `field_profile` は pure codec（BN254 legacy profile ID 1 の
> codec validation のみ）であり proof / curve backend ではない。詳細は
> [v0.4.0 release notes](releases/v0.4.0.md)、
> [migration guide](migration-bn254-field-profiles.md)、
> [release artifacts](release-artifacts.md) を参照する。

Branch 85 additionally defines a transparent IPA profile and a Poseidon2 hash
API. Both are implemented and exercised by native unit/Nim tests and by runtime
WASM smokes for `wasm32-unknown-unknown` and `wasm32-wasip1`. They are new
profiles/APIs, not replacements for the existing KZG/Groth16 verifiers.

| Crate | Version | License | Used for | Targets |
|---|---|---|---|---|
| `ark-bn254` | 0.5.0 | MIT OR Apache-2.0 | BN254 Fr/Fq/G1/G2 (`bn254-legacy` / `bn254-field-only` opt-in only; not default/full) | opt-in legacy / field-only |
| `ark-ff` / `ark-ec` / `ark-serialize` | 0.5.0 | MIT OR Apache-2.0 | field/curve/serialization primitives (BN254 uses are opt-in; `ark-ec`/`ark-serialize` also used by BLS12-381 fallback) | all / opt-in |
| `ark-groth16` | 0.5.0 | MIT OR Apache-2.0 | Groth16 verifier (BN254 legacy opt-in; optional BLS12-381) | opt-in profiles |
| `ark-bls12-381` | 0.5.0 | MIT OR Apache-2.0 | BLS12-381 Fr/G1/G2/pairing (optional `groth16-bls12381`) | native / wasm32 (optional profile) |
| `ark-r1cs-std` / `ark-relations` | 0.5.0 / 0.5.1 | MIT OR Apache-2.0 | BLS12-381 R1CS frontend (`ark-r1cs-std` is prover-only; `ark-relations` also arrives via `ark-groth16` in verify-only) | native / wasm32 (optional profile) |
| `neptune` | 13.0.0 | MIT OR Apache-2.0 | Neptune / Filecoin Poseidon native + R1CS gadget (`groth16-bls12381-prover` only) | native / wasm32 (optional prover) |
| `blstrs` | 0.7.1 | MIT OR Apache-2.0 | Native BLS12-381 scalar type used by `neptune` (`groth16-bls12381-prover` only) | native / wasm32 (optional prover) |
| `chacha20` | 0.9.1 | MIT OR Apache-2.0 | Prover RNG / zeroizing entropy path (`groth16-bls12381-prover` only) | native / wasm32 (optional prover) |
| `generic-array` | 0.14.9 | MIT | `neptune` arity typenum re-export (`groth16-bls12381-prover` only) | native / wasm32 (optional prover) |
| `light-poseidon` | 0.4.1 | Apache-2.0 | Poseidon/BN254 (bn254_x5) (`bn254-legacy` / `bn254-field-only` opt-in only; not default/full) | opt-in legacy / field-only |
| `genshi-core` / `genshi-math` | 0.3.0 | MIT OR Apache-2.0 | fixed PLONKish/KZG/BN254 verifier (`bn254-legacy` opt-in only; not default/full; legacy-only under #120 / ADR-0131, abolished for new use; no new KZG backend) | opt-in legacy |
| `qp-plonky2` (crate name `plonky2`) | 1.6.0 | MIT OR Apache-2.0 | Plonky2/Goldilocks verifier | all |
| `qp-plonky2-verifier` | 1.6.0 | MIT OR Apache-2.0 | Plonky2 verifier-side types/serializer | all |
| `snark-verifier` | 0.2.7 | MIT | Halo2/PSE-Axiom KZG verifier (`bn254-legacy` opt-in only; not default/full) | opt-in legacy |
| `halo2-axiom` (via `halo2-base`) | 0.5.3 (vendored feature patch) | MIT OR Apache-2.0 | Halo2 proof system types (BN254 Halo2 is `bn254-legacy` opt-in only; not default/full) | opt-in legacy |
| `zakura-halo2-proofs` | 4.0.0 | MIT OR Apache-2.0 | Zakura/Pasta (Vesta) Halo2 IPA prover/verifier (optional `zakura`) | native, WASI run, wasm32-unknown-unknown build/link |
| `zakura-halo2-gadgets` / `zakura-halo2-poseidon` | 4.0.0 | MIT OR Apache-2.0 | upstream Poseidon chip/gadgets for the optional `zakura` namespace | native, WASI run, wasm32-unknown-unknown build/link |
| `zakura-pasta-curves` | 4.0.0 | MIT OR Apache-2.0 | Pasta fields/curves (transitive of `zakura-halo2-proofs`) | native, WASI run, wasm32-unknown-unknown build/link |
| `zakura-udon` | 0.3.0 | MIT OR Apache-2.0 | Phase 4 FFT/MSM/field PoC only (optional `zakura-udon-experimental`, `portable`) | native |
| `zakura-bento` / `-core` / `-macros` | 0.1.0 | MIT OR Apache-2.0 | transitive of Udon PoC; public POD artifact support not integrated | native |
| `bincode` | 1.3.3 | MIT | Halo2 protocol encoding / Plonky3 proof body | all |
| `p3-uni-stark` | 0.8.0 | MIT OR Apache-2.0 | Plonky3 uni-STARK prover/verifier (optional `plonky3`) | native, wasm build |
| `p3-fri` | 0.8.0 | MIT OR Apache-2.0 | hiding FRI PCS | native, wasm build |
| `p3-goldilocks` | 0.8.0 | MIT OR Apache-2.0 | Goldilocks field and Poseidon2 width 12 | native, wasm build |
| `p3-merkle-tree` | 0.8.0 | MIT OR Apache-2.0 | hiding Merkle MMCS | native, wasm build |
| `p3-security` | 0.8.0 | MIT OR Apache-2.0 | proven security accounting | native, wasm build |
| `rand` | 0.10.1 | MIT OR Apache-2.0 | prover CSPRNG seed material (`rand10` alias) | all |
| `lean_sphincs` | git `22bd46a` | MIT OR Apache-2.0 | leanSPHINCS stateless PQ signatures (optional `lean-sphincs`) | native |
| `lean_xmss` | git `22bd46a` | MIT OR Apache-2.0 | leanXMSS stateful PQ signatures (optional `lean-xmss`) | native |
| `lean_vm` | git `22bd46a` | MIT OR Apache-2.0 | recursive aggregate proof (optional `lean-vm`) | native |

Other transitive dependencies retain their own licenses. See the generated
`Cargo.lock` and each crate's repository for the authoritative list.

## Unaudited software warning

None of the verifier backends has been audited by this project. In particular:

- `genshi-core` is a young PLONKish implementation.
- `qp-plonky2` is a fork of Plonky2; Plonky2 itself is not a substitute for an audited
  proving system in every deployment.
- `snark-verifier` / `halo2-axiom` are PSE/Axiom ecosystem components.
- `arkworks` and `light-poseidon` are cryptographic building blocks, not audited
  products.

Do not infer application-level safety from a successful verification. Pin trusted
verifying keys/circuits, protect trusted-setup material (PLONK/Halo2 SRS), and perform
your own threat model.

## Target matrix

以下は legacy opt-in 構成を含む履歴・既存測定の target matrix である。0.4.0 以降、
BN254 系バックエンド（BN254 / Poseidon、Groth16/BN254、PLONK/BN254、Halo2 KZG/BN254、
Halo2 IPA/BN254）は標準 bundle に含まれず、明示 opt-in（`full,bn254-legacy` /
`minimal,bn254-legacy`、または field-only は `bn254-field-only`）が必要である。
標準 bundle の Stage C 後の実測状態は
[engineering/migration-priority-evidence.md](engineering/migration-priority-evidence.md)
§4h を参照する。

| Backend | Linux x86_64 | macOS arm64 | wasm32-unknown-unknown | wasm32-wasip1 |
|---|---|---|---|---|
| BN254 / Poseidon (legacy opt-in) | build + test | build + test | build | build |
| Groth16/BN254 (legacy opt-in) | build + test | build + test | build | build |
| PLONK/BN254 (genshi, legacy opt-in) | build + test | build + test | build | build |
| Plonky2 | build + test | build + test | build | build |
| Halo2 KZG/BN254 (legacy opt-in) | build + test (BN254 legacy delta 114 tests) | build + test | build; Bare Build-only (bn254-legacy final link, 実行しない) | build + test (R10.5 BN254 legacy delta 110 tests; common release 240 cases cover unchanged assertions) |
| Groth16/BLS12-381 (optional) | build + test (verifier/prover) | NOT MEASURED | verifier: Build-only (455,558 bytes, imports 0) / prover: Unsupported (CSPRNG 不在) | build + test (verifier 15 / prover 21 tests) |

"build" means the Rust staticlib compiles. For Halo2, the committed v1 fixture was also
historically verified through the C ABI with Node `WebAssembly` / Node WASI
(`ci/test_halo2_wasm.sh`) before ADR-0126; that script and those runtime claims are
superseded and not current test-platform guarantees. Current WASI/Bare status is in
`docs/engineering/wasi-capability-table.md`; Wasmer/WASI does not guarantee Browser,
Web Crypto, or ICP host API execution. The #121 migration examples (Pasta IPA multi v2
and Plonky3 FRI AIR `(10,2)` rev2) use only the existing `zakura-halo2-*` / `p3-*` pins
with no Cargo.toml/lock change; their current Native/WASI execution and Bare link-only
results are in `docs/engineering/halo2-kzg-migration-evidence.md` §7 (local container only;
macOS/ICP/Browser runtime not measured). The #120 PLONK/BN254 migration examples (Pasta IPA
`0x2_2001`–`0x2_2003` and Plonky3 Hiding FRI AIR `(11,1)`–`(13,1)`) likewise use only the
existing Zakura / Plonky3 pins and remain consumer-owned / experimental / production-blocked;
local results are recorded in `docs/engineering/plonk-bn254-migration-evidence.md` and the
branch rule after gate execution (unrun checks are not claimed as PASS).

## Per-algorithm archive ownership (Branch 97)

Branch 97 replaces the aggregate `librust_crypto_ffi.a` with per-algorithm
archives plus `librust_crypto_ffi_common.a`. Ownership is defined by the C ABI
roots in `rustcrypto-ffi/tools/archives.json` and validated by
`rustcrypto-ffi/tools/build_archives.py`; see
[ADR 0097](adr/ADR-0097-per-algorithm-ffi-archives.md).

| archive ID | ZKP / curve role | Ownership notes |
|---|---|---|
| `bn254` | BN254 `Fr` / `Fq` / `G1` / `G2` validation roots | **Optional (`optional: true`, legacy opt-in since 0.4.0; not in standard bundle).** Curve archive. After the field-only split, Poseidon/Poseidon2 depend on `bn254_field`, not `bn254`; `bn254` keeps the G1/G2 curve path. It is not a proof verifier. |
| `poseidon` | Poseidon1/BN254 hash root | **Optional (`optional: true` since 0.4.0; not in standard bundle).** Depends on `bn254_field` and `common`; no proof-system roots. Available with field-only or legacy opt-in. |
| `poseidon2` | Poseidon2/BN254 permute and hash roots | **Optional (`optional: true` since 0.4.0; not in standard bundle).** Depends on `bn254_field` and `common`. It does **not** depend on `bn254`, `halo2_ipa`, or `halo2_kzg` and defines no Halo2 root. Available with field-only or legacy opt-in. |
| `bn254_field` (Branch 123) | BN254 `Fr` field-only canonical validate/profile/codec roots | **Optional (`optional: true` since 0.4.0; not in standard bundle).** Field-only archive. It must not depend on `bn254` (G1/G2) or any proof archive. The `poseidon` / `poseidon2` archives may depend on it. Available with field-only or legacy opt-in. |
| `field_profile` (Branch 123) | Multi-field canonical length/validate roots (BN254, Pasta, BLS12-381 scalar, Goldilocks) | **Standard bundle.** Pure codec with no curve/proof root. Supports BN254 legacy profile ID 1 for codec validation only; not a proof/curve/hash backend and does not require BN254 archives. |
| `groth16` | Groth16/BN254 verifier (`verify`, `vk_validate`, `proof_validate`) | **Optional (`optional: true` since 0.4.0; legacy opt-in only).** Owns **only** verifier-side symbols. `rustcrypto_groth16_bn254_prove` and `_setup` are forbidden in this archive. |
| `groth16_prover` | Groth16/BN254 setup and prover | **Optional (`optional: true` since 0.4.0; legacy opt-in only).** Separate archive for `rustcrypto_groth16_bn254_setup` / `_prove`. The verifier archive does not own these symbols. |
| `plonk_bn254` | Fixed PLONK/BN254 verifier (`genshi-core` / KZG / `RCPLK1`) | **Optional (`optional: true` since 0.4.0; legacy opt-in only; abolished for new use by #120 / ADR-0131).** Depends on `bn254`; no prover roots. Legacy verification is historical-only; standard/default builds must contain no genshi / KZG / plonk symbols. New KZG backend is NOT ADOPTED / unsupported. |
| `plonky2` | Plonky2/Goldilocks verifier | **Standard bundle** (non-BN254). Depends on `common`; the verifier is the public profile. |
| `halo2_kzg` | Halo2 KZG/BN254 verifier | **Optional (`optional: true` since 0.4.0; legacy opt-in only; abolished for new use by #121 / ADR-0130).** Depends on `bn254`; KZG-specific verify/validate roots. |
| `halo2_ipa` | Halo2 IPA/BN254 prepare/prove/verify and validate roots | **Optional (`optional: true` since 0.4.0; legacy opt-in only).** Also owns the Poseidon2 Halo2 circuit entry points registered under the `halo2_ipa` roots. The `halo2-ipa-verify-only` feature produces a **separate bundle/profile** of this same archive ID without `prepare` / `prove`; it is not a separate archive ID. |
| `common` | Shared Rust runtime and dependency objects | Defines no public C ABI root, including no ZKP root. It is not a backend and must not be used as a fallback for an omitted ZKP archive. |
| `plonky3` (optional) | Plonky3 transparent STARK (prove/verify) | Separate optional bundle/profile. `plonky3-verify-only` omits the prove root. Not part of the standard bundle. |
| `bulletproofs_r1cs` (optional) | Bulletproofs R1CS/Ristretto255 | Separate optional bundle/profile. Not part of the standard bundle. |
| `lean_sphincs` / `lean_xmss` / `lean_vm` (optional) | leanEthereum PQ signatures and aggregation | Separate optional native-only bundle pinned to leanVM `bindings-v0.20.0`. XMSS needs a durable state store; leanVM is experimental. Not part of the standard bundle. |
| `groth16_bls12381` (optional) | Groth16/BLS12-381 v2 verifier (`verify`, `vk_validate`, `proof_validate`, `vk_digest`, `profile_id`, `codec_version`) | Optional `groth16-bls12381` bundle. `_setup` / `_prove` and prover/hash/R1CS symbols are forbidden. Not part of the standard bundle. Rejects `RCG16B1P` / `RCG16B1V`. |
| `groth16_bls12381_prover` (optional) | Groth16/BLS12-381 v2 setup/prover (`setup`, `prove`) | Optional `groth16-bls12381-prover` bundle, additive to `groth16_bls12381`. Owns the R1CS frontend and Neptune/Merkle32 gadgets. Development single-party setup only. There is no prepared-key API. Not part of the standard bundle. |

The `poseidon2` and `groth16` boundaries are enforced physically, not only by
documentation:

- Before Branch 123, a Poseidon2-only consumer's archive closure is
  `librust_crypto_ffi_poseidon2.a`, `librust_crypto_ffi_bn254.a`, and
  `common`; the final binary contains no `rustcrypto_halo2_*` root. A manifest
  `linkOrder` may still list Halo2 or Groth16 archives because shared objects in
  `common` reference them; those are conservative link inputs, not Poseidon2
  dependencies.
- After the Branch 123 field-only split, the measured Poseidon2 closure is
  `poseidon2`, `bn254_field`, and `common`; `field_profile` is only linked when its
  API is imported. The `bn254` G1/G2 archive and all proof archives are not
  dependencies. `ci/test_field_profiles.sh` verifies the manifest dependencies and
  the fresh field-only consumer's final symbols (`nm`): no G1/G2, Groth16, Halo2,
  or PLONK root is retained.
- The `groth16` archive has `forbiddenSymbolPrefixes` for
  `rustcrypto_groth16_bn254_prove` and `_setup`. The prover lives only in
  `groth16_prover`. A Groth16 verifier consumer therefore does not acquire the
  prover or its RNG/key-generation code.
- Halo2 IPA verify-only is selected by the Cargo feature
  `halo2-ipa-verify-only` and shipped as its own bundle/profile. Full and
  verify-only IPA archives must not be linked into the same program; the
  verify-only variant intentionally lacks `prepare` and `prove`.

## Branch 124: migration priority — BN254 abolition → Goldilocks / Pasta → BLS fallback

Branch 124 records the backend priority after the #123/#124 hash-profile review:
BN254 abolition is the highest priority; **Goldilocks / Plonky3** is the first
migration candidate, **Pasta / Zakura** is second, and **BLS12-381 / Groth16** is
the fallback. This is an ordering for evaluation, not an adoption or production
approval of any profile.

- `minimal,plonky3`, `minimal,zakura`, and `minimal,groth16-bls12381` dependency
  graphs must not contain `ark-bn254` (`ci/test_migration_priority.sh`).
- New BN254 coupling outside the checked-in legacy allowlist
  (`ci/bn254_legacy_files.txt`) fails the gate.
- 0.4.0（Stage C）で `full` / default から `bn254-legacy` と `bn254-field-only` を
  両方除外した。BN254 legacy は `full,bn254-legacy` / `minimal,bn254-legacy`、
  field-only は `bn254-field-only` / `full,bn254-field-only` の明示 opt-in のみである。
  Nim は `-d:rustcryptoBn254Legacy` / `-d:rustcryptoBn254FieldOnly` と
  `nimble fetchRustFfiBn254Legacy` / `nimble fetchRustFfiBn254FieldOnly` を使う。
  標準 bundle は 24 algorithm archive + `common`（計 25 archive、BN254 9 archive なし、
  `field_profile` あり）。legacy hash compatibility は opt-in で維持する。
  Stage D（完全削除）は未完了（earliest 0.5.0）。
- The Groth16/BLS12-381 runtime is now **v2-only** (`RCCIRB2`, `RCG16B2K`,
  `RCG16B2P`, `RCG16B2V`, feature `groth16-bls12381-prover`). Revision 1 and the
  old `_v2` / prepared-key APIs are removed and rejected fail-closed; consumers
  must rebuild, re-setup, and re-prove ([ADR-0118](adr/ADR-0118-groth16-bls12381-v2-cutover.md),
  [v2 cutover](engineering/v2-cutover.md)).
- H0a/H0b evaluated Goldilocks/Pasta and BLS hash candidates; H0c
  [ADR-0116](adr/ADR-0116-experimental-hash-profile-selection.md) selects
  **Neptune / Filecoin Poseidon** as an experimental L2 profile. H0d verified the
  native / bellpepper / arkworks bridge (238 constraints, wrong-output rejection)
  and added an independent reference KAT (Grain LFSR / MDS / 7 vectors).
  Third-party KAT, ADBK audit mapping, runtime WASM/FFI, and `R_P=55` margin
  re-evaluation remain Gate D items. H3 PRF evaluation completed; `prf` remains
  unsupported. P1 Goldilocks `SpendU128` and P2 Pasta `TwoPathU128Circuit`
  implement 2-path Merkle32 + u128 2-in/2-out composites. H1/H2's `RCCIRB2` IR,
  setup/prove and C ABI are consolidated into the canonical v2 surface; the
  additive `_v2` path is removed. H3's HMAC-SHA-256 PoC exceeds the
  32,768-constraint cap; ADR-0117 keeps it a separate profile until a
  cap/alternative decision.

See [v0.4.0 release notes](releases/v0.4.0.md),
[ADR-0114](adr/ADR-0114-migration-priority.md),
[ADR-0115](adr/ADR-0115-bls12381-hash-profile-review.md),
[ADR-0116](adr/ADR-0116-experimental-hash-profile-selection.md),
[H0a](engineering/h0a-goldilocks-pasta-evaluation.md),
[H0b](engineering/h0b-bls-hash-candidates.md),
[H0d PoC](engineering/h0d-neptune-poc.md),
[H0d independent KAT](engineering/h0d-independent-kat.md),
[H0d KAT/audit](engineering/h0d-neptune-kat-audit.md),
[H1/H2 gadget core](engineering/h1-bls-poseidon-gadget.md),
[H1/H2 RCCIRB2](engineering/h1-h2-rccirb2-experimental.md),
[H1/H2 C ABI](engineering/h1-h2-rccirb2-c-abi.md),
[H1/H2 Nim](engineering/h1-h2-rccirb2-nim.md),
[H3 HMAC PoC](engineering/h3-hmac-sha256-poc.md),
[ADR-0117](adr/ADR-0117-h3-hmac-constraint-cap.md),
[ADR-0118](adr/ADR-0118-groth16-bls12381-v2-cutover.md),
[v2 cutover](engineering/v2-cutover.md),
[H3](engineering/h3-prf-construction-evaluation.md), and
[migration-priority evidence](engineering/migration-priority-evidence.md).

## Branch 123: BN254 field-only / hash profiles (implemented, 2026-12-10)

Branch 123 separates the BN254 `Fr` field codec and Poseidon/Poseidon2 hashing from
the BN254 G1/G2 curve and proof backends. This is a dependency-boundary change, not a
claim that BN254 is safe for new assets and not a hash replacement. See
[ADR-0111](adr/ADR-0111-bn254-field-only-and-hash-profiles.md),
[field-profiles.md](field-profiles.md), and [hash-profiles.md](hash-profiles.md).

| Item | Contract |
|---|---|
| Cargo feature | `bn254-field-only` (build with `--no-default-features --features bn254-field-only`) |
| Field-only archives | `bn254_field`, `field_profile` |
| Hash archives | `poseidon`, `poseidon2`; they may depend on `bn254_field`, not on `bn254` or proof archives |
| Legacy | Existing BN254 `Fr` wire, `light-poseidon`/Noir KATs, and C ABI semantics are unchanged |
| Field profiles | ID 1 BN254 `Fr` (32B BE), 2 Pasta `Fp` (32B BE), 3 BLS12-381 scalar (32B BE), 4 Goldilocks (8B LE); unknown IDs are unsupported |
| Status | implemented / experimental. The new feature and archives are not in the tracked baseline `d44f2c3`; Rust/Nim KATs and archive/symbol separation passed on Linux x86_64. macOS/ICP are NOT MEASURED |

`ark-bn254` remains in the field-only build because BN254 `Fr` arithmetic and the
`light-poseidon` type compatibility require it. `ark-bn254` still pulls `ark-ec` as a
crate dependency, so the separation is enforced by reachable curve/proof code and
archive ownership, not by banning a crate name. The G1/G2 module and proof roots must
not be reachable from the field-only roots.

Hash profile notes:

- Poseidon1/BN254 (HP-1, `light-poseidon` 0.4.1 `bn254_x5`) and Poseidon2/BN254
  (HP-2, Noir/Barretenberg constants) remain the legacy BN254 profiles.
- Pasta Poseidon `P128Pow5T3` (HP-3) is the existing opt-in `zakura` circuit profile.
- Poseidon2/Goldilocks (HP-4) is the existing opt-in `plonky3` profile.
- **BLS12-381 `Fr` hashing is currently unsupported at runtime.** ADR-0115 authorizes selection and experimental implementation. Do not reuse BN254 constants under the BLS modulus or invent a sponge.
- A single ~255-bit field-element digest has a generic collision bound of about
  127.5 bits. A strict 128-bit claim requires a separate evaluation; do not conflate
  preimage/PRF hardness with collision resistance.

The new field-only archive closure, cross-profile rejection, KATs, and final-symbol
checks were executed on Linux x86_64 on 2026-12-10 (`cargo test --locked --lib`,
field-only feature tests, Nim, `ci/test_field_profiles.sh`, `ci/test_archive_split.sh`).
macOS arm64, ICP, and wasm runtime KAT execution remain **NOT MEASURED** here; see
[engineering/hash-profile-kat.md](engineering/hash-profile-kat.md).

`halo2-axiom` 0.5.3 is vendored with a default-feature change (remove `multicore`)
so wasm can build without atomics, plus warning-only cleanups. See
`rustcrypto-ffi/third_party/PATCH.md` for provenance, the exact change list, and
update steps. `ci/check_halo2_axiom_warnings.sh` enforces `-D warnings` for native
and both wasm targets in the `ZKP vendored halo2-axiom warnings` job.

## #121: Halo2 KZG/BN254 SHPLONK 廃止と Pasta IPA / Goldilocks FRI 移行（2026-12-16 設計・2026-12-17 T01–T08 最終検証）

[ADR-0130](adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md) により、
Halo2 KZG/BN254 SHPLONK は新規用途で廃止（legacy opt-in の履歴検証のみ）とし、
移行先を Pasta / Zakura IPA と Goldilocks / Plonky3 Hiding FRI とする。
`snark-verifier` / vendored `halo2-axiom` の依存・checksum と利用範囲は変更しない。
`halo2_kzg` は標準 bundle に含めない（0.4.0 Stage C で実装済み、標準 bundle は 25
archives / 129 roots で BN254 archive なしを維持）。現行の移行例は
`examples/halo2-kzg-migration`（IPA single v1 / multi v2、circuit `0x2_1002` version 2）と
`examples/plonky3-external-air` の AIR `(10,2)` rev2 で、いずれも consumer-owned であり、
標準 bundle や library 固定 registry には追加しない。既存の `zakura-halo2-proofs` /
`zakura-halo2-gadgets` / `zakura-halo2-poseidon` 4.0.0 と `p3-*` 0.8.0 の既存 pin のみを
使い、新しい KZG / 曲線 crate・新規依存・新規ライセンスは追加しない。
2026-12-17 再監査では `rustcrypto-ffi/Cargo.toml` / `Cargo.lock` と examples の
Cargo/lock 差分は空、`rustcrypto-ffi/Cargo.lock` SHA-256 は
`ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672` のまま不変である。
FRI の独立 descriptor pin は manifest `RCP3AIR2` 334 B の
`614a7cb760bfb3b5c5f579ed7057bf8ddea1864ab8945aaa38c8aadbc0d06eed`。詳細・negative
test 結果・実測（IPA multi v2 / FRI rev2、Native/WASI、Bare link-only、legacy 回帰）は
[`halo2-kzg-migration-guide.md`](engineering/halo2-kzg-migration-guide.md)、
[`halo2-kzg-migration-evidence.md`](engineering/halo2-kzg-migration-evidence.md) §7
（§6 は 2026-12-16 の旧 revision 履歴）を参照する。移行例も experimental / 未監査 /
production-blocked であり、Native/WASI 実行と Bare build/link-only がローカル検証範囲で、
macOS 実機・Browser/JS/ICP/mobile runtime 実行は対象外・未実施である。

### K3: 外部 legacy BLS12-381 KZG は NOT ADOPTED / unsupported

ローカル依存 source を確認した結果、`snark-verifier 0.2.7` の KZG / accumulation /
PLONK verifier 型は `CurveAffine` / `MultiMillerLoop` 等の generic trait 上にあり、
`halo2curves-axiom 0.7.3` には `bls12_381` module が存在する。しかし pinned
`halo2-axiom 0.5.3` の `Cargo.toml` は `halo2curves-axiom` に `bits` /
`bn256-table` / `derive_serde` のみを有効化し、KZG / compile path とテストは
BN254（`Bn256`）指向である。generic BLS12-381 対応には未監査 fork / feature /
serialization 変更が必要で、新しい承認済み SRS ceremony、params digest、
transcript / subgroup / identity handling、独立監査 evidence、Native / WASI verify と
Bare Wasm final link の実測がすべて不在である。既存 SRS の再利用は禁止し、既存の
Groth16/BLS12-381 は別 experimental profile であって Halo2 KZG を提供しない。
KZG interop は必須要件ではないため **新規 KZG は実装せず、外部 legacy BLS12-381 KZG は
NOT ADOPTED / unsupported** とする。BN254 への rollback は禁止する。

| crate | version | checksum / 備考 |
|---|---|---|
| `snark-verifier` | 0.2.7 | `8922663c4862f3ed772789c0071cc1d33b35a7512ebf29a9a55e065772cb224f`（`Cargo.lock`） |
| `halo2-axiom` | 0.5.3 | vendored path patch。registry checksum は `18316396f9bc7dcd6ac1602443ea4f83f2c93fa5abe448a28db3abceb9c7aab3`（既存記録） |
| `halo2-base` | 0.5.5 | `0ae3595065fd35f19fa1aa2ff290b8f268ea7368f19bad21eaed00f822c4d4ab` |
| `halo2curves-axiom` | 0.7.3 | `276d6c463e0e8e70c1a221baae62b670453f6ef851dd1c73f0764e5215fda64d` |
| `bincode` | 1.3.3 | `b1f45e9417d87227c7a56d22e471c6206462cba514c7590c09aff4cf6d1ddcad` |
| `zakura-halo2-proofs` / `-gadgets` / `-poseidon` | 4.0.0 | 既存 checksum は [docs/zakura.md](zakura.md) §upstream pin を参照 |

## #120: PLONK/BN254（genshi KZG / RCPLK1）廃止と Pasta IPA / Goldilocks FRI 移行

[ADR-0131](adr/ADR-0131-plonk-bn254-genshi-kzg-abolition-pasta-fri-migration.md) により、
fixed PLONK/BN254 verifier（`genshi-core` / `genshi-math` 0.3.0、KZG SRS、Keccak
transcript、`RCPLK1` v1）は新規用途で廃止（legacy opt-in の履歴検証のみ）とし、移行先を
Pasta / Zakura IPA と Goldilocks / Plonky3 Hiding FRI とする。`genshi-core` /
`genshi-math` の依存・version と legacy opt-in 範囲は変更しない。`plonk_bn254` は
`optional: true` のまま標準 bundle / `full` に含めず（標準 bundle は 25 archives / 129 roots
で BN254 archive なしを維持）、新規の推奨 default build に genshi / KZG / plonk symbol を
含めない。旧 fixture `tests/fixtures/plonk_bn254_v1.hex` と opt-in 時の既存 API / wire の
意味は不変であり、旧 proof の検証成功は歴史的互換のみで新規資産認可に使わない。
移行例は `examples/plonk-bn254-migration`（Pasta IPA `0x2_2001`–`0x2_2003`）と
`examples/plonky3-external-air/src/plonk_bn254_migration.rs`（AIR `(11,1)`–`(13,1)`）で、
いずれも consumer-owned であり標準 bundle や library 固定 registry には追加しない。新規
依存・曲線 crate・ライセンスは追加しない。2026-12-18 再監査 T09–T14 で FRI public-only
fixtures/pin、Native↔WASI fresh proof exchange、verify-only Native/WASI 9-case suite、
verify-only Bare final link 2,492,749 B（link-only）、Native/WASI benchmark v2 12 records
（IPA 6 + FRI 6、validator PASS、旧 v1 不変）を検証し、T06–T08 を再判定した。依存の
upstream pin/version/license は不変（genshi 0.3.0 / zakura-halo2 4.0.0 / p3 0.8.0 等）。
独立監査・本番承認・公開 release・Browser/JS/ICP/macOS/GitHub Actions は対象外・未実施・
PASS ではない。

### P2: 新 BLS12-381 KZG は NOT ADOPTED / unsupported

リポジトリ内の既存 consumer / example / gate に KZG / SRS / gnark 相互運用を必須とする
evidence がないため、本 Issue では BLS12-381 KZG backend / PoC / 新 SRS / 新 archive を
実装しない。genshi の BN254 / KZG は BN254 の field / group / pairing / KZG types・
transcript・serialization に結合しており、curve だけの単純 swap はできない。BLS12-381 は
従来型の pairing 候補であり PQ / AI-safe ではない。将来 KZG 採用が必要になれば別 ADR の
adoption gate として、upstream generic backend レビュー、新 trusted SRS ceremony、
codec / 外部 producer の相互運用、subgroup / identity / transcript / serialization の
監査、独立監査、Native / WASI 実行と Bare Wasm final link の実証を要求する。旧 `RCPLK1`
SRS / VK / proof の再利用と BN254 への rollback は禁止する。詳細・negative matrix・
ローカル検証結果は [`plonk-bn254-migration-guide.md`](engineering/plonk-bn254-migration-guide.md)、
[`plonk-bn254-migration-evidence.md`](engineering/plonk-bn254-migration-evidence.md) を
参照する（移行例も experimental / 未監査 / production-blocked、macOS 実機・
Browser/JS/ICP/mobile runtime は対象外・未実施）。

## Branch 91: Plonky3 transparent STARK (2026-11-29)

`plonky3` is an optional Cargo feature. The default static archive, existing
proof formats, fixtures and Nim APIs are unchanged. All `p3-*` crates are pinned
to `=0.8.0` in `Cargo.lock`; all report `MIT OR Apache-2.0` on crates.io.

| Crate | Version | License | Role | Notes |
|---|---|---|---|---|
| `p3-uni-stark` | 0.8.0 | MIT OR Apache-2.0 | uni-STARK prove/verify | edition 2024, Rust 1.99 stable |
| `p3-fri` | 0.8.0 | MIT OR Apache-2.0 | `HidingFriPcs`, `TwoAdicFriPcs` (non-hiding unused) | hiding random codewords 5 |
| `p3-goldilocks` | 0.8.0 | MIT OR Apache-2.0 | 64-bit field, Poseidon2 width 12 | scalar path on wasm |
| `p3-merkle-tree` | 0.8.0 | MIT OR Apache-2.0 | `MerkleTreeHidingMmcs` | salt 4 elements |
| `p3-security` | 0.8.0 | MIT OR Apache-2.0 | proven soundness report | 128-bit collision cap |
| `rand` | 0.10.1 | MIT OR Apache-2.0 | `StdRng`, `SysRng` | `rand10` dependency alias |
| `getrandom` | 0.4.2 | MIT OR Apache-2.0 | wasm32-unknown-unknown entropy | `wasm_js` feature on wasm |

Target matrix: native Linux x86_64 build+test, `wasm32-unknown-unknown` and
`wasm32-wasip1` library build. The wasm builds do not enable atomics, threads,
rayon, or COOP/COEP. Node-host WASI and wasm32-unknown-unknown verify/prove
smokes are executed by `ci/test_plonky3.sh`; real browser Worker and ICP
runtime measurements are out of scope for this branch. `plonky3-verify-only` omits the `rustcrypto_plonky3_prove` symbol.

Upstream advisory follow-up (GHSA-vj64-rjf3-w3v7, #2590/#2591) is recorded in
`docs/adr/ADR-0091-plonky3.md`. Batch-stark, lookups, WHIR, recursion and
aggregation are deliberately not used by this profile.

## Branch 119: Groth16 / BLS12-381 (experimental, optional, 2026-12-09)

An experimental Groth16/BLS12-381 profile is opt-in through two Cargo features.
Neither is part of `full`, so the default static archive and standard release
bundle are unchanged. See [ADR-0110](adr/ADR-0110-groth16-bls12381.md) and
[docs/groth16-bls12381.md](groth16-bls12381.md).

| Crate | Version | License | Role | Notes |
|---|---|---|---|---|
| `ark-bls12-381` | 0.5.0 | MIT OR Apache-2.0 | BLS12-381 `Fr`/G1/G2/pairing | Lock checksum `3df4dcc01ff89867cd86b0da835f23c3f02738353aaee7dde7495af71363b8d5` |
| `ark-groth16` | 0.5.0 | MIT OR Apache-2.0 | Groth16 setup/prove/verify | Shared with the BN254 profile; lock checksum `88f1d0f3a534bb54188b8dcc104307db6c56cdae574ddc3212aec0625740fc7e` |
| `ark-ec` / `ark-ff` / `ark-serialize` | 0.5.0 | MIT OR Apache-2.0 | group/field/serialization | Existing 0.5 generation |
| `ark-r1cs-std` | 0.5.0 | MIT OR Apache-2.0 | prover R1CS gadget | Only `groth16-bls12381-prover` |
| `ark-relations` | 0.5.1 | MIT OR Apache-2.0 | R1CS constraint system | `ark-groth16` dependency (both profiles); `Cargo.toml` requirement is `0.5` |
| `neptune` / `blstrs` | 13.0.0 / 0.7.1 | MIT OR Apache-2.0 | Poseidon native + R1CS gadget and BLS scalar type | Only `groth16-bls12381-prover` |
| `chacha20` / `generic-array` | 0.9.1 / 0.14.9 | MIT OR Apache-2.0 / MIT | prover RNG / zeroizing path and `neptune` arity type | Only `groth16-bls12381-prover` |

| Feature | Archive ID | Roots | Separation |
|---|---|---|---|
| `groth16-bls12381` | `groth16_bls12381` | `verify`, `vk_validate`, `proof_validate`, `vk_digest`, `profile_id`, `codec_version` | Verify-only. `_setup` / `_prove` and prover/hash/R1CS symbols forbidden. Links `-lm`. Rejects `RCG16B1P` / `RCG16B1V`. |
| `groth16-bls12381-prover` | `groth16_bls12381_prover` | `setup`, `prove` | Additive to the verifier archive. Owns the R1CS frontend and Neptune/Merkle32 gadgets. Pulls `ark-r1cs-std`, `ark-relations`, `chacha20`, `neptune`, `blstrs`. No prepared-key API. |

The removed `groth16-bls12381-hash` feature must not be reintroduced; the v2
prover and hash gadgets are one feature. The canonical proof/VK/PK magic is
`RCG16B2P` / `RCG16B2V` / `RCG16B2K` (version 2, profile 2), and the circuit is
`RCCIRB2`. Revision 1 (`RCG16B1P` / `RCG16B1V` / `RCG16B1K` / `RCCIRB1`) is
fail-closed. See [ADR-0118](adr/ADR-0118-groth16-bls12381-v2-cutover.md).

Build a dedicated bundle by enabling the feature explicitly, for example:

```sh
cd rustcrypto-ffi
cargo build --locked --release --lib --no-default-features \
  --features "minimal,groth16-bls12381"
python3 tools/build_archives.py --target linux-x86_64 --profile release
```

Use `groth16-bls12381-prover` instead of `groth16-bls12381` for the prover
bundle. Do not add the prover feature to a verify-only canister build. A
verify-only consumer must link only the verifier archive; the prover archive is
not a substitute for it.

Audit status: **NONE**. No independent review of the upstream arkworks 0.5
generation, the wrapper, the circuit IR, or the codec has been performed.
BLS12-381 is not claimed to satisfy a strict 128-bit target or PQ safety. The
profile is experimental and not production-approved.

## Branch 85: transparent IPA / Poseidon2 (2026-11-27)

Branch 85 adds no new proof-system crate or crate version. The transparent IPA
profile uses the existing vendored `halo2-axiom` 0.5.3 (the branch adds it as a
direct dependency edge; the crate/version was already present through the KZG
stack). The Poseidon2 implementation vendors constants only.

### Halo2 IPA / BN254 (implemented, verified natively and on both wasm targets)

The IPA profile uses the same `halo2-axiom` 0.5.3 copy as the KZG profile. The
local vendored patch is unchanged; see `rustcrypto-ffi/third_party/PATCH.md`.

| Crate / item | Version | License | Role in this branch | Notes |
|---|---|---|---|---|
| `halo2-axiom` (vendored) | 0.5.3 | MIT OR Apache-2.0 | IPA commitment, keygen, prove/verify; BN254 G1 / Fr; Blake2b transcript | Local patch removes `multicore` from the default feature list for wasm; native re-enables it. Registry checksum `18316396f9bc7dcd6ac1602443ea4f83f2c93fa5abe448a28db3abceb9c7aab3`; published from `5e4f0e524956f23b50d51b3a2f7bb07834948598` (`halo2_proofs/`). Warning-only cleanups are recorded in `PATCH.md`. |
| `snark-verifier` | 0.2.7 | MIT | **KZG profile only** (`src/halo2.rs`); not used by the IPA profile | crates.io metadata reports `rust_version = 1.91.1`; repository `axiom-crypto/snark-verifier`. Do not use it as an IPA verifier. |
| `bincode` | 1.3.3 | MIT | KZG protocol encoding | Unchanged. The IPA wire format is defined in `rustcrypto-ffi/src/halo2_ipa.rs` and does not use this KZG encoding. |
| IPA params / VK | — | — | Deterministic `ParamsIPA::new(k)`; approved circuit-id registry | No SRS ceremony and no caller-supplied generators. VK deserialization requires a concrete circuit type, so the crate accepts only built-in approved circuit ids. |

Status: the Rust API contract, the single canonical wire format (VK
`RCH2IPVK`, PK `RCH2IPPK`, proof `RCH2IPPF`, instances `RCH2IPIN`), Nim
type-first wrapper, and committed fixtures are in this branch. Verified in the
development container (2026-11-27):

- `cargo test --lib halo2_ipa`: 25 passed
  (`cargo test --locked --lib halo2_ipa -- --list` reports 25 tests). This
  includes the one-shot cache tests: sizing + body share a single keygen
  (`prepare_sizing_and_body_share_one_keygen`) and a single proof generation
  (`prove_sizing_and_body_share_one_proof`), short-output retries reuse the
  cache, different `k`/`circuit_id` regenerate, and a changed statement never
  reuses an old proof.
- `nimble test -y`: includes the 16 Nim tests for IPA.
- 旧 `ci/test_halo2_ipa_wasm.sh`（historical / superseded by ADR-0126）: native,
  `wasm32-wasip1`, and `wasm32-unknown-unknown` を Node WASI / Node `WebAssembly` で
  verify した記録。current status は capability table の通り WASI Supported（R10.5
  BN254 legacy delta WASI 110 tests / Native 114 tests PASS、共通 release 240 Native/WASI
  cases が未変更分を代替）、Bare は Build-only（bn254-legacy final link PASS、実行しない）。
  The unknown-target
  module has host imports from unrelated code paths, so the smoke replaces every
  function import with a throwing stub; verification still succeeds, confirming
  that it does not call `getrandom`/OS RNG. The verify path uses
  `SingleStrategy`; `AccumulatorStrategy` was rejected because it samples a
  random scalar during verification.
- The example circuit is a small built-in cubic demo, not a general R1CS
  frontend. The Poseidon2 custom-gate circuit in `src/poseidon2_halo2.rs` is
  registered in the C ABI/Nim registry as `0x100+n` for arity `n = 0..=12`
  (3-input is arity 3, id `0x103`); the fixed 3-input id `2` is reserved and
  rejected. Arbitrary user circuits and a Noir frontend are still not supported.
- The verify-only feature `halo2-ipa-verify-only` excludes prover/keygen and the
  `prepare`/`prove` symbols. The ICP verifier canister builds with it and has
  only the five `ic0` imports (no `__wbindgen`/`getrandom`/Web Crypto imports).
  See `docs/halo2-ipa.md` for the PocketIC measurements.
- Browser Web Worker proving and native benchmark reports are documented in
  `docs/halo2-ipa.md`.

### Poseidon2 / BN254 constants

Poseidon2 is a hash API, not a verifier backend. It adds **no runtime
dependency**: the constants are vendored into
`rustcrypto-ffi/src/poseidon2.rs`, and `pso-poseidon` does not appear in
`rustcrypto-ffi/Cargo.lock`.

| Item | Version | License | Use | Notes |
|---|---|---|---|---|
| `pso-poseidon` | 0.5.0 | MIT | Provenance of the BN254 Poseidon2 round constants, internal diagonal, and linear layers | crates.io metadata: repository `psonet/pso-poseidon`, crate size 385,441 bytes. Constants only; no runtime dependency. |
| Noir `bn254_blackbox_solver` | `v1.0.0-beta.22` | Apache-2.0 | Upstream reference for the constants and the Noir/Barretenberg sponge | Constants are copied via `pso-poseidon` 0.5.0. Not linked at runtime. |
| `ark-bn254` | 0.5.0 | MIT OR Apache-2.0 | BN254 `Fr` arithmetic for the implementation | Existing dependency; no `ark` 0.6 duplicate is introduced for Poseidon2. |

Parameters recorded in the source: width `t = 4`, rate `3`, capacity `1`,
S-box `x^5`, `R_F = 8`, `R_P = 56`. Verified in the development container
(2026-11-27):

- `cargo test --lib poseidon2`: 27 tests
  (`cargo test --locked --lib poseidon2 -- --list` reports 27 tests; the filter
  also matches the four Poseidon2-related `halo2_ipa` tests). The native and
  gadget suites include the permutation KAT, the Noir sponge KAT for
  `n = 0..=7`, and the R1CS gadget KAT. The Halo2 gate suite adds
  `hash_output_never_panics_for_supported_arities` and
  `halo_fr_matches_canonical_representation_for_all_constants`, which cover the
  removal of panic-capable `.expect()` calls from the wasm `panic = "abort"`
  production path.
- `nimble test -y`: includes the Poseidon2 Nim tests and the unchanged
  Poseidon1 regression suite.
- 旧 `ci/test_poseidon2_wasm.sh`（historical / superseded by ADR-0126）: native,
  `wasm32-wasip1`, and `wasm32-unknown-unknown` で KAT を Node WASI / Node
  `WebAssembly` 実行した記録。当時 unknown-target cdylib は **zero imports**
  （no RNG/host services）であった。current status は capability table の通り WASI
  Supported（BN254 legacy/field-only PASS）、Bare は Build-only（bn254-legacy /
  bn254-field-only final link PASS、実行しない）。

The framing is the Noir/Barretenberg sponge, not the psonet framing; the source
comment and tests are explicit about this distinction.

### Branch 85 target status（historical / superseded by ADR-0126）

| Item | Native | `wasm32-unknown-unknown` | `wasm32-wasip1` | Nim | Status（当時） |
|---|---|---|---|---|---|
| Poseidon2 / BN254 | Rust KAT + Nim tests pass | Runtime smoke pass (0 imports) | Runtime smoke pass | Yes | Implemented |
| Poseidon2 Halo2 gate | MockProver KATs + IPA example pass | Not executed | Runtime prove/verify pass (Node WASI) | Yes (`0x100+n` 0..=12; 3-input is arity 3) | Implemented |
| Poseidon2 Halo2 browser/ICP | — | Chromium Web Worker prove (arity 3) | — | No | Implemented (browser prove, ICP verify) |
| Poseidon1 Halo2 gate | MockProver KAT + IPA comparison pass | Not executed | Not executed | No (comparison demo) | Implemented |
| Halo2 IPA / BN254 | Rust fixtures + Nim tests pass | Runtime smoke pass (host imports stubbed to throw) | Runtime smoke pass | Yes | Implemented (cubic + Poseidon2 hash) |
| Halo2 IPA browser prove | — | Chromium Web Worker, `crossOriginIsolated=false` | — | No | Implemented (cubic circuit) |
| Halo2 IPA ICP verify | PocketIC update call | verify-only canister, `ic0`-only imports, params cache cold/warm | — | No | Implemented (not mainnet) |
| Poseidon2 IPA ICP verify | PocketIC update call (arity 3 VK pinned) | verify-only canister, `ic0`-only imports, cold/warm | — | No | Implemented (not mainnet) |
| Poseidon2 ICP hash | PocketIC update call | canister, `ic0`-only imports | — | No | Implemented (not mainnet) |

The table is a historical status record. A successful compile alone is not treated as
success; the wasm/ICP/browser entries were historical Node/WASI/Chromium/PocketIC
executions and are not current test-platform guarantees (ADR-0126). Measurement
references and circuit details are
in `docs/halo2-ipa.md`; native Poseidon2 API/KAT details are in
`docs/poseidon2-bn254.md`. Mainnet cycle quotes and a production `dfx`
deployment are not included.

### Bulletproofs R1CS (single profile)（historical runtime記録 / ADR-0126）

| Item | Native | `wasm32-unknown-unknown` | `wasm32-wasip1` | Nim | Status（当時） |
|---|---|---|---|---|---|
| Single Bulletproofs R1CS profile | Rust + Nim tests | Node/Worker smoke | Node WASI verify | Yes | Implemented (experimental) |
| u128 composite / 4 range + bounded sum + 32-level synthetic path | Rust + Nim tests | Node/Worker smoke | Node WASI verify | Yes | Implemented (experimental) |
| ICP canister | Not executed | — | — | — | `not_run` (no PocketIC/dfx in environment) |

旧 BPC1 / BPPF v1 は拒否される。固定ハッシュを選定した membership gadget と
独立監査は未完了であり、production-ready ではない。詳細は
`docs/bulletproofs-r1cs.md`、`docs/adr/ADR-0095-bulletproofs-r1cs.md`、
`docs/engineering/benchmarks-bulletproofs-r1cs.md`。

## Native smoke benchmark (indicative only)

Measured once in the development container (Linux x86_64, release Rust archive,
Nim `-d:release`), verifying the committed fixtures with a warm process. These are
**not** guarantees and do not include wasm.

| Backend | Approx. verification time |
|---|---:|
| Groth16/BN254 | ~5.0 ms |
| PLONK/BN254 (genshi) | ~6.7 ms |
| Plonky2 | ~4.3 ms |
| Halo2 KZG/BN254 | ~10.0 ms |

Static archive sizes in this build after enabling Halo2 on wasm and protocol-shape
validation were previously recorded as Linux x86_64 49,496,168 bytes (~47.2 MiB),
`wasm32-unknown-unknown` 33,142,524 bytes (~31.6 MiB), `wasm32-wasip1`
32,237,204 bytes (~30.7 MiB). Those are historical aggregate `.a` sizes, not the
current distribution. The per-algorithm bundle sizes (common, each ZKP archive,
and every other algorithm) are recorded in
[`release-artifacts.md`](release-artifacts.md). The aggregate
`librust_crypto_ffi.a` is no longer distributed or linked. Memory usage,
instruction counts, and wasm runtime timings are outside this native smoke
benchmark; the branch-85 wasm/ICP measurements are in `docs/halo2-ipa.md` and the
historical records under `docs/engineering/`.
