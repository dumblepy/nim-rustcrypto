# ZKP verifier dependencies and licenses

> **0.4.0 breaking cutover（Branch 129 / #129）:** BN254 は independent opt-in
> standalone module のみ保持し、BN254 依存の proof/hash backend を完全削除した。
> 削除された Cargo 依存は `genshi-core`, `genshi-math`, `snark-verifier`,
> `halo2-axiom`（vendored `third_party/halo2-axiom-0.5.3` と `[patch.crates-io]` を含む）、
> `light-poseidon`。これらは現行の Cargo normal/build/dev/target dependency、lock、
> vendor、license index に存在しない。退役 archive IDs `poseidon`, `poseidon2`,
> `groth16`, `groth16_prover`, `plonk_bn254`, `halo2_kzg`, `halo2_ipa` も manifest /
> 配布物から削除された。
>
> **独立 BN254:** Cargo feature `bn254`（最小 `minimal,bn254`）、Nim define
> `rustcryptoBn254`、archive `bn254` / `bn254_field`、独立 bundle
> `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz`、Nimble `fetchRustFfiBn254` /
> `buildRustFfiBn254` / `testBn254`。`ark-bn254` は `bn254` feature のみで有効。
> 非 BN254 profile（default/full/minimal/minimal+plonky3/minimal+zakura/
> minimal+groth16-bls12381 等）の dependency closure に `ark-bn254` は存在しない。
> `default` / `full` は `bn254` を含まない。旧 feature `bn254-legacy` /
> `bn254-field-only`、旧 define、旧 asset は削除済み。
>
> **`field_profile`:** ID=1（BN254 Fr 32B BE）は標準 bundle の pure canonical codec
> として残る。BN254 backend / `ark-bn254` / `bn254` / `bn254_field` archive を
> import・link・呼び出しず、hash / curve / proof 実装ではない。
>
> **テスト基盤（ADR-0126）:** Node / Node WASI / Chromium Worker / Playwright /
> wasm-bindgen / PocketIC の実行記録・手順は historical / superseded であり、現在の
> テスト実行経路・継続保証ではない。現在は Native Nim tests、Wasmer/WASI 実行
> （対応範囲は capability table）、Bare Wasm の build/link-only 検証。Browser /
> Web Crypto / ICP host API の実行を保証しない。詳細は
> [test-platform-runbook.md](engineering/test-platform-runbook.md) と
> [wasi-capability-table.md](engineering/wasi-capability-table.md)。
>
> **安全性:** すべての profile は未監査・production 未承認。FRI は自動的に PQ-safe
> ではなく、Pasta IPA / BLS12-381 は古典的暗号仮定に依存する。単一 field element
> digest の generic collision は約 127.5-bit。AI-proof / PQ-safe / 128-bit security を
> 無条件に主張しない。実行結果は [bn254-stage-d-evidence.md](engineering/bn254-stage-d-evidence.md)
> を参照する。

## 1. Current dependency matrix

Versions below are pinned in `rustcrypto-ffi/Cargo.lock`. `zakura`, `plonky3`,
`groth16-bls12381`, `groth16-bls12381-prover`, `bulletproofs_r1cs`, `lean-sphincs`,
`lean-xmss`, `lean-vm` are opt-in and not part of `default` / `full`.
`groth16-bls12381` is **v2-only** (`RCCIRB2` / `RCG16B2K` / `RCG16B2P` / `RCG16B2V`,
prepared key lifecycle); revision 1 and old `_v2` APIs are removed
([ADR-0110](adr/ADR-0110-groth16-bls12381.md),
[ADR-0118](adr/ADR-0118-groth16-bls12381-v2-cutover.md)).

| Crate | Version | License | Used for | Targets / feature |
|---|---|---|---|---|
| `ark-bn254` | 0.5.0 | MIT OR Apache-2.0 | BN254 G1/G2 validation and Fr canonical codec | **`bn254` feature only**; not default/full/non-BN254 |
| `ark-ff` / `ark-ec` / `ark-serialize` | 0.5.0 | MIT OR Apache-2.0 | field/curve/serialization primitives | shared (BLS12-381/provers); BN254 uses are gated by `bn254` |
| `ark-groth16` | 0.5.0 | MIT OR Apache-2.0 | Groth16 verifier for BLS12-381 v2 | optional `groth16-bls12381*` only (no BN254 verifier) |
| `ark-bls12-381` | 0.5.0 | MIT OR Apache-2.0 | BLS12-381 Fr/G1/G2/pairing | optional `groth16-bls12381` |
| `ark-r1cs-std` / `ark-relations` | 0.5.0 / 0.5.1 | MIT OR Apache-2.0 | BLS12-381 R1CS frontend (`ark-r1cs-std` prover-only; `ark-relations` also via `ark-groth16` in verify-only) | optional profile |
| `neptune` | 13.0.0 | MIT OR Apache-2.0 | Neptune / Filecoin Poseidon native + R1CS gadget | `groth16-bls12381-prover` only |
| `blstrs` | 0.7.1 | MIT OR Apache-2.0 | Native BLS12-381 scalar type used by `neptune` | `groth16-bls12381-prover` only |
| `chacha20` | 0.9.1 | MIT OR Apache-2.0 | Prover RNG / zeroizing entropy path | `groth16-bls12381-prover` only |
| `generic-array` | 0.14.9 | MIT | `neptune` arity typenum re-export | `groth16-bls12381-prover` only |
| `qp-plonky2` (crate name `plonky2`) | 1.6.0 | MIT OR Apache-2.0 | Plonky2/Goldilocks verifier | standard |
| `qp-plonky2-verifier` | 1.6.0 | MIT OR Apache-2.0 | Plonky2 verifier-side types/serializer | standard |
| `zakura-halo2-proofs` | 4.0.0 | MIT OR Apache-2.0 | Zakura/Pasta (Vesta) Halo2 IPA prover/verifier | optional `zakura` |
| `zakura-halo2-gadgets` / `zakura-halo2-poseidon` | 4.0.0 | MIT OR Apache-2.0 | upstream Poseidon chip/gadgets / 12 circuits for `zakura` | optional `zakura` |
| `zakura-pasta-curves` | 4.0.0 | MIT OR Apache-2.0 | Pasta fields/curves (transitive of `zakura-halo2-proofs`) | optional `zakura` |
| `zakura-udon` | 0.3.0 | MIT OR Apache-2.0 | Phase 4 FFT/MSM/field PoC only | optional `zakura-udon-experimental` (`portable`) |
| `zakura-bento` / `-core` / `-macros` | 0.1.0 | MIT OR Apache-2.0 | transitive of Udon PoC; public POD artifact support not integrated | native |
| `bincode` | 1.3.3 | MIT | Plonky3 proof body / serialization (retired Halo2 protocol encoding removed) | all / `plonky3` |
| `p3-uni-stark` | 0.8.0 | MIT OR Apache-2.0 | Plonky3 uni-STARK prover/verifier | optional `plonky3` |
| `p3-fri` | 0.8.0 | MIT OR Apache-2.0 | hiding FRI PCS | optional `plonky3` |
| `p3-goldilocks` | 0.8.0 | MIT OR Apache-2.0 | Goldilocks field and Poseidon2 width 12 | optional `plonky3` |
| `p3-merkle-tree` | 0.8.0 | MIT OR Apache-2.0 | hiding Merkle MMCS | optional `plonky3` |
| `p3-security` | 0.8.0 | MIT OR Apache-2.0 | proven security accounting (not a hash audit) | optional `plonky3` |
| `rand` | 0.10.1 | MIT OR Apache-2.0 | prover CSPRNG seed material (`rand10` alias) | all |
| `lean_sphincs` | git `22bd46a` | MIT OR Apache-2.0 | leanSPHINCS stateless PQ signatures | optional `lean-sphincs` |
| `lean_xmss` | git `22bd46a` | MIT OR Apache-2.0 | leanXMSS stateful PQ signatures | optional `lean-xmss` |
| `lean_vm` | git `22bd46a` | MIT OR Apache-2.0 | recursive aggregate proof | optional `lean-vm` |

Other transitive dependencies retain their own licenses. See the generated
`Cargo.lock` and each crate's repository for the authoritative list.

**Removed in 0.4.0 (not in the current tree/lock/vendor):** `genshi-core`,
`genshi-math`, `snark-verifier`, `halo2-axiom` (and its patch), `light-poseidon`.

## 2. Unaudited software warning

None of the verifier/hash backends has been audited by this project.

- `qp-plonky2` is a fork of Plonky2; Plonky2 itself is not a substitute for an audited
  proving system in every deployment.
- `zakura-halo2-*` / Pasta IPA components are not audited here; Pasta IPA and BLS12-381
  rely on classical assumptions and are not PQ-safe.
- `arkworks`, `p3-*`, and the BLS Poseidon/Merkle32 gadgets are cryptographic building
  blocks, not audited products. The BLS hash gadget is experimental.
- FRI is not automatically PQ-safe; evaluate hash, Fiat–Shamir, soundness, parameters,
  and quantum cost separately. Single-field Poseidon generic collision is ~127.5 bits.

Do not infer application-level safety from a successful verification. Pin trusted
verifying keys/circuits/AIR descriptors, protect SRS/params material, and perform your
own threat model.

## 3. Target matrix（contract / scope）

以下は 0.4.0 の対応範囲契約である。実際のテスト結果・件数・未実行 target は
[bn254-stage-d-evidence.md](engineering/bn254-stage-d-evidence.md) と
[wasi-capability-table.md](engineering/wasi-capability-table.md) を参照する。
Browser / JS / Node / PocketIC 実行は現在の test guarantee ではない。

| Backend | Linux x86_64 | macOS arm64 | wasm32-unknown-unknown | wasm32-wasip1 |
|---|---|---|---|---|
| BN254 standalone (`-d:rustcryptoBn254`, `minimal,bn254`) | Native build/test (S1) | build/test scope (host-dependent; see capability table) | Bare final link/static validation only (S3) | WASI run (S2) |
| Plonky2 | Native build/test | build/test scope | Bare build/link only | WASI run |
| Plonky3 / HP-4 (`plonky3`) | Native build/test + external AIR examples | build scope | Bare build/link only | WASI run |
| Zakura / HP-3 (`zakura`) | Native build/test + external circuit examples | build scope | Bare build/link only | WASI run |
| Groth16/BLS12-381 v2 (`groth16-bls12381`) | Native build/test | build scope | verifier build/link only; prover unsupported on Bare (CSPRNG) | WASI verifier execution; prover scope per capability table |
| Retired BN254 proof/hash backends | **REMOVED**（archive/C ABI/module なし） | **REMOVED** | **REMOVED** | **REMOVED** |

"build/link-only" is S3 and not an execution PASS. Wasmer/WASI does not guarantee
Browser, Web Crypto, or ICP host API execution. The former #121 / #120 migration
examples remain consumer-owned, experimental / unaudited / production-blocked; their
current results are in [halo2-kzg-migration-evidence.md](engineering/halo2-kzg-migration-evidence.md)
§7 and [plonk-bn254-migration-evidence.md](engineering/plonk-bn254-migration-evidence.md).
Historical legacy-measurement rows are superseded and are not current support guarantees.

## 4. Per-algorithm archive ownership（0.4.0）

Ownership is defined by `rustcrypto-ffi/tools/archives.json` and validated by
`rustcrypto-ffi/tools/build_archives.py`; see
[ADR 0097](adr/ADR-0097-per-algorithm-ffi-archives.md).

- **Standard bundle:** 24 algorithm archives + `common` = **25 archives**.
  No `bn254` / `bn254_field`; no BN254 proof/hash backend. `bn254` / `bn254_field`
  and retired 7 IDs are absent.
- **Independent BN254 bundle:** `bn254`, `bn254_field`, `field_profile`, `common`
  only (profile label `bn254`, asset `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz`).
- **Retired 7 archive IDs removed from manifest/dist/asset/workflow:**
  `poseidon`, `poseidon2`, `groth16`, `groth16_prover`, `plonk_bn254`,
  `halo2_kzg`, `halo2_ipa`. Presence/reference is fail closed.

| archive ID | ZKP / curve role | Ownership notes |
|---|---|---|
| `bn254` | BN254 `Fr` / `Fq` / `G1` / `G2` validation roots | **Optional; independent BN254 bundle only (`bn254` Cargo feature / `-d:rustcryptoBn254`).** Not a proof verifier; no dependency on proof/hash archives. |
| `bn254_field` | BN254 `Fr` canonical validate/profile/codec roots | **Optional; independent BN254 bundle only.** Must not depend on `bn254` G1/G2 or any proof archive. Shared helpers (`field_profile`, `common`) only. |
| `field_profile` | Multi-field canonical length/validate roots (BN254 ID=1 pure codec, Pasta, BLS12-381 scalar, Goldilocks) | **Standard bundle.** Pure codec with no curve/proof/hash root, no BN254 backend and no `ark-bn254` requirement. |
| `plonky2` | Plonky2/Goldilocks verifier | **Standard bundle** (non-BN254). Depends on `common`. |
| `common` | Shared Rust runtime and dependency objects | Defines no public C ABI root, including no ZKP root. Not a backend and not a fallback for omitted archives. |
| `zakura` (optional) | Zakura/Pasta Vesta IPA proof/verify, 12 circuits, external `ApprovedCircuit` | Separate optional bundle/profile. Not part of standard bundle. |
| `groth16_bls12381` (optional) | Groth16/BLS12-381 v2 verifier (`verify`, `vk_validate`, `proof_validate`, `vk_digest`, `profile_id`, `codec_version`) | Optional `groth16-bls12381` bundle. `_setup` / `_prove` and prover/hash/R1CS symbols forbidden. Rejects v1 `RCG16B1P` / `RCG16B1V`. |
| `groth16_bls12381_prover` (optional) | Groth16/BLS12-381 v2 setup/prover (`setup`, `prove`, `key_prepare`, `key_release`, `prove_prepared`) | Optional `groth16-bls12381-prover` bundle, additive to verifier. Prepared key lifecycle; development single-party setup only. Experimental hash/Merkle32/PRF gadgets. |
| `plonky3` (optional profile) | Plonky3 generic AIR framework / application archive | Separate optional profile. `plonky3-verify-only` omits prove root. `examples/plonky3-external-air` consumer archives (`plonky3_app` etc.) are example-local, not in standard bundle. |
| `bulletproofs_r1cs` (optional) | Bulletproofs R1CS/Ristretto255 | Separate optional bundle/profile. Not in standard bundle. |
| `lean_sphincs` / `lean_xmss` / `lean_vm` (optional) | leanEthereum PQ signatures and aggregation | Separate optional native-only bundle pinned to leanVM `bindings-v0.20.0`. XMSS needs durable state store; leanVM experimental. Not in standard bundle. |

- `field_profile` is linked only when its API is imported; it never pulls BN254
  backend archives.
- Standard / non-BN254 consumers have no BN254 backend roots. Independent BN254 and
  non-BN254 coexistence must preserve dependency direction: no non-BN254 archive/module
  may import/call/depend on BN254. Symbol/archive/dependency enforcement is by the
  repo gates; actual gate results are in
  [bn254-stage-d-evidence.md](engineering/bn254-stage-d-evidence.md).

## 5. Migration priority（ADR-0114）

BN254 abolition for proof/hash backends is complete in 0.4.0.

1. **P1 Goldilocks / Plonky3（HP-4）** — `Plonky3Backend[P]` external AIR,
   application sponge/Merkle/preimage, Hiding FRI. Preferred for new hash-dependent /
   transparent statements. FRI is not automatically PQ-safe.
2. **P2 Pasta / Zakura（HP-3）** — `Zakura` marker namespace, 12 built-in circuits,
   `ApprovedCircuit` + pinned VK/params, `Zakura.poseidonPreimageDigest` (fixed arity 2).
   Classical assumptions; not PQ-safe.
3. **P3 BLS12-381 / Groth16 v2** — experimental / opt-in fallback when P1/P2 do not
   fit. Pairing/DLP dependent; BLS hash gadget experimental; not production-approved.

Migration examples are `examples/plonky3-external-air`,
`examples/zakura-external-circuit`, `examples/plonk-bn254-migration`,
`examples/halo2-kzg-migration`. Old BN254 proof/hash/wire/digest cannot be converted,
cast, reduced, truncated, or reinterpreted. See
[migration-bn254-field-profiles.md](migration-bn254-field-profiles.md).

See also [v0.4.0 release notes](releases/v0.4.0.md),
[ADR-0114](adr/ADR-0114-migration-priority.md),
[ADR-0115](adr/ADR-0115-bls12381-hash-profile-review.md),
[ADR-0116](adr/ADR-0116-experimental-hash-profile-selection.md),
[ADR-0118](adr/ADR-0118-groth16-bls12381-v2-cutover.md),
[hash-profiles.md](hash-profiles.md), [field-profiles.md](field-profiles.md), and
[bn254-stage-d-inventory.md](engineering/bn254-stage-d-inventory.md).

## 6. Historical notes（superseded）

以下は 0.4.0 前の経緯記録であり、現行の依存・手順ではない。

- **Stage A/B/C（#115/#124/#123）:** Stage A は BN254 境界凍結と allowlist gate、
  Stage B は `bn254-legacy` feature 導入、Stage C（初版 0.4.0）は標準 bundle からの
  除外と legacy/field-only opt-in 化を行った。その後 Branch 129 / #129 の 0.4.0
  breaking cutover で旧 feature/define/asset をすべて削除し、独立 `bn254` opt-in と
  非 BN254 新方式へ切り替えた。
- **Branch 123 field-only（2026-12-10）:** 当時 `bn254-field-only` feature と
  `bn254_field` / `field_profile` archive、Poseidon/Poseidon2 hash を分離した。
  Poseidon/Poseidon2 と `bn254-field-only` は 0.4.0 で削除済み。ID=1 pure codec と
  `bn254_field` standalone root の意味だけが現行契約に引き継がれる。
- **#121 Halo2 KZG 廃止設計（2026-12-16/17）:** `halo2_kzg` の新規用途廃止と
  Pasta IPA / Goldilocks FRI 移行例の設計・ローカル検証は歴史的記録。現行では
  `halo2_kzg` 自体が削除され、移行例の詳細は
  [halo2-kzg-migration-guide.md](engineering/halo2-kzg-migration-guide.md) /
  [halo2-kzg-migration-evidence.md](engineering/halo2-kzg-migration-evidence.md) を参照。
- **#120 PLONK/BN254 廃止設計（2026-12-18）:** `plonk_bn254` / genshi KZG は削除済み。
  移行例の詳細は
  [plonk-bn254-migration-guide.md](engineering/plonk-bn254-migration-guide.md) /
  [plonk-bn254-migration-evidence.md](engineering/plonk-bn254-migration-evidence.md) を参照。
- 旧 `halo2-axiom` vendoring / patch 手順、genshi / snark-verifier / light-poseidon の
  利用記録、旧 legacy / field-only target 測定、Node/Chromium/PocketIC 実行結果は
  すべて historical / superseded であり、現行の依存・テスト手順・support guarantee では
  ない。
