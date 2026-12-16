# Zakura dependency pin / SBOM note

Status: 2026-12-16（#122 で target/params artifact/検証状況を更新）。This is a
human-readable dependency record for the optional `zakura` namespace. The authoritative byte-level record is
`rustcrypto-ffi/Cargo.lock`; this file does not replace a generated SBOM.

## Adopted crates (exact pins)

| crate | version | source | checksum (Cargo.lock) | license (upstream metadata) | role |
|---|---|---|---|---|---|
| `zakura-halo2-proofs` | 4.0.0 | crates.io | `75017874a7c0e2f8f1ffacf5b68ca96951cd4e470f2eb9aa3822becb19453d25` | MIT OR Apache-2.0 | Pasta/Vesta Halo2 IPA keygen/prove/verify, transcript, PCS |
| `zakura-halo2-gadgets` | 4.0.0 | crates.io | `bef6f7773ca5b921daadbe5e9af0c9f79cfcadf06d32ed064f40df2ed852ba59` | MIT OR Apache-2.0 | upstream Poseidon chip/gadgets (used for preimage/Merkle/commitment) |
| `zakura-halo2-poseidon` | 4.0.0 | crates.io | `dd0834743e66872b7d4fb793eec6e04792fa4bf8820247ba2a074827dd9e081b` | MIT OR Apache-2.0 | Pasta Poseidon primitives (`P128Pow5T3`) |
| `zakura-pasta-curves` | 4.0.0 | crates.io (transitive) | `f6ff39b7440a3e61ae9b19afc4254f027bb6be69796b24566504e0e78a525cb6` | MIT OR Apache-2.0 | Pasta fields/curves and MSM primitives |
| `zakura-sinsemilla` | 4.0.0 | crates.io (transitive of gadgets) | `f7dc75ec00057cd09465b97673674581725eb3bc260043e88f0f22bf4cccc84c` | MIT OR Apache-2.0 | compiled via `zakura-halo2-gadgets`; no Sinsemilla profile adopted yet |
| `zakura-udon` | 0.3.0 | crates.io (optional `zakura-udon-experimental`) | `fbc0479dbf7fa7c6c7de8857238d3c3c2cbef2e9dd774ddd83e6bf2259a6fed3` | MIT OR Apache-2.0 | Phase 4 field/FFT/MSM PoC; not wired into proof engine |
| `zakura-bento` | 0.1.0 | crates.io (transitive of Udon PoC) | `feb6bc45a1c5ec17d7721ddefec96edfbc0f15620e9aea845b482b3b67f61c97` | MIT OR Apache-2.0 | public POD support used only by the PoC; no artifact integration |
| `zakura-bento-core` | 0.1.0 | crates.io (transitive) | `22674d025e6df7ef104c85d725b9f6ba492743dc26bc2b826fdb03afddc87e4e` | MIT OR Apache-2.0 | transitive |
| `zakura-bento-macros` | 0.1.0 | crates.io (transitive) | `4ec31cdcdd72866e1aed6ff8a5d38fdb56e5038cdf86f44b0f45cf84ef4bf224` | MIT OR Apache-2.0 | transitive |

The namespace also uses existing pins: `ff`/`group` 0.14 (Zakura path) and the
`rand10` alias (`rand` 0.10.1) for CSPRNG blinding. It does not mix Pasta and
BN254 field/curve types.

## MSRV and targets

- Upstream `rust-version = 1.97` for the 4.0.0 crate set; this repository's
  toolchain is newer (verified with 1.99.1).
- Native Linux x86_64: `ci/test_zakura.sh` / detail gates で built, tested, archive-split。
- `wasm32-wasip1`: `full,zakura` と `full,zakura-verify-only` の archive を build/split/validate し、同一 Nim suite を Wasmer 7.6.0 で実行する（#128 S2）。
- `wasm32-unknown-unknown`: `full,zakura`（prover）と `full,zakura-verify-only` の archive build/split、Nim consumer の final link/import/export/symbol closure を検証する（#128 S3、実行しない Build-only）。ICP / Browser 実行保証は含まない。
- macOS arm64: not exercised for Zakura in this environment.

## Version selection

- The Branch 105 baseline identifies `zakura-halo2-proofs` 4.0.0 and Udon 0.3.0.
  This implementation pins the 4.0.0 set.
- crates.io also had 5.4.0 and 7.0.0-alpha.* while this work ran. They were not
  adopted: no compatibility review, key-format review, or archive/feature
  matrix was performed for them. Moving versions is a separate Phase 0 decision
  with `cargo update`/lockfile review.
- `zakura-udon` 0.3.0 exists but is **not integrated**; Udon/Bento remain a
  Phase 4 item and no performance claim is made.
- Sensei/Orchard/Axiom Halo2 IPA are not dependencies of the `zakura`
  archive root closure by design.

## Audit / license status

- No upstream crate in this set has been audited by this project.
- License metadata is taken from crates.io/upstream manifests; a formal NOTICE
  bundle and generated SBOM are not yet produced.
- The wrapper is experimental, unaudited, and must not be used for real assets.
- `params_artifact` (`RCZKURPS`) は strict/pinned load 可能な公開 params artifact（canonical `Params::new(k)` digest を `k=8..=15` で pin、full-identity cache、count 4 + 16 MiB serialized body cap）を提供する。
- T01–T12 追加実装では新規 Cargo 依存を追加していない。T10 lookup prototype は既存 `zakura-halo2-gadgets` の公開 API/自前 Pasta `Fp` 回路のみ、T12 独立参照は外部 crate を使わない。
- `vkDigest` は pinned upstream 4.0.0・同一 build/target の fresh process 間で再現する framed identity だが、`Debug(vk.pinned())` 依存であり canonical VK wire / 永続 VK/PK artifact ではない。
