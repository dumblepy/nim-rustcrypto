# Documentation index

> **Release 0.4.0 breaking change — independent BN254 opt-in / full backend removal（#129）:**
> BN254 の standalone 基本機能（Fr canonical codec と G1/G2 validation）だけを独立
> opt-in（Cargo `bn254` / `minimal,bn254`、Nim `-d:rustcryptoBn254`、archives
> `bn254` + `bn254_field`、asset `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz`、
> Nimble `fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`）として保持する。
> Groth16/BN254、PLONK/BN254、Halo2 KZG/BN254、Halo2 IPA/BN254、Poseidon/Poseidon2
> BN254 と関連 circuit/gadget/Merkle/PRF、旧 Cargo features / Nim defines / modules /
> C ABI / archive IDs / assets は **完全削除** された（legacy shim / fallback なし）。
> 標準 bundle は 25 archives（24 algorithms + `common`）で BN254 archive を含まない。
> `field_profile` ID=1 は standard pure canonical codec（BN254 backend 非依存）として残る。
> 正規移行先は Plonky3 HP-4 `Plonky3Backend[P]`、Zakura HP-3、experimental BLS12-381
> v2。すべての profile は未監査・production 未承認で、FRI は自動的に PQ-safe ではなく、
> 単一 field digest の generic collision は約 127.5-bit。詳細は
> [v0.4.0 release notes](releases/v0.4.0.md)、
> [migration guide](migration-bn254-field-profiles.md)、
> [ADR-0114](adr/ADR-0114-migration-priority.md)、
> [Stage C–D plan](engineering/bn254-stage-c-d-plan.md)、
> [Stage D inventory](engineering/bn254-stage-d-inventory.md)、
> [Stage D evidence](engineering/bn254-stage-d-evidence.md)。

`docs/` は暗号プリミティブ／プロトコルごとに 1 ファイルを基本とする。
BN254 の Halo2 KZG / Halo2 IPA / Groth16 / PLONK / Poseidon / Poseidon2 は 0.4.0 で
削除済みであり、各ドキュメントは REMOVED / 移行先の案内として残る。現行の正規 ZKP
ドキュメントは Plonky3（HP-4）、Zakura（HP-3）、Groth16/BLS12-381 v2（experimental）、
Plonky2 である。

## テスト基盤 / 開発

- [Nim 中心のテスト基盤 ADR-0126（Native + Wasmer/WASI + Bare Wasm build、JS テスト廃止）](adr/ADR-0126-nim-centered-test-platform.md)
- [テストプラットフォーム runbook（固定ツールチェーン、ローカル実行、profile、fixture、障害診断、fail-closed）](engineering/test-platform-runbook.md)
- [WASI capability table（Native / WASI / Bare の対応・非対応・代替検証）](engineering/wasi-capability-table.md)
- [テスト移行表（T01 coverage mapping）](engineering/test-migration.md)
- [テスト実行棚卸し（T01 inventory）](engineering/test-execution-inventory.md)
- #121 Halo2 KZG migration opt-in tasks: `nimble testHalo2KzgMigration` / `nimble testHalo2KzgMigrationFri` / `nimble benchHalo2KzgMigration`（standard `nimble test` / bundle 外。Native/WASI 実行 + Bare link-only、experimental / production-blocked。[evidence §7](engineering/halo2-kzg-migration-evidence.md)）

正規のローカル入口は `nimble test -y`（Native、準備済み archive）、
`nimble testWasi`（WASI。`ci/test_wasi.sh` を呼ぶ）、
`nimble buildWasm`（Bare Wasm build/link 検証のみ。`ci/build_wasm.sh` を呼ぶ）である。
CI の Native 入口は `ci/test_native.sh`、方式別 archive の
生成・検証は `ci/build_test_archives.sh` を使う。WASI は Wasmer 7.6.0 + WASI SDK 35 を
固定し、Node WASI は使わない。Wasmer/WASI の成功は Browser、Web Crypto、ICP host API、
PocketIC の実行保証ではない（ADR-0126）。既存の experimental / NOT PRODUCTION /
未監査の注意は維持される。

## リリース / 移行

- [v0.4.0 release notes（breaking: independent BN254 opt-in / backend removal）](releases/v0.4.0.md)
- [BN254 移行ガイド（REMOVED API・field/hash profile・consumer checklist）](migration-bn254-field-profiles.md)
- [ADR-0114: 移行優先順位（BN254 廃止 → Goldilocks / Pasta → BLS fallback）](adr/ADR-0114-migration-priority.md)
- [ADR-0130: Halo2 KZG/BN254 SHPLONK の廃止と Pasta IPA / Goldilocks FRI 移行](adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md)（backend は 0.4.0 で削除済み、experimental / production-blocked）
- [Halo2 KZG/BN254 外部 producer 移行ガイド](engineering/halo2-kzg-migration-guide.md)（移行例 IPA multi v2 / FRI AIR `(10,2)` rev2。旧 legacy 手順は historical）
- [Halo2 KZG/BN254 移行 evidence（設計調査 + 履歴 + 最終検証）](engineering/halo2-kzg-migration-evidence.md)
- [ADR-0131: PLONK/BN254（genshi KZG / RCPLK1）の廃止と Pasta IPA / Goldilocks FRI 移行](adr/ADR-0131-plonk-bn254-genshi-kzg-abolition-pasta-fri-migration.md)（backend は 0.4.0 で削除済み、新 BLS12-381 KZG は NOT ADOPTED / unsupported、experimental / production-blocked）
- [PLONK/BN254 移行ガイド（Pasta IPA `0x2_2001`–`0x2_2003` / Plonky3 AIR `(11,1)`–`(13,1)`）](engineering/plonk-bn254-migration-guide.md)（consumer-owned example、旧 legacy 手順は historical）
- [PLONK/BN254 移行 evidence（P0 固定仕様 + P2 KZG 判断 + 最終検証 §7–§10）](engineering/plonk-bn254-migration-evidence.md)（experimental / production-blocked）
- [BN254 Stage C–D migration plan（Stage D implemented in 0.4.0 per #129）](engineering/bn254-stage-c-d-plan.md)
- [BN254 Stage D inventory（0.4.0 契約）](engineering/bn254-stage-d-inventory.md) / [Stage D evidence](engineering/bn254-stage-d-evidence.md)
- [Migration priority evidence（Stage A/B/C、historical）](engineering/migration-priority-evidence.md)（Stage D は #129 / Stage D evidence を参照）

## ハッシュ / MAC

- [SHA-256](sha256.md)
- [SHA3-256 / Keccak-256](sha3-keccak.md)
- [BLAKE2b-512 / BLAKE2s-256](blake2.md)
- [HMAC-SHA256](hmac.md)
- [Poseidon / BN254](poseidon-bn254.md)（REMOVED in 0.4.0）
- [Poseidon2 / BN254](poseidon2-bn254.md)（REMOVED in 0.4.0）

## 鍵導出 / パスワード

- [HKDF-SHA256](hkdf.md)
- [PBKDF2-HMAC-SHA256](pbkdf2.md)
- [scrypt](scrypt.md)
- [Argon2id](argon2.md)
- [bcrypt](bcrypt.md)
- [PHC password hash 文字列](password-hash-phc.md)

## AEAD

- [ChaCha20-Poly1305](chacha20-poly1305.md)
- [AES-256-GCM](aes-256-gcm.md)
- [AES-256-GCM-SIV](aes-256-gcm-siv.md)
- [HPKE (RFC 9180 Base mode)](hpke.md) / [C header](hpke.h)

## 楕円曲線署名 / エンコーディング

- [secp256k1 ECDSA](secp256k1-ecdsa.md)
- [secp256k1 ECDSA (DER)](secp256k1-ecdsa-der.md)
- [secp256k1 Schnorr (BIP340-style)](secp256k1-schnorr.md)
- [Ed25519](ed25519.md)
- [P-256 ECDSA](p256-ecdsa.md)
- [P-384 ECDSA](p384-ecdsa.md)
- [BLS12-381 / minimal BLS](bls12-381.md)
- [PKCS#8 / SPKI / PEM](key-encoding-pkcs8-pem.md)

## RSA / 証明書

- [RSA signatures and encryption](rsa-signatures-and-encryption.md)
- [X.509 (minimal)](x509-certificates.md)

## ポスト量子署名 / 集約

- [leanSPHINCS（stateless）](lean-sphincs.md)
- [leanXMSS（stateful / durable store）](lean-xmss.md)
- [leanVM（再帰集約 proof）](lean-vm.md)
- [ADR-0106: leanEthereum upstream pin と opt-in 方針](adr/0106-lean-pq-signatures.md)

## ゼロ知識証明

- [BN254 standalone module (independent opt-in)](bn254.md)（Fr codec + G1/G2 validation のみ。REMOVED proof/hash への移行リンクあり）
- [Field profiles（canonical codec / profile ID）](field-profiles.md)（`field_profile` は標準の pure codec。BN254 profile ID 1 は validation のみ）
- [Hash profiles（HP-3 Pasta / HP-4 Goldilocks canonical、HP-1/HP-2 REMOVED）](hash-profiles.md)
- [BN254 field/hash profile 移行ガイド（0.4.0 REMOVED API と移行先）](migration-bn254-field-profiles.md)
- [ADR-0111: BN254 field-only（REMOVED）と hash profile registry（ID=1 pure codec は保持）](adr/ADR-0111-bn254-field-only-and-hash-profiles.md)
- [ADR-0112: FRI external hash separation PoC（research BLOCKED）](adr/ADR-0112-fri-external-hash-separation.md)
- [ADR-0113: BLS12-381 hash gadget 旧 blocked 判断（ADR-0115 で置換）](adr/ADR-0113-bls12381-hash-gadget-blocked.md)
- [ADR-0114: 移行優先順位（BN254 廃止 → Goldilocks / Pasta → BLS fallback）](adr/ADR-0114-migration-priority.md)
- [ADR-0115: BLS12-381 hash/PRF experimental 実装方針（着手許可）](adr/ADR-0115-bls12381-hash-profile-review.md)
- [ADR-0116: Neptune / Filecoin Poseidon の experimental profile 選定と H-FRI composites](adr/ADR-0116-experimental-hash-profile-selection.md)（H1/H2 の実装先は ADR-0118 の v2 正規面）
- [ADR-0117: H3 HMAC-SHA-256 の constraint cap と統合方針（BLOCKED）](adr/ADR-0117-h3-hmac-constraint-cap.md)
- [ADR-0118: Groth16/BLS12-381 v2 cutover（v2-only 正規化・v1 廃止）](adr/ADR-0118-groth16-bls12381-v2-cutover.md)
- [ADR-0119: H3 field-native PRF（Poseidon keyed sponge, secret capacity / rate 2）](adr/ADR-0119-h3-poseidon-keyed-sponge-prf.md)
- [ADR-0120: Groth16/BLS12-381 prepared-key cache / parallel MSM（Rust-only, constraint-invariant）](adr/ADR-0120-groth16-prepared-key-cache.md)
- [ADR-0121: Groth16/BLS12-381 v2 prepared-key C ABI（lifecycle / cap / concurrency）](adr/ADR-0121-groth16-prepared-key-c-abi.md)
- [ADR-0122: Goldilocks/Plonky3 PRF key space v2（3-element typed key, revision 2）](adr/ADR-0122-goldilocks-prf-key-space-v2.md)
- [ADR-0123: Groth16/BLS12-381 prepared-key memory budget（estimated reservation）](adr/ADR-0123-groth16-prepared-key-memory-budget.md)
- [ADR-0124: Goldilocks PRF full-digest multi-context profile（revision 3 / AIR 8）](adr/ADR-0124-goldilocks-full-digest-prf-context.md)
- [ADR-0125: P2 ICP verify-only の代表経路（`0x2_0004`）と `0x2_0003` の後続分離](adr/ADR-0125-p2-icp-verify-only-scope.md)
- [Groth16 / BN254 verifier](groth16-bn254.md)（REMOVED in 0.4.0）
- [Groth16 / BN254 prover](groth16-prover.md)（REMOVED in 0.4.0）
- [Groth16 / BLS12-381 verifier (experimental, opt-in)](groth16-bls12381.md) — [ADR-0110](adr/ADR-0110-groth16-bls12381.md), [ADR-0118](adr/ADR-0118-groth16-bls12381-v2-cutover.md), [C header](groth16-bls12381.h)
- [Groth16 / BLS12-381 prover / circuit IR RCCIRB2 (experimental, opt-in, v2-only)](groth16-bls12381-prover.md) — 旧 revision 1 は廃止: [ADR-0118](adr/ADR-0118-groth16-bls12381-v2-cutover.md), [v2 cutover guide](engineering/v2-cutover.md)
- [PLONK / BN254](plonk-bn254.md)（REMOVED in 0.4.0。[ADR-0131](adr/ADR-0131-plonk-bn254-genshi-kzg-abolition-pasta-fri-migration.md)、移行先は [PLONK/BN254 migration guide](engineering/plonk-bn254-migration-guide.md) の Pasta IPA / Plonky3 AIR 例。新 KZG は NOT ADOPTED、experimental / production-blocked）
- [Plonky2 / Goldilocks / FRI verifier](plonky2.md)
- [Halo2 KZG / BN254](halo2-kzg.md)（REMOVED in 0.4.0。[ADR-0130](adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md)。移行先は Pasta IPA v2 / Plonky3 FRI AIR `(10,2)` rev2、移行例は experimental / production-blocked）
- [Halo2 IPA / BN254](halo2-ipa.md)（REMOVED in 0.4.0）
- [Zakura / Pasta transparent namespace (opt-in; Vesta IPA)](zakura.md) — [ADR-0105](adr/ADR-0105-zakura.md), [ADR-0127 migration](adr/ADR-0127-zakura-pasta-migration.md), [ADR-0128 hardening/u128](adr/ADR-0128-zakura-hardening-and-u128-conservation.md), [ADR-0129 high-load opt-in](adr/ADR-0129-zakura-highload-optin-profile.md), [C header](zakura.h)
- [Bulletproofs R1CS / Ristretto255](bulletproofs-r1cs.md)
- [Spartan+WHIR / BN254 Phase 0 調査](spartan-whir.md)
- [ZKP verifier dependencies / licenses / targets](zkp-dependencies.md)

## 高レベルプロトコル

- [Bitcoin](bitcoin.md)
- [Lightning (BOLT-11 invoice signing)](lightning.md)
- [Ethereum](ethereum.md)
- [JWT (JWS compact)](jwt-json-web-tokens.md)

## 低水準 FFI / 配布

- [Low-level `algorithm/ffi`](ffi-low-level.md)
- [Release artifacts / consumer install](release-artifacts.md)

## 設計記録 / 監査 / ベンチマーク

旧 Browser/Node/ICP テストの実行記録は履歴として保持し、現在のテスト手順は
[test-platform-runbook.md](engineering/test-platform-runbook.md) を参照する。

実装時の最終計測・考察・監査記録は [`engineering/`](engineering) に置く。
公開 API の正規ドキュメントではない。

> **テスト基盤の履歴注記:** `engineering/` 配下の旧い JavaScript / Node WASI /
> Chromium Worker / wasm-bindgen / PocketIC 実行記録・コマンド・件数は、記録時点の
> 歴史的証跡であり、[ADR-0126](adr/ADR-0126-nim-centered-test-platform.md) により
> 現在のテスト実行経路・継続保証としては superseded である。測定値は改変せず残す。
> 現在の検証手順は [test-platform-runbook.md](engineering/test-platform-runbook.md)、
> 対応範囲は [wasi-capability-table.md](engineering/wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API の実行を保証しない。

- [Halo2 IPA / Poseidon2 最終性能結果](engineering/halo2-ipa-performance.md)
- [Zakura native measurement probe](engineering/zakura-performance.md) / [cold/warm/k matrix](engineering/zakura-benchmark-matrix.md) / [dependency pin/SBOM note](engineering/zakura-dependencies.md)
- [Zakura capability audit](engineering/zakura-capability-audit.md) / [security review](engineering/zakura-security-review.md) / [migration guide](engineering/zakura-migration-guide.md) / [evidence 122](engineering/zakura-evidence-122.md)（§10 は T13–T20 の検証記録）
- [Zakura verify-only / Bare coverage](engineering/zakura-verifyonly-coverage-122.md) / [Native execution modes](engineering/zakura-native-execution-modes.md) / [high-load profiling](engineering/zakura-profiling-optimization-122.md) / [resource admission](engineering/zakura-resource-admission.md)
- [Zakura Udon FFT/MSM/field PoC](engineering/zakura-udon-poc.md)
- [Zakura Sinsemilla native evaluation](engineering/zakura-sinsemilla-evaluation.md)
- [Zakura Bento Pod layout/embedding PoC](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/zakura-bento-poc.md)
- [ICP 実測結果](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/ic-performance.md)
- [セキュリティレビュー・非回帰監査](engineering/security-and-regression.md)
- [Groth16 prover 検証記録](engineering/misc/groth16-prover-validation.md)
- [Groth16/BLS12-381 dependency / ABI / fixture inventory](engineering/groth16-bls12381-inventory.md)
- [Groth16/BLS12-381 native development benchmark](engineering/groth16-bls12381-benchmark.md)
- [Groth16/BLS12-381 browser/ICP target benchmark（historical / superseded by ADR-0126）](engineering/groth16-bls12381-target-benchmark.md)
- [Groth16/BLS12-381 security review checklist（未実施）](engineering/groth16-bls12381-security-review.md)
- [Groth16/BLS12-381 snarkjs/Circom 外部実装ベクトル](engineering/groth16-bls12381-snarkjs-vector.md)
- [Groth16/R1CS → Plonky3 external AIR statement 移行ガイド](engineering/groth16-to-plonky3-migration.md)
- [Halo2 KZG/BN254 → Pasta IPA / Plonky3 AIR 移行ガイド](engineering/halo2-kzg-migration-guide.md) / [evidence](engineering/halo2-kzg-migration-evidence.md) / [Pasta IPA example](../examples/halo2-kzg-migration)
- [PLONK/BN254（genshi KZG）→ Pasta IPA / Plonky3 AIR 移行ガイド](engineering/plonk-bn254-migration-guide.md) / [evidence](engineering/plonk-bn254-migration-evidence.md) / [ADR-0131](adr/ADR-0131-plonk-bn254-genshi-kzg-abolition-pasta-fri-migration.md) / [migration example](../examples/plonk-bn254-migration) / [benchmark v2](engineering/plonk-bn254-migration-benchmark-v2.jsonl)（experimental / production-blocked）
- [R1CS→Plonky3 移行の性能比較](engineering/groth16-to-plonky3-performance.md)
- [BN254 field/hash inventory（Historical / superseded H0 棚卸し）](engineering/bn254-field-hash-inventory.md)
- [Hash profile KAT schema / 実行状態](engineering/hash-profile-kat.md)
- [BN254 field-only / hash profile evidence（Historical / superseded、HP-1/2 は REMOVED）](engineering/bn254-field-only-evidence.md)
- [BLS12-381 hash gadget evidence（#124 blocked）](engineering/bls12381-hash-gadget-evidence.md)
- [H0a: Goldilocks / Pasta hash-bearing statement 評価](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0a-goldilocks-pasta-evaluation.md)
- [H0b: BLS12-381 scalar hash 候補比較](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0b-bls-hash-candidates.md)
- [H0d: Neptune / Filecoin Poseidon 隔離 PoC（bridge evidence）](engineering/h0d-neptune-poc.md)
- [H0d: Neptune 独立参照 KAT（Grain LFSR / MDS / 7 vectors）](engineering/h0d-independent-kat.md)
- [H0d: Neptune 独立 KAT・監査 mapping・残リスク](engineering/h0d-neptune-kat-audit.md)
- [H3: PRF / keyed construction 評価（実装方針は ADR-0115）](engineering/h3-prf-construction-evaluation.md)
- [H3: HMAC-SHA-256 PRF PoC（native + R1CS、別 profile）](engineering/h3-hmac-sha256-poc.md)
- [H3: Poseidon keyed sponge PRF（BLS12-381 Fr、ADR-0119、実装済み・experimental）](engineering/h3-poseidon-prf.md)
- [H3: PRF/T10 native p50/p95 benchmark](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h3-prf-benchmarks.md)
- [H3: T10 actual constraints evidence](engineering/h3-t10-constraints.md)
- [H3: RCCIRB2/PRF fuzz and robustness evidence](engineering/h3-fuzz-robustness.md)
- [H3: T10/PRF cross-runtime verification matrix](engineering/h3-cross-runtime-matrix.md)
- [P1: Goldilocks/Plonky3 field-native PRF（keyed sponge, Poseidon2）](engineering/goldilocks-prf.md)
- [P1: Goldilocks SpendU128 + PRF×2 composite（single AIR）](engineering/goldilocks-spend-u128-prf.md)
- [P2: Pasta/Zakura field-native PRF（keyed sponge, P128Pow5T3）](engineering/pasta-prf.md)
- [P2: Pasta TwoPathU128 + PRF×2 composite（single circuit）](engineering/pasta-prf-composite.md)
- [P1/P2/P3: independent reference KATs and classification](engineering/prf-independent-kat.md)
- [P1/P2: PRF real proof / negative matrix（R04）](engineering/p1-p2-prf-real-proof-matrix.md)
- [P1/P2: PRF target suitability matrix（native/Nim/FFI/WASM/ICP, R08 + S03–S09b 統合）](engineering/p1-p2-prf-target-matrix.md)
- [P1: PRF consumer runtime integration（S04: AIR 6/8、Node/Worker/WASI/ICP）](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/p1-prf-target-runtime.md)
- [P2: external circuit runtime matrix（S05: 0x2_0003、ICP composite BLOCKED）](engineering/pasta-prf-target-runtime.md)
- [P1/P2: PRF 単体 real proof（S09a: AIR 9 / 0x2_0004）](engineering/prf-unit-real-proof.md)
- [P1/P2/P3: PRF secret handling（S02: key policy / entropy / zeroization）](engineering/prf-secret-handling.md)
- [T01: Groth16/BLS12-381 cross-runtime KAT（Rust/Nim/WASM/gadget）](engineering/t01-cross-runtime-kat.md)
- [Groth16/BLS12-381 PK cache / parallel MSM / synthesis allocation optimization](engineering/groth16-optimization.md)
- [Groth16/BLS12-381 PK decode profiling（cold/warm, decode share, R09）](engineering/groth16-pk-decode-profiling.md)
- [Groth16/BLS12-381 prepared-key C ABI（handles / memory cap / concurrency）](engineering/groth16-prepared-key-ffi.md)
- [Groth16/BLS12-381 prepared-key memory budget（estimated reservation）](engineering/groth16-prepared-key-memory.md)
- [Groth16/BLS12-381 prepared-key Nim wrapper](engineering/groth16-prepared-key-nim.md)
- [Browser Worker PK cache（historical / superseded by ADR-0126; WASM lifecycle / memory cap / timings）](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/browser-pk-cache.md)
- [Browser / WASM prepared-key cache profiling（historical / superseded by ADR-0126; prepare / prove / linear memory, R10）](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/browser-pk-cache-profiling.md)
- [H1/H2: BLS Poseidon / Merkle32 R1CS gadget core](engineering/h1-bls-poseidon-gadget.md)
- [H1/H2: RCCIRB2 experimental circuit IR / setup-prove integration](engineering/h1-h2-rccirb2-experimental.md)
- [H1/H2: RCCIRB2 C ABI / archive ownership](engineering/h1-h2-rccirb2-c-abi.md)
- [H1/H2: RCCIRB2 Nim wrapper](engineering/h1-h2-rccirb2-nim.md)
- [Groth16/BLS12-381 v2 cutover: 実装・移行・再生成手順](engineering/v2-cutover.md)
- [H5: Groth16/BLS12-381 v2 の制約数・サイズ・性能計測](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h5-v2-benchmarks.md)
- [H6: Groth16/BLS12-381 v2 の T01–T14 evidence](engineering/h6-t01-t14-evidence.md)
- [S09b: BLS PRF 7 vector / Poseidon / Merkle32 cross-runtime KAT](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s09b-bls-kat.md)
- [S09b: P1 AIR 9 / P2 0x2_0004 cross-runtime KAT](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s09b-p1-p2-kat.md)
- [BN254 Stage C/D migration plan（#115、Stage A/B/C は歴史 / Stage D は 0.4.0 #129 で実装済み）](engineering/bn254-stage-c-d-plan.md)
- [Migration priority evidence（Stage A/B/C の歴史記録）](engineering/migration-priority-evidence.md)
- [P1 / P2 composite native benchmark](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/p1-p2-composite-benchmark.md)
- [R11 performance matrix（BLS/P1/P2/Browser/WASI/ICP）](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/r11-performance-matrix.md)
- [S06: BLS12-381 性能収束（PK decode 内訳 / prepared 推奨）](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s06-performance-convergence.md)
- [S08: 統計的性能計測の不足補完（BLS Nim / Browser / P1・P2 / WASI・ICP）](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s08-statistical-gaps.md)
- [PR 説明案（#124、S10a/S10b、PR READY）](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/pr-description.md)
- [S10b: 最終 candidate gate 検証記録（PASS/FAIL/SKIP/BLOCKED）](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s10-final-verification.md)
- [S10c T-A01: CI fail-closed / strict runtime contract](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s10c-ci-fail-closed.md)
- [S10c T-A02: 未接続テストの gate 統合](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s10c-test-integration.md)
- [S10c T-A03/A04: u128 / Merkle direction の制約レベル負例](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s10c-constraint-negatives.md)
- [S10c T-A05: G2 subgroup / parallel PK decode](engineering/s10c-g2-decode.md)
- [S10c T-A06: 限定 mutation testing（7 不変条件、survived 0）](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s10c-mutation-testing.md)
- [S10c T-A07: strict 最終回帰 / T01–T14 matrix / PR READY](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s10c-final-verification.md)
- [M01: Zakura test execution guard（ANSI/CRLF 非依存）](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/m01-zakura-test-guard.md)
- [M02/M03: Poseidon1 field-only / BLS hash bench feature contracts](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/m02-m03-feature-contracts.md)
- [M04: feature contract regression / CI false-green audit](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/m04-ci-contract.md)
- [M05: local affected regression / T01–T14 matrix](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/m05-local-regression.md)
- [M03d: test.sh local package/staging and Bash 3.2 preparation](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/m03d-package-macos-prep.md)
- [PR #127 merge verification（local fixes / M06 CI pending）](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/pr127-merge-verification.md)
- [FRI external hash separation PoC 調査（BLOCKED）](engineering/fri-external-hash-poc.md)

設計判断は [`adr/`](adr) を参照する。
