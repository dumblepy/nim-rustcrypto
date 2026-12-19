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
> [証明方式の現行境界](engineering/proof-systems.md)。

`docs/` は暗号プリミティブ／プロトコルごとに 1 ファイルを基本とする。
BN254 の Halo2 KZG / Halo2 IPA / Groth16 / PLONK / Poseidon / Poseidon2 は 0.4.0 で
削除済みであり、各ドキュメントは REMOVED / 移行先の案内として残る。現行の正規 ZKP
ドキュメントは Plonky3（HP-4）、Zakura（HP-3）、Groth16/BLS12-381 v2（experimental）、
Plonky2 である。

## テスト基盤 / 開発

- [ADR-0126](adr/ADR-0126-nim-centered-test-platform.md)
- [現行テスト・検証契約](engineering/testing.md)
- [Native / WASI / Bare の対応と非対応](engineering/capabilities.md)

入口は `nimble test -y`、`nimble testWasi`、`nimble buildWasm`。CI とローカルは同一の `ci/` runner を使用する。S1 Native と S2 Wasmer/WASI は同一 Nim suite を実行し、S3 Bare は final link と静的検査までで実行しない。WASI は Browser/Web Crypto/ICP の保証ではない。詳細は現行検証契約を参照する。

## リリース / 移行

- [v0.4.0 release notes](releases/v0.4.0.md)
- [BN254 移行ガイド](migration-bn254-field-profiles.md)
- [証明方式の現行境界と retired backend の拒否](engineering/proof-systems.md)
- [ADR-0114](adr/ADR-0114-migration-priority.md)

BN254 standalone は field codec と G1/G2 validation のみで、Groth16/PLONK/Halo2/Poseidon 系 backend は削除済み。旧 proof・key・params の変換や再利用はない。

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

- [BN254 standalone module](bn254.md)
- [Field profiles](field-profiles.md) / [Hash profiles](hash-profiles.md)
- [Groth16 / BLS12-381](groth16-bls12381.md) / [prover](groth16-bls12381-prover.md)
- [Plonky3](plonky3.md) / [Zakura](zakura.md) / [Bulletproofs R1CS](bulletproofs-r1cs.md) / [Spartan + WHIR](spartan-whir.md)
- Removed backend notices: [Groth16/BN254](groth16-bn254.md), [PLONK/BN254](plonk-bn254.md), [Halo2 KZG/BN254](halo2-kzg.md), [Halo2 IPA/BN254](halo2-ipa.md), [Poseidon/BN254](poseidon-bn254.md), [Poseidon2/BN254](poseidon2-bn254.md)
- [ZKP verifier dependencies](zkp-dependencies.md)
- [設計判断の一覧](adr/README.md) / [安全性境界と検証 provenance](engineering/README.md)

## 高レベルプロトコル

- [Bitcoin](bitcoin.md)
- [Lightning (BOLT-11 invoice signing)](lightning.md)
- [Ethereum](ethereum.md)
- [JWT (JWS compact)](jwt-json-web-tokens.md)

## 低水準 FFI / 配布

- [Low-level `algorithm/ffi`](ffi-low-level.md)
- [Release artifacts / consumer install](release-artifacts.md)

## 設計記録 / engineering / benchmarks

- [ADR 索引](adr/README.md): 現行の設計判断と統合済み番号の対応。
- [Engineering 索引](engineering/README.md): 現行のテスト契約、capability、安全性境界、proof system 内部設計、性能資料。
- [性能資料一覧](engineering/README.md#再現可能な性能資料): 各 benchmark は記録された revision・環境・profile・単位・母数に限る。旧結果を現行 HEAD の PASS と扱わない。

完了済みタスク、旧実装の詳細、置換済み測定は Git 履歴と固定 commit を参照する。