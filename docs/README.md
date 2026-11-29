# Documentation index

`docs/` は暗号プリミティブ／プロトコルごとに 1 ファイルを基本とする。
Halo2 は単一の証明形式ではないため、**KZG/SHPLONK プロファイル**と
**transparent IPA プロファイル**を別ファイルにしている。両者は proof / VK /
trusted setup の有無が異なり、相互互換ではない。

## ハッシュ / MAC

- [SHA-256](sha256.md)
- [SHA3-256 / Keccak-256](sha3-keccak.md)
- [BLAKE2b-512 / BLAKE2s-256](blake2.md)
- [HMAC-SHA256](hmac.md)
- [Poseidon / BN254](poseidon-bn254.md)
- [Poseidon2 / BN254](poseidon2-bn254.md)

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

## ゼロ知識証明

- [BN254 fields and curve encodings](bn254.md)
- [Groth16 / BN254 verifier](groth16-bn254.md)
- [Groth16 / BN254 prover](groth16-prover.md)
- [PLONK / BN254 verifier (genshi-core profile)](plonk-bn254.md)
- [Plonky2 / Goldilocks / FRI verifier](plonky2.md)
- [Halo2 KZG / BN254 verifier (PSE/Axiom SHPLONK)](halo2-kzg.md)
- [Halo2 IPA / BN254 (transparent, no trusted setup)](halo2-ipa.md)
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

実装経緯・詳細な実測・監査記録は [`engineering/`](engineering/) に置く。
これらは特定時点の記録であり、公開 API の正規ドキュメントではない。

- [Halo2 IPA params artifact](engineering/halo2-ipa-params.md)
- [Halo2 IPA external circuit (wasm / Browser)](engineering/halo2-ipa-external-circuit.md)
- [Halo2 IPA external circuit (ICP)](engineering/halo2-ipa-external-circuit-ic.md)
- [Halo2 IPA MSM / BN254 WASM profile](engineering/halo2-ipa-msm-wasm.md)
- [Halo2 IPA codec robustness](engineering/halo2-ipa-codec-robustness.md)
- [Halo2 IPA / Poseidon2 internal security review](engineering/halo2-ipa-security-review.md)
- [Poseidon2 Halo2 gate](engineering/poseidon2-halo2-gate.md)
- [Poseidon2 Halo2 gate on wasm32-wasip1](engineering/poseidon2-halo2-wasm.md)
- [Poseidon2 Halo2 Browser / ICP](engineering/poseidon2-halo2-browser-icp.md)
- [Poseidon1 Halo2 gate comparison](engineering/poseidon1-halo2-gate.md)
- [Poseidon2 partial round packing](engineering/poseidon2-round-packing.md)
- [Branch 85 benchmarks](engineering/benchmarks-branch85.md)
- [Branch 88 benchmarks](engineering/benchmarks-branch88.md)
- [ICP canisters (branch 85)](engineering/ic-branch85.md)
- [ICP composite circuits (branch 88)](engineering/ic-composite-branch88.md)
- [Branch 88 regression audit](engineering/regression-branch88.md)
- [Groth16 prover validation](engineering/groth16-prover-validation.md)

設計判断は [`adr/`](adr/) を参照する。
