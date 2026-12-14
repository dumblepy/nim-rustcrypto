# H1/H2 `RCCIRB2` C ABI（experimental）

> **V2-CUTOVER 追記（2026-12-11）:** 本文の `_v2_setup` / `_v2_prove` と
> `groth16-bls12381-hash` feature は履歴である。現在は
> [ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md) により canonical
> `rustcrypto_groth16_bls12381_setup` / `_prove` が v2 を実装し、旧 v2 名・
> prepared-key ABI は存在しない。

## 位置づけ

experimental な revision-2 circuit IR `RCCIRB2` の setup/prove を、既存の
Groth16/BLS12-381 v1 prover と同じ C ABI 契約で公開する。追加シンボルは
additive であり、revision-1 `RCCIRB1` の parser、proof/VK envelope、既存 C ABI
の意味を変更しない。Nim/FFI/WASM 統合はこの文書の対象外で、まだ実装していない。

- 対象 feature: `groth16-bls12381-hash`
- 配布 archive: `groth16_bls12381_prover`（既存 archive が v2 root を所有）
- verifier archive: `groth16_bls12381`（変更なし、v2/prover root を持たない）
- status: EXPERIMENTAL / NOT PRODUCTION-APPROVED / NOT AUDITED

## C ABI シグネチャ

`docs/groth16-bls12381.h` に追加した宣言:

```c
int rustcrypto_groth16_bls12381_v2_setup(
    const uint8_t *circuit, size_t circuit_len,
    rustcrypto_groth16_bls12381_random_cb random,
    uint8_t *key, size_t key_cap, size_t *key_len,
    uint8_t *vk, size_t vk_cap, size_t *vk_len);

int rustcrypto_groth16_bls12381_v2_prove(
    const uint8_t *circuit, size_t circuit_len,
    const uint8_t *key, size_t key_len,
    const uint8_t *public_inputs, size_t public_len,
    const uint8_t *witness, size_t witness_len,
    rustcrypto_groth16_bls12381_random_cb random,
    uint8_t *proof, size_t proof_cap);
```

乱数 callback は revision-1 と同じ
`typedef int (*rustcrypto_groth16_bls12381_random_cb)(uint8_t *, size_t)`。
要求された長さ（32 bytes seed）をすべて埋めて `0` を返すこと。OS getrandom /
Web Crypto など CSPRNG を使い、固定 seed、時刻、`Math.random` は禁止する。
callback が NULL または非 0 を返した場合は `RANDOM_FAILED` で fail closed。

## wire format

| 要素 | format |
|---|---|
| circuit | canonical `RCCIRB2`（magic `"RCCIRB2"` + NUL 8 byte、SHA-256 digest は v2 domain） |
| proving key | `RCG16B2K`（v1 `RCG16B1K` と別 magic、hash profile id/revision と v2 digest を保持） |
| verifying key | 既存 `RCG16B1V`（変更なし） |
| proof | 既存 `RCG16B1P` 276 bytes（変更なし） |
| public/witness | canonical 32-byte big-endian BLS12-381 `Fr` の連結 |

proof/VK envelope が v1 と共通なので、v2 の proof/VK は既存
`rustcrypto_groth16_bls12381_verify` で検証できる。v2 専用の verifier C ABI は
追加していない。

## 所有権・buffer 規約

- すべて caller-owned buffer。Rust は入力 slice を借用し、出力 buffer に書くだけ。
- Rust 確保メモリの所有権を caller に渡さない。解放関数も追加しない。
- `catch_unwind` で panic を ABI 境界に漏らさない。
- `v2_prove` は成功時のみ 276-byte proof を書き、失敗時に部分 proof を残さない。
- `v2_setup` は revision-1 と同じく、容量不足でも required length を
  `*key_len` / `*vk_len` に書いてから `OUTPUT_TOO_SHORT` を返す。retry は
  fresh setup で行う。
- witness は `AssignedV2` / `WipeAssignment` の既存 drop 経路で zeroize される。
- 入力 buffer は overlap しないこと（C ABI の一般契約）。

## 入力上限と検証

| 項目 | 上限/検証 | 失敗 status |
|---|---|---|
| circuit bytes | `MAX_CIRCUIT_BYTES` (65536) 以下、canonical parse、trailing bytes 拒否 | `INVALID_CIRCUIT_DATA` (25) |
| proving key | `MAX_KEY_BYTES` (16 MiB) 以下、magic/codec/profile/revision/digest/circuit 一致 | 25 / 27 / 32 |
| public inputs | `MAX_INPUTS * 32` 以下、長さは `public_count * 32` と一致 | 25 / `INVALID_LENGTH` (9) |
| witness | `MAX_INPUTS * 32` 以下、長さは `private_count * 32` と一致 | 25 / 9 |
| proof output | 276 bytes 以上 | `OUTPUT_TOO_SHORT` (2) / `NULL_OUTPUT` (1) |
| key/VK output | cap 不足時は required length を書いて拒否 | `OUTPUT_TOO_SHORT` (2) |
| null + non-zero length | 入力 pointer | `NULL_INPUT_WITH_DATA` (3) |
| null length out / output | pointer | `NULL_OUTPUT` (1) |
| entropy | callback NULL/失敗 | `RANDOM_FAILED` (19) |
| panic | ABI 境界 | `PANIC` (-1) |

setup の `key_len` / `vk_len` が NULL の場合は、circuit parse より前に
`NULL_OUTPUT` を返す。`v2_prove` は長さ上限を最初に確認し、circuit → key →
public → witness → output の順に pointer/長さを検証する。

## status mapping（v1 と同じ意味）

- `0 RUSTCRYPTO_OK`: 成功。
- `1 NULL_OUTPUT`: 必須出力 pointer（length out を含む）が NULL。
- `2 OUTPUT_TOO_SHORT`: 出力 cap 不足。setup は required length を書き込む。
- `3 NULL_INPUT_WITH_DATA`: 長さ非 0 の入力 pointer が NULL。
- `8 VERIFICATION_FAILED`: witness が制約を満たさない、または proof が不正。
- `9 INVALID_LENGTH`: field/input 長が契約と不一致。
- `15 INVALID_PARAMETER`: 既存 prepared-key 契約用（v2 root では未使用）。
- `19 RANDOM_FAILED`: entropy callback 不在/失敗。
- `23 INVALID_VERIFYING_KEY`: verifier の VK/proof binding 不一致。
- `24 INVALID_PUBLIC_INPUT_COUNT`: verifier の public input 数不一致。
- `25 INVALID_CIRCUIT_DATA`: parse/長さ/key magic/digest など一般不正。
- `26 INVALID_WITNESS`: witness 変換/assignment 不正。
- `27 UNSUPPORTED_PROFILE`: hash profile id/revision 不一致。
- `28 RESOURCE_LIMIT`: 制約上限超過。
- `32 VERSION_MISMATCH`: key codec version、circuit digest 不一致。
- `-1 PANIC`: `catch_unwind` が panic を捕捉。

## archive ownership

`rustcrypto-ffi/tools/archives.json` の `groth16_bls12381_prover` に次を追加した。

```text
src/groth16_bls12381_prover_v2.rs
src/groth16_bls12381_hash.rs
src/groth16_circuit_v2.rs
```

これにより v2 C ABI root は既存 prover archive が所有し、新 archive は作らない。
`groth16_bls12381`（verifier）entry は変更していない。

release staging（`full,groth16-bls12381-hash`）で split した結果:

```text
groth16_bls12381 symbols:
  rustcrypto_groth16_bls12381_codec_version
  rustcrypto_groth16_bls12381_profile_id
  rustcrypto_groth16_bls12381_proof_validate
  rustcrypto_groth16_bls12381_verify
  rustcrypto_groth16_bls12381_vk_digest
  rustcrypto_groth16_bls12381_vk_validate

groth16_bls12381_prover symbols:
  rustcrypto_groth16_bls12381_key_prepare
  rustcrypto_groth16_bls12381_key_release
  rustcrypto_groth16_bls12381_prove
  rustcrypto_groth16_bls12381_prove_prepared
  rustcrypto_groth16_bls12381_setup
  rustcrypto_groth16_bls12381_v2_prove
  rustcrypto_groth16_bls12381_v2_setup

groth16_bls12381_prover dependencies: common, groth16_bls12381
```

verifier archive は v2/prover root を含まず、prover archive が verifier archive
に依存する既存 link order を維持している。

## テスト

`rustcrypto-ffi/tests/groth16_bls12381_v2_ffi.rs` を追加した。Poseidon v2
circuit を `CircuitV2` で構築し、v2 setup C ABI → v2 prove C ABI → 既存
`rustcrypto_groth16_bls12381_verify` の cross-ABI 経路を検証する。

実行コマンドと結果（2026-12-11、linux-x86_64）:

```sh
cd /application/rustcrypto-ffi
cargo test --locked --no-default-features --features groth16-bls12381-hash \
  --test groth16_bls12381_v2_ffi
# test result: ok. 5 passed; 0 failed; 1 ignored

cargo test --locked --no-default-features --features groth16-bls12381-hash \
  --lib groth16_bls12381_prover_v2
# test result: ok. 5 passed; 0 failed; 0 ignored; 56 filtered out (128.22s)

cargo check --locked --lib
# Finished `dev` profile ...（warning なし）

python3 tools/build_archives.py --target linux-x86_64 --profile release --check-only
# check-only: all archive boundary invariants hold
```

`--check-only` は既定の `target/release/librust_crypto_ffi.a` を読む。v2 root を
含む staging が必要なため、事前に次を実行した。

```sh
cargo build --locked --release --lib --features full,groth16-bls12381-hash
```

`full` のみ、または `groth16-bls12381-prover` のみの staging では v2 root が
存在せず、optional な prover archive が absent 扱いになる。この場合は
`full,groth16-bls12381-hash` で release staticlib を作り直すのが前提。

追加テストの範囲:

- v2 setup/prove 成功と、既存 verifier による cross-ABI 検証。
- setup の short key/VK cap で required length が書かれること。
- setup/prove の NULL pointer、0/過大長、output cap 不足、entropy 不在。
- 別 circuit への key 再利用、key の codec/profile/revision/digest/magic 改変。
- proof body 改変、wrong public input。
- Merkle32 full roundtrip は 7,584 constraints のため `#[ignore]`。既定 suite は
  Poseidon のみで、release check を含めて過度に長くならないようにしている。

## 非主張

- Nim / FFI wrapper / archives の consumer 統合 / Browser WASM / ICP / WASI は
  未実装。C ABI と archive 所有権の追加まで。
- revision-1 の意味、proof/VK wire、既存 v1 setup/prove の挙動は変更していない。
- 本番利用、第三者監査、trusted-setup ceremony、key provenance、strict 128-bit
  安全性を主張しない。setup は development single-party 操作。
- 単一 `Fr` digest を strict 128-bit と表示しない。Merkle/PRF/資産移行の完成を
  意味しない。
