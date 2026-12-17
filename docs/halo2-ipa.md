# Halo2 IPA（BN254 / IPA-BGH19 / Blake2b、trusted setup 不要）

> **DEPRECATED — legacy opt-in only（0.4.0 Stage C で標準 bundle / `full` から除外済み）。**
> BN254 Halo2 IPA は pairing-free でも BN254 G1 DLP 依存であり、廃止対象の legacy
> profile である。新規資産の発行・支出認可に使用しない。標準 default bundle に
> `halo2_ipa` archive は含まれない。0.4.0 以降は明示 opt-in が必要:
> Cargo `full,bn254-legacy` / `minimal,bn254-legacy`、Nim
> `-d:rustcryptoBn254Legacy` + `nimble fetchRustFfiBn254Legacy`、または
> `rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz`（+ `.sha256`）。
> define なしの直接 import は compile-time fail closed、archive 欠落は link fail closed
> で silent fallback しない。opt-in 時の既存 API / wire の意味は不変。
> 旧 proof / VK / PK / params / SRS の再利用・変換・cast は禁止し、旧 proof の検証成功は
> 履歴互換のみで新規認可の根拠にしない。移行先は **Pasta / Zakura（Vesta IPA）** を
> 優先し、次に **Goldilocks / Plonky3**。**Groth16/BLS12-381** は experimental /
> opt-in fallback であり、BN254 からの暗黙移行はない。0.4.x は migration window で、
> Stage D は未完了（earliest 0.5.0、consumer 移行 evidence 後）。詳細は
> [v0.4.0 release notes](releases/v0.4.0.md)、
> [migration guide](migration-bn254-field-profiles.md)、
> [ADR-0114](adr/ADR-0114-migration-priority.md) を参照する。

> **テスト基盤の注記（ADR-0126）:** 本書の Node WASI / Node `WebAssembly` /
> wasm-bindgen / Chromium Worker / Playwright / PocketIC の実行手順・結果・測定値は、
> 記録時点の歴史的証跡であり、現在のテスト実行経路・継続保証としては superseded
> である。JS テスト基盤は廃止され、現在の検証は Native Nim tests、Wasmer/WASI
> （対応範囲は capability table）、Bare Wasm build/link validation only で行う。
> Wasmer/WASI は Browser / Web Crypto / ICP host API の実行を保証しない。現在の
> 手順は [test-platform-runbook.md](engineering/test-platform-runbook.md)、対応は
> [wasi-capability-table.md](engineering/wasi-capability-table.md) を参照する。

Module: `rustcrypto/algorithm/halo2_ipa`（marker type `Halo2IpaBn254`）

Rust core:

- `rustcrypto-ffi/src/halo2_ipa.rs` — 組み込み回路レジストリ、C ABI、wire format、検証キャッシュ
- `rustcrypto-ffi/src/halo2_ipa_registry.rs` — 外部回路のコンパイル時 adapter
- `rustcrypto-ffi/src/poseidon2_halo2.rs` — Poseidon2 gate / chip / hash 回路
- `rustcrypto-ffi/src/poseidon1_halo2.rs` — Poseidon1 gate（比較デモ）

このドキュメントは、Halo2 のうち **transparent IPA / BN254 プロファイル**だけを扱う。
KZG / SHPLONK を使う Halo2 プロファイルは [`halo2-kzg.md`](halo2-kzg.md) を参照する。
Halo2 は単一の証明形式ではない。本モジュールは次の 1 プロファイルだけを実装し、
Zcash `halo2_proofs` の Pasta/IPA、Poseidon transcript、EVM/Keccak transcript、
gnark PLONK は異なる形式として拒否する。

> **未監査・非保証。** `halo2-axiom` / `halo2curves` は本プロジェクトによる監査を
> 受けていない。本ドキュメントの性能値・テスト結果は資産用途の安全性保証ではない。

## 目次

- [このモジュールでできること](#このモジュールでできること)
- [正規プロファイル](#正規プロファイル)
- [回路レジストリと回路 ID](#回路レジストリと回路-id)
- [API](#api)
- [外部回路のコンパイル時登録（generic adapter）](#外部回路のコンパイル時登録generic-adapter)
- [Poseidon2 Halo2 gate / Chip](#poseidon2-halo2-gate--chip)
- [IPA params artifact と検証キャッシュ](#ipa-params-artifact-と検証キャッシュ)
- [Wire format](#wire-format)
- [外部回路の例（ChainCircuit）と wasm / Browser / ICP](#外部回路の例chaincircuitと-wasm--browser--icp)
- [Browser Web Worker（Poseidon2 / cubic）](#browser-web-workerposeidon2--cubic)
- [codec 堅牢性テスト](#codec-堅牢性テスト)
- [内部セキュリティレビューと対応状況](#内部セキュリティレビューと対応状況)
- [ベンチマーク](#ベンチマーク)
- [Fixture とテスト](#fixture-とテスト)
- [Target support / build notes](#target-support--build-notes)
- [セキュリティノート](#セキュリティノート)
- [未対応と明示的なギャップ](#未対応と明示的なギャップ)
- [再現コマンド](#再現コマンド)

## このモジュールでできること

| できること | API / 実装 |
|---|---|
| BN254 / IPA proof の検証（乱数・SRS 不要） | `Halo2IpaBn254.verify` / `verifyPinned`、C ABI `rustcrypto_halo2_ipa_bn254_verify*` |
| 承認済み回路の keygen / prove | `prepare` / `prove`、C ABI `rustcrypto_halo2_ipa_bn254_prepare` / `prove` |
| cubic デモ回路（`y = x^3 + x + 5`） | circuit id `1` |
| 任意 arity `0..=12` の Poseidon2 hash 回路（3 入力は arity 3） | circuit id `0x100 + arity`（3 入力は `0x103`） |
| Poseidon2 を秘密入力の部品として使う | `Poseidon2Chip`（instance 列は触らない） |
| アプリ定義回路をコンパイル時に登録 | `halo2_ipa_registry` の `ApprovedCircuit` / `CircuitProfile`、export macro |
| 公開 params artifact の生成・検証付きロード | `halo2-ipa-params-artifact*` feature、`halo2_ipa_params` |
| verify-only 配布（prover / keygen を除外） | feature `halo2-ipa-verify-only` |
| native / `wasm32-wasip1` / `wasm32-unknown-unknown` / Browser Worker / ICP canister | 旧記録: Rust / Nim / wasm / PocketIC で実行済み（historical / superseded by ADR-0126。現在の実行保証ではない） |

できないこと・提供しないもの:

- 任意の回路記述子、Noir frontend、実行時の回路コードロード。
- 一般的な R1CS frontend や資産固有の Note / 台帳ロジック。
- canister 内での proving / keygen（ICP は verify-only）。
- 外部監査済みの安全性保証。

## 正規プロファイル

| 項目 | 値 |
|---|---|
| 実装 | `halo2-axiom` 0.5.3（vendored。KZG プロファイルと同じコピー） |
| 曲線 / 体 | BN254、`G1Affine`、スカラー体 `Fr` |
| 多項式コミットメント | IPA（`ParamsIPA`, `IPACommitmentScheme`） |
| マルチオープン | BGH19（`ProverIPA` / `VerifierIPA`） |
| Fiat-Shamir | halo2 `Blake2bRead` / `Blake2bWrite` |
| プロトコル符号化 | 本モジュール独自のバイナリ列（bincode 不使用） |
| トラステッドセットアップ | **不要**（transparent） |

### トラステッドセットアップなし

`ParamsIPA::new(k)` が `hash_to_curve("Halo2-Parameters")` により生成元集合を
決定的に導出する。SRS セレモニーも、呼び出し側が用意する生成元も存在しない。
パラメータは `k` から再生成できるため、**proof / VK / PK の wire format には
含めない**。

承認済み `k` の params をオフライン生成した **公開 artifact** として配布できる。
artifact は curve / profile / derivation revision / `k` / codec version / length /
SHA-256 を固定し、runtime では検証してロードする。feature 無効・未対応 `k`・
検証失敗時は `ParamsIPA::new(k)` へフォールバックする（strict mode では
fail closed）。詳細は
[「IPA params artifact と検証キャッシュ」](#ipa-params-artifact-と検証キャッシュ)。

検証時は VK ヘッダの `k` から params を得る。乱数・ファイル・時計・ネットワークは
使わない。`ParamsIPA` は `Rc` 共有の bounded multi-`k` キャッシュに保持し、
warm path では clone / 再生成しない。

## 回路レジストリと回路 ID

`VerifyingKey::read` / `ProvingKey::read` は具体的な `Circuit` 型を要求するため、
本モジュールは `u32` の **承認済み回路レジストリ** を持つ。すべての回路が同じ
VK / PK / proof / instances envelope を使う。回路 ID によって magic や wire
format を切り替えることはない。

| `circuit_id` | 定数 | 回路 | 形状 |
|---:|---|---|---|
| 1 | `HALO2_IPA_BN254_CIRCUIT_CUBIC` | advice 1 列・instance 1 列・selector 1 個。ゲート `x^3 + x + 5 - y == 0`。witness `x`（32 バイト）、公開入力 `y`（1 列 1 値）。`4 <= k <= 16` | 1 列 1 値 |
| `0x100 + n`（`n = 0..=12`） | `HALO2_IPA_BN254_CIRCUIT_POSEIDON2_HASH_BASE` | 同じ `Poseidon2HashCircuit` を **固定 `n` 入力**で登録した任意 arity 回路。witness は `n` 個の canonical BE `Fr`（`32 * n` バイト、`n = 0` は 0 バイト）、公開入力は 1 列 `n + 1` 値 `[digest, input0, .., input_{n-1}]` | 1 列 `n + 1` 値 |
| `>= 0x1_0000` | `HALO2_IPA_EXTERNAL_CIRCUIT_ID_BASE` 以上 | `halo2_ipa_registry` にコンパイル時登録された外部回路。形状は `CircuitProfile` が定義する（複数列可） | profile 依存 |

- 3 入力 Poseidon2 hash は arity 3 の `0x103` だけを使う。
  固定 3 入力専用の別 ID `2` は**廃止済みの予約 ID**であり、`prepare` / `parse` /
  `prove` は `2` を拒否する。専用定数・専用 helper・専用 fixture は存在しない。
- `poseidon2_arity(circuit_id)` は `BASE + n` を `n`、それ以外を `None` として返す。
- 外部回路 ID の下限は `HALO2_IPA_EXTERNAL_CIRCUIT_ID_BASE = 0x1_0000`。
  組み込み ID（`1`, `0x100 + 0..=12`）より大きいため、外部 adapter が組み込み回路を
  shadow することはない。外部回路の `CircuitProfile::circuit_version` は
  アプリ側の回路改訂を表す独立した値として維持する。
- 最小 `k` の規則（任意 arity）: `hash_circuit_rows(n)` は 1 permutation あたり
  65 行に sponge の長さ IV 行 1 行を加えた `65 * permutations + 1`
  （permutation 数は rate 3 の sponge framing で決まる）。Halo2 は blinding 用に
  `5 + 1 = 6` 行を予約するため、`2^k - 6 >= hash_circuit_rows(n)` を満たす最小の
  `k` を採用する。実際には arity `0..=3` は `k = 7`、`4..=9` は `k = 8`、
  `10..=12` は `k = 9` になる（Rust の `poseidon2_arity_min_k` と Nim の
  `poseidon2HashMinK` が同じ規則を計算する）。
- 回路の追加は **Rust ソース変更 + レビュー**を必須とする。入力バイト列から
  任意の回路コードをロードすることはない。
- `circuit_id` が未知、または予約 ID `2` の場合は `INVALID_CIRCUIT_DATA`
  （`prepare` では `INVALID_PARAMETER`）を返す。

### VK pinning は承認済み artifact の必須条件

本モジュールが行うのは構造検証と証明検証だけである。**解析結果（magic・
circuit id・内部 VK）は承認済み artifact の認可境界ではない。** 同じ envelope
形式のまま別の VK を差し替えることはできるため、承認済み VK の SHA-256 digest を
呼び出し側で pin し、`verify_pinned` / Nim `verifyPinned` を使うことを必須とする。

```c
int rustcrypto_halo2_ipa_bn254_verify_pinned(
    const uint8_t *vk_ptr, size_t vk_len,
    const uint8_t *vk_sha256_ptr, size_t vk_sha256_len,  /* exactly 32 bytes */
    const uint8_t *proof_ptr, size_t proof_len,
    const uint8_t *instances_ptr, size_t instances_len);

int rustcrypto_halo2_ipa_bn254_vk_validate_pinned(
    const uint8_t *vk_ptr, size_t vk_len,
    const uint8_t *vk_sha256_ptr, size_t vk_sha256_len);
```

- 定数: `HALO2_IPA_BN254_VK_DIGEST_LEN = 32`（SHA-256）。Rust helper
  `halo2_ipa::vk_sha256(vk: &[u8]) -> [u8; 32]` は fixture / CI / 配布物の
  pin 生成に使える（`halo2_ipa_registry::key_digest` / `vk_digest` と同じ値）。
- digest は**完全な canonical VK envelope**（magic・`circuit_id`・`k`・payload
  長・payload 全体）を被覆する。digest の照合は VK parse と `ParamsIPA` 生成より
  **前**に行う。不一致は `INVALID_VERIFYING_KEY` (23)。したがって未承認 VK で
  params 生成コストを強制できない。
- digest 長が 32 以外（0, 31, 33 など）は `INVALID_LENGTH` (9)、32 バイト長で
  NULL ポインタは `NULL_INPUT_WITH_DATA` (3)。比較は 32 バイトの早期終了なし比較。
  すべて `catch_unwind` 内で実行する。
- `verify_pinned` は digest 一致後に通常の `verify` 経路（VK の構造検証、
  instance 形状、transcript 全消費）を実行する。`vk_validate_pinned` は digest
  一致後に構造検証だけを行う。
- **unpinned `verify` / `vk_validate` は低レベル関数であり、呼び出し側が渡した
  VK を信頼する。** 承認済み artifact の検証には使わない。pin する digest は
  アプリケーションが独立に配布・固定した承認済み VK のものでなければならない。
- magic や構造検証の成功だけで VK を自動承認してはならない。

Nim の type-first API:

0.4.0 以降、直接 import には `-d:rustcryptoBn254Legacy` と legacy asset
（`nimble fetchRustFfiBn254Legacy`）が必要である。以下の例は legacy opt-in 構成を
前提とする。

```nim
# 例: nim c -d:rustcryptoBn254Legacy ...
import rustcrypto/algorithm/halo2_ipa

# 承認済み VK envelope の SHA-256 を独立に固定する（32 bytes）。
const ApprovedVkSha256: array[Halo2IpaBn254VkDigestLen, byte] = [ ... ]

# 構造検証 + digest 一致。不一致は RustCryptoErrInvalidVerifyingKey。
if not Halo2IpaBn254.validateVerifyingKeyPinned(vk, ApprovedVkSha256):
  raise newException(ValueError, "unapproved VK")

# 承認済み VK に対する証明検証（secure path）。
if Halo2IpaBn254.verifyPinned(vk, ApprovedVkSha256, proof, instances):
  echo "valid"
```

`verifyPinned` は digest 不一致を `RustCryptoErrInvalidVerifyingKey` として
raise し、構造は正しいが proof が無効な場合だけ `false` を返す。
`validateVerifyingKeyPinned` は不一致で `false` を返す。digest 長が 32 でない
場合は Nim 側で `ValueError`（validator は `false`）。

## API

### C ABI

```c
int rustcrypto_halo2_ipa_bn254_prepare(
    uint32_t circuit_id, uint32_t k,
    uint8_t *vk_out, size_t vk_cap, size_t *vk_len,
    uint8_t *pk_out, size_t pk_cap, size_t *pk_len);

int rustcrypto_halo2_ipa_bn254_prove(
    const uint8_t *pk_ptr, size_t pk_len,
    const uint8_t *witness_ptr, size_t witness_len,
    const uint8_t *instances_ptr, size_t instances_len,
    uint8_t *proof_out, size_t proof_cap, size_t *proof_len);

int rustcrypto_halo2_ipa_bn254_verify(
    const uint8_t *vk_ptr, size_t vk_len,
    const uint8_t *proof_ptr, size_t proof_len,
    const uint8_t *instances_ptr, size_t instances_len);

/* Secure path: vk_sha256 is exactly 32 bytes (HALO2_IPA_BN254_VK_DIGEST_LEN) */
int rustcrypto_halo2_ipa_bn254_verify_pinned(
    const uint8_t *vk_ptr, size_t vk_len,
    const uint8_t *vk_sha256_ptr, size_t vk_sha256_len,
    const uint8_t *proof_ptr, size_t proof_len,
    const uint8_t *instances_ptr, size_t instances_len);

int rustcrypto_halo2_ipa_bn254_vk_validate(const uint8_t *vk, size_t len);
int rustcrypto_halo2_ipa_bn254_vk_validate_pinned(
    const uint8_t *vk, size_t len,
    const uint8_t *vk_sha256, size_t vk_sha256_len);
int rustcrypto_halo2_ipa_bn254_pk_validate(const uint8_t *pk, size_t len);
int rustcrypto_halo2_ipa_bn254_proof_validate(const uint8_t *proof, size_t len);
int rustcrypto_halo2_ipa_bn254_instances_validate(const uint8_t *instances, size_t len);
```

- `prepare`: `k` と `circuit_id` を検証し、決定的に params を導出して VK/PK を
  keygen し、canonical envelope で書き出す。乱数は使わない。cubic は
  `4 <= k <= 16`、任意 arity (`BASE + n`) は `2^k - 6 >= hash_circuit_rows(n)` を
  要求し、不足する `k` は `INVALID_PARAMETER` で拒否する。keygen は登録済み
  arity の `Poseidon2HashCircuit::new(&vec![Fr::from(0); arity])` を使う
  （`Default` の 0 入力では fixed 列が変わるため使わない）。`arity = 0` は
  空 vector で keygen する。予約 ID `2` は拒否する。
- `prove`: PK ヘッダの `circuit_id` を先に読み、回路ごとの witness 長
  （id 1 は 32 バイト、`BASE + n` は `32 * n` バイト）と公開入力を検査する。
  - id 1: `y == x^3 + x + 5`。
  - `BASE + n`: witness の入力が公開入力 `input0..` と一致し、
    `digest == poseidon2_halo2::hash_output(&inputs)` であることを検査する。
  - `n = 0` の witness は 0 バイトで、**NULL ポインタと長さ 0 を受け付ける**
    （長さが非 0 なら拒否する）。

  公開入力と witness が食い違う場合は証明を生成せず `INVALID_PARAMETER`
  （形状不一致は `INVALID_PUBLIC_INPUT_COUNT`）を返す。証明は OS CSPRNG
  （`rand_core::OsRng`）で生成する。
- `verify`: VK envelope を毎回構造検証し、complete VK SHA-256 で bounded
  prepared-VK キャッシュを引く（命中時は `VerifyingKey::read` を省略）。
  `circuit_id` に対応する公開入力形状（1 値、または `arity + 1` 値）を検査し、
  `Rc` 共有の multi-`k` params キャッシュから params を得て、proof transcript を
  **末尾バイトまで消費**したことを確認して `SingleStrategy`
  （乱数を要求しない単一証明検証）で判定する。VK キャッシュへの挿入は検証成功後
  だけ行い、失敗 proof では挿入しない。
  **低レベル関数であり、呼び出し側が渡した VK を信頼する。**
- `verify_pinned`: `vk_sha256`（32 バイト）と complete VK envelope の SHA-256 を
  params 生成前に比較し、一致した場合だけ上記 `verify` 経路を実行する。
  不一致は `INVALID_VERIFYING_KEY`。**承認済み artifact にはこちらを使う。**
- `*_validate`: 安価な構造検証。VK/PK はレジストリ回路によるデコードまで行う。
  proof は envelope（magic・長さ・末尾バイト）を、instances は全要素の
  canonical `Fr` と単一列形状（1..=13 値 = arity `0..=12` の `arity + 1`）を
  検査する。circuit id を受け取らないため、回路固有の値数一致は `verify` が行う。

### Rust core API

Rust から直接使う場合の正規名:

- `generate_key_material(circuit_id, k)` / `generate_poseidon2_arity_key_material(arity, k)`:
  決定的な keygen。返る VK/PK は canonical envelope。
- `prove_with_rng(pk, witness, instance, rng)`（cubic）/
  `prove_poseidon2_arity_with_rng(pk, inputs, digest, rng)`（Poseidon2）:
  証明生成。Poseidon2 の arity は PK ヘッダの circuit id から決まる。
- `encode_proof` / `encode_instances`: proof / instances の canonical envelope。
- `vk_sha256(vk)` / `params_digest(k)`: pin 用 digest。
- registry の envelope 処理は、組み込み回路と外部回路で共有する単一 codec
  （core の `parse_key_envelope` / `encode_vk_envelope` / `encode_pk_envelope` /
  `decode_vk_payload_with_circuit`）を再利用し、VK/PK envelope の parse / encode
  を重複実装しない。registry の `parse_vk` / `parse_pk` は profile 検証を加える
  内部関数である。
- 型付き registry API は `prepare::<C>` / `prove::<C>` / `verify::<C>` /
  `validate_vk::<C>` / `validate_pk::<C>` / `validate_instances::<C>`。

### Nim の type-first API

```nim
import rustcrypto/algorithm/halo2_ipa

# circuit 1: y = x^3 + x + 5
let (vk, pk) = Halo2IpaBn254.prepare(Halo2IpaBn254CircuitCubic, 8)
let instances = Halo2IpaBn254.encodePublicInstances([y])
let proof = Halo2IpaBn254.prove(pk, witnessBytes, instances)

# Poseidon2 arity 3 (circuit id 0x103): 3-input hash
let (vk3, pk3) = Halo2IpaBn254.preparePoseidon2Hash(3, 8)
let instances3 = encodePoseidon2HashInstances([input0, input1, input2], digest)
let proof3 = Halo2IpaBn254.provePoseidon2Hash(pk3, [input0, input1, input2], digest)

# arbitrary arity 0..=12: circuit id = BASE + arity
let (vk4, pk4) = Halo2IpaBn254.preparePoseidon2Hash(4, 8)  # min k = 8
let instances4 = encodePoseidon2HashInstances(inputs4, digest4)
let proof4 = Halo2IpaBn254.provePoseidon2Hash(pk4, inputs4, digest4)

if Halo2IpaBn254.verify(vk4, proof4, instances4):
  echo "valid for this profile and key"

# 承認済み artifact の secure path（VK envelope の SHA-256 を独立に pin）
const ApprovedVkSha256 = [ ... ]  # exactly 32 bytes
if Halo2IpaBn254.verifyPinned(vk4, ApprovedVkSha256, proof4, instances4):
  echo "valid against the approved VK"
```

`prepare` は `(verifyingKey, provingKey)`、`prove` は `seq[byte]`、
`verify` / `verifyPinned` は `bool` を返す。`prove` は PK ヘッダの circuit id から
witness 長を決める（id 1 = 32 バイト、`BASE + n` = `32 * n` バイト）。
`preparePoseidon2Hash` は `arity` と最小 `k` を検証し、`provePoseidon2Hash` は
入力の連結を witness、`[digest, inputs...]` を公開入力として `prove` に渡す。
`poseidon2HashCircuitId` / `poseidon2HashMinK` で id と最小 `k` を取得できる。
`validateVerifyingKey` / `validateProvingKey` / `validateProof` /
`validatePublicInstances` も同様に `bool` を返す。

`verify` は低レベル関数であり caller VK を信頼する。`verifyPinned` /
`validateVerifyingKeyPinned` は complete VK envelope の SHA-256
（`Halo2IpaBn254VkDigestLen = 32` バイト）を照合する secure path である。
digest 不一致は `verifyPinned` では `RustCryptoErrInvalidVerifyingKey` を
raise し、validator では `false` を返す。digest 長が 32 でない場合は
Nim 側で `ValueError`（validator は `false`）。

#### prepare / prove の C ABI 二重呼び出しと one-shot キャッシュ

Nim の `Halo2IpaBn254.prepare` / `prove` は、出力バッファの必要サイズを
取得する呼び出しと本体の呼び出しで、C ABI を 2 回呼ぶ。Rust 側
（`halo2_ipa.rs`）は thread-local の one-shot キャッシュを持ち、1 回目の
keygen / 証明生成の結果を 2 回目が再利用する。

- `prepare`: keygen は 1 回だけ。サイズ取得と本体で同じ VK/PK を返す。
  出力不足で再試行した場合もキャッシュを再利用する。
- `prove`: 証明生成（と `OsRng` の消費）は 1 回だけ。サイズ取得と本体で
  同じ proof を返す。
- キャッシュの再利用条件は、`prepare` では `circuit_id` / `k`、`prove` では
  PK / witness / instances の一致である。異なる statement には流用せず、
  異なる入力では再生成する（古い証明を返さないことをテストで確認）。
- キャッシュは**メモリ上だけの one-shot であり、trusted SRS ではない**。
  params は従来どおり `k` から決定的に再生成され、このキャッシュは
  keygen / 証明生成の重複を避けるためだけのものである。プロセスをまたいで
  永続化しない。
- `CachedProof` は保持する `witness_bytes` / `instances_bytes` / `pk_bytes` を
  `Drop` で `zeroize` する。成功時の消費、別 statement による置換、
  short-output 再試行の保持、thread 終了時の破棄のいずれでも、解放前に
  ゼロ化される（組み込み C ABI と registry adapter の両方）。証拠となる
  witness は sizing 呼び出しと本体呼び出しの間だけ thread-local に残る。

### エラーステータス

`RUSTCRYPTO_OK = 0` 以外はすべてエラー。主に使う値:

| 名前 | 値 | 意味 |
|---|---:|---|
| `RUSTCRYPTO_ERR_NULL_OUTPUT` | 1 | 出力ポインタ（または長さポインタ）が NULL |
| `RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT` | 2 | 出力バッファ不足（`*out_len` に必要サイズを設定） |
| `RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA` | 3 | 長さ > 0 なのにポインタが NULL |
| `RUSTCRYPTO_ERR_VERIFICATION_FAILED` | 8 | 構造は正しいが証明が不正 |
| `RUSTCRYPTO_ERR_INVALID_LENGTH` | 9 | 長さ不正・magic 不一致・末尾バイト |
| `RUSTCRYPTO_ERR_INVALID_PARAMETER` | 15 | 不正な `k` / `circuit_id`、witness と公開入力の不一致 |
| `RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT` | 20 | 非 canonical な `Fr` |
| `RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT` | 22 | proof の magic / 長さ / transcript 構造が不正 |
| `RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY` | 23 | VK の magic / 内部構造 / 内部 `k` が不正、または pinned digest 不一致 |
| `RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT` | 24 | 列数・値数が回路と不一致 |
| `RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA` | 25 | PK または未知・予約済みの `circuit_id` が不正 |
| `RUSTCRYPTO_ERR_PANIC` | -1 | `catch_unwind` が panic を捕捉（FFI 外へは出さない） |

## 外部回路のコンパイル時登録（generic adapter）

外部 crate が独自の Halo2 IPA / BN254 回路を、`rustcrypto-ffi` のソースを
書き換えずに登録できる。実装は
`rustcrypto-ffi/src/halo2_ipa_registry.rs`、最小例は
`examples/halo2-ipa-external-circuit/` である。

- `CircuitProfile`: circuit id / version、witness 長、公開 instance 列ごとの
  値数、`k` の範囲、VK/PK/proof の上限。
- `ApprovedCircuit`: `Circuit<Fr, Params = ()> + Default + Clone + 'static` に
  `profile()` と `from_witness(&[u8])` を加えた trait。
- 型付き API: `prepare::<C>(k)`、`prove::<C>` / `prove_with_rng::<C>`、
  `verify::<C>`、`validate_vk::<C>` / `validate_pk::<C>` /
  `validate_instances::<C>`、`validate_proof`。
- pin 用 digest: `key_digest` / `vk_digest` / `pk_digest` / `params_digest`。
- 外部回路は組み込み回路と同じ envelope codec を共有する。registry は
  共有 core codec を再利用し、VK/PK envelope の parse / encode を重複実装しない。
- 回路は **コンパイル時に Rust の型として登録**する。実行時に descriptor や
  コードを読み込む経路、未承認 VK を任意に実行する経路は存在しない。

### 回路側の必須契約

`ApprovedCircuit` の実装は次を満たす。

- `type Params = ()`、`type FloorPlanner = SimpleFloorPlanner`。
- `Default` を実装し、`without_witnesses()` が **すべての witnessed instance と
  同じ layout**（同じ advice セル・region・行・selector）を返す。
- layout は witness の値に依存して行数・列数・selector を変えない。
- 行数は profile の `k` に対して `2^k - 6` 以下。
- 公開すると約束した instance セルを `synthesize` 内の
  `layouter.constrain_instance(...)` で witness に束縛する。registry が検査
  できるのは instance 列の **形状**だけであり、意味的な関係は回路の責任で
  ある。
- `from_witness` は `profile().witness_len` バイトだけを decode し、
  index 前に `RUSTCRYPTO_ERR_INVALID_LENGTH` /
  `RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT` を返す。
- 複数の `assign_region` を使う場合、vendored `SimpleFloorPlanner` は各 region を
  同じ開始 row に置くため、呼び出し側が列・行の非重複を保証する。Chip を
  複数回使う場合は 1 つの region 内で明示的な固定 row offset を使う。

### ビルド手順（native / C ABI）

利用側 crate の `Cargo.toml` で `rustcrypto-ffi` を path 依存にし、同じ
vendored `halo2-axiom` を `[patch.crates-io]` で固定する
（`examples/halo2-ipa-external-circuit/Cargo.toml` と同じ）。

```toml
[dependencies]
rustcrypto-ffi = { path = "../../rustcrypto-ffi" }
halo2-axiom = { version = "0.5.3" }

[patch.crates-io]
halo2-axiom = { path = "../../rustcrypto-ffi/third_party/halo2-axiom-0.5.3" }
```

回路型に `ApprovedCircuit` を実装し、次の macro を 1 回呼ぶ。
`prefix` は crate 全体で一意にする。

```rust
rust_crypto_ffi::halo2_ipa_export_circuit!(MyCircuit, my_circuit);
```

生成される C ABI シンボル（`my_circuit` は任意の prefix）:

```text
my_circuit_prepare
my_circuit_prove
my_circuit_verify
my_circuit_vk_validate
my_circuit_pk_validate
my_circuit_proof_validate
my_circuit_instances_validate
```

`prepare` / `prove` は組み込み C ABI と同じ **二重呼び出し**（出力 NULL で
必要長を取得し、次に呼び出し側所有バッファへ書き込む）である。Rust からは
同じ名前の module 関数 `my_circuit::prepare(...)` なども生成される。
panic は `catch_unwind` で境界外に出さない。出力バッファは入力と重複させない。

### verify-only consumer

検証だけを配布する場合は `halo2_ipa_export_circuit_verifier!` を使い、
`rustcrypto-ffi` の `halo2-ipa-verify-only` feature を有効にする。

```toml
rustcrypto-ffi = { path = "../../rustcrypto-ffi", features = ["halo2-ipa-verify-only"] }
```

この macro は `verify` / `vk_validate` / `proof_validate` /
`instances_validate` だけを export し、keygen と prover のシンボルを含めない。
組み込み C ABI の `verify_pinned` / `vk_validate_pinned` は verify-only ビルドでも
export される（prover を含まない）。検証経路は RNG・秘密入力・prover を必要と
しない。

### wasm consumer

外部回路も組み込み回路と同じ VK/PK/proof/instances 形式を使う。
`wasm32-unknown-unknown` / `wasm32-wasip1` 向けに staticlib / cdylib を
ビルドする場合も、登録できるのは **その crate のソースに現れる型だけ**である。
wasm 側で `verify` を呼ぶ consumer は verifier-only macro と
`halo2-ipa-verify-only` を使い、`prepare` / `prove` を含めない。browser の
prove を行う場合は prover 入りのビルドと CSPRNG（`OsRng` 相当）が必要で、
`panic = "abort"` ターゲットでは `catch_unwind` が機能しない点に注意する。

### pin 必須項目

利用側は prove / verify の前に次を固定し、artifact 差し替えを検出する。

| 項目 | 取得元 | 用途 |
|---|---|---|
| `circuit_id` | `CircuitProfile::circuit_id`（`>= 0x1_0000`） | 鍵 envelope の id と一致を強制 |
| `circuit_version` | `CircuitProfile::circuit_version` | アプリ側の回路改訂の pin |
| schema | `witness_len` / `instance_column_lengths` | witness 長と公開 instance 形状の一致 |
| `k` | profile の `min_k..=max_k` から 1 つに固定 | params と VK の再生成条件 |
| VK digest | `vk_digest(vk)`（SHA-256） | 承認済み VK の pin。`verify` ではなく `verify_pinned` に渡す |
| params digest | `params_digest(k)` | 透明 IPA params の **profile/version** pin（`k` とドメインの識別子であり、params 内容の digest ではない） |
| params artifact digest | `halo2_ipa_params::parse_and_validate(bytes, Some(sha256))` | 配布する公開 params artifact の content pin |
| PK digest（任意） | `pk_digest(pk)` | prover 配布物の同一性確認 |

`vk_digest` を固定しない場合、攻撃者が別回路の VK を渡す可能性がある。
`verify` は VK の構造と `circuit_id` を検査するが、その VK がアプリケーションの
意図する回路かまでは保証しない。承認済み artifact では `verify_pinned`
（組み込み C ABI）または同等の digest 照合を必ず行う。外部 adapter の `verify`
も caller VK を信頼する。

`CircuitProfile::max_vk_len` / `max_pk_len` は `prepare` が生成した VK/PK
envelope にも適用する。keygen 結果が上限を超える場合は、後続の `prove` /
`verify` で拒否される artifact を配布しないよう `prepare` が
`INVALID_PARAMETER` を返す。

`params_digest(k)` は domain `b"RCH2IP-PARAMS"` と `k`（u32 BE）の SHA-256 で
あり、`ParamsIPA::new(k)` が生成するパラメータ列の内容 digest ではない。
generator 導出を変更しても値は変わらないため、内容の差し替え検出には使わない。

## Poseidon2 Halo2 gate / Chip

`poseidon2_halo2.rs` は 1 つの Poseidon2 permutation（幅 4、`R_F = 8`、
`R_P = 56`、`x^5`）の **全 64 round** を Halo2 custom gate で制約する。
Noir/Barretenberg の外部行列・内部対角・round 定数・round 順序は
`src/poseidon2.rs` の vendoring 値をそのまま使う。

| 型 | 内容 | instance |
|---|---|---|
| `Poseidon2PermutationCircuit` | 1 permutation | `[input0..3, output0..3]` |
| `Poseidon2HashCircuit` | Noir/Barretenberg sponge（0..=12 入力） | `[digest, input0..input_{n-1}]` |
| `Poseidon2Chip` | 呼び出し側の既存セルに sponge / permutation を接続する再利用部品 | 触らない（呼び出し側が公開セルを選ぶ） |

### 行レイアウトと列

1 permutation = **65 行**。sponge hash では、その前に長さ IV を置く **1 行**を
追加する。

```text
hash:  row base + 0      : 長さ IV [0, 0, 0, len << 64]（state 列に定数束縛）
       row block_base + 0 : state = M(state_prev + absorb)  （s_sponge_init）
       row block_base + r : round r の遷移 r = 0..63
       row block_base + 64: 最終 state
perm:  row base + 0      : state = M(absorb)                  （s_init）
```

現在の回路は advice 列 **17 本**を使う。

| 用途 | 本数 |
|---|---|
| `state[4]` | 4 |
| `absorb[4]`（吸収値 / permutation 入力。capacity は 0） | 4 |
| `pow2[4]`（`(state+RC)^2`） | 4 |
| `pow5[4]`（`(state+RC)^5`） | 4 |
| `raw`（hash の公開入力セル） | 1 |

fixed 列は 5 本（round 定数 4 + 定数用 1）。selector は 5 個
（`s_init`, `s_sponge_init`, `s_round`, `s_full`, `s_partial`）。
`pow2` / `pow5` は degree cap のため残すが copy constraint を持たない。

`halo2-axiom 0.5.3` は `ConstraintSystem::degree()` を環境変数 `MAX_DEGREE`
（既定 5）で cap する。selector を掛けた `x^5` ゲートは degree 6 になり
`compress_selectors` が失敗するため、S-box を 2 本の低次ゲートに分解する。

```text
u_i    = state_i + RC[r][i]
pow2_i = u_i^2                 （s_round）
pow5_i = pow2_i^2 * u_i        （s_round）
```

### 未使用 lane の zero 制約

sponge の各 block で、実入力が入らない **すべての rate lane** と
**capacity への加算値**（`absorbed..4`）を `constrain_constant(cell, 0)` で
zero に拘束する。capacity **state** 自体を zero にするのではない。block 0 の
長さ IV は定数に束縛し、2 block 目以降の吸収前 state は直前の permutation の
最終 state 行を `Rotation::prev()` で直接参照する。padding の未使用 rate lane も
同じ zero 制約の対象である。

この制約がない場合、悪意ある prover は未使用 absorb lane に非ゼロ値を選び、
その値に合わせて state / `pow2` / `pow5` / 全 round / digest を再計算した
witness を作れる。負例テストは、再計算済みの整合した malicious witness でも
制約が拒否することを確認する。

### 再利用可能な `Poseidon2Chip`（秘密入力）

`Poseidon2HashCircuit` は raw 入力と digest をすべて instance に公開する
単体回路である。より大きな回路（Note / Merkle / 複合 statement）で秘密
preimage を扱うため、`Poseidon2Chip` を公開している。

```rust
let config = Poseidon2Chip::configure(meta);      // configure 時
let chip = Poseidon2Chip::new(config.clone());    // synthesize 時

// 呼び出し側が既に割り当て・制約したセルと値を渡す。
let inputs = [Poseidon2Input { cell, value }, ...];
let state = chip.hash(&mut region, base, &inputs)?; // 最終 state セル
let digest = state[0];                              // 必要なら自前で公開
```

契約:

- `Poseidon2Input { cell: Cell, value: Value<Fr> }` の `value` は `cell` に
  既に割り当てた値（keygen 時は `Value::unknown()`）と一致させる。`cell` の列は
  equality 有効でなければならない。
- Chip は各入力セルを absorb lane に `constrain_equal` で copy し、sponge /
  permutation を制約して **最終 state の 4 セル**を返す。
- Chip は instance 列を一切触らない。**公開するセルは呼び出し側が選ぶ**。
  入力の全公開、digest の自動公開、host 計算 digest の無制約な受け渡しは
  行わない。
- `inputs.len()` は `0..=12` で、回路形状として固定する。同一 Chip を同一
  region 内で繰り返し呼び出せる（連鎖 hash、複数 hash、public/private 混在）。
  vendored `SimpleFloorPlanner` は `assign_region` ごとに開始 row を 0 に固定
  するため、**複数の `assign_region` に分けて Chip を呼ぶと行が暗黙に
  重複する**。複数 hash は 1 つの region 内で `base` に明示的な固定 row offset
  を渡して並べる（出荷済みテストと Merkle 回路の方式）。任意の複数 region
  配置は未検証であり、呼び出し側が列・行の非重複を保証しなければならない。
- `without_witnesses` でも同じ layout になるため、keygen に使える。
- `chip.permutation` は 4 セルを受け取り、最終 state を返す。

### 行数と最小 k

`MockProver` / `ConstraintSystem` から計測した値。

| 回路 / 入力数 n | permutation 数 | rows | instance rows | 最小 k | usable rows |
|---|---:|---:|---:|---:|---:|
| permutation | 1 | 65 | 8 | 7 | 122 |
| hash n=0 | 1 | 66 | 1 | 7 | 122 |
| hash n=1 | 1 | 66 | 2 | 7 | 122 |
| hash n=2 | 1 | 66 | 3 | 7 | 122 |
| hash n=3 | 1 | 66 | 4 | 7 | 122 |
| hash n=4 | 2 | 131 | 5 | 8 | 250 |
| hash n=6 | 2 | 131 | 7 | 8 | 250 |
| hash n=8 | 3 | 196 | 9 | 8 | 250 |
| hash n=9 | 3 | 196 | 10 | 8 | 250 |
| hash n=12 | 4 | 261 | 13 | 9 | 506 |

`usable rows = 2^k - (blinding_factors + 1)`（この回路では blinding = 5）。
`ConstraintSystem`: degree 4、advice 17、fixed 5、selector 5、
blinding factors 5、minimum rows 8。例では余裕を見て **k = 10** を使う。

### KAT / 負例

`cargo test --locked --lib poseidon2_halo2` の test 群。入力 `[1,2,3]` の
digest は:

```text
23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8
```

テストは次を含む。

- permutation zero-state KAT、全 64 round の selector 個別無効化による
  gate 有効性確認。
- hash KAT（n = 0, 1, 2, 3, 4, 6, 8, 9, 12）と `poseidon2_bn254_hash_impl`
  との一致。
- 誤 digest、入力変更、12 入力超の拒否。
- `every_unused_absorb_lane_is_constrained_to_zero`:
  全 block の未使用 rate lane / capacity 加算値の zero 制約。
- `malicious_digest_is_not_accepted_as_the_correct_function`:
  未使用 lane を非ゼロにして全 round / digest を再計算した malicious witness を
  `MockProver` が拒否。
- `inter_block_prev_copy_cannot_be_altered`、`length_iv_cannot_be_altered`。
- Chip: `chip_hash_can_publish_only_the_digest`、
  `chip_can_be_reused_in_one_region`、`chip_supports_chained_hashes`、
  `chip_supports_public_and_private_inputs`、
  `chip_digest_cannot_be_substituted`、
  `chip_permutation_matches_the_standalone_result`、
  `hash_without_witnesses_keygen_succeeds`。

### Poseidon1 Halo2 gate（比較用）

`poseidon1_halo2.rs` は Circom 互換 Poseidon1（幅 4、`R_F = 8`、`R_P = 56`、
`x^5`）の全 64 round を Halo2 custom gate で制約する。定数・行列・round 順序は
`light-poseidon 0.4.1` の `parameters::bn254_x5::get_poseidon_parameters::<
ark_bn254::Fr>(4)` をそのまま使う。

Poseidon1 と Poseidon2 の違い:

| 項目 | Poseidon1 | Poseidon2 |
|---|---|---|
| 初期状態 | `[0, x0, x1, x2]` | 長さ IV を含む sponge 状態 |
| 初期線形層 | なし | 外部行列 `M(input)` |
| 吸収 | なし（3 入力固定） | rate=3 の sponge 吸収 |
| 最終 permutation | なし（1 permutation） | 3 の非ゼロ倍数では省略 |
| MDS | 4×4 固定行列 | full/partial で別の線形層 |
| advice / selector | 12 / 4 | 17 / 5 |
| proof（k=10、3 入力） | 3,488 B | 3,840 B |

Poseidon1 回路の KAT は入力 `[1,2,3]` で
`0e7732d89e6939c0ff03d5e58dab6302f3230e269dc5b968f725df34ab36d732`
（`light-poseidon` の `new_circom(3)` と一致）。C ABI / Nim / wasm / ICP には
未登録の比較デモであり、本番用途の回路ではない。

### Poseidon2 partial round packing（opt-in）

既存 17 列版を default のまま維持し、行数・最小 `k`・PK が支配する複合回路
向けに、partial round を 2 個/row に詰める `Poseidon2PackedHashCircuit` を
追加した。Poseidon2 の profile（幅 4、rate 3、`R_F = 8`、`R_P = 56`、`x^5`、
BN254 `Fr`、Noir/Barretenberg sponge framing、定数・行列）は変更しない。

| 項目 | default 17 列 | packed |
|---|---:|---:|
| rows / permutation | 65 | 37 |
| hash arity 3 rows / min k | 66 / 7 | 38 / **6** |
| hash arity 12 rows / min k | 261 / 9 | 149 / **8** |
| 2×depth-32 Merkle rows / k | 4,224 / 13 | 2,432 / **12** |
| advice columns | 17 | 21（`temp[4]` 追加） |
| gate degree | 4 | 4 |
| PK（2-path） | 24,381,230 B | **12,191,534 B** |
| proof（2-path） | 6,880 B | 7,072 B（約 +5%） |

- 全 64 round、IV、未使用 absorb lane / capacity addend の zero 制約、
  digest / 秘密入力 binding を維持する。
- default を置き換えると VK/PK/fixture/artifact の全面更新が必要なため、
  **opt-in variant** として採用する。Packed 版の VK/PK/fixture は未採用。
- 詳細な再現は `cargo run --locked --release --example poseidon2_packed_ipa`。

## IPA params artifact と検証キャッシュ

### なぜ artifact にするか

`params_for(k)` は既定で `ParamsIPA::new(k)` を実行する。これは
`hash_to_curve("Halo2-Parameters")` で `2^k` 個の G1 点を生成し、さらに
Lagrange 基底への変換を行うため、cold path の費用が大きい。params は `k`
だけから決まる公開値であり、秘密情報ではない。

次の 2 段階で cold / warm 費用を下げる。

1. 承認済み `k` の `ParamsIPA` をオフラインで生成し、**curve / profile /
   derivation revision / k / codec version / length / SHA-256** を固定した
   artifact として配布する。
2. runtime では artifact を検証してロードし、`Rc` 共有の複数 `k` キャッシュに
   保持する。warm path では params の clone / 再生成 / Lagrange 変換を行わない。

artifact を使用しなくても、`ParamsIPA::new(k)` へ安全にフォールバックする。
artifact の欠落・破損・digest 不一致は「未承認 artifact」として扱い、間違った
params を受け入れることはない。

### artifact wire format

すべての整数は big-endian。

```text
magic "RCH2PAR1" (8)
profile_id u32                 (= 1: bn254 / ipa / halo2-axiom 0.5.3)
derivation_revision u32        (= 1: vendored ParamsIPA::new の導出)
codec_version u32              (= 1)
k u32                          (4..=16)
kind u8                        (0 = prover-full, 1 = verifier build)
flags [3]                      (すべて 0)
payload_len u32
payload
sha256(payload) [32]
```

header は 32 bytes、trailer digest は 32 bytes であり、全体長は
`64 + payload_len` に一致しなければならない。入力は最大
`HALO2_IPA_PARAMS_MAX_ARTIFACT_LEN` で bound し、magic / profile / revision /
codec / k / kind / flags / length / payload digest を decode 前に検査する。

prover-full payload は upstream `ParamsIPA::write` と同一の
`k u32 LE | g[2^k] | g_lagrange[2^k] | w | u` である。読み込みは
`ParamsIPA::read` を使い、`k` と長さを事前検査したうえで、再シリアライズした
バイト列が入力と完全一致することを確認する。

**verifier payload も full point set を保持する。** 当初は IPA の検証が
`g`・`w`・`u` だけを参照するという前提で `g_lagrange` を省く「verifier-only
最小表現」を実装したが、vendored `halo2-axiom` の
`plonk::verifier::verify_proof` は公開 instance を `Params::commit_lagrange` で
コミットするため **`g_lagrange` も読む**。`g` のみの params で検証すると
`commit_lagrange` の MSM 長不一致で panic することを native / wasm の両方で
確認した。したがって kind=1 は「検証ビルド用」の意図と埋め込み artifact の
選択を表すが、点集合は削減しない。削減できるのは `hash_to_curve` と Lagrange
変換の **再実行**である。

### k=8..=15 の manifest / digest / サイズ

`cargo run --locked --release --example halo2_ipa_params_gen -- artifacts` は
`k = 8..=15` の prover-full / verifier artifact と、各 `k` の manifest、および
全件をまとめた `halo2_ipa_bn254.manifest.json` を出力する。両 kind は同じ
full point set（`g_lagrange` を含む）を持ち、payload は同一である。artifact
全体の差は header の kind バイトだけである。

| k | payload_len | encoded_len | payload SHA-256（prover/verifier 共通） |
|---:|---:|---:|---|
| 8 | 16,452 | 16,516 | `4c82d145210a552a027dd2658e07bd57056bfaae3f09803bf010f7eb779ed1d1` |
| 9 | 32,836 | 32,900 | `e5e3d65def33f04f57e982e7c75d14bd371aa1b252bb1efa5f3b9607a3dcf94f` |
| 10 | 65,604 | 65,668 | `cdc73811c97aca4ddd9c895510fd13a792bf8bb232c66193fb1277191bf0978d` |
| 11 | 131,140 | 131,204 | `f8066f78d53f9f53d3ab22362f15aba58b8a87f4d81750f6eef3fd1248af2313` |
| 12 | 262,212 | 262,276 | `3d99e109a2ad144c247d12708da4710b344f8318309cd296dd7be5e9c2c2fc25` |
| 13 | 524,356 | 524,420 | `d74a1c777a27c5148f16c2ee7d356106ba53e403c2784d29bae1f8b6deae02e0` |
| 14 | 1,048,644 | 1,048,708 | `d3e86a2fa3dc63e861f9e8f6ba78528b47418e859cd236ba0520e098311d34f7` |
| 15 | 2,097,220 | 2,097,284 | `ee8a94e0e3168a06a595b24f1f3b0fea410958f8ab9f2701641ef9bf26ab0077` |

prover + verifier の 2 kind × 8 k で約 8.1 MiB である。k を 1 増やすと
payload はほぼ倍になるため、アプリ側で必要な `k` だけを埋め込む
`halo2-ipa-params-artifact` / 多 k の `...-multi` を選択できる。

### 生成と再現

```bash
cd /application/rustcrypto-ffi
cargo run --locked --release --example halo2_ipa_params_gen -- artifacts
```

generator は `k = 8..=15` それぞれについて `ParamsIPA::new(k)` から決定的に
生成し、次を assert する。

- 2 回生成した artifact がバイト一致すること
- full payload が `ParamsIPA::new(k).write(...)` とバイト一致すること
- prover-full と verifier の payload が一致すること
- 埋め込み予定の artifact の payload SHA-256 が manifest と一致すること

独立再生成の検証 API は `halo2_ipa_params::verify_regenerated(bytes, k, kind)`
である。artifact を parse / validate した後、同じ `(k, kind)` を再生成して
全体バイト列の一致を要求する。

### feature と strict fail-closed

| feature | 埋め込む k | 用途 |
|---|---|---|
| `halo2-ipa-params-cache` | なし | 埋め込みなし（multi-k cache は常に有効） |
| `halo2-ipa-params-artifact` | 8 のみ | k=8 専用の既定挙動 |
| `halo2-ipa-params-artifact-multi` | 8..=15 | 複数 k を runtime 生成なしで扱う |
| `halo2-ipa-params-artifact-required` | 8..=15 | 本番 strict。未承認 k は fail closed |
| `halo2-ipa-params-artifact-multi-verifier-only` | 8..=15 | verify-only build で verifier 配列だけを埋め込み、wasm を約 4 MiB 削減 |

`halo2-ipa-params-artifact-required` は `...-multi` を含意する。
`...-multi-verifier-only` は verify-only canister 用で、prover-full 配列を
`include_bytes!` しない（k=8..=15 の verifier 配列のみ）。Rust composite ICP
canister では wasm が 11,257,137 B → 7,077,476 B になった。
`halo2-ipa-verify-only` と併用した場合は **verifier** artifact を、通常
build では **prover-full** artifact を使う。kind は点集合ではなくビルド意図
を表す。

```bash
# verify-only canister（k=8 のみ）
cargo build --release --target wasm32-unknown-unknown \
  --features halo2-ipa-verify-only,halo2-ipa-params-artifact

# verify-only canister（k=8..15、本番 strict）
cargo build --release --target wasm32-unknown-unknown \
  --features halo2-ipa-verify-only,halo2-ipa-params-artifact-required

# prover / keygen を含む通常 build（k=8..15）
cargo build --release --features halo2-ipa-params-artifact-multi
```

strict mode の `params_for_checked(k)` は、cache hit なら `Rc` を返し、
miss なら承認済み埋め込み artifact だけを検証・ロードしてキャッシュする。
未承認 `k`、埋め込みなし、長さ/digest/profile 不一致はただちに
`RUSTCRYPTO_ERR_INVALID_PARAMETER` を返し、`ParamsIPA::new(k)` を起動せず、
キャッシュにも挿入しない。`keygen_blobs`、prove、`verify_impl` はこの checked
経路を使う。`params_for(k) -> Rc` は外部 registry の呼び出しのために残しており、
strict build で未承認 `k` に到達した場合はその呼び出しだけ runtime 生成し、
キャッシュには挿入しない。

### 検証項目

`parse_and_validate(bytes, expected_payload_sha256)` は次をすべて満たす場合
だけ `ParamsIPA` を返す。

- total length が `64 + payload_len`、上限以内
- magic / profile_id / derivation_revision / codec_version が固定値
- `k` が 4..=16、kind が既知、flags がすべて 0
- payload の SHA-256 が trailer と一致し、caller 指定 digest とも一致
- full payload: 先頭 `k`（LE）が header と一致し、`ParamsIPA::read` 後の
  再シリアライズが完全一致
- verifier payload: full payload と同じく `g` / `g_lagrange` が各 `2^k` 点、
  `w` / `u` が各 1 点で、各点が canonical compressed encoding
- 異なる curve / profile / k / derivation / codec / 改変 artifact を拒否
- 無制限 allocate や panic を起こさない（全長・全切断・先頭破損の負例テスト）

caller が独自に配布する artifact をロードする場合も、承認済み payload
SHA-256 を必ず渡す。C ABI / Nim API は artifact を caller から受け取らない。

### キャッシュ

params:

- thread-local の bounded LRU、最大 4 エントリ / 64 MiB。
- hit 時は `Rc<ParamsIPA>` の clone のみ。`ParamsIPA` の clone・再生成なし。
- 異なる `k`（例: 8 / 12 / 13 / 14 / 15）を交互に使っても単一スロット
  thrashing を起こさない。
- 上限を超える場合は最も古いエントリを eviction。
- 成功した artifact load もキャッシュ対象。通常モードの fallback 生成も
  同じキャッシュに入る。strict mode では承認済み artifact のロード成功だけを
  キャッシュし、未承認 `k` をキャッシュしない。
- thread / canister instance 単位の heap であり、upgrade で失われる。
  stable memory へ永続化しない。trusted SRS ではない。

VK（prepared verifier）:

- key: complete VK envelope の SHA-256 + circuit scope / `circuit_id` / `k`
- 最大 4 エントリ / 8 MiB、LRU
- 完全な envelope 検証（magic / circuit id / k / serialized prefix /
  trailing bytes）は **毎回**実行する
- cache hit 時だけ VK decode を省略する
- **検証成功後にだけ挿入**する。不正 proof・decode 失敗・digest pin 不一致では
  挿入しない
- `validate_vk` / `validate_vk_pinned` はキャッシュへ挿入しない
- `verify_pinned` の digest 照合は VK decode と params 生成より前に行う
- 外部 registry 回路も circuit type scope で分離して同じ cache を使う

### 実測（native、1 run）

測定環境: Linux x86_64、`rustc 1.99.1`、release。数値は 1 回の実行であり、
CPU 負荷・ツールチェーン・allocator に依存する。ICP / browser の数値ではない。

```bash
cd /application/rustcrypto-ffi
cargo run --locked --release --example halo2_ipa_cache_bench
```

| 項目 | 値 |
|---|---:|
| `ParamsIPA::new(8)` | 241.7 ms |
| k=8 full payload | 16,452 B |
| k=8 verifier artifact | 16,516 B（full point set） |
| verifier artifact の parse+decode | 15.0 ms |
| cubic verify（cold: params + VK decode） | 214.9 ms |
| cubic verify（warm: 両キャッシュ hit） | 13.7 ms |
| Poseidon2 verify（params は既に warm、VK decode 含む） | 12.2 ms |
| cubic / Poseidon2 を 8 回交互 verify | 190.3 ms（約 23.8 ms/回） |

`halo2-ipa-params-artifact` + `halo2-ipa-verify-only` で同じ benchmark を実行
すると、k=8 verifier artifact の parse は 15.0 ms、cubic cold verify は
46.2 ms（params 再生成なし）だった。

k=8/12/13/14/15 の runtime 生成 vs artifact load（`...-multi`、同一 run）:

| k | `ParamsIPA::new(k)` | artifact 全体 | artifact load | runtime 生成回避 |
|---:|---:|---:|---:|---|
| 8 | 269.3 ms | 16,516 B | 15.7 ms | はい |
| 12 | 2,689.2 ms | 262,276 B | 255.5 ms | はい |
| 13 | 5,550.5 ms | 524,420 B | 320.1 ms | はい |
| 14 | 9,691.9 ms | 1,048,708 B | 674.7 ms | はい |
| 15 | 23,998.3 ms | 2,097,284 B | 1,636.5 ms | はい |

同環境の別 run では k=15 が生成 37.0 s / load 3.6 s まで振れた。数値は
1 run の参考値であり、artifact load の方が生成より一桁小さいという順序は
安定している。k=15 の runtime 生成は cold verify の上限として現実的では
ない。

## Wire format

すべて整数はビッグエンディアン。artifact ごとに magic は **1 つだけ**であり、
circuit id によって magic を切り替えない。末尾の余分なバイトは拒否する。

| Artifact | magic（8 bytes） | header | 後続 |
|---|---|---|---|
| VK | `RCH2IPVK` | 20 bytes | `circuit_id u32 BE` / `k u32 BE` / `vk_len u32 BE` / VK payload |
| PK | `RCH2IPPK` | 20 bytes | `circuit_id u32 BE` / `k u32 BE` / `pk_len u32 BE` / PK payload |
| proof | `RCH2IPPF` | 12 bytes | `proof_len u32 BE` / transcript bytes |
| instances | `RCH2IPIN` | 12 bytes | `column_count u32 BE` / 各列の `value_count u32 BE` と canonical Fr（32-byte BE） |

### Verifying key

| Offset | Size | Field |
|---|---:|---|
| 0 | 8 | magic `"RCH2IPVK"` |
| 8 | 4 | `circuit_id`（`1` = cubic、`0x100 + n` = Poseidon2 hash、`>= 0x1_0000` = 外部登録回路。`2` は予約済みで拒否） |
| 12 | 4 | `k`（4..=16） |
| 16 | 4 | `vk_len`（1..=4 MiB） |
| 20 | `vk_len` | `halo2_axiom` の `SerdeFormat::Processed` による VK |

`vk_len` の範囲と実データ長が一致しない場合は `INVALID_LENGTH`。内部 VK の
version byte / `k` / selector フラグ / fixed commitment 数はデコード前に検査し、
ヘッダの `k` と内部 `k` が一致しなければ拒否する。

### Proving key

| Offset | Size | Field |
|---|---:|---|
| 0 | 8 | magic `"RCH2IPPK"` |
| 8 | 4 | `circuit_id` |
| 12 | 4 | `k` |
| 16 | 4 | `pk_len`（1..=64 MiB） |
| 20 | `pk_len` | `halo2_axiom` の `SerdeFormat::Processed` による PK |

PK は先頭に VK を含む。デコード前に内部の多項式長・ベクタ長を境界検査し、
悪意ある長さによる巨大アロケーションを防ぐ。PK 自体は信頼入力であり、
アプリケーションがピン留めする責任を持つ。

### Proof

| Offset | Size | Field |
|---|---:|---|
| 0 | 8 | magic `"RCH2IPPF"` |
| 8 | 4 | `proof_len`（1..=4 MiB） |
| 12 | `proof_len` | `Blake2bWrite` transcript の生バイト |

検証時は counting reader で読み、`proof_len` バイトを正確に消費したことを
要求する。余分なバイトは `INVALID_PROOF_FORMAT`。

### Public instances

| Offset | Size | Field |
|---|---:|---|
| 0 | 8 | magic `"RCH2IPIN"` |
| 8 | 4 | `column_count`（1..=8） |
| 12 | — | 各列: `value_count u32 BE` + `value_count * 32` バイトの `Fr` |

- 合計値数は 4096 以下。
- 各 `Fr` は BN254 `Fr` の **canonical ビッグエンディアン 32 バイト**。
  非 canonical（例: `0xff` × 32）は `INVALID_FIELD_ELEMENT`。
- 登録回路の instance 形状のみを受け付ける:
  - id 1（cubic）: 1 列 1 値。
  - `BASE + n`（任意 arity）: 1 列 `n + 1` 値
    `[digest, input0, .., input_{n-1}]`（`n = 0` は digest のみ）。
  - 外部回路: `CircuitProfile` が宣言した複数列・値数。
  それ以外は `INVALID_PUBLIC_INPUT_COUNT`。ただし circuit id を受け取らない
  `instances_validate` は、単一列で 1..=13 値（arity `0..=12` の `arity + 1`
  を包含）であれば OK を返し、回路固有の一致は `verify` が検査する。
- `column_count == 0` は拒否する。

### サイズ・`k` の上限

| 項目 | 上限 |
|---|---|
| `k` | 4..=16（`BASE + n` は arity `0..=3` で 7、`4..=9` で 8、`10..=12` で 9 以上） |
| VK ペイロード | 4 MiB |
| PK ペイロード | 64 MiB |
| proof transcript | 4 MiB |
| instance 列数 | 8 |
| instance 値数合計 | 4096 |

## 外部回路の例（ChainCircuit）と wasm / Browser / ICP

`examples/halo2-ipa-external-circuit/` は `rustcrypto-ffi` のソースを書き換えずに
アプリ定義の複合回路を登録する最小例である。

- `ChainCircuit`（id `0x10001`, version `1`）:
  `acc_i = acc_{i-1}^2 + input_i` を 16 step 連鎖し、custom gate
  `q * (acc_prev^2 + input - acc)` で拘束する。`acc_0 == input_0` を
  `region.constrain_equal` で結び、公開 `input_0` を chain の開始値に束縛する。
  公開値は 1 列 17 値 `[acc_1, .., acc_15, input_0, input_15]`。
- `LinearCircuit`（id `0x10002`）: 加算版。同じ `acc_0 == input_0` 制約を持つ。
- 両回路とも witness は 16 個の `Fr`（512 bytes）。`k` は `6..=12`。
- `halo2_ipa_export_circuit!` / `halo2_ipa_export_circuit_verifier!` の両方を使う。

fixture:

```bash
cargo run --release --example generate_fixture \
  --manifest-path examples/halo2-ipa-external-circuit/Cargo.toml
```

既定の出力は `tests/fixtures/halo2_ipa_external_chain.hex`、既定の `k` は
profile 最小値 `6`。fixture は `VK` / `PK` / `PROOF` / `INSTANCES` /
`WITNESS` の hex 行を持つ。`VK` / `PK` / `INSTANCES` / `WITNESS` は再現するが、
vendored `halo2-axiom` が vanishing argument の一部で `thread_rng()` を使うため
`PROOF` は再実行でバイト一致しない。

`k=6` の fixture の固定値:

```text
VK SHA-256          = bdb8b836c0d5ae4b583f04b2a351ca41a8570313ba21a3fd49fea9919c990fee
params SHA-256(k=6) = dd135f0b6c67256601672862b88216ca00eda22708b82e1be851264824c73326
```

`params_digest` は `k` と固定ドメインの識別子であり、fixture の再生成では
変わらない。VK SHA-256 は canonical envelope の magic・`circuit_id`・payload
全体を被覆するため、canonical fixture の再生成後に確定する。

### wasm adapter / Browser Worker

crate: `examples/halo2-ipa-external-circuit-wasm`（`cdylib`）。
`halo2-ipa-external-circuit` を path 依存し、registry の型付き API をそのまま
呼ぶ。公開する wasm-bindgen 関数は `abi_version` / `circuit_id` /
`circuit_version` / `instance_values` / `instance_columns` / `witness_values` /
`witness_bytes` / `min_k` / `max_k` / `max_proof_len` / `prepare` /
`prove` / `verify` / `vk_sha256`。`prepare` の framing は
`vk_len u32 BE | vk | pk`。`prove` は witness を `Zeroizing` で消去する。
`panic = "abort"` だが、registry は length・canonical Fr・trailing bytes・
circuit id を index 前に検査するため、malformed 入力は trap ではなく status
error になる。

Browser smoke: `web/halo2-ipa-external-circuit/{index.html,page.mjs,worker.mjs,smoke.mjs}`。
plain HTTP origin、COOP/COEP なし、`crossOriginIsolated === false`、
`SharedArrayBuffer` なしで動く。Worker が wasm を所有し `prepare` / `prove` を
実行、main thread が `verify` する。負例（誤公開値、改ざん proof、
circuit id 付け替え VK、破損 VK、短い/trailing/非 canonical witness・
instances）はすべて拒否される。

```bash
ZKP_RUST_WASM_TARGETS_INSTALLED=1 \
  bash ci/test_halo2_ipa_external_wasm.sh /tmp/opencode/halo2-external-wasm
```

参考実測（k=6、1 環境）: VK 158 B / PK 22,746 B / proof 1,452 B /
prepare 約 0.60 s / prove 約 1.11 s / verify 約 0.51 s /
wasm-bindgen 後 9,908,579 B、Chromium 158 headless、Node 24。

### ICP verify-only canister（外部回路）

`examples/halo2-ipa-external-circuit-ic-verifier` は `ChainCircuit` を ICP 上で
verify 専用に検証する。`staticlib` を生成し、`link-canister.sh` が `wasm-ld`
で 2 シンボルだけを export して `--gc-sections` を適用する。`cdylib` を直接
ビルドすると `rustcrypto-ffi` の全 `#[no_mangle]` が export されるため、
CI / 配布手順は必ず link script を通す。

- crate: `examples/halo2-ipa-external-circuit-ic-verifier`
- wasm: `halo2_ipa_external_circuit_ic_verifier.wasm`
- method: raw update `canister_update verify`
- export: `rustcrypto_halo2_ipa_external_chain_verify`
- imports: `ic0` 5 関数のみ
- VK: `include_bytes!(env!("HALO2_IPA_EXTERNAL_APPROVED_VK"))` でビルド時 pin
- リクエスト: `arg = proof bytes || instances bytes`
- リプライ: `i32 status LE | u64 verifier instructions LE | u32 wasm memory pages LE`

PocketIC 実測（k=6、ローカル）:

| 項目 | cold | warm |
|---|---:|---:|
| status | 0 | 0 |
| `performance_counter` 差分 (instructions) | 3,710,811,005 | 321,001,055 |
| wasm memory | 50 pages / 3,276,800 B | 51 pages / 3,342,336 B |
| wasm size | 2,818,919 B | 同左 |

負例: 改ざん proof / instances は status 8、`RCH2IPPF` + 不正長は 22、
非正規 magic を proof として送ると 22、非 canonical `Fr` は 20、trailing は 9、
過大引数は `msg_arg_data_copy` 前に 9。

### 組み込み回路の ICP canister

`examples/halo2-ipa-ic-verifier`（cubic id 1）と
`examples/halo2-ipa-poseidon2-ic-verifier`（Poseidon2 arity 3、id `0x103`）は、
ビルド時に VK を pin した raw update verifier である。`halo2-ipa-verify-only` で
prover / keygen を除外し、`halo2-ipa-params-cache` / artifact feature を使う。
引数は `proof || instances`、リプライは
`i32 status LE || u64 verifier instructions LE || u32 pages LE`（16 bytes）。

`ci/test_ic_branch85.sh` の PocketIC 実測（canonical fixture で再計測。cubic
k=8、Poseidon2 arity 3 k=8）:

| canister | cold instructions | warm instructions | memory pages | wasm size |
|---|---:|---:|---:|---:|
| cubic（id 1） | 1,304,103,380 | 550,985,776 | 53 | 2,844,748 B |
| Poseidon2 arity 3（id 0x103） | 1,501,172,523 | 719,197,327 | 54 | 2,845,324 B |

- cold は params artifact のロード + VK decode + IPA verify。旧来の
  `ParamsIPA::new(8)` 支配が消え、cubic は約 14 倍、Poseidon2 は約 12 倍改善。
- warm は multi-k params cache と VK cache の hit。
- wasm import は `ic0` 5 関数のみ。`getrandom` / Web Crypto / wasm-bindgen の
  import は無い。`__getrandom_custom` は export されるが外部 import ではない。
- 改ざん proof / instance は status 8、oversized / bad envelope / bad length は
  9、非 canonical `Fr` は 20。負例は cache へ挿入されない。
- Poseidon2 arity 3 の VK SHA-256 は
  `fa95ba371951e00820a1ea9b6f8b1a940b0c76bab8f4398b55800acf43b449f8`
  （canonical fixture の VK envelope を被覆する）。proof は fixture 再生成の
  たびに変わる。

### 複合回路の ICP verify-only canister

`examples/halo2-ipa-composite-ic-verifier` はアプリ非依存の複合回路を
verify-only canister に載せる。回路は `Poseidon2Chip` / `GadgetConfig` /
`Poseidon2U128ExampleCircuit` / `halo2_ipa_registry` の公開 API だけで構成する。

| 回路 | circuit id | 最小 k | rows | 公開 instance | 内容 |
|---|---:|---:|---:|---|---|
| `U128Circuit` | `0x10010` | 9 | 418 | `[a+b, cond ? a : b]` | secret `a,b` の u128 range×3、add、boolean/select、equality |
| `TwoPathMerkleCircuit<32,false>` | `0x10011` | 13 | 4,224 | `[root_a, root_b]` | 独立な depth-32 path×2、`H(left,right)` |
| `TwoPathMerkleCircuit<32,true>` | `0x10013` | 13 | 4,224 | `[root_a, root_b]` | 同上、`H(domain,left,right)` |
| `SecretChainedHashCircuit` | `0x10012` | 8 | 132 | `[h2, h1]` | `h1=Poseidon2(preimage3)`, `h2=Poseidon2(h1,tail2)` |

wasm は `halo2-ipa-params-artifact-multi-verifier-only` で
**7,077,476 B**（prover 配列なし）。imports は `ic0` 5 関数のみ。
PocketIC 実測（min k、ローカル）:

| 回路 | k | cold instructions | warm instructions | memory pages |
|---|---:|---:|---:|---:|
| chained | 8 | 1,658,918,867 | 841,131,655 | 118 |
| u128 | 9 | 2,581,923,913 | 1,065,051,303 | 121 |
| merkle2 | 13 | 31,195,530,559 | 7,302,940,852 | 228 |
| merkle2_domain | 13 | 7,739,813,897 | 7,306,525,509 | 282 |

- `merkle2` の cold 31.2B は k=13 params artifact（524,420 B）の parse・点検査を
  初回に含むため。warm との差（約 23.9B）が artifact load + VK decode の概算。
- k=13 cold は ICP の 1 update 40B 上限の 78% を占める。実アプリでは台帳処理の
  余裕が小さい。
- k=8 artifact のみの build では u128 k=9 と merkle2 k=13 が
  `CanisterInstructionLimitExceeded`（40B）になった。k≥9 の runtime
  `ParamsIPA::new(k)` fallback は不可である。
- 4 回路・3 種類の k（8/9/13）の交互呼び出しでも cache thrashing は起きず、
  各回路の warm 値程度に収まった。

## Browser Web Worker（Poseidon2 / cubic）

`web/halo2-ipa-prover/` は wasm-bindgen アダプタを module Worker で動かし、
`prepare` / `prove` / `verify` を実行する。メインスレッドは wasm を import
しない。PK と witness の `ArrayBuffer` は `postMessage` の transfer list で
Worker へ移し、Worker は Rust アダプタが witness をコピーした後に JS 側の
witness buffer をゼロ埋めする。COOP/COEP なし・`crossOriginIsolated=false`・
`SharedArrayBuffer` なしで動作する。

```bash
ZKP_RUST_WASM_TARGETS_INSTALLED=1 \
  bash ci/test_halo2_ipa_web.sh /tmp/opencode/halo2-ipa-web
```

branch 88（17 advice 列 / arity 3 66 行、cubic k=8 / Poseidon2 arity 3 k=8）
の再計測。canonical 化後も committed fixture は同じ回路・k を使う。

| 項目 | circuit 1 (cubic) | Poseidon2 arity 3 (id 0x103) |
|---|---:|---:|
| `prepare` (keygen) | 3,309.1 ms | 810.0 ms |
| `prove`（Worker 内） | 1,597.2 ms | 2,386.5 ms |
| `verify`（Worker 内） | 104.2 ms | 109.8 ms |
| VK | 126 B | 702 B |
| PK | 73,906 B | 369,538 B |
| proof | 1,164 B | 3,724 B |
| instances | 48 B | 144 B |
| prepare 後 wasm memory | 3,866,624 B | 8,126,464 B |
| prove 後 wasm memory | 8,126,464 B | 12,386,304 B |
| Node 独立 verify | 2,510.3 ms | 88.2 ms |
| wrong instance / digest | `false` | `false` |
| tampered proof | `false` | `false` |
| witness zeroized | `true` | `true` |

配布 wasm（`pkg/halo2_ipa_prover_bg.wasm`）は **3,989,370 B**。時間は
ホスト・Chromium・実行ごとのノイズを含み、暗号学的な性能保証ではない。
Firefox / Safari、実機スマートフォン、cross-origin isolation ありの構成は
未検証である。

## codec 堅牢性テスト

`rustcrypto-ffi/tests/halo2_ipa_codec_robustness.rs` は、C ABI と汎用レジストリに
不正・切り詰め・過大な VK / PK / proof / instances、fixture の単バイト改変・
ランダム改変、非正規 magic、上限値、NULL / 長さ 0 / バッファより大きい長さを
主張するヘッダを入力しても、**プロセスが停止せず、文書化されたステータス
コードだけを返す**ことを確認する。外部 fuzz crate は使わず、固定 seed の
xorshift64 で再現可能にしている。

実行:

```bash
cd rustcrypto-ffi
cargo test --locked --test halo2_ipa_codec_robustness
cargo test --locked --features halo2-ipa-verify-only \
  --test halo2_ipa_codec_robustness
bash ci/test_halo2_ipa_codec_robustness.sh
```

カバレッジ:

- committed fixture（`halo2_ipa_bn254.hex`、`halo2_ipa_poseidon2.hex`
  arity 3、`halo2_ipa_poseidon2_arity12.hex`）の validate / verify。
- cubic VK / proof / instances の全 prefix 切り詰め。
- 末尾 1 byte、magic 破壊（canonical magic の 1 byte 変異）、未知 circuit id、
  予約 ID `2`、`k=0/3/17/u32::MAX`、長さヘッダ 0 / 実長±1 / `u32::MAX`、
  列数 0/9 / `u32::MAX`、値数 0/2/14 / `u32::MAX`。
- 非 canonical `Fr`（modulus ちょうど、modulus-1、`0xff..ff`）、全ゼロ
  バッファ。
- NULL + 非ゼロ長、NULL + 長さ 0、有効ポインタ + 長さ 0。
- VK 4 MiB+1 / PK 64 MiB+1 / proof 4 MiB+1 / 列数 9 / 値数上限+1 を
  実際に確保せずヘッダだけで拒否。
- 固定 seed の mutation fuzz（cubic 600 回 + Poseidon2 150 回、各回 1〜3 byte
  XOR）。`RUSTCRYPTO_ERR_PANIC` は発生してはならない。
- prover 側: `prepare` の VK/PK codec、PK prefix / magic / circuit id / k /
  長さ改変、witness 長・非 canonical・statement 不一致、NULL 出力。
- registry: `EqualityCircuit` の profile 検証、malformed envelope、roundtrip、
  VK/proof/instances の改変、非正規 magic、cross-circuit。

既知の制限: このテストは wasm / `panic=abort` を実行しない。C ABI の
`catch_unwind` は native の unwind ビルドでのみ検証される。wasm の trap 耐性は
別の wasm smoke の範囲である。

## 内部セキュリティレビューと対応状況

branch 87 で実装者とは別の内部レビューを実施した。独立した第三者監査ではない。
主な指摘と対応:

| ID | 重大度 | 内容 | 対応 |
|---|---|---|---|
| F-1 | High | 構造検証だけでは未承認 VK と承認済み VK を区別できない（historical regression finding: 当時の envelope magic を付け替えた VK が unpinned `verify` を通った） | `verify_pinned` / `vk_validate_pinned` / Nim `verifyPinned` を追加。承認済み VK digest の pin を必須運用に。unpinned `verify` は低レベル関数と明記 |
| F-2 | High | `ChainCircuit` / `LinearCircuit` の `acc_0` が `input_0` に未拘束 | `acc_0 == input_0` の copy constraint を追加。旧 malicious witness を MockProver で拒否。fixture/VK を再生成 |
| F-3 | Medium | one-shot prover cache の witness が zeroize されない | `CachedProof` の `Drop` で witness/instances/PK bytes を zeroize |
| F-4 | Medium | 複数 region が `SimpleFloorPlanner` で暗黙に重なる | 単一 region 内の固定 row offset を使う契約を明記。任意の複数 region は未検証 |
| F-5 | Medium | equality 無効列の Cell を渡すと panic / wasm trap | `Poseidon2Input` の equality 要件を契約化。型安全化は未対応 |
| F-6 | Low | registry profile の key サイズ上限が生成 key に未適用 | `prepare` で生成 VK/PK に上限を適用 |
| F-7 | Low | `params_digest` が params 内容 digest ではない | profile/version tag であることを明記 |
| F-8 | Low–Medium | docs の状態・複数 region・chain 関係・proof 長の矛盾 | 本ドキュメントに統合して整理 |
| F-9 | Low | 信頼しない VK の `k` で params 生成コストを強制できる | VK pin / `k` 固定 / params cache を推奨。未認証 verify では必須 |
| F-10 | Info | macro の symbol / prefix 衝突 | prefix を crate 全体で一意にする契約を明記 |
| F-11 | Info | `Poseidon2Input.value` と cell の不一致、C ABI 出力の重複 | value/cell 一致、出力バッファ非重複を契約化 |

レビューで問題が見つからなかった領域: sponge の未使用 lane / capacity
addend / IV / block 間 prev の拘束、Chip の instance 非公開、boolean / select /
equality / u128 range gadget、C ABI の decode 前検査、verify の transcript
全消費、verify-only シンボル除外。

未対応 / 運用契約のまま: `Poseidon2Input` の型安全化、vendored `copy` の panic
変換、未認証 verify のレート制限、macro prefix の自動名前空間化、追加の
malicious-witness テスト。外部監査は未実施である。

## ベンチマーク

すべての数値は同一ホスト上の少数実行であり、CPU 負荷・allocator・toolchain に
依存する。native と ICP を混同しない。proof bytes は特に断らない限り raw IPA
transcript であり、C ABI の envelope ではない。

### Poseidon1 vs Poseidon2 Halo2 gate（native k=10、3 入力）

| 項目 | Poseidon1 | Poseidon2（17 列） |
|---|---:|---:|
| rows | 65 | 66 |
| advice columns | 12 | 17 |
| selectors | 4 | 5 |
| VK | 682 B | 682 B |
| PK | 1,475,438 B | 1,475,438 B |
| proof | 3,488 B | 3,840 B |
| keygen | 471.4 ms | 2,092.1 ms（params 込みの別 process、ノイズ大） |
| prove | 1,887.3 ms | 2,172.9 ms |
| verify | 55.7 ms | 41.1 ms |

Poseidon2 の 25 列版からの改善（同一 statement `[1,2,3]`、k=10）:

| 項目 | 25 列 | 17 列 | 差 |
|---|---:|---:|---:|
| advice columns | 25 | **17** | -8 |
| equality / permutation columns | 26 | **10** | -16 |
| VK payload | 1,194 B | **682 B** | -42.9% |
| PK | 2,524,654 B | **1,475,438 B** | -41.6% |
| proof | 5,728 B | **3,840 B** | -33.0% |
| arity 3 rows | 65 | 66 | +1（IV 行） |

### 汎用 IPA 形状（synthetic `next = cur^2 + 1`）

| steps | k | rows | VK B | PK B | proof B | params ms | keygen ms | prove ms | verify ms |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1,024 | 11 | 1,025 | 106 | 589,982 | 1,504 | 1,213.1 | 75.0 | 654.8 | 30.5 |
| 20,000 | 15 | 20,001 | 106 | 9,437,342 | 1,760 | 28,265.9 | 617.7 | 5,083.2 | 157.8 |

k=15 は `ParamsIPA::new(15)` が全体の大半を占める。20k 回路はアプリ等価では
なく形状ベンチである。

### k scaling（Poseidon2HashCircuit、17 列）

| circuit | k | rows | VK B | PK B | proof B | keygen ms | prove ms | verify ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| arity 3 | 7 | 66 | 682 | 185,198 | 3,648 | 157.9 | 801.1 | 22.4 |
| arity 3 | 8 | 66 | 682 | 369,518 | 3,712 | 342.1 | 1,549.5 | 28.6 |
| arity 3 | 10 | 66 | 682 | 1,475,438 | 3,840 | 496.0 | 1,842.1 | 49.2 |
| arity 3 | 12 | 66 | 682 | 5,899,118 | 3,968 | 1,629.1 | 5,454.8 | 204.1 |
| arity 3 | 15 | 66 | 682 | 47,186,798 | 4,160 | 2,668.1 | 10,962.2 | 145.2 |
| arity 12 | 9 | 261 | 682 | 738,158 | 3,776 | 276.4 | 711.0 | 31.5 |
| arity 12 | 12 | 261 | 682 | 5,899,118 | 3,968 | 780.3 | 3,080.6 | 115.4 |
| arity 12 | 15 | 261 | 682 | 47,186,798 | 4,160 | 2,291.5 | 15,176.2 | 423.5 |

VK は 682 B で `k` に依存しない。proof は `k` ごとに 64 B ずつ増え、PK は
おおよそ `k` が 1 増えるごとに倍になる。k=15 の PK は約 45.0 MiB。

### 複合回路（native、min k）

| circuit | k | rows | instance 数 | advice | VK B | PK B | proof B | keygen ms | prove ms | verify ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `Poseidon2U128ExampleCircuit` | 9 | 418 | 2 | 16 | 810 | 869,390 | 5,088 | 332.8 | 662.9 | 15.8 |
| `Poseidon2MerkleCircuit<32>` | 12 | 2,244 | 1 | 33 | 1,450 | 12,191,534 | 6,816 | 1,298.6 | 3,588.9 | 57.9 |
| `TwoPathMerkleCircuit<32>` | 13 | 4,224 | 2 | 33 | 1,450 | 24,381,230 | 6,880 | 1,702.0 | 4,648.2 | 50.9 |
| `SecretChainedHashCircuit` | 8 | 132 | 2 | 33 | 1,450 | 763,694 | 6,560 | 226.0 | 645.1 | 15.6 |

4 回路とも正しい instance で `verified=true`、instance 改変と proof 最終 byte
反転を拒否した。小〜中規模回路は `MockProver` でも layout を確認している。
これらはアプリ非依存の合成回路であり、資産・台帳・Note/Nullifier の statement
ではない。

### 最終 MSM / BN254 WASM 算術

`best_multiexp` / halo2curves の既存実装をそのまま測定した。追加の安全な
MSM 実装変更は行っていない。small scalar
（`Fr::from((i * 2654435761 + 1) mod 2^64)`）は最大 47 bit にしかならず、
実 IPA の Fiat-Shamir challenge より著しく軽い。full-width scalar は固定公開
seed から SHA-256 wide reduction で生成する。

full-width MSM median（ms）:

| k | 点数 | native full | wasm full | wasm/native |
|---:|---:|---:|---:|---:|
| 8 | 256 | 3.844 | 37.532 | 9.76x |
| 10 | 1,024 | 12.084 | 157.733 | 13.05x |
| 12 | 4,096 | 39.071 | 429.490 | 10.99x |
| 13 | 8,192 | 36.853 | 580.404 | 15.75x |
| 14 | 16,384 | 69.384 | 853.816 | 12.31x |
| 15 | 32,768 | 92.600 | 未計測 | — |

full-width は small の概ね 2〜6 倍（native）/ 2.7〜6.5 倍（wasm）かかる。
旧「k=12・wasm 95 ms」は small scalar の値であり、full-width では約 429 ms。
**small scalar の値から実 IPA の検証費用を外挿してはならない。**
`p-1` / dense full-width / duplicate は worst-case に近く、`zero` はほぼ無料、
`high-bit-253` / `sparse-single-bit` は dense より 5〜10 倍速い。

full fixture verify（Poseidon2 arity 3、k=8、envelope proof 3,724 B）:

| 項目 | native | wasm32-wasip1 |
|---|---:|---:|
| cold（Params 生成 + VK decode） | 148.885 ms | 1,964.385 ms |
| warm min | 6.095 ms | 60.687 ms |
| warm median | 6.331 ms | 94.976 ms |
| 正しい proof 受理 / 誤 instance 拒否 | true / true | true / true |

wasm の import は WASI のみ。full verify の VK decode で HashMap seed 用
`random_get` が 1 回だけ発生する（MSM probe は 0 回）。実 proof の最終 MSM
ベクトルは抽出していない（`final_msm_extracted: false`）。full verify と
isolated MSM は別物である。

## Fixture とテスト

`rustcrypto-ffi/examples/halo2_ipa_fixture.rs` が k=8・`circuit_id=1`・
witness `x=3`（公開入力 `y=35`）の fixture を生成する。出力は
`tests/fixtures/halo2_ipa_bn254.hex`（`VK=` / `PROOF=` / `INSTANCES=` /
`WITNESS=` 行）。

```text
cargo run --example halo2_ipa_fixture [output.hex]
```

- VK/PK は決定的に生成される。証明の blind には fixture 専用の固定 seed
  （`StdRng::from_seed([7u8; 32])`）を使う。ただし vendored `halo2-axiom` は
  vanishing argument の乱数多項式を内部で `rand::thread_rng()` からサンプル
  するため、**`PROOF` 行は再生成時にバイト一致しない**。`VK` / `PK` /
  `INSTANCES` / `WITNESS` は再現可能。
- C ABI の `prove` は常に `OsRng` を使う。固定 seed は fixture 専用であり、
  本番経路では使わない。

`rustcrypto-ffi/examples/halo2_ipa_poseidon2_fixture.rs` が k=8・
`circuit_id=0x103`（arity 3）・入力 `[1, 2, 3]` の fixture を生成する。出力は
`tests/fixtures/halo2_ipa_poseidon2.hex`。digest は
`23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8`。

```text
cargo run --locked --release --example halo2_ipa_poseidon2_fixture [output.hex] [arity] [k]
```

第 2 引数に arity（`0..=12`）を渡すと任意 arity 回路（`BASE + arity`）を
生成する。`k` を省略すると最小 `k`（arity `0..=3` は 7）を使う。committed
arity 3 fixture は params artifact の範囲（`k = 8..=15`）に合わせて `k = 8`
を明示する。arity 12 の committed fixture は
`tests/fixtures/halo2_ipa_poseidon2_arity12.hex`（`circuit_id = 0x10c`、
`k = 9`、入力 `1..=12`、witness 384 バイト、instance 13 値）。

`cargo test --lib halo2_ipa` は次を確認する:

- `prepare` / `prove` / `verify` のラウンドトリップ（cubic k=8、
  Poseidon2 arity 3 k=8）。
- cubic の committed fixture を C ABI 経由で検証（正常系・繰り返し呼び出し）。
- Poseidon2 fixture の validate / verify 成功。
- すべての artifact が同一 canonical magic を使い、非正規 magic（canonical
  magic の 1 byte 変異、または revision を符号化しない中立な 8-byte 値）を
  拒否すること。proof / instances 形式は回路に依存しないこと。
- 任意 arity `0..=12` の最小 `k` での prepare / prove / verify、誤 digest の拒否、witness と公開入力の不一致の
  拒否、arity 0 の空 witness（NULL ポインタ）受理、予約 ID `2` の拒否。
- `poseidon2_arity` / `poseidon2_arity_min_k` の id 符号化と最小 `k` 規則、
  `BASE + 13` の拒否。
- 公開入力の改ざん → `VERIFICATION_FAILED`、proof バイト改ざん → 非 OK
  （panic しない）。
- VK/PK/instances の切り詰め・末尾バイト・内部長の巨大化 → 具体的エラー。
- 非 canonical `Fr`、列数・値数の不一致、Poseidon2 arity 3 の 1 値/2 値/32
  バイト witness の拒否。
- 任意 arity の最小 `k` 未満 → `INVALID_PARAMETER`。
- 不正 magic、未知 `circuit_id`、予約 ID `2`、`k<4` / `k>16`、KZG magic の
  相互拒否。
- 空入力、NULL 入力、NULL 出力、短い出力バッファ。
- one-shot キャッシュ: `prepare` のサイズ取得と本体が keygen を共有すること、
  `prove` のサイズ取得と本体が証明生成を共有すること、出力不足の再試行で
  キャッシュを再利用すること、`k` / `circuit_id` が変われば再生成すること、
  異なる statement で古い証明を再利用しないこと。
- pinned verify: 承認済み Poseidon2 / cubic fixture が自身の digest で
  `verify_pinned` を通り、別の承認済み digest は拒否されること。
- `pinned_verify_rejects_malformed_digest_arguments`: digest 長 0 / 31 / 33 が
  `INVALID_LENGTH`、NULL digest / NULL VK が `NULL_INPUT_WITH_DATA`。

### 観測値（cubic k=8 / Poseidon2 arity 3 k=8、デバッグビルド）

canonical fixture を再生成した時点の値。VK/PK/instances/witness のサイズは
回路形状で決まる。proof のバイト数は fixture の再生成のたびに変わる。

| 項目 | サイズ |
|---|---:|
| cubic VK ペイロード | 106 B |
| cubic VK（envelope） | 126 B |
| cubic PK ペイロード | 73,886 B |
| cubic PK（envelope） | 73,906 B |
| cubic proof transcript | 1,152 B |
| cubic proof（envelope） | 1,164 B |
| cubic instances | 48 B |
| cubic witness | 32 B |
| Poseidon2 VK ペイロード | 682 B |
| Poseidon2 VK（envelope） | 702 B |
| Poseidon2 PK ペイロード | 369,518 B |
| Poseidon2 PK（envelope） | 369,538 B |
| Poseidon2 proof transcript | 3,712 B |
| Poseidon2 proof（envelope） | 3,724 B |
| Poseidon2 instances | 144 B |
| Poseidon2 witness | 96 B |

概算時間（デバッグビルド、この環境）: cubic fixture 生成（keygen + prove +
1 回の verify）で約 5.7 秒、検証 1 回は約 1.5 秒。小さなデモ回路の値であり、
一般的な R1CS frontend の性能ではない。

## Target support / build notes

以下は legacy opt-in 構成（`full,bn254-legacy` または同等の明示 feature）での記録で
ある。0.4.0 以降、標準 default bundle に `halo2_ipa` archive は含まれない。
ICP verify-only canister も同じく legacy opt-in 構成の対象である。wasm の Execute
列は historical な旧記録である。現在の capability table ではこの legacy profile は
WASI Supported（R10.5 BN254 legacy delta: WASI 110 tests / Native 114 tests PASS、
共通 release 240 Native/WASI cases が未変更分を代替）、Bare は Build-only（bn254-legacy final link
PASS、961,304 bytes、imports 0、実行しない。`halo2_kzg` archive/Halo2 KZG 4 symbols を
legacy probe に追加した #121 K5 後の値）である。

| Target | Build | Execute |
|---|---|---|
| Linux x86_64 | yes | yes（Nim + Rust tests） |
| macOS arm64 | yes | yes（Nim + Rust tests） |
| `wasm32-unknown-unknown` | yes | 旧記録: C ABI fixture smoke / Browser Worker（historical / superseded）。現在は BN254 legacy の Bare Build-only gate PASS（実行しない） |
| `wasm32-wasip1` | yes | 旧記録: Node WASI smoke（historical / superseded） |

- `halo2-axiom 0.5.3` は vendored し、wasm で atomics を要求する `multicore`
  を default feature から外している。native では target-specific dependency で
  `multicore` を戻し、並列検証を維持する。詳細は
  `rustcrypto-ffi/third_party/PATCH.md`。
- verify 経路は RNG・ファイル・時計・WASI syscall を必要としない。
  `SingleStrategy` を使い、`AccumulatorStrategy` は使わない。
- `wasm32-unknown-unknown` は `panic = "abort"` のため `catch_unwind` が
  機能しない。入力長・canonical 体要素・curve/subgroup・instance 形状・
  protocol 形状の検査をライブラリ呼び出し前に行う。
- `halo2-ipa-verify-only` は prover / keygen / `prepare` / `prove` /
  `pk_validate` シンボルを除外する。fixture generator や Nim の
  `prepare`/`prove` を同時に使うビルドでは有効にしない。

## セキュリティノート

- **BN254 legacy の安全性警告:** BN254 Halo2 IPA は deprecated legacy opt-in であり、
  標準 bundle から除外されている。pairing を呼ばないことは安全性を保証しない
  （BN254 G1 DLP は pairing 経由で target group DLP に帰着する）。新規資産に使わず、
  旧 proof / VK / PK / params を再利用・変換・cast しない。未監査・production 未承認・
  AI-proof / PQ-safe ではない。Stage D は未完了である。
- VK/PK は呼び出し側が与える信頼入力である。本ライブラリは構造検証と証明
  検証のみを行い、回路がアプリケーションの意図する命題を表すことまでは保証
  しない。**構造解析（magic / circuit id / 内部 VK）は認可境界ではない。**
  承認済み VK の SHA-256 digest を pin し、`verify_pinned` / `verifyPinned`
  （または同等の照合）を必須とする。unpinned `verify` は caller VK を信頼する
  低レベル関数であり、承認済み artifact の検証に使わない。未承認 VK を自動的に
  承認してはならない。
- 外部回路 adapter は VK の構造・circuit id・schema・`k` を検査するが、
  circuit の意味的健全性や VK の信頼性は保証しない。`vk_digest` の pin と
  digest 照合を必須の運用とする。未監査である。
- `verify` は VK ヘッダの `k` から params を得る。`k <= 16` に制限しているが、
  `k` が大きいほど CPU/メモリコストが増える。`ParamsIPA` は thread-local の
  bounded multi-`k` キャッシュ（最大 4 エントリ / 64 MiB、LRU）に `Rc` で保持
  し、命中時は `Rc` clone のみで params の clone / 再生成を行わない。
  `halo2-ipa-params-artifact` 有効時は承認済み artifact を検証してロードし、
  hash-to-curve と Lagrange 変換を省略する。これは canister インスタンスごとの
  heap メモリであり、upgrade で失われ、trusted SRS のキャッシュではない。
  `vk_validate` は params を生成しない。
- 検証成功した VK は complete envelope SHA-256 をキーに別の bounded cache
  （最大 4 エントリ / 8 MiB、LRU）へ保持し、warm path で `VerifyingKey::read`
  を省略する。envelope の構造検証と digest pin は毎回実行し、失敗した proof は
  キャッシュへ挿入しない。
- 入力長・列数・値数・proof/PK の多項式長は decode/allocate 前に検査する。
  不正な PK の巨大 length で `Vec` を確保しないよう、独自の非割当スキャンを
  行う。
- `halo2-axiom` / `halo2curves` は本プロジェクトによる監査を受けていない。
- すべての C ABI 入口は `catch_unwind` で panic を捕捉し、`-1`
  （`RUSTCRYPTO_ERR_PANIC`）を返す。`panic = "abort"` の wasm ターゲットでは
  `catch_unwind` が機能しない点に注意する。
- Poseidon2 Halo2 gate はデモ用であり、監査済みの汎用 Halo2 frontend では
  ない。round 定数は fixed 列で VK にコミットされるが、VK の pin / circuit id
  の承認は利用側の責務である。
- `Poseidon2Chip` は instance 列を触らない。秘密 preimage を扱う回路では、
  呼び出し側が公開すると決めたセル（例: digest）だけを `constrain_instance`
  する。host で計算した digest を無制約に渡さない。
- fixture の固定 seed はテスト専用。本番の IPA blinding には OS CSPRNG を
  使う。

## 未対応と明示的なギャップ

- Poseidon2 hash は任意 arity `BASE + 0..=12` の形でのみ登録済み。3 入力は
  arity 3（`0x103`）を使う。witness は `32 * n` バイト、公開入力は
  `[digest, inputs...]`、最小 `k` は行数規則で 7/8/9。固定 3 入力専用の ID `2`
  は予約済みで、受理しない。
- 任意の回路記述子 / Noir frontend / 実行時の回路コードロードは未対応
  （意図的に提供しない）。外部 crate も `halo2_ipa_registry` の型・macro を
  使ってコンパイル時に登録する。
- 一般的な R1CS frontend／資産用途の汎用 frontend は未対応。組み込み回路
  （cubic と Poseidon2 hash）はデモであり、外部 adapter も未監査である。
- canister 内での proving / keygen は未実装・未試行。mainnet deploy・dfx・
  Candid UI も未対応。
- Poseidon1 Halo2 gate は比較用に実装済みだが、C ABI / Nim / wasm / ICP には
  未登録。width 4・3 入力固定である。
- `Poseidon2Chip` の複数 region 配置、Packed variant の VK/PK/fixture 採用、
  Range Lookup、PK 圧縮・分割配布、4 分木比較、Nim staticlink ICP は未実施。
- ブラウザは headless Chromium のみ。Firefox / Safari、実機スマートフォン、
  cross-origin isolation ありの構成は未検証。
- ICP の数値はローカル PocketIC のもので、mainnet の cycle quote ではない。
  複合回路の同一 k scaling、Browser Worker の複合 fixture も未計測。
- 外部監査は未実施。本ドキュメントの性能値・テスト結果を資産用途の安全性
  保証として扱わない。

## 再現コマンド

> **Historical / superseded（ADR-0126）:** 下記の `wasm / browser / ICP` コマンドは
> 旧テスト基盤のもの、または既に廃止済みの JS/ICP 経路を含む。現在のテスト入口は
> [test-platform-runbook.md](engineering/test-platform-runbook.md) を参照する。
> Native の Rust/Nim テストと旧測定の再現という意味でのみ保持する。

```bash
# Rust unit / integration
cd /application/rustcrypto-ffi
cargo test --locked --lib halo2_ipa
cargo test --locked --lib poseidon2_halo2
cargo test --locked --lib poseidon2_chip
cargo test --locked --lib poseidon1_halo2
cargo test --locked --test halo2_ipa_codec_robustness

# fixture
cargo run --example halo2_ipa_fixture
cargo run --locked --release --example halo2_ipa_poseidon2_fixture

# params artifact
cargo run --locked --release --example halo2_ipa_params_gen -- artifacts
cargo run --locked --release --example halo2_ipa_cache_bench

# native benchmarks
cargo run --locked --release --example halo2_ipa_bench
cargo run --locked --release --example halo2_ipa_scaling_bench
cargo run --locked --release --example poseidon1_halo2_ipa
cargo run --locked --release --example poseidon2_halo2_ipa
cargo run --locked --release --example poseidon2_packed_ipa
cargo run --locked --release --example halo2_ipa_msm_wasm

# wasm / browser / ICP（historical / superseded。現在のテスト入口ではない）
cd /application
bash ci/test_halo2_ipa_wasm.sh /tmp/opencode/halo2-ipa-wasm
bash ci/test_poseidon2_halo2_wasm.sh /tmp/opencode/poseidon2-halo2-wasm
bash ci/test_halo2_ipa_web.sh /tmp/opencode/halo2-ipa-web
bash ci/test_ic_branch85.sh /tmp/opencode/ic-branch85
bash ci/test_halo2_ipa_external_wasm.sh /tmp/opencode/halo2-external-wasm
bash ci/test_halo2_ipa_external_ic.sh /tmp/opencode/halo2-external-ic
bash ci/test_ic_branch88_composite.sh /tmp/opencode/ic-branch88-composite
bash ci/test_halo2_ipa_msm_wasm.sh /tmp/opencode/halo2-ipa-msm-wasm
```

関連ドキュメント:

- [`halo2-kzg.md`](halo2-kzg.md) — Halo2 KZG / SHPLONK プロファイル
- [`poseidon2-bn254.md`](poseidon2-bn254.md) — Poseidon2 ネイティブ API / R1CS gadget
- [`poseidon-bn254.md`](poseidon-bn254.md) — Poseidon1 ネイティブ API
- [`bn254.md`](bn254.md) — BN254 field / curve encoding
- [`release-artifacts.md`](release-artifacts.md) — static archive の配布・pin
- [`zkp-dependencies.md`](zkp-dependencies.md) — 依存 crate / license / target matrix
- [`engineering/`](engineering) — 詳細なベンチマーク・監査・実装記録（正規 API ドキュメントではない）
