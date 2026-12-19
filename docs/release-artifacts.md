# リリース成果物と consumer install 検証

このドキュメントは、`rustcrypto` のリリース用 Rust FFI 静的アーカイブを
**暗号方式別の bundle** として隔離 Nimble 環境へインストールし、consumer が
実際にビルド・リンク・実行できるかを確認する手順をまとめたものである。
リリース公開・監査を完了したという意味ではない。現時点の成果物は未公開・
未コミットであり、個別の SHA-256 で固定して初めて再現可能な配布物として
扱える。0.4.0 は **breaking release** であり、BN254 の standalone 機能（Fr canonical
codec と G1/G2 validation）だけを独立 opt-in として残し、BN254 依存の proof/hash
backend と退役 archive/asset をすべて削除した。標準 bundle は **24 algorithm archive
+ `common` = 25 archive** で BN254 archive を含まない。独立 BN254 bundle は
`bn254`, `bn254_field`, `field_profile`, `common` の 4 archive である。詳細は
[v0.4.0 release notes](releases/v0.4.0.md) と
[migration guide](migration-bn254-field-profiles.md) を参照する。どの profile も
production 承認・独立監査完了ではない。

設計と実測の背景は
[ADR 0097](adr/ADR-0097-per-algorithm-ffi-archives.md) を参照する。

> **テスト基盤の注記（ADR-0126）:** 本書のうち旧 JS/Browser/PocketIC の smoke
> script を実行する手順（例: `ci/test_plonky3_fresh_consumer_web.sh`、
> `ci/test_*_wasm.sh` による Node 実行）は historical / superseded であり、現在の
> 正規テスト入口ではない。現在のテストは
> [testing.md](engineering/testing.md) の
> `nimble test -y` / `nimble testWasi`（`ci/test_wasi.sh`）/
> `nimble buildWasm`（`ci/build_wasm.sh`）と `ci/build_test_archives.sh` を使う。
> release consumer/archive 契約の script は PR CI / 開発時回帰検証で実行する。
> release workflow は機能suiteを再実行せず、製品アーカイブの build / split /
> validate / stage / publish のみを行う。WASI の成功を Browser / Web Crypto /
> ICP host API の保証として主張しない。

## 1. 対象成果物とレイアウト

配布物は単一の `librust_crypto_ffi.a` ではなく、方式ごとの
`librust_crypto_ffi_<id>.a` と共通 runtime の
`librust_crypto_ffi_common.a`、および `manifest.json` で構成される。

| target | Cargo triple | 生成ホスト |
|---|---|---|
| `linux-x86_64` | native | Linux x86_64 |
| `macos-arm64` | `aarch64-apple-darwin` | macOS arm64 |
| `wasm32-unknown-unknown` | `wasm32-unknown-unknown` | Linux / macOS |
| `wasm32-wasip1` | `wasm32-wasip1` | Linux / macOS |

wasm / macOS の archive はクロス生成せず、それぞれの target をビルドできる
ホストで `build_archives.py` を実行する。wasm のシンボル検査には `llvm-nm`
が必要で、`NM` 環境変数で上書きできる。

bundle の配置は次のとおり。

```text
rustcrypto-ffi/dist/<target>/<profile>/
  manifest.json
  librust_crypto_ffi_common.a
  librust_crypto_ffi_sha256.a
  librust_crypto_ffi_sha3.a
  librust_crypto_ffi_blake2.a
  librust_crypto_ffi_hmac.a
  ... （0.4.0 標準 24 方式）
```

0.4.0 標準 bundle の方式 ID は次の 24 個である（`bn254` / `bn254_field` および退役 7 archive ID は含まない）。

```text
sha256 sha3 blake2
hmac hkdf pbkdf2 scrypt argon2 password_hash bcrypt
aes_gcm aes_gcm_siv chacha20poly1305
secp256k1 schnorr p256 p384 ed25519 rsa hpke
x509
bls field_profile plonky2
```

これに `common` を加えた **25 archive** が標準 bundle である。`field_profile` は
純粋な canonical codec であり、BN254 legacy profile ID 1 の codec validation を
提供するが proof / curve backend ではなく、BN254 archive を必要としない。
`plonky3` と `bulletproofs_r1cs` は optional であり、標準 bundle には含めない。
それぞれ別の Cargo feature / 別 bundle としてビルドし、consumer が明示した場合だけ
リンクする。退役した Halo2 IPA / Halo2 KZG / PLONK/BN254 / Groth16/BN254 /
Poseidon/Poseidon2 の archive は 0.4.0 で削除され、標準 bundle・独立 BN254 bundle の
いずれにも含めない。

### 独立 BN254 standalone（opt-in、0.4.0）

標準 bundle の 25 archive は引き続き **24 algorithm archive + `common`** であり、
`bn254` / `bn254_field` を含まない。独立 BN254 opt-in は次の 4 archive だけで構成する:

```text
bn254 bn254_field field_profile common
```

- 退役 7 archive ID（`poseidon`, `poseidon2`, `groth16`, `groth16_prover`,
  `plonk_bn254`, `halo2_kzg`, `halo2_ipa`）は `archives.json` と配布物から削除された。
  混入・参照は fail closed で拒否する。退役 asset
  `rustcrypto-ffi-bn254-legacy-*` / `rustcrypto-ffi-bn254-field-only-*` も存在しない。
- 独立 bundle の asset は
  `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz`（+ `.sha256`）、profile label は
  `bn254`、Nimble task は `fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`。
- Cargo は `--no-default-features --features minimal,bn254`、Nim は
  `-d:rustcryptoBn254`。`default` / `full` は `bn254` を含まない。
- archive は `bn254`（G1/G2 + Fr validation）と `bn254_field`（Fr canonical codec）。
  共有 `field_profile` は ID=1 を pure codec として検証できるが BN254 backend を
  import/link しない。`bn254_field` が依存してよいのは共有 helper のみで、他方式
  archive を含めない。
- 旧 Cargo feature `bn254-legacy` / `bn254-field-only` / `halo2-ipa-*` と Nim define
  `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly` は削除済み。旧 define は
  warning + 明示 compile-time error、旧 feature は unknown feature として失敗する。
- 独立 BN254 bundle にも退役 proof/hash backend を含めない。既存の
  Fr/G1/G2 encoding・point-at-infinity・on-curve/subgroup・error contract は不変。

独立 bundle のローカル生成例:

```sh
cd /application/rustcrypto-ffi
cargo build --locked --release --lib --no-default-features --features minimal,bn254
```

生成した bundle は標準 bundle とは別の dist 名 / asset 名で staging し、
`ci/validate_rustcrypto_ffi_bundle.sh` と
`ci/check_release_archive_listing.sh` で検証する。標準 bundle に BN254 archive がない
こと、独立 `bn254` asset に上記 4 archive だけが含まれることを確認する。実行結果は
[BN254 Stage D evidence](engineering/proof-systems.md) を参照する。

### Halo2 KZG / PLONK BN254 移行 example（#120 / #121 / ADR-0114 / ADR-0114、retired backend は削除済み）

- 0.4.0 で `halo2_kzg` / `plonk_bn254` / `halo2_ipa` / `groth16` /
  `groth16_prover` / `poseidon` / `poseidon2` の archive・C ABI・fixture・feature・
  define・asset は削除された。旧 API / wire / proof は受理せず、`bn254-legacy` 等の
  opt-in 経路や Stage D 未完了を前提とする記述は historical である。
- 標準 bundle は **25 archives / 129 roots**（24 方式 + `common`）で BN254 archive を
  含まない。独立 BN254 bundle は `bn254`, `bn254_field`, `field_profile`, `common` の
  4 archive のみ。
- 現行の consumer-owned 移行例は標準 bundle や library 固定 registry の一部ではない:
  - `examples/halo2-kzg-migration`: Pasta/Vesta IPA 外部回路例（current は single
    `0x2_1001` v1 と multi `0x2_1002` version 2、historical `history/multi_v1`）。
  - `examples/plonk-bn254-migration`: Pasta/Vesta IPA の compile-time
    `ApprovedCircuit` 外部回路例（`0x2_2001`–`0x2_2003`）。
  - `examples/plonky3-external-air`: Goldilocks Hiding FRI external AIR 例
    （Halo2 KZG migration の AIR `(10,2)` rev2、PLONK migration の AIR
    `(11,1)`–`(13,1)`、descriptor / expected public の独立 pin）。
- 移行例は experimental / 未監査 / production-blocked。Native/WASI 実行と Bare
  build/link-only が対象で、Browser / JS / Node / ICP / PocketIC 実行は現在の保証では
  ない。実測・negative test・benchmark の詳細は
  [Halo2 KZG migration evidence](engineering/proof-systems.md) §7 と
  [PLONK/BN254 migration evidence](engineering/proof-systems.md) §7–§10
  を参照する（旧 legacy 回帰の記録は historical であり、現行の retired API 証跡には
  流用しない）。旧世代の `test_halo2_kzg_migration_legacy.sh` /
  `test_bn254_legacy_optin.sh` 等に依存する手順は現行手順ではない。
- 外部 legacy BLS12-381 KZG は **NOT ADOPTED / unsupported** であり、新規 KZG
  archive / asset / 曲線 crate を追加しない。BN254 への rollback は禁止する。
- 詳細は [ADR-0114](adr/ADR-0114-migration-priority.md)、
  [ADR-0114](adr/ADR-0114-migration-priority.md)、
  [Halo2 KZG migration guide](engineering/proof-systems.md)、
  [PLONK/BN254 migration guide](engineering/proof-systems.md) を参照する。

### Groth16/BLS12-381（experimental, optional）

実験的な `groth16-bls12381` profile は標準 bundle に含めない。配布単位は
次の 2 archive である。

| archive ID | Cargo feature | 内容 |
|---|---|---|
| `groth16_bls12381` | `groth16-bls12381` | verify-only。`verify` / `vk_validate` / `proof_validate` / `vk_digest` / `profile_id` / `codec_version` を所有し、`_prove` / `_setup` を含めない |
| `groth16_bls12381_prover` | `groth16-bls12381-prover` | `setup` / `prove` / `key_prepare` / `key_release` / `prove_prepared`。verify-only archive に additive。開発用 single-party setup のみ |

```sh
cd /application/rustcrypto-ffi
cargo build --locked --release --lib --no-default-features \
  --features "minimal,groth16-bls12381"
python3 tools/build_archives.py --target linux-x86_64 --profile release
```

prover を含む bundle は `groth16-bls12381-prover` を指定する。verify-only
consumer は prover archive をリンクせず、prover module を import しない。
同一 target に両 feature を混在させた bundle を verify-only 配布として
流用しない。system link flag は `-lm`。詳細と未了 gate は
[ADR-0110](adr/ADR-0110-groth16-bls12381.md)、
[verifier](groth16-bls12381.md)、[prover](groth16-bls12381-prover.md) を参照する。

### Plonky3 の配布境界

- `plonky3` は汎用 AIR framework の optional feature であり、固定 AIR
  registry / 9 AIR / example AIR を含まない。固定 v1 `0x50330001` / 1 は独立
  `examples/plonky3-legacy-air` package が所有する。library に
  `plonky3-legacy` feature はない。
- `plonky3` の通常 bundle は汎用 engine / application / descriptor / codec /
  gadget だけを含み、標準 release artifact に固定 AIR や example registry を
  混入させない。
- `librust_crypto_ffi_plonky3_app.a` は `examples/plonky3-external-air` の
  完成 AIR を含む **example / consumer bundle** であり、標準 bundle でも
  通常の library distribution でもない。生成は
  `ci/build_plonky3_example_bundle.sh <target> [prover|verify-only]` を使う。
  これは既存の `ci/build_plonky3_application_bundle.sh` を呼ぶ wrapper である。
- `librust_crypto_ffi_plonky3_fresh_consumer.a` は
  `examples/plonky3-fresh-consumer` の consumer-owned C ABI であり、標準
  bundle ではない。生成は
  `ci/build_plonky3_fresh_consumer_bundle.sh <target> [prover|verify-only]` を
  使う。
- 固定 v1 legacy bundle は regression / compatibility 用であり、legacy package
  を明示した場合だけ生成・リンクする。標準 `archives.json` に legacy entry を
  置かない。
- 新しい AIR の追加・変更は、標準 bundle の再配布や library の固定 ID 追加を
  要求しない。consumer は自分の AIR と C ABI を別 crate でビルドする。
- Nim の install tree は汎用 `plonky3_app.nim` / `plonky3_app_provider.nim` だけを
  持ち、固定 `rustcrypto_plonky3_app_*` の raw 宣言、`plonky3_app` archive link、
  固定 AIR marker / schema を含まない。example の `plonky3_app_raw.nim` が raw
  宣言、`plonky3_app_example_provider.nim` が唯一の link と provider hook、
  `plonky3_app_example.nim` が固定 schema を所有する。
- 旧 `plonky3_app_compat.nim` / `ffi/plonky3_app.nim`、`AppPlonky3Stark`、
  `Plonky3AppCompatProvider`、`AppCompatBackend`、`-d:rustcryptoPlonky3App`、
  重複 Nimble task は P3 で source-breaking に削除した。既存外部利用者はいない
  前提であり、互換 alias / forwarding は置かない（0.3.0）。
- 詳細は
  [ADR-0091](adr/ADR-0091-plonky3.md) と
  [ADR-0091](adr/ADR-0091-plonky3.md) を参照する。

標準 release に固定 AIR / example archive が混入していないことは、
`ci/test_plonky3_framework_boundary.sh` が `PLONKY3_RELEASE_DIST` の全
`<target>/release/manifest.json` を検査する。これは PR CI / 開発時の回帰gateで
あり、公開 Git consumer も `.github/workflows/test.yml` の専用PR jobで検証する。
release buildは各 product identity と manifest/archive inventoryを検品する。

leanEthereum の post-quantum 方式 `lean_sphincs` / `lean_xmss` / `lean_vm`
も optional であり、標準 bundle には含めない。`full,lean-sphincs,lean-xmss,lean-vm`
でビルドした別 bundle を作り、Nim 側は `-d:rustcryptoLean` または各 scheme
module の直接 import で opt-in する。リリースでは
`rustcrypto-ffi-lean-v<version>-linux-x86_64.tar.gz`（Linux のみ、wasm 非対応）
として標準 bundle とは別 asset にする。詳細は
[ADR-0106](adr/0106-lean-pq-signatures.md) と
[lean-sphincs](lean-sphincs.md) / [lean-xmss](lean-xmss.md) /
[lean-vm](lean-vm.md) を参照する。wasm bundle には lean archive を含めない。

旧集約 archive（`librust_crypto_ffi.a`、
`librust_crypto_ffi-linux-x86_64.a` など）は**配布しない**。resolver は旧
archive を検出すると移行エラーとして拒否する。

### vendor / cache への配置

bundle は次の順で解決される。

1. `src/rustcrypto/vendor/rustcrypto-ffi/<target>/<profile>/`
2. `$XDG_CACHE_HOME/rustcrypto/ffi/v<version>/<target>/<profile>/`
   （`XDG_CACHE_HOME` 未設定時は `~/.cache`）
3. リポジトリ内の `rustcrypto-ffi/dist/<target>/<profile>/`

```text
src/rustcrypto/vendor/rustcrypto-ffi/linux-x86_64/release/
  manifest.json
  librust_crypto_ffi_common.a
  librust_crypto_ffi_sha256.a
  ...

$XDG_CACHE_HOME/rustcrypto/ffi/v0.4.0/linux-x86_64/release/
  manifest.json
  librust_crypto_ffi_common.a
  ...
```

`vendor/` は `.gitignore` 対象であり、リポジトリへ commit しない。bundle は
全部取得してよい。**bundle を全部持つことと、最終バイナリへ全部取り込むことは
別である。** Nim の resolver は import された方式の manifest closure だけを
link し、section GC が未使用 section を落とす。

### 実測サイズ（履歴: 2026-11-30、Linux x86_64、release。Stage C 前の記録）

以下は 0.4.0 前（BN254 archive が標準 bundle に含まれていた時期）の
`rustcrypto-ffi/dist/linux-x86_64/release/manifest.json` の `archives.*.size` の
記録である。archive サイズであり、最終バイナリサイズではない。toolchain や再ビルドで
数 B〜数百 B 変動し得る。**0.4.0 の標準 bundle は下表の BN254 archive
（`bn254`, `poseidon`, `poseidon2`, `groth16`, `groth16_prover`, `plonk_bn254`,
`halo2_kzg` 等）を含まない。** 現行サイズは 0.4.0 bundle を再生成して取得する。

| archive | size (bytes) | MiB |
|---|---:|---:|
| `librust_crypto_ffi_sha256.a` | 2,616 | 0.00 |
| `librust_crypto_ffi_sha3.a` | 3,556 | 0.00 |
| `librust_crypto_ffi_blake2.a` | 5,544 | 0.01 |
| `librust_crypto_ffi_hmac.a` | 4,956 | 0.00 |
| `librust_crypto_ffi_hkdf.a` | 6,336 | 0.01 |
| `librust_crypto_ffi_pbkdf2.a` | 6,692 | 0.01 |
| `librust_crypto_ffi_scrypt.a` | 17,986 | 0.02 |
| `librust_crypto_ffi_argon2.a` | 296,186 | 0.28 |
| `librust_crypto_ffi_password_hash.a` | 141,266 | 0.13 |
| `librust_crypto_ffi_bcrypt.a` | 117,056 | 0.11 |
| `librust_crypto_ffi_aes_gcm.a` | 26,510 | 0.03 |
| `librust_crypto_ffi_aes_gcm_siv.a` | 26,592 | 0.03 |
| `librust_crypto_ffi_chacha20poly1305.a` | 8,698 | 0.01 |
| `librust_crypto_ffi_secp256k1.a` | 31,456 | 0.03 |
| `librust_crypto_ffi_schnorr.a` | 7,988 | 0.01 |
| `librust_crypto_ffi_p256.a` | 23,690 | 0.02 |
| `librust_crypto_ffi_p384.a` | 23,522 | 0.02 |
| `librust_crypto_ffi_ed25519.a` | 218,124 | 0.21 |
| `librust_crypto_ffi_rsa.a` | 302,768 | 0.29 |
| `librust_crypto_ffi_hpke.a` | 65,928 | 0.06 |
| `librust_crypto_ffi_x509.a` | 13,680 | 0.01 |
| `librust_crypto_ffi_bls.a` | 1,402,388 | 1.34 |
| `librust_crypto_ffi_bn254.a` | 18,920 | 0.02 |
| `librust_crypto_ffi_poseidon.a` | 32,880 | 0.03 |
| `librust_crypto_ffi_poseidon2.a` | 44,068 | 0.04 |
| `librust_crypto_ffi_groth16.a` | 20,588 | 0.02 |
| `librust_crypto_ffi_groth16_prover.a` | 10,736 | 0.01 |
| `librust_crypto_ffi_plonk_bn254.a` | 504,578 | 0.48 |
| `librust_crypto_ffi_plonky2.a` | 1,153,364 | 1.10 |
| `librust_crypto_ffi_halo2_kzg.a` | 39,760 | 0.04 |

### Branch 123 で追加された field-only archive（履歴: 2026-12-10、Linux x86_64、release）

Branch 123 の field-only 分離で追加された archive の実測サイズ（Stage C 前の記録）。
0.4.0 では `bn254_field` / `bn254` は独立 BN254 bundle のみ、`poseidon` /
`poseidon2` / `halo2_ipa` は削除済みであり、標準に残るのは `field_profile` のみである。
数値は archive サイズであり、最終バイナリサイズではない。

| archive | size (bytes) | MiB | 用途 |
|---|---:|---:|---|
| `librust_crypto_ffi_bn254_field.a` | 10,942 | 0.01 | BN254 `Fr` field-only canonical codec |
| `librust_crypto_ffi_field_profile.a` | 4,674 | 0.00 | 複数 field の canonical length/validate |
| `librust_crypto_ffi_bn254.a` | 12,998 | 0.01 | G1/G2 curve validation（`bn254_field` に依存） |
| `librust_crypto_ffi_poseidon.a` | 32,900 | 0.03 | Poseidon1/BN254（`bn254_field` に依存） |
| `librust_crypto_ffi_poseidon2.a` | 44,084 | 0.04 | Poseidon2/BN254（`bn254_field` に依存） |
| `librust_crypto_ffi_halo2_ipa.a` | 122,304 | 0.12 | legacy Halo2 IPA/BN254（`bn254_legacy` に依存） |
| `librust_crypto_ffi_common.a` | 48,956,680 | 46.69 | 共通 runtime |
| **合計** | **53,657,416** | **51.17** | — |

- `manifest.json` は約 85 KB（この測定時は 85,617 B）。
- 旧集約 archive は 59,214,994 B であった。合計値の差は主に object の重複排除と
  metadata の差であり、最終バイナリの削減を意味しない。
- common が合計の大部分を占めるのは、std・panic・allocator・複数方式で共有する
  依存 crate の object を集約しているためである。
- 小規模 consumer では std が支配的なため、archive を分けても最終サイズは
  ほとんど変わらない。実測では SHA-256 のみの C consumer が 4,475,056 B
  （未 strip、`--gc-sections`）で、旧集約 archive の 4,475,064 B と 8 B 差で
  あった。分割の効果は配布物の選択性とリンク閉包の明示性にある。

## 2. manifest schema

`manifest.json` は schema v1 で、ビルド・配布・解決・CI が共有する単一の
仕様である。主なフィールドは次のとおり。

| フィールド | 内容 |
|---|---|
| `schemaVersion` | 現在は `1`。不一致は resolver が拒否する |
| `package` / `packageVersion` | Rust facade の package 名と `Cargo.toml` version |
| `target` / `cargoTarget` | 配布 target ID と Cargo triple（native は同一） |
| `profile` | `release` / `debug` |
| `rustToolchain` | ビルドした `rustc -Vv` の先頭行 |
| `codegenUnits` | facade の codegen units（1024） |
| `stagingStaticlib` | 分割前 staticlib の `sha256` / `size` / `objectCount` |
| `commonArchive` | 共通 archive の ID（`common`） |
| `algorithms` | このビルドに含まれる方式 ID（`common` は含まない） |
| `archives` | ID ごとの `file` / `sha256` / `size` / `objectCount` / `objects` / `symbols` / `dependencies` / `linkOrder` |
| `symbolOwners` | 公開 C ABI root → 所有 archive ID |
| `systemLinkFlags` | `-lm` などの追加 link flag |

`archives.<id>.dependencies` は直接依存する archive ID、
`archives.<id>.linkOrder` は SCC を考慮した依存先優先のリンク順である。
`common` の object が別方式の root を参照することがあるため、`linkOrder` は
実際の API 利用より広い archive を含み得る。通常の静的アーカイブは参照された
member だけを展開するので、リンク入力の多さは最終シンボル集合を意味しない。

抜粋例:

```json
{
  "schemaVersion": 1,
  "package": "rustcrypto-ffi",
  "packageVersion": "<rustcrypto-ffi/Cargo.toml の version>",
  "target": "linux-x86_64",
  "cargoTarget": "linux-x86_64",
  "profile": "release",
  "rustToolchain": "rustc 1.99.1 (58cf8f9c3 2026-10-13)",
  "codegenUnits": 1024,
  "stagingStaticlib": {
    "sha256": "<分割前 staticlib の SHA-256>",
    "size": 61530190,
    "objectCount": 1140
  },
  "commonArchive": "common",
  "algorithms": ["sha256", "sha3", "..."],
  "archives": {
    "sha256": {
      "file": "librust_crypto_ffi_sha256.a",
      "sha256": "<archive の SHA-256>",
      "size": 2616,
      "objectCount": 1,
      "objects": ["rust_crypto_ffi-....rcgu.o"],
      "symbols": ["rustcrypto_sha256"],
      "dependencies": ["common"],
      "linkOrder": ["sha256", "common"]
    },
    "common": {
      "file": "librust_crypto_ffi_common.a",
      "sha256": "<archive の SHA-256>",
      "size": 48956680,
      "objectCount": 476,
      "objects": ["..."],
      "symbols": [],
      "dependencies": [],
      "linkOrder": []
    }
  },
  "symbolOwners": {
    "rustcrypto_sha256": "sha256"
  },
  "systemLinkFlags": ["-lm"]
}
```

`symbolOwners` は公開 C ABI の所有 archive を表す。内部 Rust シンボルは
manifest の所有権表には載せず、`archives.<id>.objects` の provenance と
archive の SHA-256 で監査する。

### checksum

release asset の `.sha256` sidecar は bundle（tar.gz）全体を固定する。bundle を
展開した後は、manifest に記録された各 archive の checksum を検証できる。

```sh
# 配布 asset 全体
sha256sum -c rustcrypto-ffi-v<version>-linux-x86_64.tar.gz.sha256

# 展開後の bundle
cd src/rustcrypto/vendor/rustcrypto-ffi/linux-x86_64/release
jq -r '.archives[] | "\(.sha256)  \(.file)"' manifest.json | sha256sum -c -
```

`jq` がない環境では、manifest の `sha256` と `file` を読み、`sha256sum` /
`shasum -a 256` で個別に照合する。空ファイル・checksum 不一致・manifest の
`target` 不一致は resolver がエラーにする。

release tarball 自体の作成（staging）と `.sha256` sidecar の生成は
[7. リリース tarball staging](#7-リリース-tarball-staging) にまとめる。sidecar は
tarball の basename だけを記録するため、照合は tarball と同じディレクトリで行う。

## 3. 検証手順

標準の検証は次の 1 コマンドである。

```sh
cd /application
bash ci/test_release_consumer.sh
```

このスクリプトは、native / `wasm32-unknown-unknown` / `wasm32-wasip1` の
staging staticlib をビルドし、`build_archives.py` で方式別 bundle を生成し、
`ci/validate_rustcrypto_ffi_bundle.sh` で manifest の schema・version・target・
checksum・symbol ownership・旧集約 archive の不在を検証する。その後、bundle を
package vendor と隔離 cache へ同期し、隔離した `NIMBLE_DIR` /
`XDG_CACHE_HOME` にインストールして、手動 `--passL` なしの consumer を
ビルド・実行する。

個別の検証だけを行う場合:

```sh
# manifest と archive の整合性
bash ci/validate_rustcrypto_ffi_bundle.sh \
  rustcrypto-ffi/dist/linux-x86_64/release linux-x86_64 "" release

# 未使用方式の code/data が最終バイナリに残らないことの native gate
bash ci/test_archive_split.sh
```

`ci/test_archive_split.sh` は SHA-256 のみ、SHA-256 + HMAC + secp256k1、
umbrella import の 3 consumer をリンクし、`nm` で不要な `rustcrypto_*` root が
ないことを確認する。`RUSTCRYPTO_ARCHIVE_SPLIT_REBUILD=1` を付けると native
bundle を再生成する。

手動で同じ流れを確認する場合は次のとおり。

1. `rustcrypto-ffi` で target ごとに release staticlib をビルドする。
2. `tools/build_archives.py` で方式別 archive と manifest を生成する。
3. bundle を vendor と cache へ配置する。
4. 隔離した `NIMBLE_DIR` / `XDG_CACHE_HOME` にパッケージをインストールする。
5. manifest の checksum と consumer のリンク・実行を確認する。
6. 最終バイナリの `nm` で、利用していない方式の root が残っていないことを
   確認する。

### 3.1 archive の生成

```sh
cd /application/rustcrypto-ffi

cargo build --locked --release --lib
cargo build --locked --release --lib --target wasm32-unknown-unknown
cargo build --locked --release --lib --target wasm32-wasip1

python3 tools/build_archives.py --target linux-x86_64 --profile release
python3 tools/build_archives.py --target wasm32-unknown-unknown --profile release
python3 tools/build_archives.py --target wasm32-wasip1 --profile release
```

macOS arm64 では、macOS ホストで
`cargo build --locked --release --lib`（または
`--target aarch64-apple-darwin`）を実行した後、
`python3 tools/build_archives.py --target macos-arm64 --profile release` を
実行する。wasm では `llvm-nm` が必要である。

`build_archives.py` は次を検査し、違反時は archive を書き出さずに失敗する。

- 同じ C ABI root を複数方式が宣言していないこと
- 1 つの object に複数方式の root が混在していないこと
- 各 root がちょうど 1 つの archive に所有されていること
- archive の未定義 `rustcrypto_*` が依存閉包で解決できること
- `archives.json` の禁止シンボル prefix が混入していないこと
- `common` と各方式の archive が空でないこと

書き込みなしの検査は `--check-only` で行える。

```sh
python3 tools/build_archives.py --target linux-x86_64 --profile release --check-only
```

### 3.2 vendor / cache への配置

ローカル開発では `nimble buildRustFfiLocal` を入口にする。bundle の生成と
vendor / cache への同期はこのタスクが行う。手動で同じ状態にする場合は、
`dist` の中身を配置する。

```sh
cd /application
for target in linux-x86_64 wasm32-unknown-unknown wasm32-wasip1; do
  dest="src/rustcrypto/vendor/rustcrypto-ffi/$target/release"
  test -f "rustcrypto-ffi/dist/$target/release/manifest.json"
  mkdir -p "$dest"
  cp -a "rustcrypto-ffi/dist/$target/release/." "$dest/"
done
```

cache へ置く場合は、`rustcrypto.nimble` の version を使って
`$XDG_CACHE_HOME/rustcrypto/ffi/v<version>/<target>/release/` に同じ内容を
配置する。version が変わったら旧 cache を再利用しない。

### 3.3 隔離 Nimble での consumer install

0.4.0 の標準 bundle / 標準 install では BN254 archive（`bn254` / `bn254_field`）は
利用できない。退役した `halo2` / `poseidon` / `poseidon2` / `groth16` 等は完全削除
済みで利用経路自体が存在しない。独立 BN254 を使う consumer は §1 の独立 bundle
（`nimble fetchRustFfiBn254` / `bn254` profile、`-d:rustcryptoBn254`）を明示する。
以下の標準 consumer 手順は BN254 非依存の example を対象とする。

```sh
cd /application
work="$(mktemp -d /tmp/opencode/rustcrypto-consumer.XXXXXX)"
export XDG_CACHE_HOME="$work/cache"
export NIMBLE_DIR="$work/nimble"

# Nimble 0.24.1 は `nimble install /path` を path 依存として扱うため、
# パッケージのディレクトリで引数なしインストールを行う。
nimble install -y --offline

pkg="$(find "$work/nimble/pkgs2" -maxdepth 1 -type d -name 'rustcrypto-*' | head -n 1)"
mkdir -p "$work/consumer"
cp -a example/. "$work/consumer/"
cd "$work/consumer"
nimble c -y --offline --hints:off --warnings:off -o:example src/main.nim
./example
```

consumer の出力は次の形式で、最後の行が `verification: true` であれば成功で
ある。秘密鍵・署名は毎回ランダムなので値は実行ごとに異なる。

```text
secretKey: [...]
publicKey: 02...
signature: ...
verification: true
```

`example/example.nimble` の `bin = @["example"]` と `src/main.nim` の組み合わせは
`nimble build` の既定探索と一致しないため、上記手順では
`nimble c src/main.nim` を使う。これは consumer のリンク・実行確認を目的とした
明示的なビルドであり、`nimble build` の成功を主張するものではない。

### 3.4 リンク結果の確認

Nim consumer は手動 `--passL` を書かない。`import rustcrypto/algorithm/sha256`
（または低水準の `rustcrypto/algorithm/ffi/sha256`）だけで manifest の closure が
登録される。リンク後、最終バイナリに残った C ABI root を確認する。

```sh
nm -g --defined-only ./example | grep ' T rustcrypto_' || true
```

SHA-256 のみを使う consumer では `rustcrypto_sha256` だけが残り、
`rustcrypto_rsa_*`、`rustcrypto_bls12_*`、`rustcrypto_halo2_*`、
`rustcrypto_groth16_*`、`rustcrypto_plonk_*`、`rustcrypto_poseidon*` は
現れない。umbrella の `import rustcrypto/algorithm/ffi` を使った場合も、
最終バイナリの root は実際に呼んだ方式だけである。

wasm では `llvm-nm` または `wasm-tools` / `wasm-objdump` で、imports / exports と
到達可能な関数を確認する。strip 後の名前消失を未使用コード除去の証拠にしない。

### 3.5 手動 C consumer

C から直接リンクする場合は、利用方式の archive と `common` を依存順
（common 最後）で渡し、section GC を有効にする。

```sh
cc consumer.c -o consumer \
  rustcrypto-ffi/dist/linux-x86_64/release/librust_crypto_ffi_sha256.a \
  rustcrypto-ffi/dist/linux-x86_64/release/librust_crypto_ffi_common.a \
  -Wl,--gc-sections -lm
```

複数方式を使う場合は、manifest の `linkOrder` に従って依存先を先に並べる。
ELF / wasm では循環参照を解消するため
`-Wl,--start-group ... -Wl,--end-group` を使う。macOS では
`-Wl,-dead_strip` を付け、依存順と逆順の 2 パスでリンクする。旧集約 archive を
併せてリンクしてはならない。

### 3.6 Plonky3 distribution boundary

Plonky3 package/API boundary、removed Nim API、published Git consumer は PR CI の
S1 / `plonky3-published-git-consumer` job で検証する。release buildでは各製品の
prepared identity と archive/manifest inventoryを検査し、Plonky3固定AIRや
consumer archiveを含まないことを検品する。CI workflowは機能suiteを起動しない。
境界仕様は [ADR-0091](adr/ADR-0091-plonky3.md) を参照する。

## 4. Halo2 IPA / Poseidon2 の canonical envelope（REMOVED in 0.4.0）

> **REMOVED:** Halo2 IPA/BN254、Poseidon2 Halo2 gate/chip/circuit、Halo2 KZG/BN254
> SHPLONK、Halo2 IPA の verify-only / params artifact features、`halo2_ipa` /
> `halo2_kzg` / `poseidon` / `poseidon2` archives は 0.4.0 で完全削除された。
> 旧 envelope（VK `RCH2IPVK` / PK `RCH2IPPK` / proof `RCH2IPPF` / instances
> `RCH2IPIN`）と旧 fixtures（`halo2_ipa_bn254.hex`、`halo2_ipa_poseidon2*.hex`、
> `halo2_ipa_external_chain.hex` 等）は現行 tree / 配布物に存在せず受理されない。
> 旧 wire を別方式へ再割当しない。

現行の替代は Pasta/Zakura IPA（`Zakura` の型付き proof / instances / params /
`ApprovedCircuit`）または Goldilocks/Plonky3 external AIR である。詳細は
[Halo2 IPA / BN254（REMOVED）](halo2-ipa.md)、
[Halo2 KZG / BN254（REMOVED）](halo2-kzg.md)、
[ADR-0114](adr/ADR-0114-migration-priority.md)、
[ADR-0105](adr/ADR-0105-zakura.md) を参照する。

## 5. 制約・未完了事項

- 0.4.0 の標準 bundle は BN254 archive を含まない。独立 BN254 bundle は
  `bn254`, `bn254_field`, `field_profile`, `common` のみで、退役 proof/hash
  backend を含まない。旧 legacy / field-only bundle と asset は削除済み。
- どの profile も production 承認・独立監査完了ではなく、AI-proof / PQ-safe /
  128-bit security を無条件に主張しない。FRI は自動的に PQ-safe ではなく、単一 field
  element digest の generic collision は約 127.5-bit。旧 proof / root / PK / VK / SRS /
  params の再利用・変換・cast は禁止する。
- 実行した検証・checksum・未実行範囲は
  [BN254 Stage D evidence](engineering/proof-systems.md) を参照する。
- この検証は **mainnet への配備、release asset の公開、package registry への
  公開を行っていない**。ローカルの隔離 Nimble 環境での consumer install のみを
  確認した。
- 独立したセキュリティ監査は未実施である。暗号資産・本番用途の安全性を保証
  しない。
- 実測した consumer 実行は native Linux x86_64 のみである。
  `wasm32-unknown-unknown` / `wasm32-wasip1` は archive と manifest の生成、
  checksum、resolver の解決までを確認する。wasm の実行検証は旧 `ci/test_*_wasm.sh`
  （historical / superseded by ADR-0126）の記録に留まり、現在のプラットフォームでは
  WASI は `ci/test_wasi.sh`、Bare Wasm は `ci/build_wasm.sh` の build/link 検証のみ
  である。macOS arm64 は macOS ホストでの生成・consumer 検証が別途必要である。
- 現在の成果物は未公開・未コミットであり、本ドキュメント記載の SHA-256 は
  上記実行環境での記録である。将来のリリースでは version と SHA-256 を必ず
  再取得して固定すること。
- リポジトリ内に旧集約 archive 名を参照する script / example / CI が残って
  いる場合、それらは方式別 bundle へ移行するまでこの配布形式を使えない。
  移行時は単一パスではなく manifest と方式 ID を解決する。

## 6. Poseidon2 の列/行最適化

Poseidon2 Halo2 回路は 25 → 17 advice 列、hash は 65 → 66 行（sponge の長さ
IV 行）へ変わった。artifact は共通の canonical envelope（VK `RCH2IPVK` /
PK `RCH2IPPK` / proof `RCH2IPPF` / instances `RCH2IPIN`）を使い、VK/PK は
この回路形状で再生成されている。committed fixture は
`tests/fixtures/halo2_ipa_poseidon2.hex`（VK 702 B、proof 3,724 B、
k=8）と `tests/fixtures/halo2_ipa_poseidon2_arity12.hex`（k=9）である。

公開 params artifact（`rustcrypto-ffi/artifacts/*.bin`）はビルド入力の生成物
であり、git にはコミットしない。release/CI では
`bash ci/halo2_ipa_params_artifacts.sh` で生成し、Rust 定数に固定した
payload SHA-256 と照合してから artifact feature をビルドする。

consumer が古い 25 列版の `halo2_ipa` archive を使うと、新しい fixture の
proof は検証できない。bundle を作り直し、VK digest（Poseidon2 arity 3 は
`fa95ba371951e00820a1ea9b6f8b1a940b0c76bab8f4398b55800acf43b449f8`）と
artifact を再 pin すること。公開 params artifact の再生成・検証方法は
[`halo2-ipa.md`](halo2-ipa.md) を参照。

## 7. リリース tarball staging

release asset の tarball は、`rustcrypto-ffi/dist/<target>/<profile>/` の
bundle を `<target>/<profile>/` だけをトップレベルに持つ構造で tar.gz にし、
同じ basename の `.sha256` sidecar を添えたものである。bundle の内容検証は
`ci/validate_rustcrypto_ffi_bundle.sh` が担い、tarball の作成・一覧検査・
checksum 生成は Linux / macOS 共通の staging スクリプトが担う。

staging は **fail-closed** である。tar の読み出しに失敗した場合、一覧検査を
実行できない場合、checksum を生成できない場合は、たとえ archive の中身が
正しく見えても asset を公開しない。途中で失敗した tarball や checksum が
最終名で残らないことを、成功条件そのものとして扱う。

### 7.1 スクリプトの契約

| スクリプト | 用途 |
|---|---|
| `ci/stage_rustcrypto_ffi_release.sh <dist-dir> <target> <version>` | release profile の bundle から tarball と `.sha256` を生成する |
| `ci/check_release_archive_listing.sh <tarball> <target> <bundle-dir> [expected-version] [expected-profile]` | 既存 tarball の一覧・展開・validator 検査だけを行う独立ヘルパー |
| `ci/test_release_archive_staging.sh` | fixture による高速な正常系・異常系の回帰テスト |

`stage_rustcrypto_ffi_release.sh` が受け付ける target は release profile の
次の 4 つだけである。それ以外の target、空文字やパス区切りを含む version は
引数不正として拒否する。release 以外の profile は、入力 bundle の検証で
拒否される。

```text
linux-x86_64
wasm32-unknown-unknown
wasm32-wasip1
macos-arm64
```

処理順は次のとおり。

1. 入力 bundle を `ci/validate_rustcrypto_ffi_bundle.sh` で検証する。schema /
   version / target / profile / archive checksum / 旧集約 archive の不在という
   既存の bundle 契約をここで確認し、staging はその結果を弱めない。
2. `dist` 配下に一時作業ディレクトリを作り、`trap` で後始末する。従来名の
   tarball / `.sha256` が残っていても、成功した staging の出力として扱わない。
3. `tar -C "$dist" -czf "$tmp_tarball" "$target/release"` で staging する。
   含めるのは bundle ディレクトリだけであり、dist 内の他 target や中間ファイル
   は含めない。
4. `tar -tzf "$tmp_tarball" > "$listing"` を**一度だけ**実行し、終了状態を
   確認する。読み出しに失敗した時点で「tarball listing failed」として停止する。
5. 一覧ファイルに対して `grep -Fqx -- "$target/release/manifest.json"` を
   実行し、exit 0 を存在、exit 1 を欠落、exit 2 以上を検査不能として区別する。
   `-F` により `.` などの正規表現メタ文字をワイルドカードにしない。
6. 同じ一覧に対して旧集約 archive の完全一致を検査する。exit 0 は混入なので
   失敗、exit 1 のみ不在として許可、exit 2 以上は検査不能として失敗する。
7. 一覧が `manifest.json` と manifest が宣言する archive だけの完全一致で
   あることを検査する。旧 target 名の archive、余計なファイル、重複 entry、
   `../` や絶対パスなどの不正パスは拒否する。
8. tar の member metadata を展開前に検査し、通常ファイルとディレクトリ以外
   （symlink・hardlink 等）を拒否する。その後、安全な一時領域へ展開し、
   展開物にも通常ファイル・ディレクトリ以外がないことを確認してから、
   展開後の bundle に対して validator を再実行する。
9. ここまでの検査がすべて成功した後にだけ SHA-256 を生成する。Linux は
   `sha256sum`、macOS は `shasum -a 256` を使い、checksum には一時パスでは
   なく tarball の basename を記録する。生成した sidecar はその場で `-c`
   により自己照合する。
10. 検証済みの tarball と checksum を最終名へ atomic に移動する。移動前に
    失敗した場合は、不完全な tarball / checksum を最終名で残さない。

**`tar -tzf "$tarball" | grep -q ...` は使わない。** `set -o pipefail` の下では、
`grep -q` が最初の一致で入力を閉じ、残りを書き出そうとした `tar` が
SIGPIPE / EPIPE で非ゼロ終了し得る。すると grep が 0 でも pipeline 全体が
非ゼロになり、`!` を付けた存在チェックが「欠落」と誤判定する。さらに旧集約
archive の検査では、同じ非ゼロ終了が `if` を偽にして混入を見逃す fail-open
経路になる。一覧をファイルへ一度だけ書き出し、そのファイルを `grep -Fqx` で
調べる方式は、この競合を構文レベルで排除する。

スクリプトは macOS の Bash 3.2 と BSD tar でも動作する構文に限定する。
連想配列、`mapfile`、`${var,,}` など Bash 4 以降の機能や、GNU tar 固有の
オプションに依存しない。

### 7.2 fail-closed 条件

| 条件 | 結果 |
|---|---|
| 引数不足、未許可 target、不正な version（空文字・パス区切りなど） | 非ゼロ。tarball / checksum を出力しない |
| 入力 bundle が validator 不合格（manifest 欠落・release 以外の profile・checksum 不一致・旧集約 archive 混入など） | 非ゼロ。staging しない |
| tar の作成失敗 | 非ゼロ。一時ファイルも最終名の出力も残さない |
| `tar -tzf` による一覧の読み出し失敗（gzip 破損・途中切断を含む） | 非ゼロ。「listing failed」として扱い、欠落や不在と混同しない |
| `manifest.json` が一覧にない（`grep -Fqx` が 1） | 非ゼロ。欠落を明示する |
| `grep` が 2 以上で終了した | 非ゼロ。検査不能として拒否する |
| 旧集約 archive（`librust_crypto_ffi.a`）が一覧にある（`grep -Fqx` が 0） | 非ゼロ。混入を明示する |
| 旧 target 名 archive（`librust_crypto_ffi-<target>.a`）が一覧にある | 非ゼロ。配布契約外として拒否する |
| 一覧に余計な entry、重複 entry、不正パスがある | 非ゼロ。完全一致のみ許可する |
| manifest が宣言する archive が一覧にない | 非ゼロ。欠落を明示する |
| tar member または展開物に通常ファイル・ディレクトリ以外（symlink 等）が含まれる | 非ゼロ。展開前の型検査で拒否し、展開後 validator も実行しない |
| 展開後の validator が不合格 | 非ゼロ。tarball を最終名にしない |
| SHA-256 の生成に失敗した | 非ゼロ。checksum なしの asset を残さない |
| 最終名への移動前に失敗した | 不完全な tarball / checksum を最終名で残さない |

`test_release_archive_staging.sh` の合成 fixture は一覧処理の異常系を作る
ためのものであり、正常な配布 bundle に余分な entry を許すものではない。

### 7.3 再現コマンド

Linux x86_64 の bundle を staging する。

```sh
cd /application
bash ci/stage_rustcrypto_ffi_release.sh rustcrypto-ffi/dist linux-x86_64 0.4.0
```

成功すると `rustcrypto-ffi/dist/` に次の 2 ファイルができる。

```text
rustcrypto-ffi-v0.4.0-linux-x86_64.tar.gz
rustcrypto-ffi-v0.4.0-linux-x86_64.tar.gz.sha256
```

sidecar は `<SHA-256><空白 2 つ><basename>` という `sha256sum` の既定形式
なので、[checksum](#checksum) 節のコマンドでそのまま照合できる。basename
だけを記録するため、必ず tarball と同じディレクトリで実行する。

```sh
cd rustcrypto-ffi/dist
sha256sum -c rustcrypto-ffi-v0.4.0-linux-x86_64.tar.gz.sha256      # Linux
shasum -a 256 -c rustcrypto-ffi-v0.4.0-linux-x86_64.tar.gz.sha256  # macOS
```

展開して bundle 契約を再検証する。

```sh
work="$(mktemp -d /tmp/opencode/rustcrypto-stage.XXXXXX)"
tar -xzf rustcrypto-ffi/dist/rustcrypto-ffi-v0.4.0-linux-x86_64.tar.gz -C "$work"
bash ci/validate_rustcrypto_ffi_bundle.sh \
  "$work/linux-x86_64/release" linux-x86_64 0.4.0 release
```

一覧・展開・validator の検査だけを独立に実行する場合は
`ci/check_release_archive_listing.sh` を使う。破損した tarball を直接渡せる
ため、異常系の再現にも使える。

```sh
bash ci/check_release_archive_listing.sh \
  rustcrypto-ffi/dist/rustcrypto-ffi-v0.4.0-linux-x86_64.tar.gz \
  linux-x86_64 rustcrypto-ffi/dist/linux-x86_64/release 0.4.0 release
```

### 7.4 4 target のローカル staging

release workflow は `ci/build_release_assets.sh` を4 target matrixで実行し、各
target jobが配布対象を build / split / validate / stage する。ローカルで
staging helper を確認する場合は、その target をビルドできるホストを使う。

```sh
cd /application
for target in linux-x86_64 wasm32-unknown-unknown wasm32-wasip1; do
  bash ci/stage_rustcrypto_ffi_release.sh rustcrypto-ffi/dist "$target" 0.4.0
done
```

macOS arm64 では macOS ホストで同じスクリプトを実行する。

```sh
cd /application
bash ci/stage_rustcrypto_ffi_release.sh rustcrypto-ffi/dist macos-arm64 0.4.0
```

独立 BN254 bundle は標準 dist とは別に staging し、上記の標準 tarball listing に
BN254 archive が無いこと、独立 tarball に `bn254`, `bn254_field`, `field_profile`,
`common` だけが含まれることを検証する。asset 名は
`rustcrypto-ffi-bn254-v<version>-<target>.tar.gz`（+ `.sha256`、profile label
`bn254`）。旧 `rustcrypto-ffi-bn254-legacy-*` / `-field-only-*` asset は削除された。

`.github/workflows/release.yml` は `resolve-release` → 4 target build matrix →
単一 `publish` job の構成である。build jobはtest driverを実行せず、tarball、
checksum、provenance、product identityを同じartifactに載せる。publish前に
`ci/collect_release_assets.py` が12 bundleと12 checksumの完全性を照合する。
PR CI がRust/Nim suite、consumer、contract回帰の正規実行場所である。

PR CI の `.github/workflows/test.yml` には、native gate、Linux Docker
（linux-x86_64 / wasm32-unknown-unknown / wasm32-wasip1 の 3 target）、
macOS smoke で実 staging を検証する配線を追加している。通常の PR では
release の publish は行わない。

### 7.5 fixture 回帰テスト

fixture だけで高速に正常系・異常系を確認する。

```sh
cd /application
bash ci/test_release_archive_staging.sh
```

実 bundle の smoke を含める場合は、対象 target を空白区切りで指定する。
`RUSTCRYPTO_STAGE_REQUIRE_REAL=1` を付けると、指定した target の bundle が
ない場合に成功扱いせず失敗する。

```sh
RUSTCRYPTO_STAGE_REAL_TARGETS="linux-x86_64 wasm32-unknown-unknown wasm32-wasip1" \
RUSTCRYPTO_STAGE_REQUIRE_REAL=1 \
  bash ci/test_release_archive_staging.sh
```

回帰テストは少なくとも次を検証する。

- manifest が一覧の先頭付近にあり、後続が pipe buffer を十分超える大量 entry
  でも成功する（旧 `tar | grep -q` pipeline の broken pipe 回帰）
- manifest が一覧の末尾にある正常な tarball で成功する
- manifest 不在、旧集約 archive の混入、`manifestXjson` のような完全一致
  以外の名前を拒否する
- 破損 gzip、`grep` の異常終了（exit 2 を模擬）を検査不能として拒否する
- manifest が宣言する archive の欠落、checksum 不一致、余分な entry、重複
  entry を拒否する
- checksum 生成の失敗、および古い最終出力が成功扱いされないことを確認する
- 実 bundle の smoke で tarball と checksum が生成され、展開後の validator と
  checksum 照合が通る

## 8. GitHub Release への添付（release workflow）

静的アーカイブは、GitHub の画面で新しいバージョンの Release を公開したことを
起点に、`.github/workflows/release.yml` が自動で生成して **その Release に添付**
する。workflow は Release の作成・本文の編集・公開状態の変更・削除を行わない。

### 手順

1. `rustcrypto-ffi/Cargo.toml` と `rustcrypto.nimble` の `version` を新しい
   バージョンにした commit を main にマージする。
2. GitHub の画面で Release を作成し、main 上のその commit に `v<version>` の
   タグを作って **Publish release** する。
3. `release: published` で workflow が 1 回発火し、次を行う。
   - `resolve-release`: Release が存在すること、タグの commit が main の祖先で
     あること、タグの tree の Cargo/Nimble version がタグと一致することを確認する。
   - `build`: 4 target（`linux-x86_64` / `wasm32-unknown-unknown` /
     `wasm32-wasip1` / `macos-arm64`）を並列に `ci/build_release_assets.sh` で
     build / split / validate / stage する。
   - `publish`: `ci/collect_release_assets.py` で 12 tarball と 12 `.sha256` の
     provenance と inventory を検証し、`ci/publish_release_assets.py` で既存の
     Release に添付する。

### 上書き防止（アセット単位）

`ci/publish_release_assets.py` は `gh release upload` を `--clobber` なしで使い、
次の規則で fail-closed に動く。

| Release 上の状態 | 動作 |
| --- | --- |
| Release が存在しない | 失敗 |
| 検証済みセット以外の名前のアセットがある | 失敗（何もアップロードしない） |
| 同名で SHA-256 が同じアセットがある | そのまま残す（同じ run の再実行を冪等にする） |
| 同名で SHA-256 が違うアセットがある | 失敗（何もアップロードしない） |
| アップロード後に Release のアセットが検証済みセットと完全一致しない | 失敗 |

この動作は `ci/test_publish_release_assets.py`（`gh` をスタブした単体テスト）と
`ci/test_ci_consolidation.py` の静的契約で、PR CI の Contract phase 10 として検証する。

### 失敗したときの再実行

- publish だけが失敗した場合は、同じ run の **Re-run failed jobs** で再実行できる
  （同じ SHA-256 のアセットはスキップされる）。
- 新しい run で作り直す場合は、Actions の `release` workflow を
  **Run workflow**（`workflow_dispatch`、`version` に `v` なしのバージョン）で実行する。
  対象の Release が公開済みであることが前提で、build 対象はタグの commit になる。
  ただし build / publish はタグの commit の `ci/` を使うので、release workflow の
  修正より前の commit を指すタグには、修正後の動作は適用されない。その場合は
  Release とタグを作り直す。
