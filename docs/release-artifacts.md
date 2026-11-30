# リリース成果物と consumer install 検証

このドキュメントは、`rustcrypto` のリリース用 Rust FFI 静的アーカイブを
**暗号方式別の bundle** として隔離 Nimble 環境へインストールし、consumer が
実際にビルド・リンク・実行できるかを確認する手順をまとめたものである。
リリース公開・監査を完了したという意味ではない。現時点の成果物は未公開・
未コミットであり、個別の SHA-256 で固定して初めて再現可能な配布物として
扱える。

設計と実測の背景は
[ADR 0097](adr/ADR-0097-per-algorithm-ffi-archives.md) を参照する。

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
  ... （標準 31 方式）
```

標準 bundle の方式 ID は次の 31 個である。

```text
sha256 sha3 blake2
hmac hkdf pbkdf2 scrypt argon2 password_hash bcrypt
aes_gcm aes_gcm_siv chacha20poly1305
secp256k1 schnorr p256 p384 ed25519 rsa hpke
x509
bls bn254 poseidon poseidon2
groth16 groth16_prover plonk_bn254 plonky2 halo2_kzg halo2_ipa
```

これに `common` を加えた 32 archive が標準 bundle である。`plonky3` と
`bulletproofs_r1cs` は optional であり、標準 bundle には含めない。それぞれ
別の Cargo feature / 別 bundle としてビルドし、consumer が明示した場合だけ
リンクする。Halo2 IPA の verify-only も full とは別 profile の bundle とし、
同一リンクに混在させない。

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

$XDG_CACHE_HOME/rustcrypto/ffi/v0.2.0/linux-x86_64/release/
  manifest.json
  librust_crypto_ffi_common.a
  ...
```

`vendor/` は `.gitignore` 対象であり、リポジトリへ commit しない。bundle は
全部取得してよい。**bundle を全部持つことと、最終バイナリへ全部取り込むことは
別である。** Nim の resolver は import された方式の manifest closure だけを
link し、section GC が未使用 section を落とす。

### 実測サイズ（2026-11-30、Linux x86_64、release）

以下は `rustcrypto-ffi/dist/linux-x86_64/release/manifest.json` の
`archives.*.size` の記録である。archive サイズであり、最終バイナリサイズでは
ない。toolchain や再ビルドで数 B〜数百 B 変動し得る。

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
| `librust_crypto_ffi_halo2_ipa.a` | 122,304 | 0.12 |
| `librust_crypto_ffi_common.a` | 48,956,680 | 46.69 |
| **合計** | **53,657,416** | **51.17** |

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
      "linkOrder": ["sha256", "bn254", "groth16", "halo2_ipa", "halo2_kzg", "common"]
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

## 4. Halo2 IPA の canonical envelope

Halo2 IPA の VK/PK/proof/instances は、cubic・Poseidon2・外部回路で共通の
canonical envelope を使う。現在の Poseidon2 artifact もこの形式で生成する。

| 種別 | magic | 備考 |
|---|---|---|
| VK | `RCH2IPVK` | circuit id / k / payload 長を含む 20-byte header |
| PK | `RCH2IPPK` | circuit id / k / payload 長を含む 20-byte header |
| proof | `RCH2IPPF` | 12-byte header + transcript |
| instances | `RCH2IPIN` | 12-byte header + 各列の canonical Fr |

正規 magic は artifact ごとに 1 つだけであり、回路 ID による magic の切替は
ない。非正規 magic は受理しない。committed fixture
（`halo2_ipa_bn254.hex`、`halo2_ipa_poseidon2.hex`、
`halo2_ipa_poseidon2_arity12.hex`、`halo2_ipa_external_chain.hex`）も
canonical envelope で生成・再生成する。

consumer が参照する bundle 内の `librust_crypto_ffi_halo2_ipa.a` も、この形式を
含むビルドでなければならない。checksum 検証は archive の同一性を確認するが、
archive 内部の magic を個別に再検査するものではない。canonical magic の受理と
非正規 magic の拒否は Rust/Nim のテストで確認する。

verify-only の Halo2 IPA は `halo2-ipa-verify-only` feature でビルドした別
bundle であり、`prepare` / `prove` を含まない。full と verify-only を同じリンクに
混在させない。

## 5. 制約・未完了事項

- この検証は **mainnet への配備、release asset の公開、package registry への
  公開を行っていない**。ローカルの隔離 Nimble 環境での consumer install のみを
  確認した。
- 独立したセキュリティ監査は未実施である。暗号資産・本番用途の安全性を保証
  しない。
- 実測した consumer 実行は native Linux x86_64 のみである。
  `wasm32-unknown-unknown` / `wasm32-wasip1` は archive と manifest の生成、
  checksum、resolver の解決までを確認する。wasm 実行そのものは各 wasm smoke
  （`ci/test_*_wasm.sh`）の責務である。macOS arm64 は macOS ホストでの生成・
  consumer 検証が別途必要である。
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
