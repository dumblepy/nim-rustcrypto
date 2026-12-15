# Plonky3 application: feature / dependency matrix（experimental）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


> 本表は experimental な application profile の配布・ビルド構成である。
> production 資産用途は独立監査・full-ZK/union bound・Wallet 実 6 AIR/台帳 E2E
> まで blocked。性能は best-effort。

## 1. Feature

`rustcrypto-ffi`:

| feature | 意味 |
|---|---|
| `default = ["full"]` | 既存の全アルゴリズムをビルド（従来挙動）。 |
| `full` | full 専用モジュールの依存 40 個を有効化。 |
| `minimal` | Plonky3 + 共有 hash/status のみ。full 専用依存は無効。 |
| `plonky3` | p3-*、rand 0.10、bincode、zeroize など Plonky3 本体。 |
| `plonky3-verify-only` | prover を除外（`plonky3` を含む）。 |
| `plonky3-web` | wasm-bindgen adapter（`plonky3` を含む）。 |

`plonky3-external-air`:

| feature | 意味 |
|---|---|
| `default = ["full"]` | bundle / native / canister 用。 |
| `full` | `rustcrypto-ffi/full`。 |
| `minimal` | `rustcrypto-ffi/minimal`（browser Worker 用）。 |
| `verify-only` | `rustcrypto-ffi/plonky3-verify-only`。 |

`plonky3-external-air-wasm` は `default-features = false` で
`plonky3-external-air/minimal` + `rustcrypto-ffi/{plonky3-web,minimal}` を使う。

`examples/plonky3-legacy-air`（library とは別 package）:

| feature | 意味 |
|---|---|
| `default = ["full"]` | legacy package 単体の full build。 |
| `full` | `rustcrypto-ffi/full`。 |
| `minimal` | `rustcrypto-ffi/minimal`。 |
| `verify-only` | `rustcrypto-ffi/plonky3-verify-only`。prove C ABI を除外。 |
| `web` | `rustcrypto-ffi/plonky3-web` + `wasm-bindgen`。legacy web example 用。 |

`examples/plonky3-fresh-consumer-wasm` は consumer-owned の test-only adapter で、
`examples/plonky3-fresh-consumer` と `rustcrypto-ffi/plonky3-web` を使う。
標準 release bundle には含めない。

### 1.1 Nim package の所有境界

- library の Nim install tree は汎用 `plonky3_app.nim` と
  `plonky3_app_provider.nim` だけを Plonky3 application 面として持つ。固定
  `rustcrypto_plonky3_app_*` の `importc`、`plonky3_app` archive link、固定 AIR
  marker / schema は含まない。
- example の `examples/plonky3-external-air/nim/plonky3_app_raw.nim` が raw C ABI
  宣言、`plonky3_app_example_provider.nim` が provider hook と唯一の
  `linkRustCryptoArchive("plonky3_app")`、`plonky3_app_example.nim` が固定
  marker / schema を持つ。
- 旧 `plonky3_app_compat.nim` / `ffi/plonky3_app.nim`、`AppPlonky3Stark`、
  `Plonky3AppCompatProvider`、`AppCompatBackend`、`-d:rustcryptoPlonky3App`、
  重複 Nimble task `buildPlonky3AppBundle` は P3 で削除した。互換 alias /
  forwarding は無い。
- install tree と clean Nimble install inventory の検査は
  `ci/test_plonky3_framework_boundary.sh`、旧 API の compile-negative/positive
  と verify-only の hook / symbol 検査は
  `ci/test_plonky3_removed_nim_api.sh` が行う。

## 2. optional 化した依存（40）

- AEAD/stream: `aes-gcm`, `aes-gcm-siv`, `chacha20`, `chacha20poly1305`
- password/KDF: `argon2`, `bcrypt`, `hkdf`, `hmac`, `password-hash`, `pbkdf2`, `scrypt`
- hash/BLS: `blake2`, `blst`
- ECC/signature/KEX: `ed25519`, `ed25519-dalek`, `hpke`, `k256`, `p256`, `p384`, `rsa`, `x25519-dalek`
- OID/X.509: `const-oid`, `pem-rfc7468`, `x509-cert`
- ZK/SNARK: `ark-bn254`, `ark-ec`, `ark-ff`, `ark-groth16`, `ark-r1cs-std`, `ark-relations`, `ark-serialize`, `genshi-core`, `genshi-math`, `halo2-axiom`, `light-poseidon`, `plonky2`, `qp-plonky2-verifier`, `snark-verifier`
- RNG/entropy: `rand_core` 0.6, `getrandom` 0.2（wasm の旧経路）

`curve25519-dalek`, `merlin`, `bulletproofs` は元から optional で、
bulletproofs 系 feature が所有する。

## 3. 非 optional（minimal でも必要）

`digest`, `sha2`, `sha3`, `zeroize`, `bincode`, `p3-*`（feature 経由）,
`rand10`, `getrandom` 0.4（wasm-unknown）, `wasm-bindgen`（`plonky3-web` 時）。

## 4. 依存数とビルド時間

`cargo tree --edges normal`:

| 構成 | packages | lines |
|---|---:|---:|
| default `full` | 195 | 667 |
| `full` + `plonky3` | 215 | 776 |
| **`plonky3,minimal`** | **62** | **193** |

クリーン wasm release build（別 target dir、`--locked`）:

| 構成 | 時間 | target dir サイズ |
|---|---:|---:|
| `plonky3,minimal` | **38.6 s** | 190 MB |
| `full` + `plonky3` | 2 m 44.3 s | 664 MB |

minimal から heavy crate（aes-gcm/ark-*/blst/halo2-axiom/plonky2/rsa/
snark-verifier/bulletproofs/p256/p384/k256/ed25519/hpke/argon2/bcrypt/
scrypt/pbkdf2/hkdf/hmac/blake2 等）は直接・間接とも消える。

許容される現代版の推移依存:
- `chacha20 v0.10`（`rand 0.10` の `std_rng` 経由）
- `const-oid v0.10`（`digest 0.11` 経由）
- `rand_core v0.10`（`rand10` 経由）

full 用の旧版（`chacha20 0.9`, `const-oid 0.9`, `rand_core 0.6`）は minimal に
含まれない。

## 5. Worker wasm

| 構成 | size |
|---|---:|
| full facade + section 除去 | 9,965,958 B |
| **minimal + section 除去** | **約 2.88 MiB** |
| 削減（full 10,774,930 B 比） | **-73.2%** |

minimal の import は 3、export は 36。RSA/ECDSA/HPKE/BLS/Halo2 等の export は
含まれない。

## 6. 回帰テスト

```sh
bash ci/test_plonky3_minimal_deps.sh <out>
bash ci/test_plonky3_framework_boundary.sh <out>
bash ci/test_plonky3_removed_nim_api.sh <out>
bash ci/test_plonky3_external_git_consumer.sh <full-sha> <out>
bash ci/test_plonky3_fresh_consumer_web.sh <out>
```

- `cargo tree --locked --no-default-features --features plonky3,minimal` が
  heavy crate を含まないこと
- 依存 tree が < 300 lines
- minimal wasm が < 4 MiB
- wasm-bindgen の `inspect`/`limits`/`prove`/`verify` export と、
  Node smoke で `inspect(3,2)`/`inspect(4,2)`/`sponge` が動くこと
- library package / feature graph に legacy AIR、`plonky3-legacy` feature、
  example/consumer path 依存が無いこと
- 公開 Git commit の consumer が path/patch/vendor なしで `--locked --offline`
  解決できること
- real WASM proof を native / Nim / WASM が同じ descriptor / expected public で
  検証できること

`examples/plonky3-external-air-wasm/Cargo.lock` は feature 変更後に
`cargo metadata --offline --format-version 1 >/dev/null` で純 pruning し、
`--locked` を維持する。
