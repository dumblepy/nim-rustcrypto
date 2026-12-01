# Plonky3 application AIR: release / 引き渡し手順（experimental）

> 状態: **experimental / production blocked**。独立監査、full-ZK 評価、実 Chromium
> と PocketIC の測定、Wallet 実 6 AIR と台帳 E2E が揃うまで本番資産用途で
> enable しない。自動 fallback（非 hiding / Groth16 / IPA 等）は行わない。

- 対象 branch rule: `.agent/rules/branch/101-...mdc`
- 仕様: [`plonky3-application-spec.md`](./plonky3-application-spec.md)
- 制約 coverage: [`plonky3-application-coverage.md`](./plonky3-application-coverage.md)
- 既存 v1 profile: [`../plonky3.md`](../plonky3.md)、[`benchmarks-plonky3.md`](./benchmarks-plonky3.md)

## 1. 成果物

| 成果物 | 場所 / id | 備考 |
|---|---|---|
| 外部 AIR crate | `examples/plonky3-external-air/` | `DepositLike` (3/1)、`Spend` (4/1)、最小 `Square` (1/1) |
| C ABI | `rustcrypto_plonky3_app_*` | `inspect`/`verify`/`prove`/`proof_validate`/`public_values_validate`/`sponge`/`merkle`/`max_proof_len`。`(air, revision)` で v1/v2 を解決 |
| Nim API | `src/rustcrypto/algorithm/plonky3_app.nim` | `AppPlonky3Stark`、`Plonky3DepositLike`/`SpendLike`（v1）、`Plonky3DepositLikeV2`/`SpendLikeV2`（v2） |
| wasm adapter | `examples/plonky3-external-air-wasm/` | `inspect`/`limits`/`prove`/`verify`/`sponge`/`merkle` |
| Worker | `web/plonky3-external-air/` | request id / cancel / terminate / zeroize |
| Rust verify-only canister | `examples/plonky3-external-air-ic-verifier/canister.rs` | prover symbol なし |
| Nim verify-only canister | `examples/plonky3-nim-ic-verifier/canister.nim` | Rust archive を実 static link |
| PocketIC harness | `web/plonky3-ic/smoke.cjs` | 正負 fixture、install/upgrade、cycles/instructions |

## 2. archive bundle

`rustcrypto-ffi/tools/build_archives.py` が 1 回の Cargo build の staging
staticlib を object provenance で分割する。外部 AIR の C ABI root は
`examples/plonky3-external-air/tools/archives-app.json` を `--extra-config` で
追加し、`plonky3_app` archive として所有させる。集約 `.a` は配布しない。

```sh
# ネイティブ prover
bash ci/build_plonky3_application_bundle.sh linux-x86_64 prover
# ネイティブ verify-only（prover symbol を含めない）
bash ci/build_plonky3_application_bundle.sh linux-x86_64 verify-only
# wasm32-unknown-unknown（Worker / canister 用）
bash ci/build_plonky3_application_bundle.sh wasm32-unknown-unknown verify-only
```

出力は `rustcrypto-ffi/dist/<target>/<profile>/`:

| kind | profile dir | archive id | prove symbol |
|---|---|---|---|
| prover | `plonky3-app` | `plonky3_app` + 依存 archive + `common` | 含む |
| verify-only | `plonky3-app-verify-only` | 同上（prover なし） | 含まない |

各 bundle は `manifest.json`（schema 1、target、profile、archive ごとの
SHA-256/size/objectCount/symbols、依存と linkOrder、symbolOwners）と
`archive-sha256.txt` を持つ。`ci/validate_rustcrypto_ffi_bundle.sh` が
checksum、重複 object / root、集約 `.a` の混入を fail closed で検査する。
Nim の manifest resolver 自体もリンク前に各 archive の `size` と SHA-256 を
検証し、不一致・欠落・型不正は `ResolveError` で停止する（checksum fail closed）。
`ci/test_plonky3_bundle_tamper.sh` が改ざん→失敗、復元→成功を確認する。

### 2.1 Nim からの解決

consumer は `manifest.json` を解決する `ffi/link.nim` 経由でのみリンクする。
アプリ側へ `--passL` や archive path を書かない。

```sh
nim c --path:src \
  -d:rustcryptoPlonky3App \
  -d:rustCryptoProfile=plonky3-app-verify-only \
  your_verifier.nim
```

`-d:rustcryptoPlonky3App` を定義しない consumer は `plonky3_app` をリンク
しない。標準暗号（例: SHA-256）と併用する場合も同一 bundle 予算
（`plonky3_app`, `sha256`, `common`）を 1 つの manifest から解決する。

## 3. 同一 fixture の再生成

```sh
cargo run --locked --release \
  --manifest-path examples/plonky3-external-air/Cargo.toml \
  --example fixtures -- <fixture-dir>
```

`deposit.proof` / `deposit.public` / `spend.proof` / `spend.public` を生成する。
witness はファイルに書かない。proof は OS CSPRNG を使うため毎回異なるが、
public と witness は決定的である。native / Browser / ICP は同じ public を
独立に構築し、同じ proof を検証する。

## 3.1 feature / 依存

feature と optional 依存の一覧、minimal の依存数・ビルド時間・wasm サイズは
[dependencies](plonky3-application-dependencies.md) を参照する。

## 4. 検証コマンド

```sh
# library（既存 9 AIR 非回帰を含む）
cd rustcrypto-ffi
cargo test --locked --release --features plonky3 --lib plonky3

# external crate（prover / verify-only）
cargo test --locked --release --manifest-path ../examples/plonky3-external-air/Cargo.toml
cargo test --locked --release --manifest-path ../examples/plonky3-external-air/Cargo.toml --features verify-only

# 実 Chromium Worker（wasm-bindgen 0.2.129 / Playwright）
bash ci/test_plonky3_application_web.sh <out>

# Rust + Nim verify-only canister（PocketIC）
bash ci/test_plonky3_application_ic.sh <out>

# fresh consumer（リポジトリ外、manifest 経由、--passL なし、SHA-256 併用）
bash ci/test_plonky3_fresh_consumer.sh <out>

# manifest checksum fail-closed（改ざん→失敗、復元→成功）
bash ci/test_plonky3_bundle_tamper.sh <out>

# minimal dependency graph / wasm size / Node smoke
bash ci/test_plonky3_minimal_deps.sh <out>

# FRI sweep / proof 内訳（採用判断用、固定 profile は変更しない）
cargo run --release --manifest-path examples/plonky3-external-air/Cargo.toml --example sweep
cargo run --release --manifest-path examples/plonky3-external-air/Cargo.toml --example breakdown

# 上記をまとめて実行
bash ci/test_plonky3_application.sh <out>
```

## 5. リリース時の pin

- `rustcrypto-ffi/Cargo.lock` と `examples/plonky3-external-air/Cargo.lock` を
  locked で固定する。p3 系 18 crate は `=0.8.0`、上流 SHA は ADR 0101 を参照。
- 外部 crate の `build.rs` が `src/lib.rs` と `Cargo.lock` の SHA-256 を
  descriptor の source/dependency digest として埋め込む。
- descriptor digest（`RCP3AIR2` manifest の SHA-256）はアプリ側で承認済み
  artifact と照合し、proof/public envelope の header と一致させる。
- bundle ごとに `manifest.json` と `archive-sha256.txt` を release artifact に
  含める。profile 名・target・feature・SHA-256・再現 command を記録する。
- 参照する release の標準 bundle に Plonky3 application AIR が含まれると
  仮定しない。consumer は自分で bundle をビルドし、最終 bundle を検証する。

## 6. Wallet への引き渡し境界

ライブラリが提供するのは generic な gadget、外部 AIR 登録、canonical
descriptor/wire、prove/verify adapter、計測・負例 fixture までである。
次は Wallet 側の別 Issue/ADR で確定する。

- s4-token 実 6 AIR の statement・public/witness schema・domain/version
- Note/Nullifier/キー/所有権、pool/ledger/HPKE/settlement、Candid/UI
- receipt/outpoint claim、atomic state transition、replay/expiry/duplicate spend
- EVM/BTC の E2E、会計・二重消費・settlement の検証
- 本番予算（cycles/instructions）と独立監査の受入

## 7. 既知の制限

- **revision 2（compact AIR）** は v1 と同じ schema で width 488/570、proof 約
  443/482 KiB。descriptor digest と `air_revision` で v1 と区別し、v1 は不変。
- v2 の Browser prove は約 4.4/5.3 s、ICP verify は p95 約 0.65/0.71B
  instructions で、目標（0.3/1 s、200M/500M）には未達。
- full-ZK の証明・監査は未完了。hiding PCS のみで full-ZK とはみなさない。
- descriptor の整数衝突上限は experimental に 127-bit で gate している。
  multi-target / union bound は未評価で、128-bit の余裕を主張しない。
- 実 Chromium / PocketIC の測定値は [`benchmarks-plonky3-application.md`](./benchmarks-plonky3-application.md)
  を参照（未測定項目は未測定と明記する）。
- Browser は Chromium を基準とし、extension / mobile WebView は未対応。
- 配布用 Worker wasm は **2.88 MB**（`minimal` feature + section 除去後）。
  full facade は 10.77 MB。既定 build は `full` のままで非回帰を維持する。
- Windows は対象外。Ubuntu / macOS arm64 / wasm32 のみ。
