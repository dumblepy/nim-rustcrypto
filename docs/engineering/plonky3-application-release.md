# Plonky3 application AIR: release / 引き渡し手順（experimental）

> 状態: **experimental / production blocked**。独立監査、full-ZK 評価、実 Chromium
> と PocketIC の測定、Wallet 実 6 AIR と台帳 E2E が揃うまで本番資産用途で
> enable しない。自動 fallback（非 hiding / Groth16 / IPA 等）は行わない。

> 現行 application identity: **`0x5033_0003` / revision 1**、release **0.3.0**。
> これは非互換 cutover であり、旧 application identity
> （`0x5033_0002` / 1、`0x5033_0002` / 2、`0x5033_0003` / 3）は retired として
> body decode 前に拒否する。旧 proof/public の migration は提供しない。

- 対象 branch rule:
  `.agent/rules/branch/107-設計実装-plonky3-application-profile-r1-cutover-と外部-consumer-の直接依存対応.mdc`
- 仕様: [`plonky3-application-spec.md`](./plonky3-application-spec.md)
- 制約 coverage: [`plonky3-application-coverage.md`](./plonky3-application-coverage.md)
- 決定: [`../adr/ADR-0107-plonky3-application-profile-r1-cutover.md`](../adr/ADR-0107-plonky3-application-profile-r1-cutover.md)
- 既存 v1 profile: [`../plonky3.md`](../plonky3.md)、[`benchmarks-plonky3.md`](./benchmarks-plonky3.md)

## 1. 成果物

| 成果物 | 場所 / id | 備考 |
|---|---|---|
| profile identity | `0x5033_0003` / revision 1 | release 0.3.0。旧 identity は retired |
| 外部 AIR crate | `examples/plonky3-external-air/` | `DepositLike` (3/1)、`Spend` (4/1)、最小 `Square` (1/1)。AIR revision 1/2 は profile revision と独立 |
| C ABI | `rustcrypto_plonky3_app_*` | `inspect`/`verify`/`prove`/`proof_validate`/`public_values_validate`/`sponge`/`merkle`/`max_proof_len`。`(air, revision)` で AIR revision 1/2 を解決 |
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

identity cutover 後は、旧 identity（`0x50330002` / 1、`0x50330002` / 2、
`0x50330003` / 3）で生成した proof / public / fixture を新 identity の
artifact として再利用してはならない。fixture、golden、manifest、Browser /
ICP の期待値、および consumer 側の承認済み digest を再生成し、artifact ごとに
`inspect` で現行 descriptor digest を取得して固定する。旧 proof/public の
変換・移行は提供しない。

## 3.1 feature / 依存

feature と optional 依存の一覧、minimal の依存数・ビルド時間・wasm サイズは
[dependencies](plonky3-application-dependencies.md) を参照する。

## 4. 検証コマンド

以下を release gate とする。実行していない項目を成功として扱わない。

```sh
# library（minimal / prover / verify-only、legacy Plonky3Stark の非回帰を含む）
cd rustcrypto-ffi
cargo test --locked --release --no-default-features --features plonky3,minimal --lib

# external crate（prover / verify-only）
cargo test --locked --release --manifest-path ../examples/plonky3-external-air/Cargo.toml
cargo test --locked --release --manifest-path ../examples/plonky3-external-air/Cargo.toml --features verify-only

# bundle（prove symbol / checksum / symbol ownership）
cd ..
bash ci/build_plonky3_application_bundle.sh linux-x86_64 verify-only
bash ci/build_plonky3_application_bundle.sh wasm32-unknown-unknown verify-only
bash ci/test_plonky3_bundle_tamper.sh

# 実 Chromium Worker（wasm-bindgen 0.2.129 / Playwright）
bash ci/test_plonky3_application_web.sh <out>

# Rust + Nim verify-only canister（PocketIC）
bash ci/test_plonky3_application_ic.sh <out>

# fresh consumer（リポジトリ外、manifest 経由、--passL なし、SHA-256 併用）
bash ci/test_plonky3_fresh_consumer.sh <out>

# minimal dependency graph / wasm size / Node smoke
bash ci/test_plonky3_minimal_deps.sh <out>

# FRI sweep / proof 内訳（採用判断用、固定 profile は変更しない）
cargo run --release --manifest-path examples/plonky3-external-air/Cargo.toml --example sweep
cargo run --release --manifest-path examples/plonky3-external-air/Cargo.toml --example breakdown

# 上記をまとめて実行
bash ci/test_plonky3_application.sh <out>
```

## 5. リリース時の pin と gate

- crate と Nimble package の version は **0.3.0**。今回の application profile
  identity cutover は**非互換変更**であり、0.2.x の application proof/public を
  受理しない。
- `rustcrypto-ffi/Cargo.lock` と `examples/plonky3-external-air/Cargo.lock` を
  locked で固定する。p3 系 18 crate は `=0.8.0`、上流 SHA は ADR 0101 を参照。
- 外部 crate の `build.rs` は `src/` 配下の全 `.rs` を hash して `source_digest`
  を作り、`dependency_digest` には `Cargo.lock` 単独ではなく、共有
  AIR/gadget/profile/codec/descriptor source と Cargo manifest/lock の合成を
  埋め込む。
- descriptor digest（`RCP3AIR2` manifest の SHA-256）はアプリ側で承認済み
  artifact と照合し、proof/public envelope の header と一致させる。テスト用
  descriptor（air 17/2、273-byte manifest）の golden は
  `2f455a7fea89704dfc65e5e0d21d6bf733c7ac502834c9caa15e2b8b1a71d48b`。
- release 対象 commit の完全 SHA は release 時に記録する。本ドキュメントに
  未確定の SHA を捏造しない。consumer は自身の committed `Cargo.lock` で
  release commit を固定する。
- bundle ごとに `manifest.json` と `archive-sha256.txt` を release artifact に
  含める。profile 名・target・feature・SHA-256・再現 command を記録する。
- 参照する release の標準 bundle に Plonky3 application AIR が含まれると
  仮定しない。consumer は自分で bundle をビルドし、最終 bundle を検証する。
- 旧 identity（`0x50330002` / 1、`0x50330002` / 2、`0x50330003` / 3）の
  accept path が残っていないこと、固定 legacy `0x50330001` / 1 が変更されて
  いないこと、AIR revision 1/2 が独立に解決されることを gate で確認する。
- 旧 proof/public の migration は提供しない。利用側は fixture、承認済み
  digest、永続データを再生成する。

### 5.1 外部 consumer の release gate

consumer は rustcrypto-ffi のコピーやローカル patch なしで、公開 crate を
Cargo git dependency として利用できることを自身のリポジトリで確認する。

- `Cargo.toml` の git URL は `https://github.com/itsumura-h/nim-rustcrypto.git`、
  `rev` は release commit を指す。
- consumer の committed `Cargo.lock` が同じ Git source/SHA を固定し、
  build/test は `--locked` で実行する。offline 検証は事前 fetch 済み cache を
  使う。
- 必要 feature は native prover が `plonky3`、native verifier が
  `plonky3-verify-only`、browser/Worker が `plonky3-web`。`minimal` は共有
  SHA-256/status 面との併用に使う。
- consumer は profile 定数をライブラリから import し、AIR identity・schema・
  domain・consumer 固有 FFI symbol を自分で所有する。
- native / WASM / verify-only の各 build が公開 crate だけで成立し、旧
  identity の proof/public が fail-closed で拒否されることを確認する。

## 6. Wallet への引き渡し境界

ライブラリが提供するのは generic な gadget、外部 AIR 登録、canonical
descriptor/wire、prove/verify adapter、計測・負例 fixture までである。
次は Wallet 側の別 Issue/ADR で確定する。

- s4-token 実 6 AIR の statement・public/witness schema・domain/version
- Note/Nullifier/キー/所有権、pool/ledger/HPKE/settlement、Candid/UI
- receipt/outpoint claim、atomic state transition、replay/expiry/duplicate spend
- EVM/BTC の E2E、会計・二重消費・settlement の検証
- 本番予算（cycles/instructions）と独立監査の受入
- 旧 application identity の proof/public と consumer 永続データの migration
  は提供しない。consumer 側で再生成・失効を計画する。

## 7. 既知の制限

- **AIR revision 2（compact AIR）** は AIR revision 1 と同じ schema で
  width 488/570、proof 約 443/482 KiB。descriptor digest と `air_revision` で
  AIR v1 と区別し、AIR v1 は不変。AIR revision は現行 profile revision 1 と
  独立であり、両方を受理する。
- 旧 profile identity（`0x50330002` / 1、`0x50330002` / 2、`0x50330003` / 3）
  は受理しない。旧 proof/public の migration は提供しない。
- （旧 profile 時点の測定）AIR v2 の Browser prove は約 4.4/5.3 s、ICP verify
  は p95 約 0.65/0.71B instructions で、目標（0.3/1 s、200M/500M）には未達。
  本 cutover 後の再測定は release gate で確認する。
- full-ZK の証明・監査は未完了。hiding PCS のみで full-ZK とはみなさない。
- descriptor の整数衝突上限は experimental に 127-bit で gate している。
  multi-target / union bound は未評価で、128-bit の余裕を主張しない。
- 実 Chromium / PocketIC の測定値は [`benchmarks-plonky3-application.md`](./benchmarks-plonky3-application.md)
  を参照（未測定項目は未測定と明記する）。
- Browser は Chromium を基準とし、extension / mobile WebView は未対応。
- 配布用 Worker wasm は **2.88 MB**（`minimal` feature + section 除去後）。
  full facade は 10.77 MB。既定 build は `full` のままで非回帰を維持する。
- Windows は対象外。Ubuntu / macOS arm64 / wasm32 のみ。
