# Plonky3 application AIR: release / 引き渡し手順（experimental）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


> 状態: **experimental / production blocked**。独立監査、full-ZK 評価、実 Chromium
> と PocketIC の測定、Wallet 実 6 AIR と台帳 E2E が揃うまで本番資産用途で
> enable しない。自動 fallback（非 hiding / Groth16 / IPA 等）は行わない。

> 現行 application identity: **`0x5033_0003` / revision 1**、release **0.3.0**。
> これは非互換 cutover であり、旧 application identity
> （`0x5033_0002` / 1、`0x5033_0002` / 2、`0x5033_0003` / 3）は retired として
> body decode 前に拒否する。旧 proof/public の migration は提供しない。
>
> **Framework boundary（Branch 107 / [ADR-0108](../adr/ADR-0108-plonky3-air-framework-boundary.md) /
> [ADR-0109](../adr/ADR-0109-plonky3-air-framework-ownership.md)）:**
> 通常の `plonky3` は汎用 AIR framework であり、固定 AIR registry を含まない。
> 固定 v1 `0x5033_0001` / 1 は独立した `examples/plonky3-legacy-air` package が
> 所有する。`DepositLike` / `Spend`、その fixture、Nim marker、C ABI、および
> `librust_crypto_ffi_plonky3_app.a` は **example / consumer 所有**であり、
> 本リリースの標準 bundle ではない。

- 対象 branch rule:
  `.agent/rules/branch/107-設計実装-plonky3-application-profile-r1-cutover-と外部-consumer-の直接依存対応.mdc`
- 仕様: [`plonky3-application-spec.md`](./plonky3-application-spec.md)
- 制約 coverage: [`plonky3-application-coverage.md`](./plonky3-application-coverage.md)
- 決定: [`../adr/ADR-0107-plonky3-application-profile-r1-cutover.md`](../adr/ADR-0107-plonky3-application-profile-r1-cutover.md)
- Framework boundary: [`../adr/ADR-0108-plonky3-air-framework-boundary.md`](../adr/ADR-0108-plonky3-air-framework-boundary.md)
- Final ownership / gates: [`../adr/ADR-0109-plonky3-air-framework-ownership.md`](../adr/ADR-0109-plonky3-air-framework-ownership.md)
- 既存 v1 profile: [`../plonky3.md`](../plonky3.md)、[`benchmarks-plonky3.md`](./benchmarks-plonky3.md)

## 1. 成果物

| 成果物 | 場所 / id | 備考 |
|---|---|---|
| profile identity | `0x5033_0003` / revision 1 | release 0.3.0。旧 identity は retired |
| 外部 AIR crate（example 所有） | `examples/plonky3-external-air/` | `DepositLike` (3/1)、`Spend` (4/1)、最小 `Square` (1/1)。AIR revision 1/2 は profile revision と独立。library の標準 AIR ではない |
| C ABI（example 所有） | `rustcrypto_plonky3_app_*` | `inspect`/`verify`/`prove`/`proof_validate`/`public_values_validate`/`sponge`/`merkle`/`max_proof_len`。`(air, revision)` で example AIR revision 1/2 を解決 |
| Nim API（generic provider） | `src/rustcrypto/algorithm/plonky3_app.nim`、`plonky3_app_provider.nim` | `Plonky3Backend[Provider]` と compile-time provider contract。AIR identity / C ABI prefix / archive は consumer 所有 |
| example Nim provider | `examples/plonky3-external-air/nim/plonky3_app_example_provider.nim`、`plonky3_app_raw.nim`、`plonky3_app_example.nim` | raw C ABI は `plonky3_app_raw`、archive link と provider hook は `plonky3_app_example_provider`、固定 marker / schema は `plonky3_app_example` が所有する。library 標準 API ではない |
| fixed v1 legacy package | `examples/plonky3-legacy-air/` | 固定 v1 9 AIR / legacy wire / C ABI / fixture。library の feature ではない |
| fresh consumer | `examples/plonky3-fresh-consumer/`、`examples/plonky3-fresh-consumer-wasm/` | test-only AIR `0x7000_0001/7`、consumer-owned C ABI、real WASM adapter |
| wasm adapter | `examples/plonky3-external-air-wasm/` | `inspect`/`limits`/`prove`/`verify`/`sponge`/`merkle` |
| Worker | `web/plonky3-external-air/` | request id / cancel / terminate / zeroize |
| Rust verify-only canister | `examples/plonky3-external-air-ic-verifier/canister.rs` | prover symbol なし |
| Nim verify-only canister | `examples/plonky3-nim-ic-verifier/canister.nim` | Rust archive を実 static link |
| PocketIC harness | `web/plonky3-ic/smoke.cjs` | 正負 fixture、install/upgrade、cycles/instructions |

## 2. archive bundle（example / consumer 所有）

本節の bundle は **example / consumer bundle** であり、通常の library release
artifact ではない。`rustcrypto-ffi/tools/build_archives.py` が 1 回の Cargo build
の staging staticlib を object provenance で分割する。外部 AIR の C ABI root は
`examples/plonky3-external-air/tools/archives-app.json` を `--extra-config` で
追加し、`plonky3_app` archive として所有させる。集約 `.a` は配布しない。

```sh
# example / consumer bundle（推奨 wrapper）
# ネイティブ prover
bash ci/build_plonky3_example_bundle.sh linux-x86_64 prover
# ネイティブ verify-only（prover symbol を含めない）
bash ci/build_plonky3_example_bundle.sh linux-x86_64 verify-only
# wasm32-unknown-unknown（Worker / canister 用）
bash ci/build_plonky3_example_bundle.sh wasm32-unknown-unknown verify-only
```

`ci/build_plonky3_example_bundle.sh` は既存の
`ci/build_plonky3_application_bundle.sh` をそのまま呼ぶ wrapper である。既存 CI
との互換のため、下位 script の引数・出力・symbol audit は変更しない。標準配布
manifest に `plonky3_app` を含めない。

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
アプリ側へ `--passL` や archive path を書かない。`plonky3_app` archive の link は
example provider の `linkRustCryptoArchive("plonky3_app")` 一箇所だけが行う。

```sh
# example provider を使う consumer（example bundle の prover/verify-only）
nim c --path:src --path:examples/plonky3-external-air/nim \
  -d:rustCryptoProfile=plonky3-app-verify-only \
  your_verifier.nim
```

```nim
import rustcrypto/algorithm/plonky3_app
import plonky3_app_example_provider

type ExampleBackend = Plonky3Backend[Plonky3ExampleProvider]
```

`-d:rustcryptoPlonky3App` は旧 raw module の auto-link 用であり、P3 で削除した。
現在は example provider の明示 import だけが `plonky3_app` を link する。
provider を import しない consumer は `plonky3_app` をリンクしない。標準暗号
（例: SHA-256）と併用する場合も同一 bundle 予算（`plonky3_app`, `sha256`,
`common`）を 1 つの manifest から解決する。provider を明示したのに archive が
無い場合は manifest resolver が fail closed し、標準 / legacy / example の別
archive へ fallback しない。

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

| feature | 用途 | 固定 AIR |
|---|---|---|
| `plonky3` | 汎用 AIR framework の通常 build | 含まない |
| `plonky3-verify-only` | 汎用 verifier-only | 含まない |
| `examples/plonky3-legacy-air` | 固定 v1 `0x5033_0001` / 1 の独立回帰 package | library には含まない。9 AIR は legacy package 所有 |
| `plonky3-web` | 汎用 browser / Worker adapter | 含まない |

feature と optional 依存の一覧、minimal の依存数・ビルド時間・wasm サイズは
[dependencies](plonky3-application-dependencies.md) を参照する。prover と
verify-only は additive feature の解決を混ぜず、別 invocation / target dir で
ビルドする。example / consumer bundle は `plonky3` または
`plonky3-verify-only` を使い、固定 v1 を必要としない。

## 4. 検証コマンド

以下を release gate とする。実行していない項目を成功として扱わない。2026-12-04
の boundary 実装後の実行結果は ADR-0108 の Verification status に記録している。

```sh
# library（generic framework / verify-only。固定 v1 は独立 package で別 invocation）
cd rustcrypto-ffi
cargo test --locked --release --no-default-features --features plonky3,minimal --lib
cargo test --locked --release --no-default-features --features plonky3,minimal,plonky3-verify-only --lib
cd ..
cargo test --locked --release --manifest-path examples/plonky3-legacy-air/Cargo.toml \
  --no-default-features --lib
cargo test --locked --release --manifest-path examples/plonky3-legacy-air/Cargo.toml \
  --no-default-features --features verify-only --lib

# external crate（prover / verify-only。example 所有）
cargo test --locked --release --manifest-path ../examples/plonky3-external-air/Cargo.toml
cargo test --locked --release --manifest-path ../examples/plonky3-external-air/Cargo.toml --features verify-only

# example / consumer bundle（prove symbol / checksum / symbol ownership）
cd ..
bash ci/build_plonky3_example_bundle.sh linux-x86_64 verify-only
bash ci/build_plonky3_example_bundle.sh wasm32-unknown-unknown verify-only
bash ci/test_plonky3_bundle_tamper.sh

# library package / dependency / standard archive boundary / Nim install inventory
bash ci/test_plonky3_framework_boundary.sh <out>

# 旧 Nim application API の不存在、missing archive fail-closed、verify-only symbol
bash ci/test_plonky3_removed_nim_api.sh <out-nim-api>

# 独立 consumer（別 AIR id/revision/schema、native/Nim verify-only）
bash ci/test_plonky3_fresh_air_consumer.sh <out>

# 公開 Git commit からの out-of-tree consumer（--locked / --offline / Nim）
bash ci/test_plonky3_external_git_consumer.sh <full-sha> <out>

# fresh AIR の real WASM（headless Chromium）+ native/Nim/WASM 相互運用
bash ci/test_plonky3_fresh_consumer_web.sh <out>

# 固定 v1 legacy package（native / WASI / web / Nim）
bash ci/test_plonky3.sh <out>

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
  受理しない。加えて P3 で旧 Nim application 互換 API
  （`plonky3_app_compat.nim`、`ffi/plonky3_app.nim`、`AppPlonky3Stark`、
  `Plonky3AppCompatProvider`、`AppCompatBackend`、`-d:rustcryptoPlonky3App`）を
  source-breaking に完全削除した。既存外部利用者はいない前提であり、互換 alias /
  deprecation period は設けない。旧 API を使うコードは example provider または
  自前 provider + `Plonky3Backend[P]` へ移行する。
- `rustcrypto-ffi/Cargo.lock`、`examples/plonky3-external-air/Cargo.lock`、
  `examples/plonky3-fresh-consumer/Cargo.lock`、
  `examples/plonky3-fresh-consumer-wasm/Cargo.lock`、
  `examples/plonky3-legacy-air/Cargo.lock` を locked で固定する。p3 系 18 crate は
  `=0.8.0`、上流 SHA は ADR 0101 を参照。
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
  accept path が残っていないこと、固定 legacy `0x50330001` / 1 が独立
  `examples/plonky3-legacy-air` package にのみ存在し、通常の `plonky3` に
  混入していないこと、example AIR revision 1/2 が独立に解決されることを
  gate で確認する。
- 通常の `plonky3` build と標準 release artifact に固定 AIR registry /
  fixture / example C ABI が含まれないことを確認する。example bundle は
  `ci/build_plonky3_example_bundle.sh`、fresh consumer bundle は
  `ci/build_plonky3_fresh_consumer_bundle.sh` で明示的に生成し、標準配布と
  分離する。
- `ci/test_plonky3_framework_boundary.sh` は `cargo package --list`、
  `cargo metadata`、`cargo tree -e features`、固定 v1 ID/domain/magic scan、
  標準 `archives.json`、release manifest、Nim install tree と clean Nimble
  install inventory を fail-closed で監査する。`PLONKY3_RELEASE_DIST` を指定
  すると全 target の release manifest を検査する。
- `ci/test_plonky3_removed_nim_api.sh` は旧 module / 3 型 / 旧 define の不存在、
  generic / example provider の正の compile、missing archive の fail closed、
  verify-only の prove hook / symbol 不在を compile-negative/positive で検査する。
  example provider の正の compile は既存の linux-x86_64 example bundle を必要と
  し、bundle が無い場合は明示 SKIP とする（不存在・型・import の必須 ownership
  checks は SKIP しない）。
- 旧 proof/public の migration は提供しない。利用側は fixture、承認済み
  digest、永続データを再生成する。

### 5.1 外部 consumer の release gate

consumer は rustcrypto-ffi のコピーやローカル patch なしで、公開 crate を
Cargo git dependency として利用できることを自身のリポジトリで確認する。

- `Cargo.toml` の git URL は `https://github.com/dumblepy/nim-rustcrypto.git`、
  `rev` は release commit の full SHA を指す。
- consumer の committed `Cargo.lock` が同じ Git source/SHA を固定し、
  build/test は `--locked` で実行する。offline 検証は事前 fetch 済み cache を
  使い、別 target directory で `--locked --offline` を実行する。
- path source、`[patch]`、`[replace]`、vendor、submodule を拒否する。公開されて
  いないローカル commit は
  `ci/test_plonky3_fresh_air_consumer.sh` / `ci/test_plonky3_fresh_consumer_web.sh`
  で検証し、Git gate の代用にしない。
- 必要 feature は native prover が `plonky3`、native verifier が
  `plonky3-verify-only`、browser/Worker が `plonky3-web`。`minimal` は共有
  SHA-256/status 面との併用に使う。
- consumer は profile 定数をライブラリから import し、AIR identity・schema・
  domain・consumer 固有 FFI symbol を自分で所有する。
- native / WASM / verify-only の各 build が公開 crate だけで成立し、旧
  identity の proof/public が fail-closed で拒否されることを確認する。
- 固定 v1 を必要としない consumer は legacy package に依存しない。
- **独立 consumer の受入**: 既存 example と異なる AIR ID / revision /
  public schema（test 専用 `0x7000_0001` / revision 7）を library の `src/`
  変更なしで実装し、Rust native prove/verify、consumer-owned C ABI/bundle、
  Nim verify-only を動作させた。unknown AIR、別 revision、改変 proof、wrong
  public を拒否し、verify-only build に prove export がないことを確認する
  （`ci/test_plonky3_fresh_air_consumer.sh`）。
- **real WASM / Git consumer**: `ci/test_plonky3_fresh_consumer_web.sh` は
  headless Chromium で proof を生成し、native / Nim / WASM の相互運用と負例を
  検査する。`ci/test_plonky3_external_git_consumer.sh <full-sha>` は公開 Git
  commit を out-of-tree consumer に解決する。実行結果と未確定項目は ADR-0109
  に記録し、SKIP を成功扱いしない。

## 6. Wallet への引き渡し境界

ライブラリが提供するのは generic な gadget、consumer 所有 AIR の登録機構、
canonical descriptor/wire、prove/verify adapter までである。固定 AIR、
example fixture、sample Nim adapter、example bundle はライブラリの標準成果物
ではない。次は Wallet 側の別 Issue/ADR で確定する。

- s4-token 実 6 AIR の statement・public/witness schema・domain/version
- Note/Nullifier/キー/所有権、pool/ledger/HPKE/settlement、Candid/UI
- receipt/outpoint claim、atomic state transition、replay/expiry/duplicate spend
- EVM/BTC の E2E、会計・二重消費・settlement の検証
- 本番予算（cycles/instructions）と独立監査の受入
- 旧 application identity の proof/public と consumer 永続データの migration
  は提供しない。consumer 側で再生成・失効を計画する。

## 7. 既知の制限

- 通常の `plonky3` は汎用 AIR framework であり、固定 AIR registry を含まない。
  固定 v1 は独立 `examples/plonky3-legacy-air` package でのみ利用できる。固定 v1
  を直接使う既存 consumer は legacy package の追加または自分の AIR への移行が
  必要である。
- `DepositLike` / `Spend` は example 所有の参照 AIR であり、library の標準
  AIR でも wallet の実 statement でもない。example bundle
  `librust_crypto_ffi_plonky3_app.a` は標準 release artifact ではない。
- 独立 consumer（別 AIR ID / revision / schema）の native / WASM / Nim
  verify-only 検証は `ci/test_plonky3_fresh_air_consumer.sh` で確認済みである。
  consumer-owned C ABI と manifest resolver を使い、`--passL` は使用しない。
  ただし Phase D の Merkle API 分離は未実施である。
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

## 8. F4 release gate の実行記録

2026-12-04 のローカル実行:

| gate | 結果 | 備考 |
|---|---|---|
| `ci/test_plonky3_framework_boundary.sh` | PASS | package / dependency / static scan / archives / Nim inventory / source hash |
| `ci/test_plonky3_fresh_consumer_web.sh` | PASS | Chromium prove、native/Nim/WASM 相互運用、負例、entropy、verify-only wasm audit |
| `ci/test_plonky3_external_git_consumer.sh 8e9131e...` | PASS（公開 base commit） | native online/offline、verify-only、Nim verify-only、lock/metadata、source hash |
| `PLONKY3_RUN_BENCHMARKS=0 ci/test_plonky3.sh` | PASS | legacy 86 tests、verify-only、bundle、WASI、web、Nim |
| `ci/test_plonky3_application.sh` | PASS | boundary、example bundle、Nim/provider、web Worker、PocketIC、fresh consumer、fresh AIR real WASM。Git consumer は SHA 未指定のため明示 SKIP |

external Git consumer の PASS は公開済み base commit
`8e9131e811e89a6c8eecd4461cea8eeaa7ba73d8` に対する確認であり、本ブランチの
未コミット変更を Git source で検証したものではない。最終 release では対象 commit
SHA を公開した後に再実行する。`ci/test_plonky3_application.sh` の external Git
consumer 行は `PLONKY3_EXTERNAL_GIT_SHA` を指定した場合だけ実行される。

`.github/workflows/release.yml` の Linux job は、標準 archive の生成前に
boundary、tag commit の external Git consumer、fresh AIR の real WASM、固定 v1
legacy package を実行し、archive 生成後に `PLONKY3_RELEASE_DIST` の release
manifest を再監査する。未実行・未確定の項目を成功として扱わない。

### 8.1 P3 Nim application API 廃止の実行記録

2026-12-04 のローカル実行:

| gate | 結果 | 備考 |
|---|---|---|
| `bash ci/test_plonky3_framework_boundary.sh /tmp/opencode/boundary-final` | PASS（pass=9 fail=0 skip=2） | package / dependency / static scan / archives / Nim install tree / clean Nimble install inventory / source hash。skip は `PLONKY3_RELEASE_DIST` 未指定と fresh consumer source-hash gate への委譲 |
| `bash ci/test_plonky3_removed_nim_api.sh /tmp/opencode/removed-nim-api-final` | PASS（pass=15 fail=0 skip=0） | 旧 2 module の物理不在、旧 module import の unresolved、旧 3 型の undeclared、generic / example provider の正の compile、missing archive の fail closed、verify-only の prove hook / symbol 不在 |

release 対象 commit SHA を公開した後の
`ci/test_plonky3_external_git_consumer.sh <full-sha>` は release 時 gate として
残す。本節のローカル結果を、その未実行 gate の成功として扱わない。
