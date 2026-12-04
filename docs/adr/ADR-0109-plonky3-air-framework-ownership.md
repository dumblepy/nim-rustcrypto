# ADR 0109 — Plonky3 AIR framework の最終所有権・配布境界・release gate

- 状態: **experimental / production blocked**（F1–F4 実装・検証済み。external Git gate は公開 SHA で release 時に再実行）
- 日付: 2026-12-04
- 基準コミット: `8e9131e811e89a6c8eecd4461cea8eeaa7ba73d8`
- 関連:
  - Branch 107 ルール `107-設計実装-plonky3-application-profile-r1-cutover-と外部-consumer-の直接依存対応`
  - [ADR 0108](ADR-0108-plonky3-air-framework-boundary.md)（AIR framework boundary）
  - [ADR 0107](ADR-0107-plonky3-application-profile-r1-cutover.md)（application profile r1）
  - [ADR 0103](ADR-0103-plonky3-upstream-first.md)（Upstream First）
  - [application spec](../engineering/plonky3-application-spec.md)
  - [application coverage](../engineering/plonky3-application-coverage.md)
  - [application release](../engineering/plonky3-application-release.md)
  - [application dependencies](../engineering/plonky3-application-dependencies.md)
  - [upstream refactor](../engineering/plonky3-upstream-refactor.md)
  - [docs/plonky3.md](../plonky3.md)
  - [release artifacts](../release-artifacts.md)

## Context

ADR 0108 は、`rustcrypto-ffi` を「完成 AIR の集合」ではなく「AIR を構築・証明・
検証する汎用フレームワーク」とする境界を定義した。Phase A–E は feature gate と
example/consumer 分離を進めたが、次の境界は release gate として機械的に検査されて
いなかった。

- 固定 v1 の AIR、registry、legacy wire、fixture、C ABI が同じ配布 crate に残る。
- `plonky3-legacy` feature の feature unification で固定 AIR が通常 build に戻り得る。
- example / consumer archive が標準 release manifest に混入し得る。
- fresh consumer が path 依存だけで検証され、公開 Git commit からの再現性、
  実 WASM 実行、Nim provider の cap 契約が未検証である。

本 ADR は Branch 107 の F1–F4 の最終判断と、その release gate を記録する。
ADR 0108 の履歴は書き換えず、本 ADR を後継の所有権決定とする。

## Decision

### D1. library は汎用 AIR framework のみを所有する

`rustcrypto-ffi` の通常 `plonky3` build は次だけを所有する。

- `engine.rs` / `application.rs` / `descriptor.rs` / `codec.rs`
- `profile.rs` / `config.rs` / `security.rs`
- 再利用可能な `application_hash` / `application_uint` / `application_merkle` /
  共有 Poseidon2 constraint core
- generic `application_ffi` helper と Nim generic 型・provider contract

次は library の通常 build / 公開 package / 標準 release に含めない。

- 完成した固定 `impl Air`、固定 AIR registry、固定 witness/public schema
- 固定 v1 `0x5033_0001` / revision 1 の ID、domain、magic、fixture、C ABI
- `plonky3-legacy` feature
- example / consumer 固有の AIR、Nim marker、archive

### D2. 固定 v1 legacy は独立 package が所有する

固定 v1 の互換回帰は `examples/plonky3-legacy-air` が所有する。

- package 名: `plonky3-legacy-air`、`publish = false`
- 固定 v1 ID / registry / legacy envelope / fixture / C ABI / examples / tests を
  この crate に置く。
- 通常の `rustcrypto-ffi` からこの crate への Cargo path / git 依存を作らない。
- legacy archive は legacy crate の `tools/archives.json` と明示的な bundle
  生成でのみ作り、標準 `rustcrypto-ffi/tools/archives.json` には legacy entry を
  置かない。
- legacy を使う consumer は legacy package を明示し、通常の `plonky3` と
  legacy wire を同じ proof/public として混ぜない。

### D3. package / archive contract

| 種別 | 所有者 | 標準 release | archive id / file |
|---|---|---|---|
| library generic framework | `rustcrypto-ffi` | 含む（`plonky3` は optional feature） | 固定 AIR 用 C ABI archive なし |
| fixed v1 legacy | `examples/plonky3-legacy-air` | **含めない** | legacy 専用 extra config。例: `plonky3_legacy` / `librust_crypto_ffi_plonky3_legacy.a` |
| example application AIR | `examples/plonky3-external-air` | **含めない** | `plonky3_app` / `librust_crypto_ffi_plonky3_app.a` |
| fresh independent consumer | `examples/plonky3-fresh-consumer` | **含めない** | `plonky3_fresh_consumer` / `librust_crypto_ffi_plonky3_fresh_consumer.a` |

- 標準 release の manifest は `rustcrypto-ffi/tools/archives.json` だけを入力にし、
  `plonky3_legacy` / `plonky3_app` / `plonky3_fresh_consumer` を含めない。
- example / consumer bundle の入口は
  `ci/build_plonky3_example_bundle.sh` と
  `ci/build_plonky3_fresh_consumer_bundle.sh` に限定する。
  `ci/build_plonky3_application_bundle.sh` は example 実装の下位 script であり、
  標準配布の入口ではない。
- symbol prefix だけで generic / legacy / example を区別しない。archive id、
  manifest の `algorithms`、`symbolOwners`、明示 symbol set を併用する。
- `rustcrypto_plonky3_*` は legacy、`rustcrypto_plonky3_app_*` は example、
  `rustcrypto_fresh_air_*` は fresh consumer の C ABI であり、標準 release に
  現れてはならない。

### D4. Git consumer policy

外部 consumer の再現可能な受け入れは、path 依存ではなく公開 Git commit で行う。

- manifest は
  `rustcrypto-ffi = { git = "https://github.com/dumblepy/nim-rustcrypto.git", rev = "<full-sha>", default-features = false, features = ["plonky3"] }`
  を使う。
- consumer は自分の committed `Cargo.lock` で同じ Git URL / SHA を固定し、
  `--locked` で build/test する。
- 初回 fetch 後、別 target directory で `--locked --offline` を実行する。
- `Cargo.lock` / `cargo metadata` で次を拒否する。
  - `rustcrypto-ffi` の path source
  - 期待と異なる Git URL / SHA
  - `[patch]` / `[replace]` / vendor / submodule
  - p3 0.8.0 以外、または複数 source の p3
- consumer の AIR / descriptor / FFI / Nim provider は consumer 所有であり、
  library source のコピー・patch・include を禁止する。
- 公開されていないローカル commit はこの gate の入力にしない。開発中は
  `ci/test_plonky3_fresh_air_consumer.sh` と
  `ci/test_plonky3_fresh_consumer_web.sh` の path ベース gate を使う。

### D5. real WASM と verify-only artifact

`cargo check --target wasm32-unknown-unknown` だけを WASM 実証とみなさない。

- `examples/plonky3-fresh-consumer-wasm` は consumer 所有の最小 wasm-bindgen
  adapter である。`inspect` / `limits` / `prove` / `verify` だけを公開する。
- headless Chromium で Web Crypto entropy から proof を生成し、次を要求する。
  - native Rust verifier が browser proof を独立 expected public で検証する。
  - Nim verify-only が同じ browser proof を manifest-resolved archive で検証する。
  - WASM verifier が native proof を検証する。
  - wrong public / wrong AIR id / wrong revision / digest mismatch / body tamper /
    entropy failure を拒否する。
- proof 乱数は OS/Web entropy であり、同じ witness からの byte 一致は要求しない。
  descriptor / expected public / 検証結果の一致を要求する。
- verify-only artifact は `prove` export、witness decoder、prover entropy import を
  持たない。wasm-bindgen `.d.ts` / JS と WebAssembly の import/export table の
  両方を監査する。
- wasm-bindgen / Playwright / wasm target が無い場合、CI は SKIP と理由を明示し、
  実行したと主張しない。

### D6. Nim provider / capability contract

- generic Nim API は `Plonky3Backend[Provider]` の compile-time provider を使う。
  dynamic plugin、runtime symbol lookup、`dlopen`、untrusted descriptor の実行を
  導入しない。
- provider は consumer が次を所有する。
  - C ABI prefix / archive selection
  - AIR identity / revision / schema
  - optional `prove` / `sponge` / `merkle` capability
- generic library は envelope 構築、canonical header/wire 検査、status 変換、
  pointer/length 検査、provider cap 検査を所有する。
- profile id/revision、header length、digest length、max public fields は
  identity として exact equality で照合する。
- proof cap は能力上限であり、`0 < providerCap <= globalCap` を満たす必要がある。
  不正値は clamp せず拒否する。per-AIR exact limit は Rust descriptor が強制する。
- verify-only provider は `providerProve` と prover 用 symbol を compile-time に
  参照しない。`-d:rustcryptoPlonky3Legacy` など legacy 専用 define は通常
  package の import で選ばれない。

### D7. CI / release gates

追加した gate:

- `ci/test_plonky3_framework_boundary.sh`
  - `cargo package --list` の固定 AIR / legacy / example source 検査
  - `cargo metadata` / `cargo tree -e features` の legacy feature・example 依存・
    p3 0.8.0 source/version 検査
  - non-test library source の固定 v1 ID/domain/magic 検査（allowlist 付き）
  - 標準 `archives.json` と release manifest の archive/symbol 検査
  - Nim package install inventory 検査
  - library source hash の前後比較（fresh consumer test への委譲も明示）
- `ci/test_plonky3_external_git_consumer.sh <full-sha>`
  - out-of-tree consumer、Git URL/SHA 固定、lockfile 検査、`--locked --offline`
  - native prover/verifier、verify-only、Nim verify-only
- `ci/test_plonky3_fresh_consumer_web.sh`
  - real headless Chromium prove/verify、native/Nim 相互運用、負例、entropy、
    verify-only wasm artifact audit
- `.github/workflows/test.yml`
  - boundary gate を Plonky3 job に追加
  - published SHA が指定された場合だけ external Git consumer を実行
  - application script 内で boundary / real WASM を実行
- `.github/workflows/release.yml`
  - tag commit の external Git consumer
  - 標準 dist の全 release manifest に legacy/example archive が無いことを検査

### D8. F1–F4 の決定

| Phase | 決定 |
|---|---|
| F1 | 固定 legacy AIR を `examples/plonky3-legacy-air` に物理分離。library から `plonky3-legacy` feature を削除 |
| F2 | profile/hash/gadget を generic core と legacy statement に分離。Poseidon2 constraint は単一 core |
| F3 | Nim は compile-time provider。archive / prefix / AIR identity は consumer 所有。cap は identity と分離 |
| F4 | 標準 archive から legacy/example を除外。Git consumer、real WASM、boundary audit を release gate 化 |

## Consequences

### 正の影響

- 新しい AIR の追加が library source、固定 ID、Nim case 分岐、example bundle の
  再配布を要求しない。
- 標準 release と example/consumer archive が manifest と symbol で機械的に区別できる。
- legacy 回帰を通常 build から完全に切り離せる。
- 外部 consumer が公開 Git commit と committed lockfile で再現できる。
- Browser proof と native/Nim verifier の相互運用を実行で確認できる。

### 負の影響・リスク

- 固定 v1 を直接使う consumer は `examples/plonky3-legacy-air` または自分の AIR へ
  移行する必要がある。
- example / consumer bundle は標準 release ではないため、利用側が明示的に
  ビルド・検証・pin する必要がある。
- real WASM gate は wasm-bindgen / Playwright / Chromium に依存する。無い環境では
  SKIP となり、release 実証としては不十分である。
- external Git gate は公開 commit を要求する。未公開のローカル変更は path gate で
  しか検証できない。
- provider cap の意味論を誤ると、descriptor の per-AIR limit と混同し得る。

## Migration / non-goals

- 旧 application identity（`0x5033_0002` / 1、`0x5033_0002` / 2、
  `0x5033_0003` / 3）の proof/public は引き続き拒否する。
- 旧 v1 proof/public から新 application r1 への変換・移行は提供しない。
- 複数 provider を 1 つの静的 archive に任意合成する保証はしない。必要な場合は
  consumer の単一 final crate / archive で registry を合成する。
- dynamic plugin、runtime AIR loading、untrusted descriptor の実行は非目標である。
- legacy v1 の wire / AIR semantics を application r1 に統合しない。
- 標準 release に example/consumer archive を含める自動 fallback は提供しない。

## Security claims / non-claims

- **experimental / production blocked** を維持する。境界整理は監査済み・本番安全の
  主張ではない。
- 独立監査、full-ZK、総合 128-bit security、union bound / multi-target の評価を
  完了したとは主張しない。
- mainnet / 資産 custody での利用を承認しない。
- example AIR は synthetic な参照実装であり、wallet の実 statement、台帳、
  二重消費、settlement を保証しない。
- descriptor の構造検査と暗号検証を混同しない。provider の ABI introspection は
  信頼済みリンクの契約検査であり、AIR の暗号検証ではない。
- verify-only artifact の symbol/import 監査は、リンク閉包の検査であり、
  上流依存の advisory 対応や全中間バッファの zeroize を保証しない。

## Verification status

2026-12-04 のローカル実行で確認した範囲:

| gate | 結果 |
|---|---|
| generic `plonky3,minimal` library | 64 passed |
| generic `plonky3,minimal,plonky3-verify-only` library | 61 passed |
| independent legacy package prover / verify-only | 86 / 53 passed |
| `bash ci/test_plonky3_framework_boundary.sh` | PASS（package / dependency / static scan / archives / release dist / Nim inventory / source hash） |
| `bash ci/test_plonky3_fresh_consumer_web.sh` | PASS（Chromium prove、native/Nim/WASM 相互運用、負例、entropy、verify-only wasm audit） |
| `bash ci/test_plonky3_external_git_consumer.sh 8e9131e...` | PASS（公開 base commit で native online/offline、verify-only、Nim verify-only、lock/metadata、source hash） |
| `PLONKY3_RUN_BENCHMARKS=0 bash ci/test_plonky3.sh` | PASS（legacy 86 tests、verify-only、bundle、WASI、web、Nim） |
| `bash ci/test_plonky3_application.sh` | PASS（boundary、example bundle、Nim/provider、web Worker、PocketIC、fresh consumer、fresh AIR real WASM。Git consumer は SHA 未指定のため明示 SKIP） |

注意: external Git consumer の PASS は公開済み base commit
`8e9131e811e89a6c8eecd4461cea8eeaa7ba73d8` に対するローカル確認であり、
本ブランチの未コミット変更を Git source で検証したものではない。最終 release では
対象 commit SHA を公開した後に同じ gate を再実行し、release notes に記録する。
未確定の項目を成功として扱わない。
