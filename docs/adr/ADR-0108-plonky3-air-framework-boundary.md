# ADR 0108 — Plonky3 AIR framework boundary と example/consumer 責務分離

状態: **experimental profile として承認 / production blocked（2026-12-04 に Phase A/B/C/D/E を実装・検証。Phase D は外部利用なしの確認後に Merkle core/policy 分離を実施）**

日付: 2026-12-04

関連:

- Branch 107 ルール `107-設計実装-plonky3-application-profile-r1-cutover-と外部-consumer-の直接依存対応`
- [ADR 0091](ADR-0091-plonky3.md)（透明 STARK の初期プロファイル）
- [ADR 0101](ADR-0101-plonky3-application.md)（外部 AIR プロファイル）
- [ADR 0103](ADR-0103-plonky3-upstream-first.md)（Upstream First）
- [ADR 0107](ADR-0107-plonky3-application-profile-r1-cutover.md)（application profile r1 cutover）
- [application spec](../engineering/plonky3-application-spec.md)
- [application coverage](../engineering/plonky3-application-coverage.md)
- [application release](../engineering/plonky3-application-release.md)
- [upstream refactor](../engineering/plonky3-upstream-refactor.md)
- [docs/plonky3.md](../plonky3.md)
- [release artifacts](../release-artifacts.md)

## Context

ADR 0107 は application identity を `0x5033_0003` / revision 1 に cutover し、
旧 application identity を retire した。この identity 作業は維持する。本 ADR は
その cutover とは独立に、nim-rustcrypto の Plonky3 実装が「完成した AIR の集合」
ではなく「AIR を構築・証明・検証する汎用フレームワーク」であることを明確にする。

基準コミット `8e4555b` の静的レビューでは、次の責務混在が確認された。

- `rustcrypto-ffi/src/plonky3/registry.rs` が 9 種類の固定 AIR と汎用エラー型を
  同居させ、汎用の `engine.rs` / `application.rs` が固定 registry に依存する。
- `codec.rs` の汎用 bounded decoder が legacy の `AirKind` / `AirSpec` と
  legacy envelope 形状を扱う。
- Nim の `src/rustcrypto/algorithm/plonky3_app.nim` が外部 AIR 向けの名前を
  持ちながら、DepositLike / SpendLike の AIR ID、revision、public/witness 長を
  固定している。
- `ci/build_plonky3_application_bundle.sh` が example crate の固定 AIR registry を
  含む archive を生成し、それをライブラリの bundle として扱っている。
- 固定 AIR、fixture、サンプル依存の Nim marker が通常の library build に
  入っている。

この状態では、新しい AIR を追加するたびにライブラリの固定 registry、Nim の
case 分岐、example bundle の再配布が必要になり得る。本 ADR は、その依存方向を
反転させ、consumer が自分の AIR を所有できる境界を定義する。

本 ADR の記述は設計判断であり、基準コミットの静的レビューに基づく。コード変更、
ビルド、テスト、独立 consumer の実行は本 ADR 作成時点では実施していない。

## Decision

### D1. 責務境界

| 所有者 | 責務 | 含むもの | 含めないもの |
|---|---|---|---|
| 上流 Plonky3 | 証明系の暗号プリミティブと解析 | `AirBuilder` / `BaseAir` / `Air`、有限体、Poseidon2 permutation、PCS、FRI、uni-STARK、security analysis | アプリ固有 AIR、固定 ID、consumer の wire / domain |
| nim-rustcrypto（library） | AIR を構築・証明・検証する汎用部品 | 型付き engine、`ApprovedAir` / `ProverAir`、descriptor、bounded codec、profile r1、合成 gadget、generic FFI helper、汎用 Nim 型・入力検査 | 完成した固定 AIR、固定 AIR registry、固定 witness/public schema、fixture、サンプル固有 Nim API、example archive |
| consumer | アプリケーションの AIR と運用 | AIR 型、AIR ID / revision、public/witness schema、domain、trace、信頼済み AIR 選択、consumer 固有 C ABI export、状態検査、承認済み digest | 上流やライブラリの暗号プリミティブの再実装 |
| examples / tests | 参照実装と回帰 | 動作する完成 AIR、固定 statement、fixture、ベンチマーク、native / WASM / Nim adapter、独立 consumer の実証 | ライブラリの標準配布物、consumer 固有実装の移植先 |

禁止する依存方向は **library → example / consumer / 固定 AIR registry** である。
`examples → library` は許可する。library は consumer の AIR 型を名前で知らない。

### D2. library に残すもの

次は汎用フレームワークの中核として library に残す。

- `engine.rs`: registration、shape / constraint / security 検査、`prove_body`、
  `verify_body` を持つ唯一の型付き STARK engine。
- `application.rs`: `ApprovedAir` / `ProverAir`、descriptor 照合、transcript
  binding、`inspect` / `encode_public_values` / `validate` / `prove` / `verify`。
- `descriptor.rs`: trusted `AirDescriptor`、manifest、schema、public encoding。
- `codec.rs`: bounded body decoder、checked reader、allocation budget、
  exact length、canonical field 検査。
- `profile.rs` / `config.rs` / `security.rs`: application profile r1 の共通定数、
  FRI / hiding / entropy、security floor。
- `application_hash.rs` / `application_uint.rs` / `application_merkle.rs` の
  再利用可能な gadget。Merkle は単一 ordered path の core と consumer が選ぶ
  policy を分離する方向とし、既存利用を一度に壊さない。
- `application_ffi.rs`: caller-owned buffer、NULL / 長さ / overlap / panic 境界を
  扱う generic C ABI helper と dispatch macro。
- Nim の汎用型、canonical constructor、共通 header 検査、ABI introspection。

library は完成した `impl Air`、固定 `AirKind` / `AirSpec`、固定 ID から型への
dispatch、固定 fixture、サンプル固有 marker を通常ビルドに含めない。

### D3. example / consumer へ移すもの

次は library の正規経路から外し、example / consumer が所有する。

- 固定 v1 `0x5033_0001` / revision 1 の 9 AIR、`AirKind` / `AirSpec`、固定
  registry、legacy envelope 固有の decode / trace / public construction。
- DepositLike / SpendLike など、特定の statement・public schema・witness
  schema・domain・trace を持つ完成 AIR。
- example 用 fixture、sample witness、benchmark 用の固定 parameter。
- DepositLike / SpendLike の Nim marker、固定 public count / witness 長、
  `checkAirRevision` / `isKnownAirRevision` の固定 ID 判定。
- `src/rustcrypto.nim` の標準 export から固定 v1 / sample 依存 API を外す。
- `librust_crypto_ffi_plonky3_app.a` を含む application archive。これは
  example / consumer bundle であり、通常の library distribution ではない。

`examples/plonky3-external-air` は consumer 実装の参照例であり、consumer 固有
実装の移植先ではない。固定 v1 の回帰が必要な場合は、独立した legacy example
crate（例: `examples/plonky3-legacy-air/`）または `plonky3-legacy` feature の
背後に置く。旧 fixed identity を再利用しない。

### D4. Cargo feature 契約

| feature | 意味 | 含むもの | 含まないもの |
|---|---|---|---|
| `plonky3` | 汎用 AIR framework（通常ビルド） | engine、application、descriptor、codec、profile r1、gadget、generic FFI / Nim 型 | 固定 v1 registry、9 AIR、固定 fixture、example AIR |
| `plonky3-verify-only` | 汎用 verifier-only | `plonky3` の検証面。prove symbol / witness decoder / prover RNG を export しない | prover 経路 |
| `plonky3-legacy` | 固定 v1 の opt-in | `plonky3` + 固定 v1 `0x5033_0001` / 1、9 AIR、legacy wire、回帰用 API | 通常の `plonky3` の既定面 |
| `plonky3-web` | 汎用 browser / Worker adapter | `plonky3` + wasm-bindgen | 固定 v1 / example registry |

- `plonky3-legacy` は additive な opt-in であり、通常の `plonky3` に固定 AIR を
  戻さない。legacy の verify-only は `plonky3-legacy` と
  `plonky3-verify-only` を同時に指定し、prove symbol を export しない。
- Cargo feature は additive であるため、prover と verify-only を同一の feature
  resolution に混ぜない。独立した build invocation と target directory を使う。
- `plonky3` の利用者は固定 v1 API を必要とする場合だけ `plonky3-legacy` を
  明示する。固定 v1 は regression / compatibility のための経路であり、新しい
  consumer の標準経路ではない。

### D5. application profile は現行のまま

- 現行 application identity は `0x5033_0003` / revision 1 のままである。
- `RCP3PRF2` / `RCP3PUB2`、`RCP3AIR2`、62-byte envelope、Pad10Sponge、
  Goldilocks、Poseidon2、FRI / hiding、security floor、limits、canonical
  encoding は変更しない。
- 本 ADR は profile revision を上げる変更ではない。gadget の移動や AIR layout の
  変更により descriptor の shape / source digest が変わる AIR は、その AIR の
  revision / digest を consumer が更新する。profile の暗号意味論が変わらない
  限り、profile revision を流用してはならない。
- 旧 application identity（`0x5033_0002` / 1、`0x5033_0002` / 2、
  `0x5033_0003` / 3）は ADR 0107 のとおり retired であり、本 ADR で復活させない。

### D6. archive / distribution 契約

- 通常の Rust 配布は `rustcrypto-ffi` crate である。完成 AIR を含まない。
  consumer は自分の crate で AIR を定義し、静的リンクによって専用の
  prover / verifier を生成する。
- 標準の方式別 archive bundle に固定 v1 archive や example application archiveを
  含めない。`plonky3` の通常 bundle は generic framework だけを含む。
- `librust_crypto_ffi_plonky3.a` は `plonky3-legacy` を明示した legacy bundle
  でのみ生成する。`librust_crypto_ffi_plonky3_app.a` は example / consumer
  bundle でのみ生成し、標準配布物として公開しない。
- example / consumer bundle の生成入口は
  `ci/build_plonky3_example_bundle.sh <target-id> [prover|verify-only]` とする。
  これは既存の `ci/build_plonky3_application_bundle.sh` を呼ぶ wrapper であり、
  bundle が example 固有であることを名前で示す。既存 script の引数・出力・
  symbol audit は変更しない。
- bundle manifest の profile label（`plonky3-app` /
  `plonky3-app-verify-only`）は example / consumer 用の label であり、
  library の標準 profile 名ではない。
- Nim の標準 link 解決は example archive を暗黙に選ばない。consumer が明示した
  archive / provider を使い、存在しない場合に example / legacy へ fallback
  しない。verify-only は prove symbol を参照しない。

### D7. 独立 consumer の要件

新しい AIR の追加・変更が library のソース変更を要求しないことを、次の独立
consumer で検証する。これは設計上の必須テストであり、本 ADR 作成時点では
未実行である。

- 既存 example の AIR ID / revision / schema と異なる小規模 AIR を consumer
  crate に実装する。例: test 専用 `air_id = 0x7000_0001`、`air_revision = 7`、
  Fibonacci などの独自 public schema。ID は test 専用であり、製品 ID ではない。
- consumer の `Cargo.toml` は nim-rustcrypto の git / path 依存だけを使い、
  library の `src/` をコピー・patch しない。
- 同じ `ApprovedAir` / `ProverAir` 経路で、Rust native の prove / verify、
  WASM prover、Nim verify-only が動作する。
- Nim の `proof()` / `publicInputs()` と generic backend が新しい ID / revision
  を許容し、consumer registry に存在しない AIR を拒否する。
- expected public values を consumer が独立に構築し、誤った値、別 AIR、別
  revision、別 descriptor digest、改変 proof を拒否する。
- 例題固有の public count / witness 長とは異なる正当な schema の fixture を
  含める（library の共通 hard cap 内）。
- prove を含む binary と verify-only binary を別にビルドし、後者に prove
  export、witness decoder、prover RNG の実行経路がないことを確認する。

**完成条件:** 新しい AIR の追加・変更が、nim-rustcrypto のソース変更、固定 ID
追加、Nim の case 分岐追加、または library の example bundle 再配布を要求しない
こと。必要な再コンパイルは consumer の prover / verifier に限定されること。

### D8. 移行と非互換

- 通常の `plonky3` から固定 registry / 固定 v1 API を外すことは、固定 v1 を
  直接 import していた Rust / Nim consumer にとって source-breaking である。
  その consumer は `plonky3-legacy` を明示するか、自分の AIR を実装する。
- 本 ADR は application profile の wire / 暗号意味論を変更しない。ADR 0107 で
  retire した application identity の proof / public を再受理しない。
- example bundle の生成入口は wrapper に移るが、既存 script の引数と成果物は
  維持する。既存 CI は壊さない。新しい consumer は wrapper を使う。
- 固定 v1 の互換要求が実際に存在する間は `plonky3-legacy` で回帰を保全する。
  利用実態がなく、回帰を generic gadget 側へ移せる場合は削除を再検討する。
- version は release 状態で決める。0.3.0 が未公開なら 0.3.0 に統合できる。
  公開済みなら次の非互換 release（例: 0.4.0）とする。本 ADR は release 番号を
  確定しない。
- 旧 proof / public / fixture の変換・移行は提供しない。consumer は自分の
  descriptor、fixture、承認済み digest を再生成する。

### D9. security claims / non-claims

- 本 ADR は **experimental / production blocked** を維持する。境界整理は
  セキュリティ保証の追加ではない。
- **独立監査済み**とは主張しない。第三者監査は未実施である。
- **full-ZK** とは主張しない。hiding PCS / MMCS の利用は full-ZK の証明では
  ない。
- **総合 128-bit security** とは主張しない。Goldilocks の `p^4` は厳密には
  128-bit 未満であり、hash / commitment / opening / Fiat–Shamir / hiding /
  multi-target を含む union bound を提示していない。
- application profile の 127-bit は experimental gate であり、本番安全性の
  証明ではない。
- **mainnet / 資産 custody** での利用を承認しない。
- example AIR（DepositLike / SpendLike）は synthetic な参照実装であり、wallet
  の実 statement、台帳、二重消費、settlement を保証しない。
- 全中間バッファの zeroize、上流依存の継続的な advisory 対応、独立 consumer の
  実運用を保証しない。

## Phases and acceptance criteria

Branch 107 の実装順序を、本 ADR の境界に合わせて維持する。状態は 2026-12-04
の実装・検証結果を反映する。

| Phase | 内容 | 完了条件 | 状態 |
|---|---|---|---|
| A | ADR 更新、consumer 利用調査、`P3Error` 抽出、body codec 分離 | generic engine が固定 registry を import しない。既存テストを維持 | **完了**。`error.rs` / `legacy_codec.rs` を追加。その後 F1/F2 で legacy を独立 package へ移動し、generic 64 / verify-only 61 / legacy 86 / legacy verify-only 53 tests pass |
| B | Nim の固定 ID / schema 排除、trusted backend API、external consumer test | 別 ID / revision / schema の AIR が Nim で動作する | **完了**。F3 で compile-time provider `Plonky3Backend[P]` を導入。example adapter を `examples/plonky3-external-air/nim` へ移動し、任意 ID 0x70000001/7 の fresh consumer が generic verify/validate/inspect を再利用 |
| C | 固定 AIR と fixture を example へ分離、legacy codec / FFI / marker 整理 | library の通常ビルドに固定 AIR がなく、回帰を維持 | **完了（物理分離）**。`examples/plonky3-legacy-air` が固定 v1 AIR / registry / envelope / FFI / fixture / examples を所有。library から `plonky3-legacy` feature と legacy source を削除。legacy 86 / verify-only 53 の回帰を維持 |
| D | Merkle gadget の core / policy 分離、重複 helper 整理 | 新旧 consumer の制約テストに合格し、変更された AIR digest を管理 | **完了**。外部利用がないことを確認し、`application_merkle` を単一路径 core / depth schedule に整理。2 path・共有 root・dummy の policy は `examples/plonky3-external-air/src/merkle_pair.rs` へ移した。列配置は維持し、example AIR の回帰を確認 |
| E | bundle / CI / release docs と標準 export の整理 | 標準配布に sample registry がなく、全 target と symbol を検証 | **完了**。標準 `plonky3` から fixed registry を除外。example/consumer bundle wrapper と docs を追加。linux/wasm bundle、symbol、tamper、fresh consumer を検証 |

受け入れ条件:

- [x] 独立 consumer が library の `src/` を変更せず、別 AIR ID / revision /
  schema で Rust native / WASM / Nim verify-only を動作させる。
- [x] 通常の `plonky3` build に固定 AIR、example ID / schema、fixture API が
  含まれない。テスト専用 AIR は `#[cfg(test)]` または別 crate のみに置く。
- [x] `plonky3-legacy` が固定 v1 `0x5033_0001` / 1、9 AIR、legacy wire を
  opt-in で提供し、通常の `plonky3` に固定 ID を追加しない。
- [x] application profile `0x5033_0003` / 1 の wire、descriptor、security floor、
  limits が維持される。旧 application identity は引き続き拒否される。
- [x] 標準 release artifact に sample AIR registry が混入しない。example bundle
  は `ci/build_plonky3_example_bundle.sh` で明示的に生成し、標準配布と区別する。
- [x] `plonky3-verify-only` と prove build を別 invocation で検証し、verify-only
  に prove export / witness decoder / prover RNG がない。
- [x] 既存 r1 golden `2f455a7f...1a71d48b`、shape / degree / constraint count、
  unknown AIR、digest mismatch、非 canonical、overlong / truncated / trailing
  bytes、allocation budget、FFI pointer / length / overlap、panic guard の
  回帰を維持する。
- [x] Poseidon2 / Pad10Sponge KAT、native-vs-AIR constraints、range / carry /
  borrow / nonzero、selector / dummy、Merkle path の負例を維持する。
- [x] experimental / production blocked を維持し、独立監査、full-ZK、
  総合 128-bit を新たに主張しない。

## Consequences

### 正の影響

- library が AIR framework として一貫し、新しい AIR の追加が library source の
  変更を要求しなくなる。
- 固定 v1 の回帰と application profile の現行経路を分離できる。
- example / consumer archive が標準配布物と混同されなくなる。
- consumer が AIR ID / schema / domain / FFI を所有し、ライブラリの更新と
  アプリケーションの更新を独立に進められる。
- 固定 registry への暗黙依存がなくなり、未知 AIR の受理判断が consumer の
  trusted registry に移る。

### 負の影響・リスク

- 固定 v1 を直接使う既存 consumer は `plonky3-legacy` への移行が必要である。
- `registry` / 固定 marker / sample Nim API の削除は source-breaking であり、
  次の非互換 release が必要になり得る。
- legacy を別 crate / feature に移す作業で、fixture と回帰の保守場所が変わる。
- Merkle gadget の core / policy 分離は完了した。列配置は維持したため
  example AIR の shape は不変だが、example source/dependency digest と fixture
  は再生成対象になる。consumer は承認済み digest を再生成する必要がある。
- 独立 consumer の native / WASM / Nim / verify-only 検証は 2026-12-04 に
  完了した。

## Verification status

2026-12-04 の作業で、以下の境界・回帰・consumer 検証を実行した。

| 検証 | 結果 |
|---|---|
| 通常 `plonky3` library | 64 passed（fixed AIR / legacy module は dep-info に含まれない） |
| 通常 `plonky3` verify-only | 61 passed |
| `examples/plonky3-legacy-air` library | 86 passed（legacy 9 AIR 回帰） |
| `examples/plonky3-legacy-air` verify-only | 53 passed |
| `ci/test_plonky3.sh`（fixed v1 bundle / wasm / Nim / WASI / web smoke） | PASS |
| `ci/test_plonky3_application.sh`（example bundle / Nim / web / PocketIC / minimal deps / tamper / fresh consumer） | PASS |
| 独立 fresh consumer（Rust native / verify-only / wasm） | PASS（AIR `0x70000001/7`、別 schema） |
| 独立 fresh consumer の consumer-owned C ABI + bundle | PASS（prover / verify-only、verify-only に prove symbol なし） |
| 独立 fresh consumer の Nim verify-only | PASS（manifest resolver、`--passL` なし、tamper / wrong public / unknown AIR 拒否） |
| Merkle core/policy 分離 | PASS（library core 64 tests / example Spend 36 tests、列配置・AIR revision 不変） |
| p3 dependency / source | 全 p3 0.8.0、rustcrypto-ffi 0.3.0 path source |
| application profile / golden / 旧 identity 拒否 | 維持（ADR-0107 のテストを含む） |

実装時の主な実行コマンド:

```sh
cd rustcrypto-ffi
cargo test --locked --release --no-default-features --features plonky3,minimal --lib
cargo test --locked --release --no-default-features --features plonky3,minimal,plonky3-verify-only --lib
cd ..
cargo test --locked --release --manifest-path examples/plonky3-legacy-air/Cargo.toml --no-default-features --lib
cargo test --locked --release --manifest-path examples/plonky3-legacy-air/Cargo.toml --no-default-features --features verify-only --lib

PLONKY3_RUN_BENCHMARKS=0 bash ci/test_plonky3.sh
bash ci/test_plonky3_application.sh
bash ci/test_plonky3_fresh_air_consumer.sh
bash ci/test_plonky3_framework_boundary.sh
```

独立 consumer の Nim 検証は consumer-owned C ABI/archive を使うため、library の
`src/` 変更も `--passL` も要求しない。Merkle core/policy 分離は、外部利用が
ないことを確認した上で、既存の列配置を維持したまま実施した。AIR revision と
application profile identity は変更していない。

## Addendum — 最終所有権（ADR 0109）

2026-12-04 の F1–F4 で、本 ADR の「feature gate による隔離」から
「crate / package の所有権による分離」へ進めた。最終判断は
[ADR 0109](ADR-0109-plonky3-air-framework-ownership.md) を正本とする。

- 固定 v1 legacy は `examples/plonky3-legacy-air` が所有し、library の
  `plonky3-legacy` feature は削除した。本 ADR D4 の `plonky3-legacy` 行は
  履歴であり、現行の feature 契約ではない。D6 の
  `librust_crypto_ffi_plonky3.a` は feature 時代の名称であり、現行の独立
  legacy config は `plonky3_legacy` archive を使う。
- library package / 標準 release に固定 AIR、legacy registry、example archive を
  含めないことを `ci/test_plonky3_framework_boundary.sh` が fail-closed で監査する。
- 外部 consumer は公開 Git commit と committed `Cargo.lock` で検証し、real WASM は
  headless Chromium で prove/verify を実行する。
- Nim は compile-time provider と capability cap を使い、AIR identity と
  archive selection を consumer が所有する。

本追記は D1–D9 の設計判断を置き換えず、F4 の release gate と所有権の最終形を
追加する。Prior history と Phase A–E の検証記録は変更しない。

