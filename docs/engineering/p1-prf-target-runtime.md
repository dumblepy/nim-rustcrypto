# P1 PRF: consumer runtime integration (S04)

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


Status: **experimental**. This records the S04 runtime integration of the P1
Goldilocks external AIRs on the consumer side. It is target-suitability
evidence, not an independent KAT, not an audit, not a performance claim and not
a production approval.

- 基準 HEAD: `b6a162e`（作業ツリーには S01/S02/S03/S05/S06 の既存変更を含む）。
- 実行日: 2026-12-12。
- 追記 2026-12-13: AIR 9 の WASI runtime と AIR 6/8/9 の Nim prover smoke を
  恒久 CI に統合（§14）。基準 HEAD は `de95c57`（統合作業は未コミット）。
- toolchain: `rustc 1.99.1` / `cargo 1.99.1` / Nim 2.2.12 / Node v24.22.1 /
  wasm-bindgen-cli 0.2.129 / Chromium 158.0.8127.18 / pocket-ic-server 16.0.0
  (`@dfinity/pic` 0.25.0)。
- host: Linux x86_64。macOS arm64 / mobile 実機 / mainnet ICP は対象外。

対象:

| name | AIR | revision | public fields | public envelope | witness |
|---|---:|---:|---:|---:|---:|
| `SpendU128` | 6 | 1 | 25 | 262 B | 2,208 B |
| `SpendU128Prf` | 8 | 1 | 33 | 326 B | 2,256 B |
| `PrfUnit` | 9 | 1 | 4 | 94 B | 64 B |

AIR 8 は S01 の full-digest PRF composite（`PRF_MULTI_DOMAIN` / context =
4 limb leaf digest）である。撤回済みの線形圧縮 AIR 7 は**登録しない**。
AIR 9 は単一 AIR の Goldilocks multi-context PRF unit で、AIR 8 の
composite semantics を再解釈しない（S09a）。

## 1. 結論: target matrix

| target | AIR 6 | AIR 8 | 判定 | evidence |
|---|---|---|---|---|
| native Rust release prove/verify | PASS | PASS | PASS | `cargo run --example fixtures`、`external-air-prover-tests` |
| native C ABI（prover archive） | PASS | PASS | PASS | `examples/plonky3-external-air/src/ffi.rs` dispatch 6/8、`spend_u128_prf_ffi` tests |
| Nim prover（manifest link） | PASS | PASS | PASS（CI） | 下記 §6 / §14 |
| Nim verify-only canister | PASS | PASS | PASS | PocketIC Nim canister |
| Node WASM（`wasm-bindgen --target web` を Node で実行） | PASS | PASS | PASS | `web/plonky3-external-air/smoke.mjs` の Node phase |
| 実 Chromium module Worker | PASS | PASS | PASS | 同 smoke の Chromium phase |
| WASI (`wasm32-wasip1`) | PASS（compile） | PASS（compile） | 下記 §7 | verify-only / default `cargo check` |
| WASI runtime cross-verify | PASS（CI） | PASS（CI） | PASS（CI） | 下記 §7 / §14 の恒久 verifier |
| ICP / PocketIC verify-only（Rust） | PASS | PASS | PASS | `measurements.json` |
| ICP / PocketIC verify-only（Nim） | PASS | PASS | PASS | `measurements.json` |
| verify-only closure | PASS | PASS | PASS | app archive から `rustcrypto_plonky3_app_prove` 不在 |
| AIR 3/4 regression | PASS | PASS | PASS | 同一 CI の既存 4 cases |

AIR 9（`PrfUnit`、revision 1）:

| target | AIR 9 | 判定 | evidence |
|---|---|---|---|
| native Rust real prove/verify | PASS | PASS | `fixtures` / external crate tests |
| Nim prover（manifest link） | PASS（CI、実行した範囲） | PASS | `nim/air_prf_smoke.nim` / §14 |
| Node WASI runtime cross-verify | PASS（CI、実行した範囲） | PASS | `verify.rs` / §14 |
| 実 Chromium Worker / Node WASM | PASS | PASS | `smoke.mjs` の既存 7 cases |

「PASS（手動）」は再現コマンドを本ファイルに残した単発実行であり、恒久 CI
への統合を意味しない。「NOT MEASURED」は成功として扱わない。AIR 9 の WASI
と Nim prover は 2026-12-13 に恒久 CI へ統合済み（実行した範囲のみ PASS）。

## 2. registry の変更

- `examples/plonky3-external-air-wasm/src/lib.rs`
  - `descriptor` / `prove` / `verify` に `(6, 1)` と `(8, 1)` を追加。
  - `limits` は descriptor から自動（witness / public / max proof）。
  - `fixture` は `spend_u128::fixture()` / `spend_u128_prf::fixture()` の
    `(witness, canonical public envelope)` をそのまま返す。既存 `spend` と
    同様、二重 `encode_public_values` をしない。
  - `(7, 1)` / `(7, 2)` は追加しない。
- `examples/plonky3-external-air-ic-verifier/canister.rs`
  - whitelist を `matches!(air, 3 | 4 | 6 | 8)` に変更。revision は `1 | 2`
    のまま（6/8 は revision 1 のみが Rust dispatch で解決される）。
  - `MAX_PROOF = 1 MiB`、`MAX_PUBLIC = 62 + 128*8 = 1,086 B`、
    `MAX_INPUT = MAX_PROOF + MAX_PUBLIC`。AIR 8 の proof 約 524 KB /
    public 326 B は cap 内。
- `examples/plonky3-nim-ic-verifier/canister.nim`
  - whitelist を `air == 3 or 4 or 6 or 8` に変更。`maxProof = 1 MiB`、
    `maxPublic = 1,086 B`、`maxInput = maxProof + maxPublic` は Rust と同一。
- `examples/plonky3-external-air/examples/fixtures.rs`
  - `spend_u128.proof/public` と `spend_u128_prf.proof/public` を生成し、
    生成直後に native verify する（失敗時は panic）。
- `web/plonky3-external-air/smoke.mjs`
  - cases に AIR 6/8 を追加。honest verify / tampered / wrong public /
    descriptor digest / entropy failure を新 cases にも適用。
  - Node phase を追加し、Node WASM で AIR 3/4/6/8 を実 prove し、Chromium
    Worker が生成した proof を Node verifier でも cross-verify する。
  - `(7, 1)` / `(7, 2)` を `inspect` / `fixture` / `prove` / `verify` で
    `InvalidParameter` として拒否する負例を追加。
  - 全体 budget は `PLONKY3_BROWSER_TIMEOUT_MS`（既定 600,000 ms）を
    `ceil(cases / 4)` 倍して 6 cases に対応。
- `web/plonky3-ic/smoke.cjs`
  - fixture list と cases に AIR 6/8 を追加（Rust/Nim 両 canister）。
- `ci/test_plonky3_application.sh`
  - fixture 存在/checksum 検査に `spend_u128` / `spend_u128_prf` を追加。
- 2026-12-13 追記:
  - `examples/plonky3-external-air-wasm/examples/verify.rs` を native/WASI
    共用 whitelist（AIR 9 を含む 7 cases）へ拡張。
  - `ci/test_plonky3_application_web.sh` に `wasm32-wasip1` の build と
    Node WASI の AIR 6/8/9 verify を追加。
  - `examples/plonky3-external-air/examples/fixtures.rs` に任意の witness
    出力を追加し、`nim/air_prf_smoke.nim` を
    `ci/test_plonky3_application.sh` の Nim 節へ追加。詳細は §14。

## 3. AIR 6 / AIR 8 の byte pin

`fixtures` 実行（release、2026-12-12）:

| item | AIR 6 | AIR 8 |
|---|---:|---:|
| proof bytes | 516,043 | 523,787 |
| public bytes | 262 | 326 |
| manifest bytes | 3,653 | 3,771 |
| manifest SHA-256 | `7f1c753049bc5d38…` | `5b80333fea44ed5f…` |
| public SHA-256 | `4113f857895b14b8…` | `177ed6d908a0eb94…` |

proof は OS CSPRNG を使うため実行ごとに数 bytes 変わる。上表はこの run の
measured value であり、固定値ではない。manifest SHA-256 は AIR 6/8 の
descriptor digest と一致し、Chromium の `proof.subarray(26, 58)` と比較して
descriptor 改変を拒否する。

## 4. 実 Chromium Worker / Node WASM

`bash ci/test_plonky3_application_web.sh /tmp/opencode/s04-final-app/web`
（`ci/test_plonky3_application.sh` の一部）は exit 0。実 headless Chromium
158.0.8127.18 の module Worker で、6 cases すべて inspect → fixture →
prove → verify が成功した。

| case | Worker proof | Worker prove p95 | Worker verify p95 | Worker wasm memory |
|---|---:|---:|---:|---:|
| deposit (3/1) | 918,619 B | 9,836.6 ms | 99.0 ms | 121,765,888 B |
| spend (4/1) | 999,323 B | 9,917.3 ms | 105.5 ms | 132,710,400 B |
| deposit_v2 (3/2) | 443,707 B | 4,480.2 ms | 58.4 ms | 132,710,400 B |
| spend_v2 (4/2) | 479,483 B | 4,630.7 ms | 64.9 ms | 132,710,400 B |
| **spend_u128 (6/1)** | **518,155 B** | **5,278.5 ms** | **49.2 ms** | **132,710,400 B** |
| **spend_u128_prf (8/1)** | **518,539 B** | **5,419.1 ms** | **50.3 ms** | **132,710,400 B** |

同じ smoke の Node phase（Node v24.22.1、`test-fixtures` build の wasm を
Node で初期化）は、AIR 3/4/6/8 の全 case を**実 prove** し、Worker proof を
Node verifier で受理、Worker の wrong public を拒否した。Node proof は
独立乱数なので Worker proof と byte 一致しない（cross-verify は受理で判定）。

| case | Node proof | Node prove | Worker proof cross-verified |
|---|---:|---:|---|
| spend_u128 (6/1) | 517,643 B | 5,517.3 ms | PASS |
| spend_u128_prf (8/1) | 524,011 B | 5,734.1 ms | PASS |

Node の wasm linear memory は最大 132,710,400 B。Worker / Node とも
`PLONKY3_BROWSER_TIMEOUT_MS` の budget 内で完了し、timeout は発生していない。

### negative / entropy

新 cases にも既存検査を適用した（すべて拒否）:

- wrong public: body 先頭（offset 62）反転 → verify false。
- truncated proof（30 B）→ `InvalidLength`。
- 長さ不正 witness（1 B）→ prove `InvalidLength`。
- descriptor: manifest SHA-256 と proof の descriptor digest 不一致を検出。
- `(7, 1)` / `(7, 2)`: `inspect` / `fixture` / `prove` / `verify` が
  `InvalidParameter`。
- entropy failure: `entropy-failure-worker.mjs` が `crypto.getRandomValues`
  を上書きした Worker で AIR 3/1・6/1・8/1 の prove が `RandomFailed`。
- cancel: 既存の AIR 3 経路で Worker terminate → 再 init を維持（AIR 6/8 の
  honest prove は同じ Worker 実装を使用）。

## 5. PocketIC verify-only canister（Rust / Nim）

`bash ci/test_plonky3_application_ic.sh /tmp/opencode/s04-final-app/ic`
（`ci/test_plonky3_application.sh` の一部）は exit 0。PocketIC 0.25.0 に
Rust / Nim の verify-only canister を install・upgrade し、同じ Candid
argument で 6 cases を verify した。AIR 6/8 は Rust / Nim とも status 0。

warm 10 反復の p95 verifier instructions / Wasm memory / ingress:

| case | proof | statement | p95 instructions | warm memory pages | ingress bytes |
|---|---:|---:|---:|---:|---:|
| deposit (3/1) | 923,355 B | 198 B | 1,105,514,715 | 82 | 923,581 |
| spend (4/1) | 999,547 B | 278 B | 1,295,400,507 | 82 | 999,853 |
| deposit_v2 (3/2) | 442,971 B | 198 B | 655,602,128 | 82 | 443,197 |
| spend_v2 (4/2) | 482,587 B | 278 B | 719,874,770 | 82 | 482,893 |
| **spend_u128 (6/1)** | **516,043 B** | **262 B** | **677,831,804** | **82** | **516,333** |
| **spend_u128_prf (8/1)** | **523,787 B** | **326 B** | **711,089,979** | **82** | **524,141** |

Rust と Nim は同じ数値（verifier は同一 Rust archive）。AIR 8 の p95 は
branch 目標の 5B instructions 未満。cycles balance 差（warm）は AIR 6 が
1,681,145,240–1,719,081,856、AIR 8 が 1,718,801,678–1,767,963,839
（Rust/Nim で数十 cycles 差）。install/upgrade cycles は Rust
7,498,556,000 / 3,655,781,920、Nim 7,498,608,000 / 3,655,697,300。

- memory pages は Wasm linear memory（static input buffer + heap）であり、
  allocator heap と ingress copy を分離していない。**heap 分離は
  NOT MEASURED**。
- ingress は Candid argument 全体の measured bytes。consensus framing は
  含まない。
- PocketIC は mainnet ではない。mainnet の実行・cycles は未測定。

### negative（PocketIC）

全 case で次が非 0 status（Rust と Nim で一致）:

| negative | status |
|---|---:|
| unknown AIR / unknown revision / truncated Candid | -100 (`INVALID_ARGUMENT`、verifier instructions 0) |
| cross AIR（AIR 4 と 6/8 の取り違え） | 9 または 15 |
| wrong public（offset 62 反転） | 8 (`VERIFICATION_FAILED`) |
| wrong descriptor（proof offset 26 反転） | 15 (`INVALID_PARAMETER`) |
| tampered proof（末尾 8 B） | 8 / 15 / 22 |
| late malformed | 20 |

AIR 7 は canister whitelist に無いため `INVALID_ARGUMENT`（-100）。
Nim canister も同じ。

## 6. Nim prover（実 proof）

CI の Nim suite は AIR 3/4 の wrapper 契約を維持する。S04 では別途、一時
Nim program で AIR 6/8 の実 prove/verify を実行した（witness は
`spend_u128::fixture()` / `spend_u128_prf::fixture()` から一時生成し、
実行後に削除。リポジトリには witness を保存していない）。

```text
nim-air6: prove+verify PASS proof=516299 public=262 witness=2208
nim-air8: prove+verify PASS proof=522027 public=326 witness=2256
nim-air6: wrong-public/truncated rejected
nim-air6-air8-smoke: PASS
```

使用した profile は `-d:rustCryptoProfile=plonky3-app`（prover bundle、
manifest link）。verify-only bundle では `pub prover` が compile されず、
Nim verify-only binary の `nm` に `rustcrypto_plonky3_app_prove` は 0。
S04 時点（履歴）: この Nim smoke は恒久 CI には未統合だった（CI の Nim
suite は AIR 3/4 回帰を維持）。現在は §14 のとおり CI PASS。

**2026-12-13 追記**: 恒久 smoke `examples/plonky3-external-air/nim/air_prf_smoke.nim`
を追加し、`ci/test_plonky3_application.sh` の Nim 節で AIR 6/8/9 の real
prove/verify を実行する。typed API は `Plonky3SpendU128` /
`Plonky3SpendU128Prf` / `Plonky3PrfUnit`。archive は
`-d:rustCryptoProfile=plonky3-app` の manifest link で解決し、手動 `--passL`
は無い。witness は `fixtures <dir> <witness-dir>` の opt-in 出力（決定的な
テストデータ）を使い、共有 proof/public fixture には含めない。結果は §14。

## 7. WASI

compile（runtime ではない）:

```text
cd examples/plonky3-external-air
cargo check --locked --target wasm32-wasip1 --lib --features verify-only   # PASS
cargo check --locked --target wasm32-wasip1 --lib                          # PASS
```

runtime cross-verify は、既存 application fixture を読む一時
`wasm32-wasip1` verifier（`application::verify::<SpendU128>` /
`SpendU128Prf>`）を Node の WASI preview1 で実行して確認した。

```text
wasi-air6: PASS proof=517387 public=262  elapsed_ms=217.091
wasi-air8: PASS proof=523019 public=326  elapsed_ms=210.466
```

S04 時点（履歴）: この verifier はリポジトリに追加しておらず、CI 上の WASI
runtime gate は **NOT MEASURED** だった。上記は当時の手動 evidence。現在は
§14 のとおり CI PASS。

**2026-12-13 追記**: `examples/plonky3-external-air-wasm/examples/verify.rs`
を native/WASI 共用の固定 air/revision whitelist に拡張し、(9,1) を追加した。
`ci/test_plonky3_application_web.sh` は `wasm32-wasip1` の同 example を build
し、Browser smoke の `spend_u128-proof.bin` / `spend_u128_prf-proof.bin` /
`prf_unit-proof.bin` を Node WASI（preview1）で検証する。WASI 分岐は
`<case>-expected.bin` を public として読み、`-wrong.bin` / `-manifest.bin`
の負例も確認する。`fixtures <dir>` の `<case>.proof` + `<case>.public` 形式も
受け付ける。結果は §14。AIR 3/4 の native verify と WASI compile は既存の
まま PASS（WASI runtime の追加検証は §14 の補助確認）。

## 8. verify-only closure / archive / root ownership

`ci/test_plonky3_application.sh` の既存検査を維持:

- prover app archive: `librust_crypto_ffi_plonky3_app.a` 8,991,082 B、
  13 C ABI roots（`rustcrypto_plonky3_app_prove` を含む）。
- verify-only app archive: 5,409,270 B、12 roots。
  `assert_manifest_symbol ... rustcrypto_plonky3_app_prove forbid` PASS。
- Nim verify-only binary の `nm -g` に `rustcrypto_plonky3_app_prove` は 0。
- framework boundary / package inventory / library-source-unchanged PASS。
  external AIR は core library archive に混入していない（既存監査）。
- canister Wasm は verify-only bundle のみを静的リンクし、`rustcrypto_plonky3_app_prove` /
  `wasm_bindgen` / `__wbindgen` symbol を含まない（CI の grep 検査 PASS）。

## 9. AIR 3/4 regression

同一 CI run で既存 4 cases（3/1, 3/2, 4/1, 4/2）が次を PASS:

- native fixtures prove/verify、external crate prover/verify-only tests、
  C ABI round-trip、Nim application / typed / provider / coexistence /
  verify-only。
- Chromium Worker inspect → prove → verify、wrong public、truncated proof、
  descriptor digest、entropy failure、cancel/reopen。
- PocketIC Rust/Nim canister の verify、negative、SHA-256 KAT、install/upgrade。

AIR 6/8 の追加で AIR 3/4 の descriptor / proof / public は変化していない。

## 10. 旧 AIR 7 の拒否

- Worker: `(7, 1)` / `(7, 2)` の `inspect` / `fixture` / `prove` / `verify`
  が `InvalidParameter`。
- Node: 同じ全入口が `InvalidParameter`。
- C ABI: `application_air_dispatch!` に 7 が無く、S01 の
  `spend_u128_prf_ffi` が拒否を固定。
- ICP Rust canister: whitelist 外 → `INVALID_ARGUMENT` (-100)。
- ICP Nim canister: whitelist 外 → `INVALID_ARGUMENT` (-100)。

## 11. 再現コマンド（実行順）

```sh
cd /application/examples/plonky3-external-air
cargo run --locked --release --example fixtures -- /tmp/opencode/s04-fixtures
ls -l /tmp/opencode/s04-fixtures/spend_u128* /tmp/opencode/s04-fixtures/spend_u128_prf*

cd /application/examples/plonky3-external-air-wasm
cargo check --locked --target wasm32-unknown-unknown --features test-fixtures

cd /application
bash ci/test_plonky3_application.sh /tmp/opencode/s04-final-app
bash ci/test_plonky3_application_web.sh /tmp/opencode/s04-web
bash ci/test_plonky3_application_ic.sh /tmp/opencode/s04-ic
bash -n ci/test_plonky3_application.sh ci/test_plonky3_application_web.sh ci/test_plonky3_application_ic.sh
git diff --check
```

結果:

| command | result |
|---|---|
| `cargo run --locked --release --example fixtures` | PASS（6 pairs 生成 + 生成時 verify） |
| `cargo check --locked --target wasm32-unknown-unknown --features test-fixtures` | PASS |
| `cargo check --locked --target wasm32-wasip1 --lib [--features verify-only]` | PASS（compile のみ） |
| `bash ci/test_plonky3_application.sh` | PASS（29m41.714s。framework boundary / native / C ABI / Nim / Web / minimal deps / PocketIC / fresh consumer / tamper / fresh AIR） |
| `bash ci/test_plonky3_application_web.sh` | PASS（Chromium + Node；outer run 4m42.944s、Node phase 追加後の smoke 単体 2m41.427s） |
| `bash ci/test_plonky3_application_ic.sh` | PASS（1m53.710s。PocketIC Rust/Nim、6 cases） |
| `bash -n ci/test_plonky3_application*.sh` | PASS |
| `git diff --check` | PASS |

外部 Git consumer は公開 full SHA が無いため CI が `SKIP`（PASS ではない）。
path-based fresh consumer / fresh AIR は PASS。

## 12. 未測定・残課題

- **heap 分離**: PocketIC の Wasm memory pages は static input buffer と
  allocator heap を分離しない。heap/ingress copy の内訳は NOT MEASURED。
- **mainnet ICP**: PocketIC のみ。実ネットの subnet / ingress 上限 / cycles は
  未測定。
- **WASI runtime の CI 統合**: **PASS（実行した範囲）**。`verify.rs` の
  恒久 adapter と `ci/test_plonky3_application_web.sh` の Node WASI 実行で
  AIR 6/8/9 を検証する（§14）。AIR 3/4 は同 whitelist の native verify と
  WASI compile を維持。WASI の S08 統計（n>=20）は未測定。
- **Nim prover の CI 統合**: **PASS（実行した範囲）**。
  `nim/air_prf_smoke.nim` を `ci/test_plonky3_application.sh` で実行し、
  AIR 6/8/9 の real prove/verify と負例を確認する（§14）。S08 統計は未測定。
- **性能**: 本ファイルの ms / instructions / cycles は単発または warm 10
  反復 p95 であり、S08 の n>=20 統計や SLA 達成の主張ではない。
- **独立 KAT / 監査**: 未実施。PRF vector は self-generated regression。
- **Node smoke**: `test-fixtures` feature 付き wasm build を前提とする。
  production wasm には fixture export が無い（web CI が確認）。
- **AIR 7**: 全入口で拒否。互換 alias / fallback は追加していない。

## 13. 変更ファイル（S04）

- `examples/plonky3-external-air-wasm/src/lib.rs`
- `examples/plonky3-external-air-ic-verifier/{canister.rs,README.md}`
- `examples/plonky3-nim-ic-verifier/canister.nim`
- `examples/plonky3-external-air/examples/fixtures.rs`
- `web/plonky3-external-air/smoke.mjs`
- `web/plonky3-ic/smoke.cjs`
- `ci/test_plonky3_application.sh`
- `docs/engineering/p1-prf-target-runtime.md`（新規）

`docs/engineering/p1-p2-prf-target-matrix.md` は S10 が統合するため変更して
いない。`examples/plonky3-external-air/src/*`、`tests/*`、`rustcrypto-ffi/*`、
`web/zakura*`、BLS、`.agent/rules/*`、`docs/README.md` は変更していない。
`git add` / `git commit` は実行していない。

## 14. AIR 9 WASI / Nim prover の恒久 CI 統合（2026-12-13）

### 実装

- `examples/plonky3-external-air-wasm/examples/verify.rs`
  - native/WASI 共用の air/revision whitelist に `(9, 1)` を追加し、AIR
    6/8 も同 whitelist で検証する。
  - `target_os = "wasi"` 分岐を追加。Browser smoke の
    `<case>-proof.bin` / `<case>-expected.bin` / `-wrong.bin` /
    `-manifest.bin` と、`fixtures` の `<case>.proof` / `<case>.public` の
    両方の命名を受け付ける。
- `ci/test_plonky3_application_web.sh`
  - `wasm32-wasip1` の `verify` example を build し、`spend_u128` /
    `spend_u128_prf` / `prf_unit` を Node WASI（preview1）で実行。
    `wasi <case>: PASS` を assert し、`-proof.bin` と `-expected.bin` の
    存在も事前確認する。
- `examples/plonky3-external-air/examples/fixtures.rs`
  - 任意の第2引数 `<witness-dir>` を追加。指定時のみ決定的なテスト witness
    （`<name>.witness`）を別ディレクトリへ書く。共有 proof/public fixture は
    witness を含めない。
- `examples/plonky3-external-air/nim/plonky3_app_example.nim`
  - `Plonky3AppAirPrfUnit = 9`、`Plonky3PrfUnit`、4 public fields、64-byte
    witness と verify/prove/validate/inspect/encodePublicValues を追加。
- `examples/plonky3-external-air/nim/air_prf_smoke.nim`（新規）
  - typed API で AIR 6/8/9 を real prove/verify。wrong public、truncated
    proof、truncated witness を拒否。manifest link のみで `--passL` 無し。
- `ci/test_plonky3_application.sh`
  - fixture 生成時に witness を別ディレクトリへ出し、Nim 節に
    `nim-application-air-prf-smoke` を追加。既存の
    `nim-application` / `-typed` / `-provider` / `-verify-only` は変更せず
    維持。verify-only の prove 不在検査も既存のまま。

### 実行コマンドと結果

```sh
cd /application/examples/plonky3-external-air
cargo run --locked --release --example fixtures -- \
  /tmp/opencode/p1-wasi-fixtures /tmp/opencode/p1-witnesses

cd /application
bash ci/test_plonky3_application_web.sh /tmp/opencode/p1-web2
bash ci/test_plonky3_application.sh /tmp/opencode/p1-app
bash -n ci/test_plonky3_application.sh ci/test_plonky3_application_web.sh
git diff --check
```

`fixtures`（2026-12-13、release）:

```text
spend_u128: proof=517483 public=262 witness=2208
spend_u128_prf: proof=522283 public=326 witness=2256
prf_unit: proof=381443 public=94 witness=64
```

proof は OS CSPRNG のため実行ごとに変化する。AIR 9 の public 94 B /
witness 64 B は descriptor の固定長。

`ci/test_plonky3_application_web.sh`（5m41.892s、最終 pre-check 追加後）:
native verify は AIR 3/4/6/8/9 の 7 cases PASS。Node WASI:

```text
wasi spend_u128: PASS air=6 revision=1 proof=516491 public=262
plonky3 wasi elapsed_ms=104.130
wasi spend_u128_prf: PASS air=8 revision=1 proof=519851 public=326
plonky3 wasi elapsed_ms=98.037
wasi prf_unit: PASS air=9 revision=1 proof=380227 public=94
plonky3 wasi elapsed_ms=58.067
```

補助確認（CI loop 外、同じ WASI module で AIR 3/4 を実行）:

```text
wasi deposit: PASS air=3 revision=1 elapsed_ms=136.028
wasi spend: PASS air=4 revision=1 elapsed_ms=154.492
wasi deposit_v2: PASS air=3 revision=2 elapsed_ms=96.802
wasi spend_v2: PASS air=4 revision=2 elapsed_ms=106.620
```

`ci/test_plonky3_application.sh`（29m54.457s）: exit 0。
`report.txt` で `PASS nim-application-air-prf-smoke` と
`PASS web-worker` を確認。Nim smoke:

```text
nim-spend_u128: prove+verify PASS proof=515691 public=262 witness=2208
nim-spend_u128: wrong-public/truncated proof/truncated witness rejected
nim-spend_u128_prf: prove+verify PASS proof=519595 public=326 witness=2256
nim-spend_u128_prf: wrong-public/truncated proof/truncated witness rejected
nim-prf_unit: prove+verify PASS proof=375779 public=94 witness=64
nim-prf_unit: wrong-public/truncated proof/truncated witness rejected
nim-air-prf-smoke: PASS
```

既存回帰は同 CI で PASS: framework boundary、Rust library、external air
prover/verify-only tests、fixtures、prover/verify-only bundle、Nim
application / typed / provider / coexistence / verify-only / contracts、Web
Worker、minimal deps、PocketIC、fresh consumer、tamper、fresh AIR、fresh AIR
real WASM。external Git consumer は公開 full SHA 不在で SKIP（PASS ではない）。

### 残る NOT MEASURED（今回の範囲外）

- WASI / Nim prover の S08 統計（warmup>=2、n>=20、cold 分離）。
- mainnet ICP、macOS arm64 / mobile 実機。
- PocketIC の heap / ingress 分離（§12 の既存項目）。
- 第三者 KAT / 独立監査 / Gate D。
- AIR 9 の WASI / Nim 以外の target（本節で実行した範囲のみ PASS）。
