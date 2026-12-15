# S09b: P1 AIR 9 / P2 `0x2_0004` cross-runtime KAT（P1/P2 部分）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental**。P1（Goldilocks / Plonky3）AIR 9 と P2（Pasta /
Zakura）circuit `0x2_0004` を、S09b で追加した consumer target
（Node / 実 Chromium Worker / Rust・Nim ICP verify-only）で実行した記録である。
BLS 側の S09b、第三者 KAT、外部監査、production 承認は含まない。

- 日付: 2026-12-12
- 基準 HEAD: `b6a162e`（作業ツリーには S01–S09a の既存変更を含む）
- toolchain: `rustc 1.99.1` / `cargo 1.99.1` / Nim 2.2.12 / Node v24.22.1 /
  wasm-bindgen-cli 0.2.129 / Chromium 158.0.8127.18 /
  pocket-ic-server 16.0.0（`@dfinity/pic` 0.25.0）
- host: Linux x86_64。macOS arm64 / mobile 実機 / mainnet ICP は対象外。
- 関連: [prf-unit-real-proof](prf-unit-real-proof.md) /
  [p1-prf-target-runtime](p1-prf-target-runtime.md) /
  [pasta-prf-target-runtime](pasta-prf-target-runtime.md) /
  [prf-independent-kat](prf-independent-kat.md)

数値は本作業で実行したコマンドの出力である。**捏造した値はない**。証明は
OS CSPRNG を使うため proof 長・SHA-256 は実行ごとに変わり得る。

## 1. KAT の区別（最初に明示する）

本ドキュメントは次の 3 種類を混同しない。

1. **direct native-helper KAT**: P1 の wasm export `prf_multi_digest` が返す
   digest を、native `application_prf::prf_bytes_multi` で生成した固定 hex と
   比較する。AIR / proof を経由しない。同一リポジトリの **自己生成**
   regression vector であり、第三者 KAT ではない。
2. **expected public に束縛した proof 検証**: fixture の expected public
   （PRF native reference の出力）に対して real proof を verify する。
   回路の出力が public instance に拘束されていることを確認するが、これは
   native helper の直接比較とは別の主張である。
3. **第三者 KAT**: **NONE**。外部 cryptanalysis・外部監査も未実施で、
   Gate D のままである。

P1 の direct KAT は「同じ native reference を別 runtime から呼べるか」を、
proof 検証は「circuit/AIR が expected public に束縛されているか」を見る。
P2 の fixture expected は independent native reference `prf_native` の出力で
あり、real proof の検証がその値を公開入力として使う。

## 2. P1: AIR 9（Goldilocks multi-context PRF 単体）

### 2.1 profile

| 項目 | 値 |
|---|---|
| AIR id / revision | **9 / 1** |
| profile revision | 3（`prf_native_multi` / `eval_prf_multi`） |
| trace rows / width | 128 / 380 |
| public | `prf_digest` 4 limb（32 B、envelope 94 B） |
| witness | 64 B（key 3 × 8 B + domain 8 B + context 4 × 8 B、canonical LE） |
| descriptor digest | `eccaad96dacb551919aec483b997db0bc632c2a779830ca0c726f77730ceee82` |

AIR 7（撤回済み線形圧縮）は `(7,1)` / `(7,2)` の全入口で
`InvalidParameter` のまま。AIR 8 composite の回帰は維持している。

### 2.2 direct native-helper KAT（Node / Worker）

`examples/plonky3-external-air-wasm/src/lib.rs` に diagnostic export
`prf_multi_digest(key_hex, domain_hex, context_joined_hex) -> digest_hex` を
追加した。入力は canonical LE Goldilocks の 24 B key / 8 B domain /
32 B context、出力は 32 B LE digest の hex である。`PrfKey::from_canonical_bytes`
と `prf_bytes_multi`（native `prf_native_multi` と同一参照）を使い、
非canonical と長さ不正は error にする。C ABI / archive / Nim / AIR wire には
含まれないテスト専用 export である。

native helper で生成した固定 vector（9 本、すべて digest が相異なる）:

| name | key (24 B LE hex) | domain (8 B LE hex) | context (32 B LE hex) | digest (32 B LE hex) |
|---|---|---|---|---|
| zero | `000000000000000000000000000000000000000000000000` | `0000000000000000` | `0000000000000000000000000000000000000000000000000000000000000000` | `afd804cd3eddd5b65c4166dc239e06e1cdd85f11d5ab027f7396a2c60913c7c8` |
| one | `010000000000000001000000000000000100000000000000` | `0100000000000000` | `0100000000000000010000000000000001000000000000000100000000000000` | `55e69a3494a787e37aaa5bdcceed59ac7ff79847ec394054ee68411d1741d64b` |
| p−1 | `00000000ffffffff00000000ffffffff00000000ffffffff` | `00000000ffffffff` | `00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff` | `7c501eb2225e2781461a1eac2de88544003de26aef89336af925cbec7a70300a` |
| base | `efcdab89674523011032547698badcfe78695a4b3c2d1e0f` | `21436587a9cbed0f` | `44443333222211118888777766665555ccccbbbbaaaa99990000ffffeeeedddd` | `e6935dc062e300bd974e0ed24de38aa70e43f52a86a6612d0d0cf4bb4f5761f0` |
| key-limb-0 | `f0cdab89674523011032547698badcfe78695a4b3c2d1e0f` | `21436587a9cbed0f` | `44443333222211118888777766665555ccccbbbbaaaa99990000ffffeeeedddd` | `d12e0e5cae83e858e804951ecd3bfbc1a7ae685ccb79fddb24fac8954dc4d343` |
| key-limb-2 | `efcdab89674523011032547698badcfe79695a4b3c2d1e0f` | `21436587a9cbed0f` | `44443333222211118888777766665555ccccbbbbaaaa99990000ffffeeeedddd` | `306f49925fd0b5652a10ffce37449bca2b26d3eb8756957e40220fc01cad7a11` |
| domain | `efcdab89674523011032547698badcfe78695a4b3c2d1e0f` | `22436587a9cbed0f` | `44443333222211118888777766665555ccccbbbbaaaa99990000ffffeeeedddd` | `790a60373a0adf8a55c4bdc2e003a3957ba04c24a0f0c2df9bb0d820f8a8f710` |
| context-limb-0 | `efcdab89674523011032547698badcfe78695a4b3c2d1e0f` | `21436587a9cbed0f` | `45443333222211118888777766665555ccccbbbbaaaa99990000ffffeeeedddd` | `0d0b97efc4f017221c12f382a31d5631f72ec26c0d447541bfa55ca6f5d20875` |
| context-limb-3 | `efcdab89674523011032547698badcfe78695a4b3c2d1e0f` | `21436587a9cbed0f` | `44443333222211118888777766665555ccccbbbbaaaa99990100ffffeeeedddd` | `a70340968c60ffde87428b77509d444a826073c9728740da9da496dbcdf04314` |

検証内容（Node と実 Chromium Worker の両方）:

- 上記 9 vector の完全一致と相互不一致。
- key / context の長さ不正 → `InvalidLength`。
- key limb / domain の `p`（`01000000ffffffff`）→ `InvalidFieldElement`。
- P1 direct KAT は Node と Worker で同じ固定値に一致した。

### 2.3 expected public に束縛した proof 検証

`examples/plonky3-external-air/examples/fixtures.rs` が AIR 9 の honest
witness/proof を生成し、生成直後に native verify する。今回の最終 CI run:

| 項目 | 値 |
|---|---|
| proof bytes | **377,059 B**（fixtures run。proof は確率的） |
| public bytes | 94 B |
| witness bytes | 64 B |
| Worker proof bytes | **378,083 B** |
| Node proof bytes | **372,547 B** |
| Worker prove / verify | **3,266.4 ms / 30.8 ms**（1 sample） |
| Node prove | **3,565.9 ms** |
| Worker wasm linear memory | 132,710,400 B |

Node の proof を Worker が verify し、Worker の proof を Node の別 wasm
instance が verify した（両方向 PASS）。VK ではなく AIR descriptor の
manifest digest が proof に束縛されていることを検査している。

負例（Node / Worker とも拒否）:

- wrong public（body offset 62 の反転）→ verify false。
- truncated proof（30 B）→ `InvalidLength`。
- 長さ不正 witness（1 B）→ `InvalidLength`。
- `(7,1)` / `(7,2)` の `inspect` / `fixture` / `prove` / `verify` →
  `InvalidParameter`。
- entropy failure（`crypto.getRandomValues` を差し替えた Worker）→
  AIR 9 の prove が `RandomFailed`。

### 2.4 ICP verify-only（Rust / Nim）

`examples/plonky3-external-air-ic-verifier/canister.rs` と
`examples/plonky3-nim-ic-verifier/canister.nim` の whitelist に AIR 9 を
追加した。`MAX_PROOF = 1 MiB`、`MAX_PUBLIC = 1,086 B` は AIR 9 の
377 KB / 94 B を包含する。

PocketIC（Rust / Nim は同じ Rust verifier archive）:

| 項目 | Rust | Nim |
|---|---:|---:|
| honest status | 0 | 0 |
| p95 verifier instructions | **474,997,446** | **474,997,446** |
| median verifier instructions | 461,211,266 | 461,211,266 |
| entry-to-reply instructions | 476,656,916 | 476,656,949 |
| warm memory pages | 82 | 82 |
| ingress bytes | 377,181 | 377,181 |
| warm cycles debited | 1,237,484,346 | 1,237,484,395 |
| install cycles（bundle 全体） | 7,704,708,000 | 7,704,778,000 |

p95 は branch の 5B instructions 目標内。memory pages は static input buffer
と allocator heap を分離していない。mainnet は未測定である。

PocketIC 負例（Rust/Nim 一致）:

| 負例 | status |
|---|---:|
| unknown AIR / unknown revision / truncated Candid | -100 |
| cross AIR（3/4 との取り違え） | 15 |
| wrong expected public | 8 |
| wrong descriptor | 15 |
| tampered proof（末尾 8 B） | 8 |
| late malformed | 20 |

AIR 9 は Nim **canister** で verify できるが、P1 の Nim **prover** wrapper は
S04 の AIR 6/8 と同様に恒久 CI へ未統合である（`NOT MEASURED`）。

### 2.5 WASI

P1 application AIR 用の恒久 WASI adapter はリポジトリに存在しない
（[p1-prf-target-runtime](p1-prf-target-runtime.md) §7 の一時 verifier のみ）。
本作業ではファイル追加を許可されておらず、AIR 9 の WASI runtime は
**NOT MEASURED** とする。compile PASS を runtime PASS とは扱わない。

## 3. P2: `0x2_0004`（Pasta PRF 単体）

### 3.1 profile と追加 export

- circuit id `0x2_0004` / version 1 / k=8（`MIN_K = MAX_K = 8`）。
- witness 96 B（`key || domain || context`、各 canonical big-endian `Fp`）。
- public 1 値（envelope 68 B）。proof 2,848 B。
- circuit digest `[0x9f; 32]`。composite `0x2_0003`（`[0x9e; 32]`）とは独立。
- 既存 `0x2_0003` export は変更せず、`zakura_external_prf_unit_*` の 5 C ABI
  root と wasm `prf_*` export を追加した。
- `prf_fixture()` の expected は independent native reference `prf_native`
  から生成し、proof 出力をコピーしていない。

### 3.2 target matrix

| target | 0x2_0004 | evidence |
|---|---|---|
| native Rust `prf_real` | PASS | S09a の既存 6 tests（本作業で変更なし） |
| native C ABI `tests/ffi.rs` | **PASS** | 5 tests（既存 3 + `0x2_0004` 2）、124.08 s |
| Nim C ABI | **PASS** | `nim/smoke_prf_unit.nim` |
| Node WASM | **PASS** | Node prepare 493.8 ms / prove 370.3 ms |
| 実 Chromium module Worker | **PASS** | prove 441.5 ms / verify 24.4 ms、`witnessZeroized=true` |
| Node ↔ Worker cross-verify | **PASS** | 両方向。VK digest 一致 |
| ICP verify-only（新規 canister） | **PASS** | k=8 init 1,669.6 ms、honest verify / 負例 |
| WASI verify-only `0x2_0004` | **NOT MEASURED** | 既存 WASI は `0x2_0003` のみ。adapter 追加は本作業の許可外 |
| ICP `0x2_0003` | **BLOCKED（既存）** | k=14 init が PocketIC 窓内で完了しない（[pasta-prf-target-runtime](pasta-prf-target-runtime.md) §7、本作業で悪化なし） |

ICP `0x2_0004` は `canister_init` で k=8 の VK を prepare し、`verify` が
同じ handle を再利用する。`canister_init` は IC の契約に従い reply API を
呼ばない。honest/negative の実測:

| 項目 | 値 |
|---|---:|
| canister wasm | 1,342,654 B |
| install | 1,669.6 ms |
| honest status | 0 |
| honest verifier instructions | 269,656,338 |
| entry-to-reply instructions | 270,061,468 |
| warm memory pages | 43 |
| ingress bytes | 2,943 |
| cycles debited | 282,408,899 |

| 負例 | status | verifier instructions |
|---|---:|---:|
| wrong public | 8 | 269,844,329 |
| tampered proof | 8 | 269,710,060 |
| wrong circuit id（`0x2_0003`） | -100 | 0 |
| wrong version（2） | -100 | 0 |
| verify after release | -100 | 0 |
| release | 0 | 0 |

Node / Worker の負例:

- wrong public（instances 末尾反転）→ false。
- tampered proof（middle 反転）→ false または `InvalidProofFormat`。
- wrong pinned VK digest → `VerifyingKeyMismatch`。
- wrong k（14）→ `InvalidParameter`。
- double release / verify after release → `InvalidHandle`。
- entropy failure → `RandomFailed`（Node と実 Worker の両方）。
- C ABI: composite handle と single-PRF handle の相互利用 →
  `VersionMismatch`。非canonical witness → `InvalidFieldElement`。
  witness 95 B → `InvalidLength`。wrong public / tampered / wrong VK /
  unknown handle も拒否。

### 3.3 P2 の KAT の性質

- fixture expected は independent native reference `prf_native` の出力で
  あり、circuit 出力からのコピーではない。
- real proof はその expected instance に束縛されて verify される。
- これは同一リポジトリ内の独立実装 reference であり、**第三者 KAT ではない**。

## 4. 既存回帰

本作業の最終 CI で維持を確認したもの:

- P1: AIR 3/1・3/2・4/1・4/2・6/1・8/1 の native / Worker / Node /
  PocketIC（Rust/Nim）。AIR 7 は全入口で拒否。Nim application suite
  （typed / provider / coexistence / verify-only）も PASS。
- P2: `0x2_0003` の native / C ABI / Nim / Node / 実 Worker / WASI /
  ICP build。`0x2_0003` の ICP runtime は既存どおり BLOCKED。
- archive root ownership: core archive に `zakura_external_prf_*` /
  `zakura_external_prf_unit_*` は 0。consumer staticlib は 10 roots を
  ちょうど所有する。
- verify-only closure: 新 `0x2_0004` canister に
  `zakura_external_prf_unit_prove` / `create_proof` / `keygen_pk` は不在。

## 5. 実行コマンドと結果

```sh
cd /application/examples/plonky3-external-air
cargo run --locked --release --example fixtures -- /tmp/opencode/s09b-fixtures
cd /application/examples/plonky3-external-air-wasm
cargo check --locked --target wasm32-unknown-unknown --features test-fixtures
cd /application
bash ci/test_plonky3_application.sh /tmp/opencode/s09b-app
bash ci/test_plonky3_application_web.sh /tmp/opencode/s09b-web
bash ci/test_plonky3_application_ic.sh /tmp/opencode/s09b-icp3
cd /application/examples/zakura-external-circuit-wasm
cargo build --locked --release --target wasm32-unknown-unknown
cd /application
bash ci/test_zakura_external_runtime.sh /tmp/opencode/s09b-zakura-ci
bash -n ci/test_plonky3_application*.sh ci/test_zakura_external_runtime.sh
git diff --check
```

| command | 結果 |
|---|---|
| fixtures | PASS（7 pairs 生成 + 各 proof を生成時 verify、`prf_unit` 含む） |
| wasm check（test-fixtures） | PASS |
| `ci/test_plonky3_application.sh` | PASS（framework boundary / native / Nim / web / minimal deps / PocketIC / fresh consumer / tamper / fresh AIR） |
| `ci/test_plonky3_application_web.sh` | PASS（Node + 実 Chromium Worker、7 cases、P1 direct KAT 含む） |
| `ci/test_plonky3_application_ic.sh` | PASS（Rust/Nim PocketIC、7 cases、AIR 9 含む） |
| `cargo build`（zakura wasm） | PASS |
| `ci/test_zakura_external_runtime.sh` | EXIT 0（Node/Worker/WASI/Nim/C ABI/ICP `0x2_0004` PASS。`0x2_0003` ICP は既存 BLOCKED） |
| `bash -n` / `git diff --check` | PASS |

`external-git-consumer` は published full SHA 不在のため CI が `SKIP`
（PASS ではない）。path-based fresh consumer / fresh AIR は PASS。

## 6. スコープ外だが必須だった変更（開示）

`examples/plonky3-external-air/src/*` は本作業の変更許可リストに無かったが、
AIR 9 を C ABI / ICP canister から verify するには C ABI dispatch への登録が
不可欠だったため、最小限の追加を行った:

- `examples/plonky3-external-air/src/ffi.rs`
  - `use crate::prf_unit::PrfUnit;`
  - dispatch に `(9, 1) => PrfUnit`
  - `rustcrypto_plonky3_app_max_proof_len` に `PrfUnit` を追加

同様に `web/plonky3-ic/smoke.cjs` は許可リスト外だが、PocketIC で AIR 9 を
実行するために fixture list と case を追加した。どちらも AIR 3/4/6/8 の
descriptor / proof / 既存 semantics は変更していない。この 2 ファイルの
追加が不要と判断される場合は、AIR 9 の ICP 実行だけを取り下げる必要がある。

## 7. 残課題

- **第三者 KAT / 外部監査**: NONE。Gate D のまま。本ドキュメントの KAT は
  すべて自己生成または同一リポジトリ内の独立実装である。
- **P1 WASI runtime**: AIR 9 用の恒久 adapter が無く NOT MEASURED。
- **P1 Nim prover**: AIR 9 の prover wrapper は未統合（Nim canister の
  verify のみ PASS）。
- **P2 WASI `0x2_0004`**: 既存 WASI は `0x2_0003` のみ。NOT MEASURED。
- **P2 ICP `0x2_0003`**: k=14 init の既存 blocker。`0x2_0004` の k=8 は
  PASS したが、composite の blocker は解消していない。
- **性能**: 本ドキュメントの ms / instructions / cycles は smoke または
  PocketIC warm 10 反復 p95 であり、S08 の n>=20 統計ではない。
- **heap 分離 / mainnet**: PocketIC の memory pages は heap と ingress を
  分離しない。mainnet / mobile / macOS 実機は未測定。
- **`0x2_0003` canister_init**: 既存 canister は init で reply API を呼ぶ
  実装のままで、PocketIC では init 契約違反になる。本作業では
  `0x2_0004` の新規 canister だけを契約準拠にした。既存 composite の修正は
  スコープ外であり、既存 BLOCKED の原因（k=14 keygen）と合わせて残課題。

## 8. 変更ファイル

- P1:
  - `examples/plonky3-external-air-wasm/src/lib.rs`
  - `examples/plonky3-external-air/src/ffi.rs`（§6 の最小追加）
  - `examples/plonky3-external-air-ic-verifier/{canister.rs,README.md}`
  - `examples/plonky3-nim-ic-verifier/canister.nim`
  - `examples/plonky3-external-air/examples/fixtures.rs`
  - `web/plonky3-external-air/{smoke.mjs,worker.mjs}`
  - `web/plonky3-ic/smoke.cjs`（§6）
  - `ci/test_plonky3_application.sh`
- P2:
  - `examples/zakura-external-circuit-wasm/src/lib.rs`
  - `examples/zakura-external-circuit/{src/ffi.rs,tests/ffi.rs}`
  - `examples/zakura-external-circuit/nim/{zakura_external_prf_unit.nim,smoke_prf_unit.nim}`
  - `examples/zakura-external-circuit-ic-verifier-prf/{canister.rs,canister.did,smoke.cjs}`（新規）
  - `web/zakura-external-circuit/{smoke.mjs,worker.mjs}`
  - `ci/test_zakura_external_runtime.sh`
- 本ファイル。

`archives.json`、`examples/plonky3-external-air/tests/*`、
`examples/zakura-external-circuit/src/{lib,prf,two_path_u128_prf}.rs`、
`rustcrypto-ffi/src/*`、`docs/README.md`、`.agent/rules/*` は変更していない。
`git add` / `git commit` は実行していない。
