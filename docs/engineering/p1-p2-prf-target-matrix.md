# P1 / P2 PRF: target suitability matrix（R08 基準 + S03–S09b 統合）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


P1（Goldilocks `SpendU128` = AIR 6、`SpendU128Prf` = AIR 8、`PrfUnit` = AIR 9）と
P2（Pasta `TwoPathU128PrfCircuit` = `0x2_0003`、PRF 単体 `0x2_0004`）について、
native / Nim / C ABI / WASM / Browser Worker / WASI / ICP verify-only の target
適合性を記録する。本ファイルは R08 の測定履歴を残しつつ、S03（wasm compile）、
S04（P1 runtime）、S05（P2 runtime）、S09a/S09b（PRF 単体・cross-runtime KAT）
の結果を S10a で統合したものである。R08 の古い FAIL / NOT SUPPORTED は現状に
更新し、未実施は NOT MEASURED、到達不能は BLOCKED として区別する。

- 基準 HEAD: `df3e3dc`。R08 は R01–R03 の作業ツリー上で実施した。
- 実行日: 2026-12-12。toolchain: `rustc 1.99.1` / `cargo 1.99.1` /
  Nim 2.2.12 / Node v24.22.1。
- host: `Linux x86_64`、8 vCPU。macOS arm64 / mobile 実機 / mainnet ICP は
  対象外（未測定）。
- **性能 evidence ではない。** Rust テストは debug build で実行した。proof
  バイト数はこの run の measured value であり、release benchmark や SLA の
  主張ではない。proof は OS CSPRNG を使うため、長さが run 間で数 bytes
  変わり得る。
- 既存 engine（`rustcrypto-ffi/src/plonky3`、`rustcrypto-ffi/src/zakura`）と
  consumer 側の AIR / circuit を再利用した。library に固定 application
  circuit を追加していない。R08 で変更したのは consumer 側の
  `examples/plonky3-external-air/src/ffi.rs` の dispatch table、example の
  Nim adapter、新規 C ABI test、P2 README 追記だけである。

## 1. 結論: current target matrix（R08 + S03–S09b）

R08 の AIR 7 は S01 で撤回され、P1 composite は AIR 8、PRF 単体は AIR 9 に
なった。P2 は S09a で PRF 単体 `0x2_0004` が追加されたが、composite
`0x2_0003` の ICP runtime blocker は残っている。

| target | P1（AIR 6 / 8 / 9） | P2（`0x2_0003` / `0x2_0004`） | evidence |
|---|---|---|---|
| native Rust | **PASS**（6/8/9） | **PASS**（composite + unit） | S04/S05/S09a/S09b |
| native C ABI | **PASS**（6/8/9） | **PASS**（composite + unit） | S04/S05/S09b |
| Nim prover（manifest link） | **PASS**（6/8/9、CI） | **PASS**（composite + unit） | S04 §6、S05 §8、S09b §3 |
| Nim verify-only / canister | **PASS**（6/8/9） | **PASS**（`0x2_0003` は ICP のみ BLOCKED） | S04 §5、S05 §8、S09b |
| wasm32-unknown-unknown（compile） | **PASS** | **PASS**（S03 で multicore 分岐を修正） | S03 / [pasta-wasm-target](pasta-wasm-target.md) |
| wasm32-wasip1（compile） | **PASS** | **PASS** | S03、S04 §7 |
| Node WASM（実 prove/verify） | **PASS**（6/8/9） | **PASS**（composite + unit） | S04/S05/S09b |
| 実 Chromium module Worker | **PASS**（6/8/9） | **PASS**（composite + unit） | S04/S05/S09b |
| WASI runtime | **PASS**（6/8/9、CI） | **PASS** verify-only（`0x2_0003` / `0x2_0004`） | S04 §7、S05 §6、S09b §2.5 |
| ICP / PocketIC verify-only | **PASS**（6/8/9。Rust/Nim） | `0x2_0003` **BLOCKED**（k=14 init）/ `0x2_0004` **PASS**（k=8） | S04 §5、S05 §7、S09b §2.4 / §3.2 |
| Browser threads / SharedArrayBuffer | **NOT SUPPORTED**（single-thread のみ） | **NOT SUPPORTED** | S05 §10 |
| archive / feature isolation | **PASS** | **PASS** | S04/S05/S09b |
| mobile / macOS arm64 / mainnet | **NOT MEASURED** | **NOT MEASURED** | 全 S シリーズ |

状態の意味:

- **PASS**: 実装・入口があり、実 proof/verify（または指定された compile gate）を
  実行して成功した。manual と CI 統合済みを区別する。
- **FAIL**: 実行して失敗した。S03 の P2 wasm compile は修正前の R08 FAIL であり、
  現在は PASS。
- **BLOCKED**: 入口・build は成立するが、runtime が環境/上流制約で完了しない。
  `0x2_0003` の ICP は k=14 keygen が PocketIC の init 窓で完了せず BLOCKED。
  ADR-0125 の maintainer 承認により、P2 ICP の代表は `0x2_0004`（k=8）とし、
  `0x2_0003` composite ICP のみ後続 Issue に分離する。
- **NOT SUPPORTED**: 設計上入口がない、または target が対象外（browser threads）。
- **NOT MEASURED**: 実行していない。成功として扱わない。

`compile PASS` は runtime PASS ではない。R08 の debug 数値や S04/S05/S09b の
smoke 数値は性能 SLA ではなく、S08 の n>=20 統計とは区別する。

## 2. P1: 固定 identity と byte pin（S01 後の AIR 8）

R08 時点の `SpendU128Prf` は AIR `7 / 1` だったが、S01 で 4→1 線形圧縮を
廃止し、full-digest multi-context PRF（revision 3）を使う AIR `8 / 1` に
置き換えた。AIR 7 は全入口で拒否し、互換 alias はない。PRF 単体は S09a の
AIR `9 / 1`。

| 項目 | AIR 6 `SpendU128` | AIR 8 `SpendU128Prf` | AIR 9 `PrfUnit`（S09a） |
|---|---:|---:|---:|
| air_id / revision | 6 / 1 | 8 / 1 | 9 / 1 |
| public fields | 25 | 33 | 4 |
| public envelope bytes | 62 + 25×8 = 262 | 62 + 33×8 = 326 | 62 + 4×8 = 94 |
| witness bytes | 2,208 | 2,256 | 64 |
| trace | 128 rows × 647 cols | 128 rows × 655 cols | 128 rows × 380 cols |
| symbolic constraints | （既存 evidence） | 2,432 | 376 |
| descriptor manifest | C ABI `inspect` == Rust descriptor | 同左 | 同左 |
| proof bytes（debug/smoke） | 519,819（R08） | 約 521–524 KB（run 依存） | 377,571（S09a） |

- AIR 8 の public schema は
  `context, root(4), total_input(8), total_output(8), fee(4), prf_0(4), prf_1(4)`。
  witness schema は 8 note/amount fields + 2×(32 siblings + 1 direction) +
  6 Goldilocks key limbs。AIR 9 は `prf_digest(4)` のみを public に持つ。
- 公開 envelope / proof envelope の header offset 18..22（AIR id）、
  22..26（revision）、26..58（descriptor digest）が Rust descriptor と一致
  することを test で固定した。descriptor digest は build ごとの
  `source_digest` / `dependency_digest` から再計算されるため、値を
  ハードコードせず C ABI と Rust descriptor の一致で pin している。
- AIR 6 / 8 / 9 は別 id / layout / digest を持ち、相互 relabel は header
  検査で拒否される。旧 AIR 7 は `(7,1)/(7,2)` で拒否する。
- AIR 8 の full-digest context は ADR-0124。AIR 9 の descriptor digest は
  `eccaad96dacb551919aec483b997db0bc632c2a779830ca0c726f77730ceee82`
  （[s09b-p1-p2-kat](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s09b-p1-p2-kat.md)）。

## 3. P1: FFI dispatch と C ABI smoke

`examples/plonky3-external-air/src/ffi.rs` の
`application_air_dispatch!` table に次を追加した（S04 / S09b）。

```rust
(6, 1) => SpendU128,
(8, 1) => SpendU128Prf,
(9, 1) => PrfUnit,      // S09b で追加
```

両 composite AIR は `ApprovedAir`（inspect/verify/validate）と `ProverAir`
（prove、`not(feature = "verify-only")`）を満たすため、既存 macro の要件を
変更せずに追加できた。`rustcrypto_plonky3_app_max_proof_len` も descriptor
を含めて算出するよう更新した。**C ABI symbol 名・archive 名は変更していない**
（13 roots のまま）。

新規 `examples/plonky3-external-air/tests/spend_u128_prf_ffi.rs` は 6 tests、
すべて PASS（73.75s、R08）。AIR 9 の C ABI 登録は S09b で追加され、S09a の
`prf_unit_real` 9 tests と S09b の Node/Worker/ICP 実行で検証した。

- inspect が AIR 6/8 の Rust manifest と完全一致し、`(6,2)`, `(8,2)`,
  `(5,1)`, `(7,1)`, `(7,2)`, `(9,0)` を `INVALID_PARAMETER` で拒否する。
- 出力 buffer 1 byte では `OUTPUT_TOO_SHORT`、`written` は 0。
- AIR 6/8 の honest proof が C ABI の prove → verify → proof_validate →
  public_values_validate を通る。
- 拒否（すべて PASS）:

| 改変 | status |
|---|---|
| public の最初の body field を反転 | `VERIFICATION_FAILED` (8) |
| public の descriptor digest を反転 | `INVALID_PARAMETER` (15) |
| AIR 8 proof を AIR 6 として verify | `INVALID_PARAMETER` (15) |
| 旧 AIR 7 の `(7,1)` / `(7,2)` | `INVALID_PARAMETER` (15)（全入口） |
| proof body の 1 byte 反転 | 8 / 15 / 22 のいずれか。成功はしない |
| short witness / over-limit witness | `INVALID_LENGTH` (9) |
| 非 canonical Goldilocks key limb | `INVALID_WITNESS` (26) |
| key limb の 1 bit 変更 | prove 失敗。出力 buffer は不変 |
| proof の descriptor digest 反転 | `INVALID_PARAMETER` (15) |

`write_cross_language_fixtures_when_requested` は
`PLONKY3_AIR_FIXTURE_DIR` が設定されたときだけ AIR 6/8/9 の
proof/public（witness は書かない）を出力する evidence hook。通常の CI
実行では no-op。

`cargo test --locked --test spend_u128_prf` も 7 passed（79.88s）。

## 4. P1: Nim E2E（prover / verify-only）

R08 時点では AIR 6/7 を Nim wrapper に追加し、8 PASS を確認した。S04 では
AIR 8 に更新し、`plonky3_app_example.nim` の固定定数・marker・typed API を
維持している（provider の archive 名・ABI は不変）。AIR 9 は Nim canister
で verify できるが、Nim prover wrapper は未統合（NOT MEASURED、
[s09b-p1-p2-kat](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s09b-p1-p2-kat.md)）。

```sh
cd /application
# AIR 6/8 の proof/public は Rust の C ABI test が生成
PLONKY3_AIR_FIXTURE_DIR=/tmp/opencode/air-fixtures \
  cargo test --locked --test spend_u128_prf_ffi write_cross_language

# prover bundle（link は manifest 解決。--passL なし）
bash ci/build_plonky3_example_bundle.sh linux-x86_64 prover

AIR_FIXTURES=/tmp/opencode/air-fixtures nim c -r --hints:off --warnings:off \
  --path:src --path:examples/plonky3-external-air/nim \
  -d:rustCryptoProfile=plonky3-app /tmp/opencode/air8_nim_smoke.nim
# => nim-air6-air8-smoke: 8 PASS（S04）

AIR_FIXTURES=/tmp/opencode/air-fixtures nim c -r --hints:off --warnings:off \
  --path:src --path:examples/plonky3-external-air/nim \
  -d:rustCryptoProfile=plonky3-app-verify-only /tmp/opencode/air8_nim_smoke.nim
# => 同じ 8 PASS。nm で rustcrypto_plonky3_app_prove 参照 0
```

Nim smoke の PASS 項目:

- AIR id / revision / public field count / witness bytes の固定定数
- C ABI `inspect` が Rust の descriptor manifest と一致
- public envelope の magic / profile / AIR id / revision / digest を pin
- Rust fixture の public を Nim で再 encode して byte 一致
- AIR 6/8 の実 proof を verify（`verify` / `validateProof` /
  `validatePublicValues`）
- wrong public、tampered proof、AIR 8 proof を AIR 6 として渡す、digest
  改変、旧 AIR 7 を拒否
- public 長不正・schema 不一致を fail closed

S04 の手動 Nim prover smoke（repo 外の一時 witness、CI 未統合）:

```text
nim-air6: prove+verify PASS proof=516299 public=262 witness=2208
nim-air8: prove+verify PASS proof=522027 public=326 witness=2256
nim-air6: wrong-public/truncated rejected
nim-air6-air8-smoke: PASS
```

prover bundle は `plonky3_app` archive 9,038,744 B・13 C ABI roots。
verify-only bundle は `rustcrypto_plonky3_app_prove` を除外し、
`plonky3_app` archive 5,435,176 B。Nim verify-only binary は
`rustcrypto_plonky3_app_prove` を参照しない。S10 追補で AIR 6/8/9 の
`air_prf_smoke.nim` を `ci/test_plonky3_application.sh` に統合した。
下記の手動 smoke は S04 時点の履歴であり、現在は CI PASS も取得している。

## 5. P1: Node WASM / 実 Browser Worker / WASI / ICP

### 5.1 registry の現状（S04/S09b）

R08 時点では AIR 6/7 は固定 registry（3/4 のみ）に未登録だった。S04 で
AIR 6/8 を、S09b で AIR 9 を次の入口に登録した。

- `examples/plonky3-external-air-wasm/src/lib.rs`:
  `descriptor` / `prove` / `verify` / `fixture` に `(6,1) (8,1) (9,1)` を追加。
  `(7,1)` / `(7,2)` は追加せず `InvalidParameter` で拒否。
- `web/plonky3-external-air/smoke.mjs`: cases に AIR 6/8/9 を追加し、
  Node phase も実 prove する。AIR 9 の direct KAT `prf_multi_digest` を含む。
- `examples/plonky3-external-air-wasm/examples/verify.rs`: 6/8/9 を追加。
- `examples/plonky3-external-air-ic-verifier/canister.rs`:
  whitelist を `matches!(air, 3 | 4 | 6 | 8 | 9)` に更新。revision は
  `1 | 2`（6/8/9 は revision 1 のみ dispatch で解決）。
- `examples/plonky3-nim-ic-verifier/canister.nim`: `air == 3 or 4 or 6 or 8 or 9`。
- `web/plonky3-ic/smoke.cjs`: fixture list に `spend_u128` / `spend_u128_prf` /
  `prf_unit` を追加。
- `ci/test_plonky3_application.sh`: fixture 存在/checksum 検査に AIR 6/8/9 を追加。

### 5.2 既存 3/4 経路の回帰（S04 の CI）

```sh
bash ci/test_plonky3_application.sh /tmp/opencode/s04-final-app       # exit 0
bash ci/test_plonky3_application_web.sh /tmp/opencode/s04-web          # exit 0
bash ci/test_plonky3_application_ic.sh /tmp/opencode/s04-ic            # exit 0
```

- 実 headless Chromium（158.0.8127.18）の module Worker で AIR 3/4/6/8 の
  6 cases が inspect → fixture → prove → verify を完走。Node phase は
  AIR 3/4/6/8 を実 prove し、Worker proof を Node verifier で受理した。
- PocketIC 0.25.0 の Rust / Nim verify-only canister で 6 cases が status 0。
  AIR 6/8 の p95 instructions は 677,831,804 / 711,089,979（5B 内）。
- S09b で AIR 9 を追加し、Node / Chromium Worker / Rust・Nim PocketIC で
  PASS（p95 474,997,446 instructions）。AIR 7 は全入口で拒否。

### 5.3 S04/S09b で適用した差分（履歴）

R08 では変更禁止ファイルのため未適用だった。現在は次を適用済み。

1. `examples/plonky3-external-air-wasm/src/lib.rs`
   - `(6,1) => SpendU128`, `(8,1) => SpendU128Prf`, `(9,1) => PrfUnit`
   - `descriptor` / `prove` / `verify` / `fixture` に登録。
2. `web/plonky3-external-air/smoke.mjs`
   - cases に AIR 6/8/9 を追加。proof が約 500 KiB のため
     `PLONKY3_BROWSER_TIMEOUT_MS` を cases 数に応じて拡大。
3. `examples/plonky3-external-air-wasm/examples/verify.rs`
   - verify に 3 型を追加。
4. `examples/plonky3-external-air-ic-verifier/canister.rs` と
   `examples/plonky3-nim-ic-verifier/canister.nim`
   - whitelist に `6|8|9` を追加。`MAX_PROOF = 1 MiB`、
     `MAX_PUBLIC = 1,086 B` は AIR 9 の 94 B / 377 KB を含む。
5. `examples/plonky3-external-air/examples/fixtures.rs` と
   `web/plonky3-ic/smoke.cjs`
   - fixture 生成・load に air6/air8/air9 を追加。

### 5.4 WASI

P1 は `wasm32-unknown-unknown` と `wasm32-wasip1` の lib compile が PASS。
S04 では application fixture を読む一時 `wasm32-wasip1` verifier を Node の
WASI preview1 で実行し、AIR 6/8 を cross-verify した。S10 追補で恒久
`wasm32-wasip1` verifier（`examples/plonky3-external-air-wasm/examples/verify.rs`）
を `ci/test_plonky3_application_web.sh` に統合し、AIR 6/8/9 を CI で検証する。

```text
wasi spend_u128:     PASS air=6 revision=1 proof=516491 public=262 elapsed_ms=104.130
wasi spend_u128_prf: PASS air=8 revision=1 proof=519851 public=326 elapsed_ms=98.037
wasi prf_unit:       PASS air=9 revision=1 proof=380227 public=94  elapsed_ms=58.067
```

AIR 3/4 の既存 WASI 検査も同じ module で PASS。P1 の WASI runtime は
CI gate に統合済み。compile PASS と runtime PASS を区別する。

## 6. P2: 外部 Pasta circuit

### 6.1 native PASS

```sh
cd examples/zakura-external-circuit
cargo check --locked --lib
cargo test --locked --test two_path_u128_prf   # 14 passed (138.51s)
```

- circuit id `0x2_0003`、version 1、witness 2,320 B、public 6 values
  `[root, total_in, total_out, fee, prf0, prf1]`、`k = 14..=15`。
- 14 tests は honest MockProver、native PRF 一致、prepare/prove/verify、
  6 public instance 全 mutation、key/domain/context/sibling/direction/amount/
  carry mutation、u128 overflow/underflow、非 canonical key、witness 長
  不正、tampered proof、stale handle を拒否する。
- 制約 metadata: k=14 で custom constraints 42 / gates 17（README の R03
  記録）。回路・constraint は R08 で変更していない。

### 6.2 wasm32-unknown-unknown / wasip1（S03 で PASS）

R08 では `examples/zakura-external-circuit/Cargo.toml` が
`zakura-halo2-proofs` に全 target で `multicore` を有効化していたため、
`cargo check --target wasm32-unknown-unknown --lib` が
`maybe_rayon` / `current_num_threads` / `par_chunks_mut` など 25 errors で
FAIL した。S03 で native は `batch+multicore`、wasm は `batch` のみの
target 別依存に分離し、次の compile gate が PASS した。

```sh
cd examples/zakura-external-circuit
cargo check --locked --target wasm32-unknown-unknown --lib
cargo check --locked --target wasm32-wasip1 --lib
cargo build --locked --release --target wasm32-unknown-unknown --lib
```

`docs/engineering/pasta-wasm-target.md`。**compile PASS は runtime PASS では
ない**。runtime は S05 で別に検証した（§6.3）。

### 6.3 その他の target（S05/S09b）

- Nim / C ABI: S05 で external circuit 用 C ABI 5 roots
  (`prepare/prove/verify/verify_pinned/instances`) と Nim wrapper を追加し、
  real prove/verify を PASS。S09b で PRF 単体 `0x2_0004` の 5 roots を追加。
- Node WASM / 実 Chromium module Worker: S05 で prepare → fixture → instances
  → prove → verify → verify_pinned を PASS（Node/Worker cross-verify、
  `witnessZeroized=true`）。S09b で `0x2_0004` も PASS。
- WASI verify-only: S05 で `0x2_0003` の `prepare` + verify/pinned/負例を PASS
  （`prove_capability=unsupported`）。S10 追補で `0x2_0004`（k=8）も同じ
  WASI module で PASS（honest/pinned/wrong VK/tampered/wrong public）。
- ICP verify-only: `0x2_0003` は canister build PASS だが、`canister_init` の
  k=14 keygen が PocketIC の 25 分窓でも完了せず **BLOCKED**。upstream に VK
  serialization が無いため prepared VK を永続化できない。`0x2_0004` は k=8 で
  **PASS**（honest 269,656,338 instructions、負例込み）。
- Browser threads / SharedArrayBuffer: single-thread wasm のみで
  **NOT SUPPORTED**。mobile / macOS / mainnet は **NOT MEASURED**。

### 6.4 archive / feature isolation

```sh
bash ci/test_zakura_verifyonly.sh    # PASS (3m15.046s)
bash ci/test_zakura_wasm_archive.sh  # PASS (4m02.922s)
```

- verify-only: `librust_crypto_ffi_zakura.a` 265,934 B、30 zakura roots、
  77 defined global symbols、`create_proof|keygen_pk|Prover|prover` の
  defined global symbol なし。zakura archive は 30 roots のみ。
- wasm archive: 35 archives / 706 unique objects / 189 C ABI roots /
  39,688,722 B。`zakura` archive 154,666 B、foreign symbol なし。
- core archive に `zakura_external_prf_*` / `zakura_external_prf_unit_*` は 0。
  consumer staticlib は composite 5 + unit 5 = 10 roots をちょうど所有する
  （S09b）。verify-only canister に `prove` / `create_proof` / `keygen_pk` は
  不在。
- `rustcrypto-ffi/target/release/librust_crypto_ffi.a`（native staging）と
  `target/wasm32-unknown-unknown/release/librust_crypto_ffi.a` の双方で
  `two_path_u128_prf` / `TwoPathU128Prf` の文字列は 0、
  `rustcrypto_plonky3_app_` root も 0。外部 circuit と example AIR は core
  library archive に混入していない。
- `librust_crypto_ffi_plonky3_app.a` に `rustcrypto_zakura_` /
  `groth16` symbol は 0。app archive は application C ABI 13 roots のみ。

## 7. 実行コマンドと結果（まとめ）

| command | result |
|---|---|
| P1 `cargo check --locked --lib` / `--target wasm32-unknown-unknown` / `--target wasm32-wasip1` | PASS（S04。WASI は compile のみ） |
| P1 `cargo test --locked --test spend_u128_prf` | 7 passed（R08 79.88s。S01 で更新） |
| P1 `cargo test --locked --test spend_u128_prf_ffi` | 6 passed（R08 73.75s。S04 で dispatch 6/8） |
| P1 AIR 9 `prf_unit_real` / S09b runtime | 9 tests PASS / Node・Worker・ICP PASS |
| P2 `cargo check --locked --lib` | PASS |
| P2 `cargo check --locked --target wasm32-unknown-unknown --lib` | **PASS（S03。R08 の FAIL を更新）** |
| P2 `cargo check --locked --target wasm32-wasip1 --lib` | PASS（S03） |
| P2 `cargo test --locked --test two_path_u128_prf` | 14 passed（138.51s、R08） |
| P2 `cargo test --locked --test ffi` | PASS（composite 3 + unit 2 = 5 tests、S05/S09b） |
| `bash ci/test_zakura_external_runtime.sh` | EXIT 0（Node/Worker/WASI/Nim/C ABI PASS。`0x2_0003` ICP は BLOCKED、`0x2_0004` ICP は PASS） |
| `bash ci/test_plonky3_application.sh` / `_web` / `_ic` | PASS（S04 6 cases、S09b 7 cases。AIR 6/8/9） |
| Nim smoke（prover / verify-only、AIR 6/8/9） | **PASS**（prover AIR 6/8/9 を CI 統合。S10 追補） |
| `bash ci/test_zakura_verifyonly.sh` / `_wasm_archive.sh` | PASS（R08 / S05） |
| `bash -n` / `git diff --check` | PASS（S10a で再確認） |
| external-git-consumer | **機構 PASS（`b6a162e`）/ final candidate 未検証**（published full SHA 不在。PASS ではない） |

## 8. 未測定・残課題と再開条件

- **P1 AIR 9 の WASI runtime / Nim prover**: S10 追補で WASI 3 cases
  （AIR 6/8/9）と Nim AIR 6/8/9 real prove/verify を CI に統合し **PASS**。
- **P2 `0x2_0003` の ICP runtime**: **BLOCKED**。`canister_init` の k=14
  keygen が PocketIC の 25 分窓でも完了せず、upstream に VK serialization が
  無いため prepared VK を永続化できない。**ADR-0125 の maintainer 承認により、
  P2 ICP の代表は `0x2_0004`（k=8）とし、`0x2_0003` composite ICP のみ後続
  Issue に分離する。** `0x2_0003` の他 target は必須のまま PASS。
- **P2 `0x2_0004` の WASI**: S10 追補で `0x2_0003` と同じ WASI module により
  honest/pinned/wrong VK/tampered/wrong public を **PASS**。
- **P2 Node/Worker の n=20**: S08 は時間制約で n=10。p95 を主張しない。
- **性能・資源**: 本 matrix の R08/S04/S05/S09b 数値は smoke / debug / 単発
  であり、S08 の n>=20 統計や SLA 達成ではない。P1 Node/Worker は 5 s 目標
  **NOT MET（わずか〜超過）**、P2 Browser は **NOT MET**。
- **第三者 KAT / 監査**: すべて self-generated regression または同一
  リポジトリ内の独立実装。第三者 KAT、独立 cryptanalysis、外部監査は
  **NONE / Gate D**。P1/P2 の KAT は BLS T01 の代替ではない。
- **旧 AIR 7**: 全入口で拒否。互換 alias / fallback は追加していない。

## 9. 変更ファイル（S10a で更新した索引）

- 本ファイル（R08 の履歴を残し、S03–S09b の結果を統合）
- [p1-prf-target-runtime.md](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/p1-prf-target-runtime.md)（S04）
- [pasta-prf-target-runtime.md](pasta-prf-target-runtime.md)（S05）
- [prf-unit-real-proof.md](prf-unit-real-proof.md)（S09a）
- [s09b-p1-p2-kat.md](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s09b-p1-p2-kat.md)（S09b）
- [pasta-wasm-target.md](pasta-wasm-target.md)（S03）

S03–S09b の実装変更ファイルは各ドキュメントに記録されている。S10a では
`docs/README.md`、`rustcrypto.nimble`、本対応表、evidence、PR 説明案を更新し、
`src/*`、`tests/*`、`ci/*`、`archives.json`、web、測定数値は変更していない。
`git add` / `git commit` は実行していない。
