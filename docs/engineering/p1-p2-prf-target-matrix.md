# P1 / P2 PRF: target suitability matrix (R08)

P1（Goldilocks `SpendU128` = AIR 6、`SpendU128Prf` = AIR 7）と P2
（Pasta `TwoPathU128PrfCircuit` = `0x2_0003`）について、native / Nim / C ABI /
WASM / Browser Worker / WASI / ICP verify-only の target 適合性を測定し、
対応できた経路を E2E で検証した記録。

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

## 1. 結論: target matrix

| target | P1 AIR 6 / 7 | P2 `0x2_0003` | evidence |
|---|---|---|---|
| native Rust (`linux-x86_64`) | **PASS** | **PASS** | P1 7 + 6 tests、P2 14 tests |
| C ABI FFI（native） | **PASS** | **NOT SUPPORTED** | AIR 6/7 の prove/verify/tamper test。P2 は external circuit 用 C ABI root を持たない |
| Nim + manifest link（prover） | **PASS** | **NOT SUPPORTED** | AIR 6/7 の実 proof を Nim から verify。P2 は Nim binding なし |
| Nim verify-only | **PASS** | **NOT SUPPORTED** | verify-only bundle で AIR 6/7 を verify。prove symbol 参照 0 |
| wasm32-unknown-unknown（lib compile） | **PASS** | **FAIL** | P1 は `cargo check` 成功。P2 は `maybe_rayon` / `multicore` で 25 errors |
| wasm32-wasip1（lib compile） | **PASS** | **NOT MEASURED** | P1 は `cargo check` 成功（runtime なし）。P2 は同じ feature 前提のため未測定 |
| Node WASM E2E | **NOT SUPPORTED**（AIR 6/7） | **NOT SUPPORTED** | fixed registry が 3/4 のみ。既存 3/4 経路は PASS |
| 実 Browser Worker | **NOT MEASURED**（AIR 6/7） | **NOT SUPPORTED** | 既存 3/4 の Chromium Worker は PASS。AIR 6/7 は adapter 未登録 |
| ICP / PocketIC verify-only | **NOT SUPPORTED**（AIR 6/7） | **NOT SUPPORTED** | canister が `air 3\|4` を固定。既存 3/4 経路は PASS |
| archive / feature isolation | **PASS** | **PASS** | app archive 13 roots、verify-only で prove 不在、core archive に external circuit 不在 |

「NOT SUPPORTED」は回路・制約の欠陥ではなく、**登録・入口が存在しない**こと
を意味する。「NOT MEASURED」は実行していないことを意味し、成功として扱わない。

## 2. P1: 固定 identity と byte pin

| 項目 | AIR 6 `SpendU128` | AIR 7 `SpendU128Prf` |
|---|---:|---:|
| air_id / revision | 6 / 1 | 7 / 1 |
| public fields | 25 | 33 |
| public envelope bytes | 62 + 25×8 = 262 | 62 + 33×8 = 326 |
| witness bytes | 2,208 | 2,256 |
| trace | 128 rows × 647 cols（既存 evidence） | 128 rows × 657 cols |
| descriptor manifest | C ABI `inspect` == Rust descriptor | 同左 |
| proof bytes（この debug run） | 519,819 | 525,259 |

- AIR 7 の public schema は
  `context, root(4), total_input(8), total_output(8), fee(4), prf_0(4), prf_1(4)`。
  witness schema は 8 note/amount fields + 2×(32 siblings + 1 direction) +
  6 Goldilocks key limbs。
- 公開 envelope / proof envelope の header offset 18..22（AIR id）、
  22..26（revision）、26..58（descriptor digest）が Rust descriptor と一致
  することを test で固定した。descriptor digest は build ごとの
  `source_digest` / `dependency_digest` から再計算されるため、値を
  ハードコードせず C ABI と Rust descriptor の一致で pin している。
- AIR 6 と AIR 7 は別 AIR id / layout / digest を持ち、相互 relabel は
  header 検査で拒否される。

## 3. P1: FFI dispatch と C ABI smoke

`examples/plonky3-external-air/src/ffi.rs` の
`application_air_dispatch!` table に次を追加した。

```rust
(6, 1) => SpendU128,
(7, 1) => SpendU128Prf,
```

両 AIR は `ApprovedAir`（inspect/verify/validate）と `ProverAir`
（prove、`not(feature = "verify-only")`）を満たすため、既存 macro の要件を
変更せずに追加できた。`rustcrypto_plonky3_app_max_proof_len` も両 descriptor
を含めて算出するよう更新した。**C ABI symbol 名・archive 名は変更していない**
（13 roots のまま）。

新規 `examples/plonky3-external-air/tests/spend_u128_prf_ffi.rs` は 6 tests、
すべて PASS（73.75s）。

- inspect が AIR 6/7 の Rust manifest と完全一致し、`(6,2)`, `(7,2)`,
  `(5,1)`, `(8,1)`, `(7,0)` を `INVALID_PARAMETER` で拒否する。
- 出力 buffer 1 byte では `OUTPUT_TOO_SHORT`、`written` は 0。
- AIR 6/7 の honest proof が C ABI の prove → verify → proof_validate →
  public_values_validate を通る。
- 拒否（すべて PASS）:

| 改変 | status |
|---|---|
| public の最初の body field を反転 | `VERIFICATION_FAILED` (8) |
| public の descriptor digest を反転 | `INVALID_PARAMETER` (15) |
| AIR 7 proof を AIR 6 として verify | `INVALID_PARAMETER` (15) |
| proof body の 1 byte 反転 | 8 / 15 / 22 のいずれか。成功はしない |
| short witness / over-limit witness | `INVALID_LENGTH` (9) |
| 非 canonical Goldilocks key limb | `INVALID_WITNESS` (26) |
| key limb の 1 bit 変更 | prove 失敗。出力 buffer は不変 |
| proof の descriptor digest 反転 | `INVALID_PARAMETER` (15) |

`write_cross_language_fixtures_when_requested` は
`PLONKY3_AIR_FIXTURE_DIR` が設定されたときだけ AIR 6/7 の
proof/public（witness は書かない）を出力する evidence hook。通常の CI
実行では no-op。

`cargo test --locked --test spend_u128_prf` も 7 passed（79.88s）。

## 4. P1: Nim E2E（prover / verify-only）

`examples/plonky3-external-air/nim/plonky3_app_example.nim` に AIR 6/7 の
固定定数・marker・typed API を追加した（provider の archive 名・ABI は不変）。

```sh
cd /application
# AIR 6/7 の proof/public は Rust の C ABI test が生成
PLONKY3_AIR_FIXTURE_DIR=/tmp/opencode/air-fixtures \
  cargo test --locked --test spend_u128_prf_ffi write_cross_language

# prover bundle（link は manifest 解決。--passL なし）
bash ci/build_plonky3_example_bundle.sh linux-x86_64 prover

AIR_FIXTURES=/tmp/opencode/air-fixtures nim c -r --hints:off --warnings:off \
  --path:src --path:examples/plonky3-external-air/nim \
  -d:rustCryptoProfile=plonky3-app /tmp/opencode/air7_nim_smoke.nim
# => nim-air6-air7-smoke: 8 PASS

AIR_FIXTURES=/tmp/opencode/air-fixtures nim c -r --hints:off --warnings:off \
  --path:src --path:examples/plonky3-external-air/nim \
  -d:rustCryptoProfile=plonky3-app-verify-only /tmp/opencode/air7_nim_smoke.nim
# => 同じ 8 PASS。nm で rustcrypto_plonky3_app_prove 参照 0
```

Nim smoke の PASS 項目:

- AIR id / revision / public field count / witness bytes の固定定数
- C ABI `inspect` が Rust の descriptor manifest と一致
- public envelope の magic / profile / AIR id / revision / digest を pin
- Rust fixture の public を Nim で再 encode して byte 一致
- AIR 6/7 の実 proof を verify（`verify` / `validateProof` /
  `validatePublicValues`）
- wrong public、tampered proof、AIR 7 proof を AIR 6 として渡す、digest
  改変を拒否
- public 長不正・schema 不一致を fail closed

prover bundle は `plonky3_app` archive 9,038,744 B・13 C ABI roots。
verify-only bundle は `rustcrypto_plonky3_app_prove` を除外し、
`plonky3_app` archive 5,435,176 B。Nim verify-only binary は
`rustcrypto_plonky3_app_prove` を参照しない。

## 5. P1: Node WASM / 実 Browser Worker / WASI / ICP

### 5.1 固定 registry の確認

AIR 6/7 は次の入口に登録されていない。すべて「固定 AIR 3/4 のみ」である。

- `examples/plonky3-external-air-wasm/src/lib.rs`:
  `descriptor` / `prove` / `verify` / `fixture` が `(3,1) (3,2) (4,1) (4,2)`
  のみ。
- `web/plonky3-external-air/smoke.mjs`: cases が deposit/spend/v2 のみ。
- `examples/plonky3-external-air-wasm/examples/verify.rs`: native 検証が
  3/4 のみ。
- `examples/plonky3-external-air-ic-verifier/canister.rs`:
  `matches!(air, 3 | 4)` かつ `matches!(revision, 1 | 2)`。
- `examples/plonky3-nim-ic-verifier/canister.nim`: `(air == 3 or air == 4)`。
- `web/plonky3-ic/smoke.cjs`: fixture list が 3/4 のみ。

### 5.2 既存 3/4 経路の PASS（この run）

```sh
bash ci/test_plonky3_application_web.sh /tmp/opencode/web-out   # exit 0
bash ci/test_plonky3_application_ic.sh /tmp/opencode/ic-out     # exit 0
```

- Web: 実 headless Chromium（158.0.8127.18）の module Worker で
  deposit/spend/deposit_v2/spend_v2 の inspect → prove → verify がすべて
  成功。browser proof を native verifier が受理し、wrong public を拒否。
  runtime wasm は 2,734,426 B（section removal 前 3,555,565 B）。
  worker metrics は `/tmp/opencode/web-out/worker-metrics.json`。
- ICP: PocketIC 0.25.0、Rust / Nim verify-only canister の cold status 0。
  4 fixtures を verify。`measurements.json` に instructions / memory /
  cycles を記録。

これは **framework の既存経路が R08 の変更後も PASS** することの確認で
あり、AIR 6/7 の Browser/ICP E2E ではない。

### 5.3 AIR 6/7 を有効化するために必要な差分（未適用・out of scope）

変更禁止ファイルのため適用していない。再開時は次を追加する。

1. `examples/plonky3-external-air-wasm/src/lib.rs`
   - `use plonky3_external_air::{spend_u128::SpendU128, spend_u128_prf::SpendU128Prf};`
   - `descriptor`: `(6,1) => application::inspect::<SpendU128>()`,
     `(7,1) => application::inspect::<SpendU128Prf>()`
   - `prove` / `verify`: 同 pair の `application::prove` / `verify`
   - `fixture`: `(6,1) => Ok(spend_u128::fixture())`,
     `(7,1) => Ok(spend_u128_prf::fixture())`
2. `web/plonky3-external-air/smoke.mjs`
   - cases に `{ name: "spend_u128", air: 6, revision: 1 }` と
     `{ name: "spend_u128_prf", air: 7, revision: 1 }` を追加。
   - ただし AIR 6/7 の proof は約 500 KiB で、既存 3/4 より桁違いに
     prove が遅い。smoke の timeout / memory budget を AIR ごとに設定する。
3. `examples/plonky3-external-air-wasm/examples/verify.rs`
   - verify に 2 型を追加。
4. `examples/plonky3-external-air-ic-verifier/canister.rs` と
   `examples/plonky3-nim-ic-verifier/canister.nim`
   - `air 3|4` の whitelist に `6|7` を追加し、revision は AIR 6/7 のみ 1 を
     許可する条件にする（`(3|4 && rev 1|2) || (6|7 && rev 1)`）。
   - canister の proof buffer 上限は 1 MiB のまま。AIR 6/7 の proof は
     525 KiB 程度なので現行 cap 内。
5. `examples/plonky3-external-air/examples/fixtures.rs` と
   `web/plonky3-ic/smoke.cjs`
   - fixture 生成・load に air6/air7 を追加。

### 5.4 WASI

P1 は `wasm32-unknown-unknown` と `wasm32-wasip1` の lib compile が PASS。
WASI の runtime E2E は、application AIR 用の WASI 実行バイナリ / fixture が
存在しないため未実施。既存の WASI smoke（`ci/plonky3_wasi_smoke.mjs`）は
legacy fixed v1 package 用であり、AIR 6/7 の証拠には使えない。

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

### 6.2 wasm32-unknown-unknown FAIL（依存 feature）

```sh
cargo check --locked --target wasm32-unknown-unknown --lib
# error[E0425]: cannot find function `current_num_threads` in crate `maybe_rayon` (×5)
# error[E0599]: no method named `par_chunks_mut` ... (×3)
# error[E0599]: no method named `par_iter` ...
# error: could not compile `zakura-pasta-curves` (lib) due to 25 previous errors
```

原因は回路ではなく **依存 feature の選び方**。`examples/zakura-external-circuit/
Cargo.toml` は `zakura-halo2-proofs` に全 target で `multicore` を有効化して
いる。library 側は `[target.'cfg(not(target_arch = "wasm32"))'.dependencies]`
で native のみ `multicore` を選び、wasm は `batch` のみにしている
（`docs/zakura.md` §既知の制限）。P2 の wasm を有効化する再開条件は、この
example でも同じ target 分岐にするか、wasm 用 feature set を追加して
`cargo check` を通すこと。library が wasm で serial 経路をコンパイル・split
できることは `ci/test_zakura_wasm_archive.sh` PASS が示すが、これは外部
circuit の wasm 実行を検証したものではない。

### 6.3 その他の target

- Nim / C ABI: 外部 circuit は Rust の compile-time `ApprovedCircuit`
  登録のみで、`rustcrypto_zakura_*` の external-circuit root も Nim binding
  も存在しない。**NOT SUPPORTED（設計上）**。
- Node WASM / Browser Worker: `zakura-web` adapter は library の built-in
  circuit 用で、外部 circuit の JS 登録はない。**NOT SUPPORTED**。
- ICP verify-only: 外部 circuit 用 canister 入口はない。**NOT SUPPORTED**。
- wasm32-wasip1: 同じ `multicore` 前提のため **NOT MEASURED**（wasm と
  同じ失敗が予想される。実行して PASS と表示しない）。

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
| `cd examples/plonky3-external-air && cargo check --locked --lib` | PASS（warning のみ） |
| 同 `cargo check --locked --target wasm32-unknown-unknown --lib` | PASS |
| 同 `cargo check --locked --lib --features verify-only` | PASS |
| 同 `cargo check --locked --target wasm32-wasip1 --lib` | PASS（compile のみ） |
| 同 `cargo test --locked --test spend_u128_prf` | 7 passed（79.88s） |
| 同 `cargo test --locked --test spend_u128_prf_ffi` | 6 passed（73.75s） |
| `cd examples/zakura-external-circuit && cargo check --locked --lib` | PASS |
| 同 `cargo check --locked --target wasm32-unknown-unknown --lib` | **FAIL**（zakura-pasta-curves / maybe_rayon、25 errors） |
| 同 `cargo test --locked --test two_path_u128_prf` | 14 passed（138.51s） |
| `bash ci/test_zakura_verifyonly.sh` | PASS（3m15s） |
| `bash ci/test_zakura_wasm_archive.sh` | PASS（4m03s） |
| `bash ci/build_plonky3_example_bundle.sh linux-x86_64 prover` | PASS（4m03s、35 archives / 172 roots） |
| `bash ci/build_plonky3_example_bundle.sh linux-x86_64 verify-only` | PASS（1m56s、prove omitted、171 roots） |
| `bash ci/test_plonky3_application_web.sh /tmp/opencode/web-out` | PASS（exit 0。既存 3/4 経路） |
| `bash ci/test_plonky3_application_ic.sh /tmp/opencode/ic-out` | PASS（exit 0。既存 3/4 経路） |
| Nim smoke（prover / verify-only） | 8 PASS / 8 PASS |
| `git diff --check` | PASS（exit 0。未追跡ファイルは trailing whitespace を個別に確認） |

## 8. 未測定・残課題と再開条件

- **P1 AIR 6/7 の Node / Browser Worker**: wasm adapter と smoke の registry
  追加が必要（§5.3）。追加後 `ci/test_plonky3_application_web.sh` で
  Chromium 実行、native verifier での cross-check、wrong public / tamper を
  再検証する。AIR 6/7 は proof が約 500 KiB で prove が重いため、Worker の
  timeout / memory（既存 deposit は約 122 MB linear memory）を実測する。
- **P1 AIR 6/7 の ICP**: canister の air whitelist と revision 条件、fixture
  生成・smoke の追加が必要（§5.3）。PocketIC で Rust/Nim 両 canister の
  status 0 を確認し、instructions / heap / ingress を測定する。mainnet ICP は
  未測定（branch §5 の外部依存）。
- **P1 の WASI runtime**: application AIR 用の WASI binary / fixture がない。
  adapter を追加して `wasm32-wasip1` build + Node WASI smoke を通すまで
  PASS としない。
- **P2 wasm**: `multicore` の target 分岐後に `cargo check
  --target wasm32-unknown-unknown`（および必要なら wasip1）を再実行する。
  wasm 用の `k` / memory / verifier 経路は別途検証が必要。
- **P2 の Node/Worker/WASI/ICP**: 外部 circuit の runtime 登録・adapter・
  canister 入口を新設する場合のみ対応可能。現状は設計上 NOT SUPPORTED。
- **性能・資源**: 本記録は debug correctness test のみ。P1 release の
  prove/verify p95、Worker linear memory、P2 prepare/prove の wasm 性能は
  R11 で測定する。数値を性能目標の達成として扱わない。
- **第三者 KAT / 監査**: R06/R07 の範囲。本 matrix の PASS は target
  適合性の evidence であり、暗号の独立評価ではない。

## 9. 変更ファイル

- `examples/plonky3-external-air/src/ffi.rs`（dispatch 2 行 + max_proof_len）
- `examples/plonky3-external-air/nim/plonky3_app_example.nim`（AIR 6/7 定数・typed API）
- `examples/plonky3-external-air/tests/spend_u128_prf_ffi.rs`（新規 C ABI test）
- `examples/zakura-external-circuit/README.md`（R08 target 追記）
- 本ファイル

`spend_u128_prf.rs` / `two_path_u128_prf.rs` / `rustcrypto-ffi/src/*` / web /
ci / `.agent/rules/*` / `docs/README.md` は **R08 では変更していない**
（作業ツリーには R01–R03 の既存変更が残っている）。`git add` /
`git commit` は実行していない。
