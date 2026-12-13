# Pasta/Zakura P2 external circuit: runtime target matrix（S05a/S05b）

状態: **native / C ABI / Nim / Node WASM / 実 Chromium Worker / WASI
verify-only は runtime PASS。ICP verify-only は canister build まで PASS、
PocketIC runtime は blocker。** S03 の
[compile target 分岐](pasta-wasm-target.md) とは別に、実際の
prepare/prove/verify 実行をここで記録する。

- 日付: 2026-12-12
- 対象 circuit: `TwoPathU128PrfCircuit`
  - circuit id `0x2_0003`, version `1`, `k = 14`（`14..=15`）
  - public 6 values / 1 column、witness 2,320 bytes、instance envelope 228 bytes
  - circuit digest `[0x9e; 32]`（out-of-band pin。wire には含めない）
- 実装:
  - `examples/zakura-external-circuit/{src/ffi.rs,tests/ffi.rs}`
  - `examples/zakura-external-circuit-wasm/**`（新規）
  - `examples/zakura-external-circuit-wasi/**`（新規）
  - `examples/zakura-external-circuit-ic-verifier/**`（新規）
  - `examples/zakura-external-circuit/nim/**`（新規）
  - `web/zakura-external-circuit/**`（新規）
  - `ci/test_zakura_external_runtime.sh`（新規）
- 非変更: `rustcrypto-ffi/src/*`, `archives.json`, `src/rustcrypto`,
  `docs/engineering/p1-p2-prf-target-matrix.md`（S10 が統合）

## 1. 位置づけ

P2 は core に circuit を追加しない。consumer crate が
`ApprovedCircuit` を compile time 登録し、consumer 側の adapter だけが
C ABI / wasm / canister / Nim の入口を持つ。core の
`archives.json` と `src/rustcrypto` は変更していない。

`ApprovedCircuit` の prepared key は upstream が VK/PK wire format を
公開していないため **process-local handle** のままである。したがって
- prover と verifier は同一 wasm instance / process 内で prepare する、
- 永続化できるのは proof / instances / VK digest / circuit digest だけ、
- canister は `canister_init` で一度だけ prepare する、
という制約を全 target で共有する。

## 2. Target matrix（runtime）

| target | 役割 | 状態 | 根拠 |
|---|---|---|---|
| native Rust | prove/verify | **PASS** | `two_path_u128_prf` 14 passed / 100.92s、`two_path_u128_prf_matrix` 7 passed / 342.85s |
| native C ABI | prepare/instances/prove/verify/pinned | **PASS** | `cargo test --locked --test ffi`（3 passed / 0 failed / 99.83s、再実行 183.55s） |
| Nim | raw + type-first wrapper、prove/verify | **PASS** | `nim/smoke.nim`、artifacts の witness/instances で real prove |
| Node WASM | prove/verify/pinned | **PASS** | `web/zakura-external-circuit/smoke.mjs` Node phase |
| 実 Browser Worker | prove/verify/pinned、cross-runtime | **PASS** | headless Chromium 158、module Worker、COOP/COEP なし |
| WASI verify-only | prepare(VK)+verify/pinned | **PASS** | `wasm32-wasip1` + Node `node:wasi` preview1 |
| ICP verify-only | canister_init + verify | **BUILD PASS / RUNTIME BLOCKED** | canister ≈1.44 MB、verify/init/release のみ export。PocketIC は 25 分の poll 窓でも init が完了しない（§7） |
| Browser threads / SharedArrayBuffer | — | **NOT SUPPORTED** | single-thread wasm のみ。COOP/COEP・rayon pool は対象外 |
| mobile / macOS / mainnet | — | **NOT MEASURED** | 本 host は Linux x86_64 + headless Chromium + PocketIC |

分類を PASS / FAIL / NOT SUPPORTED / NOT MEASURED に寄せると、ICP は
**build PASS / runtime NOT MEASURED（技術 blocker 付き）**、browser threads は
**NOT SUPPORTED**、mobile/mainnet は **NOT MEASURED** である。

`compile PASS` は runtime PASS ではない。S03 の
`cargo check/build --target wasm32-*` は本表の代用にしない。

## 3. Circuit / fixture / negative matrix

fixture は `tests/two_path_u128_prf_matrix.rs` と同じ構成を adapter 側で
再実装した（Node/Worker の `fixture()`、C ABI test、Nim smoke は
Node smoke が保存した witness/instances を共有）。PRF 出力は
独立 native reference `prf_native` から計算し、circuit 出力を期待値に
コピーしていない。

実測（本 host、single-thread wasm、smoke 1 sample）:

| 項目 | 値 |
|---|---|
| k | 14 |
| custom constraints / gates | 42 / 17（`CircuitGates::collect`） |
| witness bytes | 2,320 |
| public instance values | 6 |
| instance envelope bytes | 228（36-byte header + 6 × 32） |
| proof envelope bytes | 7,744 |
| C ABI staticlib | 56,260,556 B |
| wasm crate (pre-bindgen) | 3,980,214 B |
| wasm-bindgen `.wasm` | 4,591,922 B |
| WASI verify-only `.wasm` | 1,664,210 B |
| ICP canister `.wasm` | 1,442,642–1,442,656 B（2 build） |
| WASM instructions | **NOT MEASURED**（Node/Worker に instruction counter なし。ICP は §7 の blocker で未到達） |

native / C ABI / Node / Worker / WASI / Nim の負例:

- wrong public: 各 public value の mutation と envelope 末尾 byte 反転 →
  verify false（real verifier）。
- wrong proof: middle/末尾 byte 反転 → false または `InvalidProofFormat`。
- wrong VK digest: `VerifyingKeyMismatch`（status 23）で fail closed。
- wrong circuit handle: `TwoPathU128Circuit` の handle を P2 verify/prove に
  渡すと `VersionMismatch`（status 32）。
- wrong circuit id / revision / k: instance/proof header 検査で拒否。
- witness 長 2,319 / 2,321、non-canonical key、non-boolean direction、
  u128 overflow/underflow、amount/carry mutation → 拒否（R03/R04 の matrix）。
- double release: 2 回目は `InvalidHandle` / status 15。verify も同じ status。
- entropy failure: Node は `crypto.getRandomValues` を差し替えて
  `RandomFailed`（status 19）。実 Worker は専用 Worker で prepare 後に
  Web Crypto を壊し、prove が `RandomFailed` になることを確認。
- WASI: honest / pinned / wrong VK / tampered proof / wrong public /
  truncated public / `prove_capability=unsupported` を 1 プロセスで確認。
- ICP: honest=0、wrong public=8、tampered proof=8/22、wrong circuit id=-100、
  release 後の verify=-100 を期待値として実装（runtime blocker により
  PocketIC では未到達。§7）。

## 4. C ABI

`external_circuit_ffi!` で生成した 5 root:

```text
zakura_external_prf_prepare
zakura_external_prf_prove
zakura_external_prf_verify
zakura_external_prf_verify_pinned
zakura_external_prf_instances
```

- `prepare(k, *mut u64)`: handle。null 出力は `NULL_OUTPUT`。
- `instances(k, values, len, out, cap, *mut len)`: 6 × 32-byte
  big-endian `Fp` を canonical `RCZKURIN` envelope に encode。
  null 出力で必要長を返し、cap 不足は `OUTPUT_TOO_SHORT`。
- `prove(handle, witness, wlen, instances, ilen, out, cap, *mut len)`:
  null 出力は prover を呼ばず `MAX_PROOF_LEN + 64` を返す。
- `verify` / `verify_pinned`: 0=valid、8=well-formed invalid、負値=malformed
  または handle/profile/VK mismatch。
- release は core の `rustcrypto_zakura_release` を共有する（P2 専用の
  第 6 root は追加しない）。二重 release は error。

`nm` 検証:

```sh
nm -g --defined-only target/release/libzakura_external_circuit.a \
  | grep zakura_external_prf
# 5 本の T のみ
nm -g --defined-only src/rustcrypto/vendor/rustcrypto-ffi/linux-x86_64/release/librust_crypto_ffi_*.a \
  | grep -c zakura_external_prf
# 0
```

Rust の `staticlib` は依存 crate を内包する自己完結 archive である。
そのため Nim で「prebuilt core archive」と「consumer staticlib」を同時に
リンクすると、core の C ABI root が二重定義される（実測:
`multiple definition of rustcrypto_zakura_*`）。consumer manifest は
**consumer staticlib 1 本**を method-specific archive として解決し、
core archive を二重リンクしない。`src/rustcrypto` の resolver は変更しない。

## 5. Node / 実 Browser Worker

```sh
cd examples/zakura-external-circuit-wasm
cargo build --locked --release --target wasm32-unknown-unknown --lib
wasm-bindgen target/wasm32-unknown-unknown/release/zakura_external_circuit_wasm.wasm \
  --target web --out-dir ../../web/zakura-external-circuit/pkg \
  --out-name zakura_external_circuit_wasm
cd ../../web/zakura-external-circuit
node smoke.mjs ./pkg /tmp/zakura-external-artifacts
```

Node（in-process）と Chromium（`worker.mjs`、`inWorker=true`、
`crossOriginIsolated=false`、`SharedArrayBuffer` なし）で
prepare → fixture → instances → prove → verify → verify_pinned を実行。
Node の proof を Worker が verify し、Worker の proof を別 Node wasm
instance が verify する（両方向 PASS）。VK digest は deterministic keygen
により Node/Worker で一致した。

実測 smoke（各経路 1 sample × 複数回、性能 evidence ではない）:

| 経路 | prepare | prove | verify | peak linear memory |
|---|---:|---:|---:|---:|
| Node WASM | 67.9–78.0 s | 39.0–40.8 s | — | 554,827,776–554,958,848 B |
| Chromium Worker | 70.8–84.8 s | 35.4–38.9 s | 0.51–0.60 s | 554,827,776–554,958,848 B |

`prove` 中は witness を Worker 側で zeroize し、
`witnessZeroized=true` を確認した。`fixture()` は
`u32 LE witnessLen || witness || instances` を返す smoke 専用 export で、
PRF/Merkle は native reference から構築する。

## 6. WASI verify-only

```sh
cd examples/zakura-external-circuit-wasi
cargo build --locked --release --target wasm32-wasip1
node run.mjs target/wasm32-wasip1/release/zakura-external-prf-wasi.wasm \
  /tmp/zakura-external-artifacts/proof.bin \
  /tmp/zakura-external-artifacts/instances.bin
```

`rustcrypto-ffi` を `zakura-verify-only` で feature 統合し、
`prepare_external::<TwoPathU128PrfCircuit>(14)` で VK のみ用意する。
`prove_external` は `UnsupportedCapability` を返す。WASI binary の
`llvm-nm` では `zakura_external_prf_prove` の **fail-closed stub** は残るが、
`create_proof` / `keygen_pk` は 0 件（prover 本体は不在）。Node WASI preview1 で:

```text
prepare=ok
prove_capability=unsupported
honest=verify
pinned=verify
wrong_vk=reject
tampered_proof=reject
wrong_public=reject
truncated_public=reject
wasi_verify_only=PASS
```

WASI は verify のみで prove を実行しない。Node WASI の stdout は一時 fd に
捕捉し、PASS 行を assert する。

## 7. ICP verify-only（BUILD PASS / RUNTIME BLOCKED）

canister は P1 IC verifier と同じ Candid blob 形式（16-byte header +
proof + instances、circuit id/version を whitelist）で、
`canister_init` が `zakura_external_prf_prepare(14)` を呼び、
`verify` が同じ handle を再利用する。

```sh
cd examples/zakura-external-circuit
cargo build --locked --release --target wasm32-unknown-unknown --lib --features verify-only
rustc --edition=2024 --target wasm32-unknown-unknown --crate-type=lib --emit=obj \
  -C opt-level=3 -C panic=abort \
  -o /tmp/zakura-ic/canister.o examples/zakura-external-circuit-ic-verifier/canister.rs
rust-lld -flavor wasm --no-entry --gc-sections --export-memory --stack-first \
  -z stack-size=1048576 --strip-debug -O3 \
  --export=canister_init --export="canister_update verify" \
  --export="canister_update release" \
  -o /tmp/zakura-ic/canister.wasm /tmp/zakura-ic/canister.o \
  target/wasm32-unknown-unknown/release/libzakura_external_circuit.a \
  target/wasm32-unknown-unknown/release/libzakura_external_circuit.a
```

build 結果:

- export: `canister_init`, `canister_update verify`,
  `canister_update release`, `memory`
- import module: `ic0` のみ
- `llvm-nm`（`-g` なし、978 symbols）に `zakura_external_prf_prove` /
  `create_proof` / `keygen_pk` は **不在**。`zakura_external_prf_prepare` /
  `_verify` は local symbol として存在（`--gc-sections` と verify-only
  feature の両方で確認）
- wasm 1,442,642–1,442,656 B

PocketIC 実行:

```sh
ZAKURA_IC_TIMEOUT_MS=1500000 ZAKURA_IC_LOGS=1 \
node web/zakura-external-circuit/ic-smoke.cjs \
  /tmp/zakura-external-artifacts/proof.bin \
  /tmp/zakura-external-artifacts/instances.bin \
  /tmp/zakura-ic/canister.wasm /tmp/zakura-external-artifacts/ic-report.json
```

`ZAKURA_IC_TIMEOUT_MS` の既定は 120 s（CI 用）。上記の 25 分試行は
明示的に 1,500,000 ms を指定した。CI は 120 s で `BLOCKED` を記録し、
他 target の PASS を失わない。

試行結果:

- PocketIC server 16.0.0 は起動する。
- `processingTimeoutMs` を既定 30 s → 180 s → 1,500 s（25 分）に延長しても
  `installCode`（= `canister_init` の k=14 keygen）が完了せず、
  client は `RetryableError: Polling has not succeeded yet`
  （`dist/http2-client.js:123`）で終了した（実測 `EXIT:1`、
  PocketIC server 16.0.0、wasm ≈1.44 MB）。
- 同じ canister の `verify` 自体は 1 回の halo2 verify で、Chromium
  Worker の verify は約 0.5–0.6 s、WASI も同じ verifier 経路を通る。
  blocker は **初回 keygen の init コスト**であり、検証回路の失敗ではない。
- upstream は VK の wire format を公開していないため、canister 間で
  prepared VK を共有・永続化できない。現状の `ApprovedCircuit` API では
  `prepare_external` を init で 1 回実行する以外に handle を作れない。

試行した対策と結果:

| 試行 | 結果 |
|---|---|
| 既定 30 s poll | 失敗 |
| `processingTimeoutMs=180_000` | 失敗（poll timeout） |
| `processingTimeoutMs=1_500_000`（25 分）+ runtime logs | `EXIT:1` / `RetryableError: Polling has not succeeded yet`。`canister_init` 完了のログなし |
| verify-only build + `--gc-sections` | PASS（build/closure は成立） |

再開条件:

1. upstream または本 namespace に **VK の canonical serialization** が入り、
   canister が setup 済み VK を install 時に読み込める、または
2. `canister_init` の instruction/time budget を満たす高速な VK 導出
   （prepared VK artifact の埋め込み、keygen の事前計算）が承認される、
   または 3. PocketIC の init 上限を超える実ネット条件で正式に計測できる。

それまでは ICP を **NOT SUPPORTED（runtime）** として扱い、build と
symbol closure の PASS を runtime PASS と表示しない。

## 8. Nim

```sh
cd /application
nim c -d:release --hints:off --warnings:off --path:"src" -d:rustcryptoZakura \
  -o:/tmp/zakura-external-nim-smoke \
  examples/zakura-external-circuit/nim/smoke.nim
/tmp/zakura-external-nim-smoke /tmp/zakura-external-artifacts
```

- `nim/zakura_external_prf.nim`: raw FFI + `ZakuraExternalPrf.prepare/prove/
  verify/verifyPinned/encodeInstances` の type-first wrapper。
- `nim/zakura_external_prf_manifest.json` +
  `nim/resolve_external_manifest.py` + `nim/zakura_external_prf_link.nim`:
  example-local の manifest-aware link 拡張。app 側に `--passL` や
  archive path を出さない。core の `archives.json` / `src/rustcrypto` は
  変更しない。
- `ZakuraExternalPrf.prepare()` → `prove` → `verify` → `verifyPinned` と
  wrong public / tampered proof / wrong VK / double release を実行し、
  `nim_external_prf=PASS`。

consumer staticlib は自己完結のため、core archive を重ねてリンクしない。
これは SYW-BUILD-005 の「方式別 archive を manifest 解決経由でリンクする」
を consumer manifest で満たす構成であり、core archive の二重リンクによる
重複定義を避けるための実測に基づく判断である。

## 9. 実行コマンド（一括）

```sh
bash ci/test_zakura_external_runtime.sh /tmp/zakura-external-artifacts
```

スクリプトは native staticlib + root/nm、wasm build + wasm-bindgen、
Node/Chromium smoke、WASI、Nim、ICP canister build を順に実行する。
Chromium が無い環境では `ZAKURA_EXTERNAL_SKIP_BROWSER=1` を自動設定し、
理由を `runtime-summary.json` に記録する。ICP runtime は best-effort で、
失敗時は `BLOCKED` と記録して他の PASS を失わない。

## 10. 非クレーム / 残課題

- 性能 evidence ではない（n=1 smoke、warmup なし、cold/warm 分離なし）。
  S06/S08 の正式計測とは区別する。
- single-thread wasm のみ。Browser の threads / SharedArrayBuffer /
  COOP/COEP は対象外。
- ICP runtime は §7 の blocker。build/closure PASS を runtime PASS と
  読み替えない。
- 第三者 KAT・外部監査・実資産利用は Gate D のまま。
- `p1-p2-prf-target-matrix.md` は S10 が統合するまで変更しない。
