# Browser / WASM の Groth16/BLS12-381 prepared PK cache — v2 cache API と実測

状態: **experimental implementation evidence**。production の性能・安全性承認では
ない。独立監査は **NONE**。単一マシン・単一実行の参考値であり、他 machine /
target / circuit へ一般化しない。未測定は **NOT MEASURED** と明記する。

- 日付: 2026-12-12
- 対象: `web/groth16-bls12381-prover`（wasm32-unknown-unknown、wasm-bindgen）
- profile: `RCCIRB2` circuit / `RCG16B2K` PK / `RCG16B2P` proof（276 B）/
  `RCG16B2V` VK。profile id 2、codec version 2
- 正本（Rust API）: [ADR-0120](../adr/ADR-0120-groth16-prepared-key-cache.md)
- 関連: [Groth16 optimization](groth16-optimization.md) /
  [H3 PRF benchmarks](h3-prf-benchmarks.md) /
  [H3 T10 constraints](h3-t10-constraints.md) /
  [H3 cross-runtime matrix](h3-cross-runtime-matrix.md)
- 実装: `web/groth16-bls12381-prover/src/lib.rs`、`worker.mjs`、`page.mjs`、
  `node-prove.cjs`、`node-smoke.cjs`、`smoke.mjs`、
  `ci/test_groth16_bls12381_web.sh`、`ci/test_groth16_bls12381_prf_web.sh`

> `SETUP=development-fixed-seed-NOT-PRODUCTION`。fixture の PK/VK/proof は本番鍵
> ではなく ceremony の成果物でもない。以下の数値はこの環境の参考記録である。

## 1. なぜ Browser 側にも cache を置くか

ADR-0120 の Rust-only `PreparedProvingKey` / `prepare` / `prove_prepared` は、
canonical `RCG16B2K` の checked decode（point decompression、subgroup 検査、
VK 再 encode/parse）を 1 回に抑える。native T10（21,212 constraints、PK
6,203,284 B）では decode が約 16.2 s で、`prove` の支配的な固定費だった。

Browser/Node の WASM でも同じ decode が毎回の `prove` に入る。Worker が同じ PK
で複数 proof を作る用途（例: 同一鍵で複数 statement を証明する UI）では、decode
を 1 回に分離できる。本実装は **C ABI / Nim / WASI / ICP の prepared handle では
ない**。WASM の module 内に閉じた v2 cache API であり、C ABI 側の prepared 面
（`u64` handle、別 cap、別担当）とは型・cap・公開面を共有しない。

## 2. API

`wasm_bindgen` で次を export する（`src/lib.rs`）。handle は **`u32`** で、`0` は
常に invalid。JS からは `number` として扱う。

```rust
pub fn prepare(circuit: &[u8], key: &[u8]) -> Result<u32, JsValue>;
pub fn prepared_prove(
    handle: u32,
    circuit: &[u8],
    public_inputs: &[u8],
    witness: Vec<u8>,
) -> Result<Vec<u8>, JsValue>;
pub fn release_prepared(handle: u32) -> Result<(), JsValue>;
pub fn prepared_count() -> usize;
pub fn prepared_bytes() -> usize;
pub fn clear_prepared();
```

- `prepare` は既存 Rust `groth16_bls12381_prover::prepare` を **1 回だけ**呼ぶ。
  envelope 検査・circuit digest 束縛・エラー status は `prove` と同一。
- `prepared_prove` は handle を cache から引き、`Arc` を clone して lock を
  解放してから `prove_prepared` を呼ぶ。以降の処理は既存 `prove` と同じ
  `prove_with_key` 経路で、276 B `RCG16B2P` を返す。
- 既存の `prove(circuit, key, public_inputs, witness)` は互換のため残す。
  v1 の prepared ABI ではない。C ABI / Nim には何も追加しない。

## 3. Lifecycle

| 操作 | 挙動 |
|---|---|
| `prepare` | checked decode 1 回 → 非ゼロ `u32` handle。cap 超過・不正 key は error |
| `prepared_prove` | handle 検証 → `Arc` clone → lock 解放 → 証明。毎回 Web Crypto entropy |
| `release_prepared` | 1 entry 削除。未知 / 解放済み / clear 済み handle は error（double release 拒否） |
| `prepared_count` / `prepared_bytes` | 現在の entry 数 / canonical PK bytes 合計 |
| `clear_prepared` | 全 entry 削除。以後の旧 handle は error |
| Worker `terminate` | module instance ごと破棄され cache も消える |

- handle は cache に存在する間は再利用しない（`AtomicU32` の連番、0 を skip）。
- 解放済み handle と `0` / 未知 handle は witness を読む前に error。
- in-flight の `prepared_prove` 中に `release_prepared` が走っても、証明は
  自分の `Arc` を保持するため安全。free 済みメモリを参照しない。
- `clear_prepared` は in-flight の `Arc` を無効化しない（同じく所有権で安全）。

## 4. Memory cap

```text
MAX_BROWSER_PREPARED_KEYS  = 2
MAX_BROWSER_PREPARED_BYTES = 16 MiB  (16,777,216 B)
```

- byte 予算は canonical `RCG16B2K` envelope 長の合計（`prepared_bytes`）。
- `prepare` は decode の **前** に entry 数と bytes を確認し、decode 後、挿入前
  に lock 下で再確認する。cap 超過は `JsValue` error で handle を返さない。
- T10 PK 6,203,284 B は 2 個で 12,406,568 B < 16 MiB。3 個目は件数 cap で
  拒否される。square fixture の PK 1,660 B でも件数 cap は同じ 2。
- `clear_prepared` / Worker terminate で bytes は 0 に戻る。
- この cap は WASM module 専用の値である。C ABI / native 側の prepared 面が
  別の cap を持っていても、WASM の判定には使わない（同じ値・同じ handle を
  共有しない）。

## 5. Concurrency

- **single-thread Worker**。SharedArrayBuffer、rayon、COOP/COEP を要求しない。
  `crossOriginIsolated` は false のまま。
- cache は `Mutex<HashMap<u32, Arc<PreparedProvingKey>>>` + `AtomicU32`。wasm は
  単一スレッドなので競合は実質ないが、lock / Arc により「lock を持ったまま
  16 s の証明をしない」「release と prove が競合しても安全」を構造で保証する。
- **複数 Worker は別 module instance**。cache は共有されない。Worker 間で
  handle を渡す API はない。共有が必要な用途は別設計（本稿の非主張）。
- Node は 1 process 1 module instance。`node-prove.cjs` は同じ instance で
  prepare → prove → release を順に実行する。

## 6. Web Crypto entropy と witness zeroize

- `prepared_prove` は毎回 `getrandom`（wasm は `js` backend → Web Crypto
  `crypto.getRandomValues`）から 32 B seed を取得する。seed 引数、決定的
  fallback、seed 固定 mode はない。`crypto.getRandomValues` を失敗させると
  proof を作らず error になる（CI の `entropyFailure` で検証）。
- `witness` は Rust 側で `Zeroizing<Vec<u8>>` に包み、既存 `Assigned` /
  `WipeAssignment` 経路でも zeroize される。Worker は転送された JS buffer も
  `fill(0)` し、`witnessZeroized` を返す。JS/WASM のコピーが呼び出し後に残る
  可能性は従来どおりで、本 cache はこの性質を変えない。
- PK は公開 material なので zeroize しない（ADR-0120 と同じ）。

## 7. CI と負例

`ci/test_groth16_bls12381_web.sh` は Node smoke の後に
`node-measurements.json` の `wasmCache` を独立に検査する。square fixture と
T10/H3 PRF fixture（`BLS12381_FIXTURE`）の両方で同じ検査を通す。

`ci/test_groth16_bls12381_prf_web.sh` は T10 fixture を生成して同じ web
pipeline を実行し、`h3-prf-web-evidence.json` に cache の
`prepareMs` / `firstProveMs` / `cachedProveMs` / `preparedBytes` /
`preparedCount` と負例の結果を記録する。

必須の負例（すべて拒否されることを assert）:

| ケース | 期待 |
|---|---|
| 3 個目の `prepare`（MAX=2 到達後） | error、handle を返さない |
| `release_prepared` の double release | error |
| 解放済み handle で `prepared_prove` | error |
| `handle = 0` で `prepared_prove` | error |
| 未知 handle（`0xffffffff`）で `prepared_prove` | error |
| `clear_prepared` 後の旧 handle で `prepared_prove` | error |
| `clear_prepared` 後の旧 handle で `release_prepared` | error |
| cap 到達時の `prepared_count` / `prepared_bytes` | 2 / 2 × PK bytes |
| `clear_prepared` 後 | 0 / 0 |

`page.mjs`（Chromium Worker）は release → double release → 解放済み handle →
`0` → 未知 handle を検査し、`prepared_count` / `prepared_bytes` を結果に含める。
3 個目の `prepare` は Node 側（同じ WASM API）で検査する。

## 8. 実測（T10 / H3 PRF composite）

T10 fixture: 2 real Merkle32 + 2 keyed-sponge PRF + u128 range / 2-in/2-out
conservation、21,212 constraints、5 public inputs、PK 6,203,284 B、proof 276 B。

環境と生データ:

| 項目 | 値 |
|---|---|
| 日付 | 2026-12-12 |
| HEAD commit | `3f3439941c2806d8b64c4aa39aff671d3cfc4717` |
| working tree | **dirty**（本作業の未コミット変更を含む。測定はこの working tree） |
| fixture | `rccirb2-h3-poseidon-keyed-sponge-prf`（fixed seed、test-only） |
| fixture SHA-256 | `aa5ed5f80890ddc10f6acf96aec1ba4484036792fe5371b06c60ed80c6ea4966` |
| Node | `v24.22.1`、Chromium `158.0.8127.18` |
| build | `--release`、wasm32-unknown-unknown、wasm-bindgen 0.2.129 |
| WASM bytes | browser prover 1,539,131 / WASI verifier 500,454 / canister 428,456 |

同一実行で `prepareMs`（1 回目 decode）、`secondPrepareMs`（cap 検査用 2 個目）、
`firstProveMs`（prepare 後 1 回目）、`cachedProveMs`（同じ handle の 2 回目）を
記録した。加えて、同じ working tree・同じ artifact で cache を使わない
`prove`（毎回 decode）を 1 回だけ別スクリプトで測った（リポジトリ未 commit、
CI 外）。

### 8.1 Node WASM（`node-prove.cjs`）

単位 ms。`prepareMs` は 1 回目の checked decode。`firstProveMs` は prepare 後
1 回目の証明、`cachedProveMs` は同じ handle の 2 回目。どちらも decode を含ま
ない。3 個目の prepare は件数 cap で decode 前に拒否される。

| 項目 | 値 |
|---|---:|
| `prepareMs` | 60,697.982 |
| `secondPrepareMs`（cap 用の 2 個目） | 64,320.621 |
| `firstProveMs` | 13,646.213 |
| `cachedProveMs` | 12,601.132 |
| `preparedBytes`（2 個保持時） | 12,406,568 |
| `preparedCount`（2 個保持時） | 2 |
| `proofBytes` | 276 |
| WASM linear memory high water | 103,284,736 B |
| process peak RSS | 172,204 KiB |
| 参考: cache なし `prove`（毎回 decode、別スクリプト 1 回） | 74,266.818 |

- `prepare + first proof = 60,697.982 + 13,646.213 ≈ 74.34 s` で、cache なし
  `prove` 1 回（74.27 s）とほぼ同じ。decode が `prove` の約 82% を占めていた
  ことと整合する。
- 2 回目以降は decode が消え **12.6 s**。cache なし `prove` 比で約 **5.9x**、
  `prepare` を除いた 2 個目の proof だけなら約 5.4x（13.65 / 12.60 の差は
  MSM などのばらつきで、timing の assertion はしていない）。
- Node の `preparedBytes` は 2 個保持時の値。`clear_prepared` 後は 0。

### 8.2 Chromium Worker（`smoke.mjs` / `page.mjs`）

| 項目 | 値 |
|---|---:|
| Chromium | `158.0.8127.18` |
| `prepareMs` | 61,666.100 |
| `firstProveMs` | 12,548.800 |
| `cachedProveMs` | 12,322.300 |
| `preparedBytes`（prepare 後） | 6,203,284 |
| WASM linear memory high water | 83,099,648 B |
| crossOriginIsolated | false |
| SharedArrayBuffer available | false |
| proofs differ | true |

最終統合再実行（2026-12-12、同じコード）: Node `prepare` **57,791.432 ms**、
`firstProveMs` **12,101.936 ms**、`cachedProveMs` **11,968.132 ms**。Chromium
`prepareMs` **61,920.600 ms**、`firstProveMs` **12,170.500 ms**、
`cachedProveMs` **12,428.700 ms**。PocketIC **326,856,387 instructions**、
cross-runtime matrix **9/9 PASS**。run 間で数 % の変動があるため、単一実行の
参考値として扱う。

Chromium は `prepare` 1 回 + `prepared_prove` 2 回 + bad witness + entropy
failure + release/負例をすべて同じ single-thread Worker で実行した。Node と
同様、初回から decode を含まないため `firstProveMs` と `cachedProveMs` は
近い値になる（差はばらつきで、優劣の assertion はしない）。

最終コードでの再実行（`smoke.mjs` 単独、T10 artifact、隔離した T10 VK の WASI
verifier）でも prepare 61,034.1 ms / first 14,388.5 ms / cached 12,407.1 ms、
`preparedBytesAfterPrepare` 6,203,284 B、proof verify 0、tampered 拒否で同じ
傾向だった。WASI verifier を共有 `CARGO_TARGET_DIR` に置くと並行実行で VK が
入れ替わり得るため、再実行は隔離 target を使った（CI 本番は 1 実行ずつ）。

### 8.3 WASI / ICP

Node proof と Chromium Worker proof は pinned WASI verifier で verify 0、
tampered proof と wrong public input は拒否。T10 の cross-runtime matrix は
fixture / Node / Chromium Worker × native / WASI / PocketIC の **9/9 PASS**。

- WASI verify: Node proof 68.0 ms、Worker proof 52.3 ms（verifier linear memory
  1,310,720 B）。
- PocketIC（`@dfinity/pic 0.25.0`、verify-only canister）:
  **326,871,960 instructions**、cycles 334,687,016、linear memory 1,310,720 B。
  malformed / tampered は拒否。
- 参考: 同じ matrix の native verify は 12–16 ms。
- cache は prover 側だけの変更で、verifier / canister の契約は変えない。
  したがって ICP instructions は cache の有無で変わらない。

## 9. NOT MEASURED

- **NOT MEASURED**: 統計的な p50/p95。本稿は prepare / first / cached の各 1
  sample（CI 1 実行）であり、warmup や反復分布を取っていない。
- **NOT MEASURED**: mobile 実端末（iOS/Android）、非 Chromium ブラウザ、
  Firefox/Safari の Worker + Web Crypto 経路。
- **NOT MEASURED**: SharedArrayBuffer / 並列 Worker / マルチスレッド証明。
  本実装は single-thread Worker 専用で、SAB を要求しない。
- **NOT MEASURED**: 複数 Worker 間での PK/メモリ共有、Worker 再生成コスト、
  長時間運用での RSS。
- **NOT MEASURED**: 3 個目以降の prepare を許す cap 変更時の挙動（cap は固定）。
- **NOT MEASURED**: 他 CPU / macOS arm64 / 他ブラウザの性能。
- **NOT MEASURED**: Node と Chromium の prepare 時間の差の内訳。

## 10. 非主張

- 本稿は production の性能・安全性承認ではない。fixed seed の development
  setup であり、本番鍵・ceremony の証拠ではない。
- 独立監査、独立暗号レビュー、ceremony / key provenance、release 承認、
  strict 128-bit の再評価は **Gate D** の未完了項目として維持する。
- 暗号パラメータ、制約、Merkle depth、range、canonical 検査を性能のために
  弱めていない。
- WASM cache は C ABI / Nim / WASI / ICP の prepared handle ではなく、v1
  prepared ABI の復活でもない。C ABI の `prove` は毎回 checked decode する。
  C ABI 側の prepared API がある場合も、handle 型（`u32` vs `u64`）、cap、
  module/process scope を共有しない別契約である。
- `prepare + 1 proof` は 1 回の `prove` と同程度で、1 proof だけなら利得は
  ほぼない。2 回目以降で decode が消える。
- 単一 `Fr` digest を strict 128-bit と表示しない。
- T10 は合成 fixture であり、所有権・台帳・nullifier の意味を提供しない。
