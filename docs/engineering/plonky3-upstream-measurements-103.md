# Issue 103 Plonky3 upstream-first 測定・検証記録

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


この文書は branch rule
`103-設計実装-plonky3-upstream-first-リファクタリング独自暗号演算の削減air再設計thin-ffinim-api刷新`
の Phase A baseline / Phase G 測定の実行記録である。数値は実行環境依存であり、
production の性能・安全性を保証しない。profile は引き続き experimental /
production blocked である。

## 1. 環境

| 項目 | 値 |
|---|---|
| host | Linux x86_64 (container) |
| date | 2026-12-02 |
| Rust | `rustc --version` を実行し `ci/test_plonky3.sh` の environment.txt に保存 |
| Cargo | 同上 |
| build | `--locked --release --no-default-features --features plonky3,minimal` |

## 2. 依存監査

実行コマンド:

```sh
cd /application/rustcrypto-ffi
cargo tree --locked --no-default-features --features plonky3,minimal -e normal -i p3-goldilocks
cargo tree --locked --no-default-features --features plonky3,minimal -d
cargo metadata --locked --no-default-features --features plonky3,minimal --format-version 1
```

観測:

- `p3-goldilocks v0.8.0` は `rustcrypto-ffi v0.2.2` から直接参照。
- p3-* はすべて crates.io の 0.8.0 単一 source。重複バージョンなし。
- metadata 上の p3 系: air, challenger, commit, dft, field, fri, goldilocks,
  keccak, matrix, maybe-rayon, mds, merkle-tree, poseidon1, poseidon2,
  security, symmetric, uni-stark, util。
- `p3-poseidon2` を直接依存へ追加（`cargo add --offline`）。`p3-poseidon2-air`
  は固定 offline registry（index/cache）に存在せず、ネットワーク取得も
  403 のため B1 スパイクはビルド不能。ADR-0103 の通り B2 を採用。

## 3. AIR shape / 制約

| AIR | width | rows | public | max degree | constraint count |
|---|---:|---:|---:|---:|---:|
| Poseidon2Preimage | 372 | 128 | 4 | 7 | 368 |
| Merkle1 | 宣言値 | 128 | 4 | 7 | 既存 test |
| Merkle2 | 宣言値 | 128 | 4 | 7 | 既存 test |
| U128 gadget | 宣言値 | 128 | 4 | — | 既存 test |
| Composite | 宣言値 | 128 | 8 | 7 | 既存 test |
| U64/U80/Sub | 宣言値 | 128 | 4 | — | 既存 test |
| HashChain | 宣言値 | 128 | 4 | 7 | 既存 test |

Poseidon2Preimage は `TOTAL_ROUNDS * STATE_WIDTH + DIGEST_ELEMS + CAPACITY`
= `30*12 + 4 + 4 = 368`、`x^7` により degree 7。
`p3_air::get_symbolic_constraints` で test 時に強制する。

## 4. 変更前後 baseline

| 項目 | 変更前 | 変更後 |
|---|---|---|
| Plonky3 lib tests | 105 passed | 146 passed（最終） |
| 独自 linear layer | mat4/external/internal を保持 | 上流 `GenericPoseidon2LinearLayersGoldilocks` へ委譲 |
| AIR 列数 | 372 | 372（B2 のため不変） |
| wire format | RCP3PRF1 + bincode decode | RCP3PRF1 + bounded checked reader |

## 5. prove/verify 測定

`cargo run --release --no-default-features --features plonky3,minimal --example plonky3_bench`
の出力を以下へ転記する（warmup なし、prove 5 samples / verify 10 samples、
固定 seed、peak RSS は `/proc/self/status` VmHWM）。

単独実行（他ビルドなし）の変更後測定:

```text
case,air_id,proof_bytes,prove_samples,prove_ms_median,prove_ms_p95,verify_samples,verify_ms_median,verify_ms_p95,peak_rss_kib,verify_ok
P0-preimage,1,371295,5,2727.952,3120.374,10,20.329,21.433,47560,true
P1-u128,5,442095,5,2977.553,3600.315,10,23.743,25.808,93144,true
P1-u64,6,232167,5,1473.815,1586.561,10,14.910,15.146,93144,true
P1-u80,7,255159,5,1430.739,1859.052,10,16.897,19.298,93144,true
P1-u64-sub,9,233383,5,1452.327,1663.250,10,15.777,16.234,93144,true
P2-chain,8,389303,5,2297.638,2604.376,10,24.567,26.851,93144,true
P3-merkle1,2,395175,5,2398.063,2446.434,10,27.452,33.745,93144,true
P4-merkle2,3,572311,5,3901.855,4839.682,10,35.011,37.110,97556,true
P5-composite,4,904503,5,5877.574,6105.875,10,50.371,58.418,143344,true
peak_rss_kib_all=143344
```

変更前（`docs/engineering/benchmarks-plonky3.md`, 2026-11-29, 同 host 系列）
との比較:

| case | proof bytes 前→後 | prove median 前→後 (ms) | verify median 前→後 (ms) |
|---|---|---|---|
| P0 preimage | 371,295 → 371,295 | 2,914 → 2,728 | 25.8 → 20.3 |
| P1 u128 | 442,095 → 442,095 | 3,335 → 2,978 | 28.0 → 23.7 |
| P1 u64 | 232,167 → 232,167 | 1,671 → 1,474 | 17.2 → 14.9 |
| P1 u80 | 255,159 → 255,159 | 1,562 → 1,431 | 16.9 → 16.9 |
| P1 u64 sub | 233,383 → 233,383 | 1,513 → 1,452 | 15.3 → 15.8 |
| P2 chain | 389,303 → 389,303 | 2,675 → 2,298 | 27.7 → 24.6 |
| P3 merkle1 | 395,175 → 395,175 | 2,586 → 2,398 | 28.1 → 27.5 |
| P4 merkle2 | 572,311 → 572,311 | 4,470 → 3,902 | 39.8 → 35.0 |
| P5 composite | 904,503 → 904,503 | 6,735 → 5,878 | 68.9 → 50.4 |

- proof bytes は全ケースで完全一致。AIR 列構成（372 列）と wire を変えていない
  ため、これは期待どおりである。
- 時間は 1 run の median であり、run 間変動がある。セキュリティパラメータを
  下げた比較ではない（同一 profile、同一 FRI、同一 hiding）。
- 途中で並列ビルドと同時に取った値（P0 6,137 ms）は負荷由来であり、上の
  単独実行値を正とする。

## 6. テスト・CI 実行結果（2026-12-02）

| 実行 | コマンド | 結果 |
|---|---|---|
| Rust lib (plonky3,minimal) | `cargo test --locked --release --no-default-features --features plonky3,minimal --lib` | 146 passed |
| Rust lib (verify-only,minimal) | 同上 `plonky3-verify-only,minimal` | 112 passed |
| 非Plonky3回帰（default full） | `cargo test --locked --release --lib` | 314 passed |
| 外部AIR (prover) | `cargo test --locked --release --no-default-features --features minimal` | 36 + 2 passed |
| 外部AIR (verify-only) | 同上 `--features verify-only` | 1 + 2 passed |
| `ci/test_plonky3.sh` | `PLONKY3_RUN_BENCHMARKS=0` | PASS（WASI smoke, web(node) verify/prove, Nim wrapper 含む） |
| `ci/test_plonky3_application.sh` | フル | PASS 13項目（web-worker, ic-pocket-ic, fresh-consumer, bundle-tamper 含む） |
| `ci/test_plonky3_minimal_deps.sh` | フル | PASS 17 / FAIL 0。web wasm 2.703 MiB（limit 4 MiB） |
| `ci/test_plonky3_fresh_consumer.sh` | フル | PASS（`--passL` なし、manifest 経由リンク） |
| `ci/test_plonky3_bundle_tamper.sh` | フル | PASS（checksum 不一致で fail closed、復元後成功） |
| Nim application wrapper | `test_plonky3_app.nim`（fixture あり） | 全 `[OK]`（deposit/spend/v2 の verify と tamper 拒否） |
| Nim typed wrapper | `test_plonky3_app_typed.nim` | 全 `[OK]`（`abiMatchesRust` 含む） |

実 Chromium Worker（`web/worker-metrics.json`）:

| fixture | proof bytes | prove median ms | verify median ms |
|---|---:|---:|---:|
| deposit | 922,395 | 9,227.2 | 97.4 |
| spend | 999,803 | 9,584.8 | 86.8 |
| deposit_v2 | 445,467 | 3,907.1 | 44.6 |
| spend_v2 | 482,427 | 4,491.1 | 50.9 |

PocketIC（`ic/measurements.json`）: `status=0`。cold verify
`verifierInstructions=1,169,652,029`、`entryToReplyInstructions=1,173,138,626`、
ingress 924,285 bytes、`estimated13NodeCycles=3,022,908,626`。canister は
verify-only で、`canister_update sha256` と `canister_update verify` のみを
export する。prove symbol は含まない。

## 7. 未実施・未達

- WASM サイズの変更前 A/B は、変更前 artifact が残っていないため同一条件で
  取得できていない。変更後は 2.703 MiB（4 MiB budget 内）。
- 上流 sponge construction（Pad10Sponge）、単一 typed engine、整数helperの
  `application_uint.rs` 統合は実装・検証済みである（application profile revision 2）。
- 独立監査、full-ZK、総合 128-bit union bound、Wallet 実台帳 E2E は未実施。
