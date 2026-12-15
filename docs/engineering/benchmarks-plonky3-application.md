# Plonky3 application AIR benchmarks（experimental）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


> 本表は **synthetic な外部 AIR fixture** の測定であり、Wallet 実 6 AIR の
> 性能・費用ではない。profile は experimental / production blocked のまま。
> 数値は 1 環境・1 run の中央値であり、採否の最終判定ではない。

- 測定日: 2026-12-01
- host: AMD EPYC Processor (with IBPB), 8 logical CPUs, Linux x86_64, RAM 24 GiB
- Rust: 1.99.1、`--release`
- Nim: 2.2.12 / Node: 24.22.1 / wasm-bindgen 0.2.129 / Chromium 158.0.8127.18
- profile: `0x50330002` revision 1（Issue 103 前の測定。revision 2 は
  Pad10Sponge と AIR 変更を含むため、この数値を revision 2 の性能保証として
  流用しない）
- FRI: Goldilocks、5 次拡大体、Poseidon2 width 12 / rate 8 / capacity 4、
  hiding FRI、log_blowup 5、48 queries、query/batch/OOD PoW 16 bits
- trace: 128 rows（committed degree 8）。prover RNG は OS CSPRNG。
- sample: warm-up 2、prove/verify 各 10 回（native）。Browser は 1 回
  （`PLONKY3_BROWSER_REPETITIONS=1`、CI 既定）。
- 出典: `examples/plonky3-external-air/examples/bench.rs`、
  `web/plonky3-external-air/smoke.mjs`、`web/plonky3-ic/smoke.cjs`。

再現:

```sh
cd rustcrypto-ffi
cargo run --release --manifest-path ../examples/plonky3-external-air/Cargo.toml \
  --example bench

cd /application
PLONKY3_BROWSER_TIMEOUT_MS=300000 \
  node web/plonky3-external-air/smoke.mjs <artifacts-with-test-pkg>
```

## 1. Native（AMD EPYC, release）

| AIR | proof bytes | public bytes | prove min | prove median | prove p95 | verify median | verify p95 |
|---|---:|---:|---:|---:|---:|---:|---:|
| DepositLike (3/1) | 922,491 | 198 | 5,963.3 ms | 6,361.9 ms | 7,521.5 ms | 61.4 ms | 70.4 ms |
| Spend (4/1) | 998,203 | 278 | 6,635.8 ms | 7,104.0 ms | 8,295.5 ms | 85.5 ms | 87.7 ms |

- proof は 62-byte `RCP3PRF2` header を含む完全 envelope。
- hiding PCS の乱数により proof 長は run ごとに数百 bytes 変動する。
- Spend は witness が 2,210 bytes（4 note + 2 dummy + 2×depth32 path）で、
  Deposit より約 12% 遅い。

## 2. Browser（実 Chromium Worker）

| AIR | proof bytes | prove median | verify median | prove 時 wasm memory | init |
|---|---:|---:|---:|---:|---:|
| DepositLike | 923,067 | 10,218.9 ms | 182.0 ms | 123,994,112 B | 233 ms |
| Spend | 998,459 | 10,898.5 ms | 147.4 ms | 134,938,624 B | 233 ms |

- `inWorker: true`、`crossOriginIsolated: false`（COOP/COEP 不要）。
- runtime package の wasm は **2,882,092 B**。`minimal` feature（Plonky3 +
  共有 hash/status のみ）と `--remove-name-section --remove-producers-section`
  の併用による。full facade は 10,774,930 B で、feature 分割 + section 除去で
  **-73.2%**（full の section 除去後 9,965,958 B からさらに -71%）。
- minimal の import は getrandom/wasm-bindgen の 3 個、export は 36 個。
  RSA/ECDSA/HPKE/BLS/Halo2 等の export は含まれない。
- witness は transfer で Worker に渡り、prove 後に main 側の buffer は
  detached になる。negative は変更 public を `verify` が拒否することを確認。
- entropy failure fixture は `RandomFailed`、cancel は terminate 後に
  Worker を再生成することを確認。
- Browser の proof は native verifier（`examples/verify`）でも同じ public に
  対して verify 成功する。

## 3. ICP（Rust / Nim verify-only canister, PocketIC）

`bash ci/test_plonky3_application_ic.sh <out>` の `measurements.json` を参照。
PocketIC 16.0.0 の local 実行であり、cycles は ingress + execution の概算で、
mainnet の正式料金・13-node 換算ではない。

| AIR | canister | proof bytes | verify instructions median / p95 | entry→reply instructions | ingress arg bytes | PocketIC cycles debit |
|---|---|---:|---:|---:|---:|---:|
| Deposit v1 | Rust | 922,971 | 1,101,747,946 / 1,101,747,946 | 1,105,233,374 | 923,197 | 2,958,092,804 |
| Deposit v1 | Nim | 922,971 | 1,101,747,946 / 1,101,747,946 | 1,105,233,403 | 923,197 | 2,958,092,849 |
| Deposit v2 | Rust | 441,243 | 579,954,344 / 647,520,733 | 649,404,485 | 441,469 | 1,538,807,915 |
| Deposit v2 | Nim | 441,243 | 579,954,344 / 647,520,733 | 649,404,514 | 441,469 | 1,538,807,960 |
| Spend v1 | Rust | 1,002,267 | 1,198,295,197 / 1,296,096,669 | 1,299,821,525 | 1,002,573 | 3,311,432,955 |
| Spend v1 | Nim | 1,002,267 | 1,198,295,197 / 1,296,096,669 | 1,299,821,554 | 1,002,573 | 3,311,433,000 |
| Spend v2 | Rust | 480,283 | 629,682,937 / 708,733,769 | 710,656,641 | 480,589 | 1,678,300,071 |
| Spend v2 | Nim | 480,283 | 629,682,937 / 708,733,769 | 710,656,670 | 480,589 | 1,678,300,116 |

- Rust と Nim は同じ archive bundle を static link し、verifier instructions が
  一致した。v2 は v1 比で instructions を約 47%（deposit）/ 47%（spend）、
  cycles を約 48%（deposit）/ 49%（spend）削減した。
- canister の export は `canister_update verify` / `canister_update sha256` /
  `memory` のみ。import は `ic0` の 5 関数のみ。prover/JS symbol は無い。
- install cycles 約 4.008B、upgrade cycles 約 2.167B（PocketIC local）。
- memory pages は deposit 74、spend 82（64 KiB/page。v2 は 82）。
- 負例（unknown AIR / revision / truncated Candid）は status -100 で
  verifier instructions 0。cross-AIR / wrong public / wrong descriptor /
  tampered / late malformed は非 0 status（15/8/15/8/20）で拒否。
- 同一 AIR の正例は warm 10 回すべて status 0。Rust/Nim で負例 status が一致。
- SHA-256 併用（canister 内）は `abc`/空入力で正しい digest を返し、
  cycles 約 6.8M / 6.7M。


## 4. 目標に対する判定（Branch #91 の探索目標）

| 項目 | 目標 | 実測 | 判定 |
|---|---|---:|---|
| Browser prove Deposit 相当 | ≤ 300 ms | v1 9.9–10.2 s / **v2 4.44 s** | **未達** |
| Browser prove spend 相当 | ≤ 1,000 ms | v1 10.0–10.9 s / **v2 5.32 s** | **未達** |
| ICP verify | ≤ 200M / ≤ 500M instructions | v1 1.10–1.30B / **v2 0.65–0.71B (p95)** | **未達**（v2 は約47%削減） |
| proof 理想 | ≤ 32 KiB / 128 KiB | v1 922–998 KiB / **v2 433–471 KiB** | **未達** |
| proof 暫定 | ≤ 128 KiB / 512 KiB | v1 922–998 KiB / **v2 433–471 KiB** | v1 未達 / **v2 は 512 KiB を満たす**（128 KiB は未達） |

- 参考 ingress 費用: 単価 2,000 cycles/byte とすると v1 922,651/997,787 B で
  約 **1.85B / 2.00B cycles**、v2 441,243/480,283 B で約 **0.88B / 0.96B cycles**
  （固定費・実行費・Candid framing を除く）。128 KiB で約 262M、512 KiB で
  約 1.05B cycles。v2 は proof が 1 MiB cap の 42–46% に収まる。
- 数値目標は **ベストエフォート**（2026-12-01 ユーザー方針）。**機能採用の gate
  にはしない**。Groth16/BP/IPA への自動 fallback は行わない。production の gate は
  独立監査・full-ZK/soundness・Wallet 実 6 AIR/台帳 E2E のまま。
- 最適化候補（V1–V4: row 分割、hash row schedule、limb row 配置、共有列
  packing、V5: FRI/MMCS/codec profile）は任意の改善項目。実施時は AIR
  revision/digest を更新し、同等以上の proven bound を維持する。

## 5. 制限

- synthetic fixture の数値であり、Wallet 実 6 AIR の制約数・幅・行数とは
  異なる。実回路の測定は Wallet 側でも必須。
- Browser は Chromium headless shell のみ。extension / mobile WebView /
  Safari / Firefox は未測定。
- PocketIC は local 実行であり、mainnet subnet の料金・負荷を再現しない。
- 独立監査前の実資産利用は禁止。

## 6. FRI sweep と proof 内訳（V5 / V1–V4 の判断材料）

測定ツール:

```sh
cargo run --release --manifest-path examples/plonky3-external-air/Cargo.toml --example sweep
cargo run --release --manifest-path examples/plonky3-external-air/Cargo.toml --example breakdown
```

`sweep` は `p3_uni_stark` を直接呼び、登録 profile とは別の FRI 設定を比較する。
**太字以外の設定は固定 verifier に受理されず、公開 wire として使えない**。

| AIR | log_blowup | queries | proven bits | proof bytes | prove ms | verify ms |
|---|---:|---:|---:|---:|---:|---:|
| Deposit | **5** | **48** | **127** | **918,365** | **6,344.9** | **48.3** |
| Deposit | 5 | 54 | 127 | 1,014,413 | 6,760.0 | 51.7 |
| Deposit | 6 | 40 | 127 | **809,373** | 12,443.2 | 46.0 |
| Deposit | 6 | 48 | 127 | 934,557 | 12,425.1 | 55.9 |
| Deposit | 4 | 48 | 111 | 909,661 | 3,656.2 | 49.2 |
| Deposit | 5 | 40 | 115 | 791,613 | 7,156.5 | 45.5 |
| Spend | **5** | **48** | **127** | **1,000,701** | **7,017.5** | **52.8** |
| Spend | 5 | 54 | 127 | 1,102,125 | 7,331.9 | 62.7 |
| Spend | 6 | 40 | 127 | **865,277** | 13,677.9 | 46.4 |
| Spend | 6 | 48 | 127 | 1,010,973 | 13,243.6 | 57.4 |
| Spend | 4 | 48 | 111 | 987,293 | 3,837.1 | 55.4 |
| Spend | 5 | 40 | 127 | 861,629 | 7,489.5 | 45.5 |

- `6/40` は同じ 127 proven bits で proof を Deposit **-11.9%**、Spend **-13.5%**
  にできるが、prove は約 2 倍（12.4 s / 13.7 s）になる。性能が best-effort の
  現方針でも、Browser prove の悪化と新 profile ID/wire/fixture の版管理が必要。
- `4/48`（both 111 bits）は 127-bit floor を満たさず不採用。Deposit の `5/40` は
  115 bits で不採用。Spend の `5/40` は registration 上 127 bits だが、proof 削減は
  約 14% で prove はやや遅く、`6/40` に支配される。
- 参考: `application.rs` は保守的に collision 127 を渡すため表示上限は 127。
  同コードで collision 128 を使う比較では (5,48)/(6,40)/(5,54)/(6,48) が 128 に
  なるが、本番 gate は 127 のまま。

`breakdown`（固定 profile、62-byte header を除く raw body）:

| 内訳 | Deposit | Spend |
|---|---:|---:|
| FRI query input openings（rows） | 658,200 B (71.5%) | 721,944 B (72.2%) |
| FRI query openings 合計 | 791,096 B (85.9%) | 856,440 B (85.7%) |
| opened values 合計 | 125,004 B (13.6%) | 138,284 B (13.8%) |
| commitments | 121 B | 121 B |
| PoW | 96 B | 96 B |
| raw body / envelope | 920,829 / 920,891 B | 999,453 / 999,515 B |

- proof の約 72% は query ごとの trace/quotient 行評価である。proof サイズの
  本質的な削減には **trace 幅・行数の削減（V1/V3/V4 の row packing / limb 配置）**
  が必要で、FRI 設定変更だけでは 12–14% が上限に近い。
- trace 幅は Deposit 1,518 / Spend 1,684。range bit と Merkle lane が大きい。
  変更時は AIR revision/digest と全 fixture を更新する。

## 7. Revision 2 compact AIR（V1/V4/V3）

revision 1 はそのまま維持し、layout 変更を revision 2 として追加した。public/
witness schema は同一（Deposit 17 fields / Spend 27 fields、witness 48 / 2,210 B）。
descriptor digest と envelope の revision が変わるため、v1 proof とは互換でない。

| AIR | width v1 → v2 | proof bytes v1 → v2 | prove median v1 → v2 | verify median v1 → v2 |
|---|---:|---:|---:|---:|
| DepositLike | 1,518 → **488** (-67.9%) | 921,115 → **443,259** (-51.9%) | 10,007.8 → **3,026.2 ms** | 98.4 → **28.2 ms** |
| Spend | 1,684 → **570** (-66.2%) | 998,075 → **482,331** (-51.7%) | 7,414.5 → **3,539.9 ms** | 55.1 → **37.0 ms** |

- 実装: `deposit_v2.rs` は sponge を 1 block/行で state chain（commit 4 + receipt 2 行）、
  range bits を 6 行に配置。`spend_v2.rs` は Merkle を 1 hash/行（2 lane ×32 level、
  64 行）にし、note/tag/Merkle で 1 個の sponge block 列（372）を共有。range bits は
  7 行に配置。
- native 数値は 10 回の median（1 run）。v1 の値は同日の同一 host で併測。
  Browser（Chromium 158, minimal wasm）:

| AIR | proof bytes | prove median | verify median |
|---|---:|---:|---:|
| deposit (v1) | 923,675 | 10,696.5 ms | 124.3 ms |
| spend (v1) | 1,000,283 | 10,286.5 ms | 91.6 ms |
| deposit_v2 | 439,771 | **4,440.0 ms** | **58.3 ms** |
| spend_v2 | 481,915 | **5,319.6 ms** | **78.2 ms** |

- v2 は Browser prove を約 2.2–2.4 倍高速化し、proof を約 52% 削減した。
  それでも Browser prove 目標（0.3/1 s）と proof 理想（32/128 KiB）は未達。
  proof 暫定目標 512 KiB は v2 で満たす（443/482 KB）。ICP verify は
  PocketIC の v2 測定を参照（`ci/test_plonky3_application.sh`）。

