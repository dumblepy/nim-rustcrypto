# H3 PRF / T10 native p50/p95 benchmark（Groth16 / BLS12-381 v2）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental benchmark**。production の性能承認ではない。独立監査は
**NONE**。単一マシン・単一実行であり、他 machine / target / circuit へ一般化しない。
数値は本稿の実行で得た実測値のみを載せ、未測定は **NOT MEASURED** と明記する。

- 日付: 2026-12-11
- 対象 profile: `groth16-bls12381-rccirb2-rcg16b2`
  （`RCCIRB2`、PK `RCG16B2K`、proof `RCG16B2P` 276 B、VK `RCG16B2V`）
- 正本: [ADR-0119](../adr/ADR-0119-h3-poseidon-keyed-sponge-prf.md)
- 関連: [H3 Poseidon keyed sponge PRF](h3-poseidon-prf.md) /
  [H5 v2 benchmarks](h5-v2-benchmarks.md)

> `SETUP=development-fixed-seed-NOT-PRODUCTION`。PK/VK/proof は本番鍵ではなく、
> ceremony の成果物でもない。以下の数値はこの環境の参考記録である。

## 1. 測定環境

| 項目 | 値 |
|---|---|
| 日付（UTC） | 2026-12-11 |
| HEAD commit | `738f9567bb7ddea0db149a75acb07b5b5767be5b` |
| working tree | **dirty**（H3 関連の他担当変更と本作業の新規 example を含む。測定はこの working tree で実行） |
| toolchain | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)` |
| target | `x86_64-unknown-linux-gnu`（native） |
| CPU | AMD EPYC Processor (with IBPB)、8 vCPU、1 thread/core、KVM guest |
| memory | 23 GiB（`MemTotal` 24,604,100 kB） |
| OS | Linux `7.0.0-42-generic` x86_64（Ubuntu 24.04 base） |
| build | `--release`、`--locked --no-default-features --features groth16-bls12381-prover`、default release（opt-level 3） |
| runs / warmup | 20 / 2（setup・prove・verify の各系列） |
| setup | development fixed-seed single-party setup。**setup も 20 回計測**（1 回ではない） |
| secret material | test-only。witness は本番秘密ではない |
| security status | experimental、independent audit **NONE**、production 非承認 |

peak RSS は各 case を**別プロセス**で実行し、Linux `/proc/self/status` の
`VmHWM` を case 終了時に読んだ値である。cargo / rustc のビルド時メモリは含まない。
`VmHWM` が取得できない環境では JSON が `null` になり、本稿では NOT MEASURED とする。

p50/p95 は sample を sort し、nearest-rank
`index = round((n-1) * p)` で求めた参考値である。信頼区間ではない。
n=20 の p95 は 19 番目（2 番目に大きい値）であり、最大値ではない。

## 2. 再現コマンド

```sh
cd /application/rustcrypto-ffi

# H3 PRF 単体（別プロセスで RSS を取得）
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --example groth16_bls12381_h3_bench -- \
  --case prf --runs 20 --warmup 2 --out /tmp/opencode/h3_bench_prf.json

# T10 composite（別プロセスで RSS を取得。実行時間は約 10 分）
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --example groth16_bls12381_h3_bench -- \
  --case t10 --runs 20 --warmup 2 --out /tmp/opencode/h3_bench_t10.json
```

`--case all` も使えるが、その場合の `peak_rss_kib_at_case_end` は同一プロセスの
累積ピークになる。case 別 RSS が必要なため、本稿は `prf` / `t10` を別プロセスで
実行した。`--runs` / `--warmup` / `--out` の既定値はそれぞれ 20 / 2 / なし。
`benchmark_grade` は `runs >= 20 && warmup >= 2` のときだけ `true` になる。

保存ログ（一時領域、リポジトリ未 commit）:

- `/tmp/opencode/h3_bench_prf.json`（PRF の JSON）
- `/tmp/opencode/h3_bench_t10.json`（T10 の JSON）
- `/tmp/opencode/h3_bench_prf.stdout.json` / `/tmp/opencode/h3_bench_t10.stdout.json`
- `/tmp/opencode/h3_bench_t10.stderr.log`

## 3. 測定 circuit

### 3.1 PRF 単体

- `RCCIRB2`、public 1 / private 2。
- domain `0x2222` は回路の**固定 constant**。key `0x1111` と context `0x3333` は
  private witness。PRF 出力 `state[1]` を public 0 に `equal` で拘束する。
- public の期待値は native reference `native_prf(key, domain, context)` で計算する。
  hash 結果を witness に注入するのではなく、tag 9 gadget の出力を public に
  等値拘束している。
- builder estimated constraints: **240**
  （constant 1 + PRF `237` + `equal` 2）。回路全体の actual は **235**
  （constant 0 + constant-domain PRF 234 + equal 1）。
  PRF **gadget 単体**は witness domain で **237**、constant domain で **234**
  （最初の full round の定数畳み込み -3）。詳細は
  [h3-t10-constraints](h3-t10-constraints.md) §3.1。

### 3.2 T10 composite

`tests/groth16_bls12381_prover.rs::t10_fixture` と同一構成。

- 2 real Merkle32 memberships（各 leaf + 32 siblings + 32 directions）を
  2 public roots に拘束。
- 2 H3 PRF 出力を 2 public digests に拘束。
- u128 `bounded_sum` 2 本で `a0 + a1 == b0 + b1 == public total` を拘束。
- public 5 / private 140。
- builder estimated constraints: **21,808**。
- actual `cs.num_constraints()`: **21,212**（凍結された integration test の
  `assert_eq!(actual, 21212)` を引用。本 example は actual を再採取しない）。
- root / PRF output / key / domain / context / amount / u128 overflow / swap の
  拒否は T10 integration test が検証済み（本 example は正常系の時間のみ計測）。

### 3.3 サイズと制約（case 一覧）

| case | public | private | estimated constraints | actual constraints | 出典 |
|---|---:|---:|---:|---:|---|
| `prf` | 1 | 2 | 240 | 235（回路全体。gadget は witness domain 237 / constant domain 234） | `tests/groth16_bls12381_prover.rs` / [h3-t10-constraints](h3-t10-constraints.md) |
| `t10` | 5 | 140 | 21,808 | 21,212（回路全体） | `tests/groth16_bls12381_prover.rs` |

どちらも `MAX_CONSTRAINTS = 32,768` 以下。数値を性能のために弱めていない。

## 4. 実測結果（setup / prove / verify）

単位 ms。warmup 2 回を除外した 20 sample。p95 は上記 nearest-rank。

| case | setup p50 | setup p95 | setup mean | setup min | setup max | prove p50 | prove p95 | prove mean | prove min | prove max | verify p50 | verify p95 | verify mean | verify min | verify max |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `prf` | 113.013 | 144.389 | 110.744 | 87.155 | 148.166 | 274.650 | 323.194 | 281.186 | 247.244 | 390.614 | 7.246 | 8.374 | 7.515 | 6.304 | 13.051 |
| `t10` | 4,579.593 | 4,955.418 | 4,640.413 | 4,352.451 | 5,419.940 | 19,959.033 | 21,421.492 | 20,088.876 | 19,289.973 | 22,349.993 | 9.245 | 11.644 | 9.311 | 7.672 | 13.709 |

- 各 case 20 sample、warmup 2。setup も 20 sample。
- `prove` は呼び出しごとに caller-owned PK の checked decode を含む
  （prepared-key API は v2 に存在しない）。`verify` は proof / public input の
  decode を含む。
- 20 回すべての honest verify が status 0（`verify_all_ok = true`）。
- T10 の prove p50 は約 **20.0 s**、p95 は約 **21.4 s**。PRF 単体の prove p95 は
  約 **0.323 s**。T10 は PRF 2 本・Merkle32 2 本・u128 range/conservation を
  含むため、H5 の `merkle32_x2`（prove p95 14.714 s）より大きい。
  実行環境は並行作業の影響を受け得る。

## 5. 成果物サイズ

| case | proof bytes | VK bytes | PK bytes | circuit bytes |
|---|---:|---:|---:|---:|
| `prf` | 276 | 484 | 69,956 | 84 |
| `t10` | 276 | 676 | 6,203,284 | 836 |

- proof は両 case とも `PROOF_LEN = 276`（`RCG16B2P`）。
- VK は固定部 + `ic_count * 48`。public 1 の `prf` は 484 B、public 5 の `t10`
  は 676 B。
- `t10` の値は fixture（[H3 evidence](h3-poseidon-prf.md) §8）と一致する。
- PK は `RCG16B2K` envelope（circuit bytes・digest・hash profile id/revision を
  含む）。両 case とも `MAX_KEY_BYTES = 16 MiB` 未満。
- public / witness の生バイトは本 example の出力項目ではない。構成上は
  `prf` が public 32 B / private 64 B、`t10` が public 160 B / private 4,480 B
  （各 `Fr` 32 B）。これは導出値であり、別途計測した値ではない。

## 6. case 別 peak RSS

| case | peak RSS |
|---|---:|
| `prf` | **5,500 KiB**（約 5.4 MiB） |
| `t10` | **110,304 KiB**（約 107.7 MiB） |

- 各 case を**別プロセス**で実行した。値はそのプロセスの `VmHWM` であり、
  `cargo` / `rustc` のビルド、他 case、シェルは含まない。
- 単一プロセスで `--case all` を実行した場合は、後の case ほど前の case の
  割当を含む累積ピークになる。本稿はその値を使っていない。
- allocator の解放タイミングに依存するため、peak は「その run の上限」であり
  平均メモリではない。

## 7. 生データ（JSON）

以下は `/tmp/opencode/h3_bench_prf.json` と `/tmp/opencode/h3_bench_t10.json` の
内容を読みやすさのため 2-space indent で整形したものである。値は変更していない。

### `h3_bench_prf.json`

```json
{
  "profile": "groth16-bls12381-rccirb2-rcg16b2",
  "benchmark": "h3-prf-native-p50-p95",
  "setup": "development-fixed-seed-NOT-PRODUCTION",
  "seed_policy": "ChaCha20 ProverRng seeded per run index; reproducible, not secure",
  "case_selection": "prf",
  "runs": 20,
  "warmup": 2,
  "benchmark_grade": true,
  "rustc": "rustc 1.99.1 (58cf8f9c3 2026-10-13)",
  "target": "x86_64-linux",
  "peak_rss_kib": 5500,
  "peak_rss_source": "Linux /proc/self/status VmHWM; run each --case in its own process for a case-specific value",
  "actual_constraints_note": "T10 actual 21212 is cited from the frozen integration test; this example does not auto-record cs.num_constraints()",
  "security_note": "experimental; no independent audit; not a production approval",
  "cases": [
    {
      "name": "prf",
      "statement": "prf(domain=const 0x2222, key=private0, context=private1) == public0 (tag 9)",
      "public_inputs": 1,
      "private_inputs": 2,
      "estimated_constraints": 240,
      "actual_constraints_cited": 237,
      "actual_constraints_source": "gadget-only cs.num_constraints()=237 measured in tests/groth16_bls12381_hash.rs; whole-circuit actual NOT MEASURED",
      "circuit_bytes": 84,
      "proof_bytes": 276,
      "vk_bytes": 484,
      "pk_bytes": 69956,
      "setup_runs": 20,
      "prove_runs": 20,
      "verify_runs": 20,
      "setup_ms_p50": 113.013389,
      "setup_ms_p95": 144.388997,
      "setup_ms_mean": 110.7443818,
      "setup_ms_min": 87.154716,
      "setup_ms_max": 148.16602,
      "setup_ms_samples": [92.155249, 119.849208, 98.83601999999999, 87.154716, 114.357102, 95.03205700000001, 93.21901000000001, 103.116521, 118.04234500000001, 144.388997, 148.16602, 113.013389, 99.606775, 115.79761500000001, 100.39884, 132.250683, 104.137261, 98.41108899999999, 114.323208, 122.631531],
      "prove_ms_p50": 274.65038499999997,
      "prove_ms_p95": 323.193942,
      "prove_ms_mean": 281.1861695,
      "prove_ms_min": 247.2441,
      "prove_ms_max": 390.613728,
      "prove_ms_samples": [250.953769, 256.42173, 258.14743400000003, 286.71810800000003, 291.52623, 274.65038499999997, 323.193942, 263.10091800000004, 284.611534, 265.377889, 301.608165, 390.613728, 301.888678, 296.602895, 269.12686, 252.807731, 272.58699199999995, 255.10845500000002, 281.433847, 247.2441],
      "verify_ms_p50": 7.246415,
      "verify_ms_p95": 8.374094,
      "verify_ms_mean": 7.5151455999999985,
      "verify_ms_min": 6.3042810000000005,
      "verify_ms_max": 13.051122999999999,
      "verify_ms_samples": [6.479796, 7.536303, 6.835578999999999, 6.306885, 7.888189000000001, 7.905181000000001, 7.246415, 6.392715, 7.187735, 7.8123380000000004, 8.366299000000001, 13.051122999999999, 8.374094, 6.651706, 7.275347, 7.2439100000000005, 7.368111, 7.166475999999999, 6.3042810000000005, 6.910429],
      "verify_all_ok": true,
      "peak_rss_kib_at_case_end": 5500
    }
  ]
}
```

### `h3_bench_t10.json`

```json
{
  "profile": "groth16-bls12381-rccirb2-rcg16b2",
  "benchmark": "h3-prf-native-p50-p95",
  "setup": "development-fixed-seed-NOT-PRODUCTION",
  "seed_policy": "ChaCha20 ProverRng seeded per run index; reproducible, not secure",
  "case_selection": "t10",
  "runs": 20,
  "warmup": 2,
  "benchmark_grade": true,
  "rustc": "rustc 1.99.1 (58cf8f9c3 2026-10-13)",
  "target": "x86_64-linux",
  "peak_rss_kib": 110304,
  "peak_rss_source": "Linux /proc/self/status VmHWM; run each --case in its own process for a case-specific value",
  "actual_constraints_note": "T10 actual 21212 is cited from the frozen integration test; this example does not auto-record cs.num_constraints()",
  "security_note": "experimental; no independent audit; not a production approval",
  "cases": [
    {
      "name": "t10",
      "statement": "2 Merkle32 + 2 PRF + u128 bounded_sum 2-in/2-out conservation (5 public)",
      "public_inputs": 5,
      "private_inputs": 140,
      "estimated_constraints": 21808,
      "actual_constraints_cited": 21212,
      "actual_constraints_source": "frozen test assert assert_eq!(actual, 21212) in tests/groth16_bls12381_prover.rs; not re-recorded by this example",
      "circuit_bytes": 836,
      "proof_bytes": 276,
      "vk_bytes": 676,
      "pk_bytes": 6203284,
      "setup_runs": 20,
      "prove_runs": 20,
      "verify_runs": 20,
      "setup_ms_p50": 4579.593005,
      "setup_ms_p95": 4955.417734,
      "setup_ms_mean": 4640.412613050001,
      "setup_ms_min": 4352.450787000001,
      "setup_ms_max": 5419.939638,
      "setup_ms_samples": [4540.788829, 4907.566287, 4579.593005, 4659.009881, 4393.660766, 4502.340571999999, 4955.417734, 4384.379287, 4620.108270000001, 4829.997195, 4781.574021, 5419.939638, 4767.143726, 4426.830317, 4542.259451999999, 4352.450787000001, 4570.653303, 4585.746257000001, 4431.927411000001, 4556.8655229999995],
      "prove_ms_p50": 19959.033298000002,
      "prove_ms_p95": 21421.491742000002,
      "prove_ms_mean": 20088.875715049995,
      "prove_ms_min": 19289.97261,
      "prove_ms_max": 22349.992974,
      "prove_ms_samples": [21421.491742000002, 19524.257556999997, 19389.128120999998, 19447.497068, 19313.139804, 19289.97261, 19959.033298000002, 19391.174862, 19380.329025000003, 20834.415351, 20150.056207999998, 19547.605631, 19883.683248, 20520.468664, 20296.202192, 20845.275845, 19988.906333, 19910.292939000003, 22349.992974, 20334.590829],
      "verify_ms_p50": 9.245487,
      "verify_ms_p95": 11.643512,
      "verify_ms_mean": 9.31095015,
      "verify_ms_min": 7.672056,
      "verify_ms_max": 13.709047,
      "verify_ms_samples": [8.478627000000001, 10.429291000000001, 8.249091, 7.672056, 7.805675, 8.264429999999999, 9.708689, 8.020125, 9.576413, 9.601849000000001, 10.9606, 9.638047, 8.672169, 9.245487, 8.131241000000001, 7.898147, 8.814955, 13.709047, 9.699552, 11.643512],
      "verify_all_ok": true,
      "peak_rss_kib_at_case_end": 110304
    }
  ]
}
```

## 8. 目標値との比較

目標値は **目標であり保証ではない**。本測定は単一 native 環境・fixed seed・
20 sample であり、目標達成を宣言する根拠にはならない。

| 目標 | 本測定での状態 |
|---|---|
| desktop warm `prove` p95 <= 5 s | `prf` **MET**（p95 0.323 s）。`t10` **EXCEEDED**（p95 21.421 s、約 4.3 倍）。 |
| desktop warm `verify`（参考） | `prf` p95 8.374 ms、`t10` p95 11.644 ms。どちらも pairing を含む正常 verify。 |
| mobile <= 10 s | **NOT MEASURED**（実端末・mobile 未実行）。 |
| IC verify <= 5B instructions | **NOT MEASURED（本測定）**。既存の cross-runtime 単発値では T10 PocketIC verify が 326,844,556 instructions（約 0.33B、5B 以下）。出典は [H3 evidence](h3-poseidon-prf.md) §9。本稿の p50/p95 とは別測定である。 |

T10 の p95 が 5 s を超える事実を、制約・depth・range・canonical decoding を緩めて
解消してはならない。改善する場合は profiling、query/MSM の最適化、PK の安全な
cache/prepared handle の再導入（V2-CUTOVER の契約見直しが必要）として別途扱う。

PRF 単体は 240 estimated constraints（gadget 237）と小さく、prove p95 0.323 s は
desktop 目標内である。一方、T10 は 21,808 estimated / 21,212 actual constraints の
composite であり、prove 時間は制約数と Merkle/PRF の permutation 数にほぼ比例する。
本測定は単一環境の参考値であり、desktop 目標の達成/未達を一般化しない。

## 9. NOT MEASURED / 制約

- **WASM / Browser Worker / WASI / ICP**: NOT MEASURED（本稿は native のみ）。
  cross-runtime の単発値は [H3 evidence](h3-poseidon-prf.md) §9 を参照。
- **mobile 実端末**: NOT MEASURED。
- **mainnet ICP**: NOT MEASURED。
- **macOS arm64 / 他 CPU**: NOT MEASURED。
- **cold / warm の分離、fresh process ごとのばらつき、PK cache**: NOT MEASURED。
  warmup 後の値のみ。
- **prove の内訳**（PK decode / synthesis / MSM / FFT / serialize）: NOT MEASURED。
- **回路全体の actual constraints（PRF 単体）**: NOT MEASURED。gadget 単体の
  237 のみ引用。
- **invalid proof / wrong public の拒否コスト**: NOT MEASURED（本 example は
  正常系のみ。拒否は integration test が検証）。
- **独立監査 / Gate D**: NONE。

## 10. 非主張

- 本測定は production の性能・安全性承認ではない。
- fixed seed の development setup であり、本番鍵・ceremony の証拠ではない。
- 単一マシン・単一実行の参考値であり、desktop / mobile / ICP の目標達成を
  保証しない。他プロセス（並行作業）の影響を受け得る。
- T10 が desktop 目標を超える場合でも、暗号パラメータ、制約、Merkle depth、
  range、canonical 検査を性能のために弱めていない。
- 単一 `Fr` 出力を strict 128-bit と表示しない（generic bound 約 `2^-127.5`）。
