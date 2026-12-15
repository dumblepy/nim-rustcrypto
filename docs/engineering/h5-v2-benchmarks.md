# H5 資源上限・性能 実測 — Groth16 / BLS12-381 v2（native, development fixed seed）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental benchmark**。production の性能承認ではない。独立監査は
**NONE**。単一マシン・単一実行であり、他 machine / target / circuit へ一般化しない。

対象 profile: `groth16-bls12381-rccirb2-rcg16b2`
（`RCCIRB2`、`RCG16B2K` PK、`RCG16B2P` proof 276 B、`RCG16B2V` VK、codec/profile version 2）。

> `SETUP=development-fixed-seed-NOT-PRODUCTION`。PK/VK/proof は本番鍵ではなく、
> ceremony の成果物でもない。以下の数値はこの環境の参考記録である。

---

## 1. 測定環境

| 項目 | 値 |
|---|---|
| 日付 | 2026-12-11 |
| HEAD commit | `60ac8292bc2ff08796ef2bf8bb6796e1177abf33` |
| working tree | **dirty**（v2 cutover 作業中の未コミット変更を含む。測定はこの working tree で実行） |
| 測定対象ファイル | `rustcrypto-ffi/examples/groth16_bls12381_bench.rs`（本作業で 4 case に拡張） |
| toolchain | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)` |
| target | `x86_64-unknown-linux-gnu`（native） |
| CPU | AMD EPYC Processor (with IBPB)、8 vCPU、1 thread/core、KVM guest |
| memory | 23 GiB（測定時空き約 6 GiB） |
| OS | Linux `7.0.0-42-generic`（Ubuntu 24.04 base） |
| build | `--release`、`--locked --no-default-features --features groth16-bls12381-prover`、default release（opt-level 3、LTO 無効）、package の `codegen-units = 1024` |
| runs / warmup | 20 / 2（setup・prove・verify の各系列） |
| cold / warm 分離 | なし（warmup 後の値のみ） |
| setup | development fixed-seed single-party setup |
| security status | experimental、independent audit **NONE**、production 非承認 |

`/usr/bin/time` が環境に無いため、peak RSS は Python の
`resource.getrusage(RUSAGE_CHILDREN).ru_maxrss` で子プロセス（cargo → bench）の
最大値を取得した。プロセス全体のピークであり、case 別の分離値ではない。

## 2. 再現コマンド

```sh
cd /application/rustcrypto-ffi
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --example groth16_bls12381_bench -- 20
```

runs は第 1 引数。`runs < 20` は smoke とみなし example が拒否する。
CLI 仕様（`-- <runs>`）は従来どおりで、ライブラリの公開 API は変更していない。
example の出力は単一 JSON オブジェクトで、v2 の 4 case を `cases` 配列に持つ。

保存ログ（一時領域、リポジトリ未 commit）:

- `/tmp/opencode/h5v2/bench-v2.json`（stdout の JSON）
- `/tmp/opencode/h5v2/bench-v2.measure.log`（実行ログ・wall time・peak RSS）

## 3. 測定 circuit

すべて canonical `RCCIRB2` builder で構築。公開入力は各 case の public のみで、
witness は native helper（`native_poseidon` / `native_merkle_root32`）で作った
正しい値。direction は 0/1 の witness で、R1CS 内で booleanity を拘束する。

| case | statement | public | private | constraints（builder cost） | circuit bytes |
|---|---|---:|---:|---:|---:|
| `arithmetic` | `bounded_sum(values, 64)` + equality（hash-free synthetic） | 1 | 4 | 6,155 | 180 |
| `poseidon` | `poseidon([priv0, priv1]) == pub0`（tag 7、arity 2） | 1 | 2 | 236 | 44 |
| `merkle32` | `merkle_root32(leaf, 32 siblings, 32 directions) == pub0`（tag 8） | 1 | 65 | 7,586 | 296 |
| `merkle32_x2` | 独立な depth-32 Merkle path 2 本、各 root == 各 public（2-path composite） | 2 | 130 | 15,172 | 572 |

`constraints` は builder の保守的 cost（`Circuit::estimated_constraints`）。
gadget 単体の実測は `tests/groth16_bls12381_prover.rs` で Poseidon **234**、
Merkle32 **7,584**（`cs.num_constraints()`、equal を含まない）。case 合計は
これらの cost に `equal`（各 2）等を加えた値であり、**synthesis 後の実数を
case ごとに採取した値ではない**。`MAX_CONSTRAINTS = 32,768` 内に収まる
（最大の `merkle32_x2` でも 15,172）。

`merkle32_x2` は 2 Merkle32 path の合成であり、H5 の完全な composite
（2 PRF + u128 2-in/2-out value conservation）ではない。PRF は product IR に
未統合（ADR-0117 参照）のため、本測定に含めていない。

## 4. 実測結果（setup / prove / verify）

単位 ms。warmup 2 回を除外した 20 sample。p95 は丸め index
（`round((n-1)*0.95)`）による参考値で、信頼区間ではない。

| case | setup p50 | setup p95 | setup mean | prove p50 | prove p95 | prove mean | verify p50 | verify p95 | verify mean |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `arithmetic` | 1,865.248 | 2,462.990 | 1,666.962 | 4,193.389 | 5,067.589 | 4,298.082 | 8.671 | 11.266 | 8.390 |
| `poseidon` | 98.666 | 216.706 | 119.035 | 288.008 | 400.587 | 308.358 | 7.284 | 16.325 | 8.556 |
| `merkle32` | 2,022.625 | 2,316.691 | 1,982.230 | 7,213.804 | 7,815.010 | 7,281.495 | 6.870 | 8.385 | 7.121 |
| `merkle32_x2` | 3,101.708 | 3,421.055 | 3,145.646 | 14,223.228 | 14,714.421 | 14,295.523 | 7.513 | 10.051 | 7.848 |

`prove` は呼び出しごとに caller-owned PK の checked decode を含む
（V2-CUTOVER で prepared-key API は削除済み。`prepare` / `prove_prepared` は
v2 の公開経路に存在しない）。`verify` は proof / public input の decode を含む。

## 5. 成果物サイズ

| case | proof bytes | VK bytes | PK bytes | circuit bytes |
|---|---:|---:|---:|---:|
| `arithmetic` | 276 | 484 | 1,250,660 | 180 |
| `poseidon` | 276 | 484 | 69,916 | 44 |
| `merkle32` | 276 | 484 | 2,222,536 | 296 |
| `merkle32_x2` | 276 | 532 | 4,444,348 | 572 |

- proof は全 case で `PROOF_LEN = 276`（`RCG16B2P`）。
- VK は固定部 388 B + `ic_count * 48`。public 1 で 484 B、public 2 で 532 B。
- PK は `RCG16B2K` envelope（circuit bytes・digest・hash profile id/revision を
  含む）。全 case で `MAX_KEY_BYTES = 16 MiB` 未満。

## 6. peak RSS と実行時間

| 項目 | 値 |
|---|---:|
| wall time（cargo の build lock 待ち約 53 s を含む） | 786.711 s |
| user time（子プロセス合計） | 699.007 s |
| sys time | 0.658 s |
| peak RSS（プロセス全体、`RUSAGE_CHILDREN`） | 83,344 KiB（約 81.4 MiB） |

peak RSS は 4 case を通したプロセスの最大値であり、case 別の内訳は
**NOT MEASURED**。setup の一時割当を含むが、allocator の解放タイミングに依存する。

## 7. invalid 入力の拒否（20 回ずつ）

| case | tampered proof の status | 全 20 回拒否 | tampered verify p50 / p95 (ms) | wrong public の status | 全 20 回拒否 | wrong-public verify p50 / p95 (ms) |
|---|---|---:|---:|---|---:|---:|
| `arithmetic` | 21 `INVALID_CURVE_POINT` | yes | 2.375 / 2.440 | 8 `VERIFICATION_FAILED` | yes | 8.696 / 8.753 |
| `poseidon` | 21 `INVALID_CURVE_POINT` | yes | 1.846 / 2.352 | 8 `VERIFICATION_FAILED` | yes | 9.266 / 15.076 |
| `merkle32` | 21 `INVALID_CURVE_POINT` | yes | 1.836 / 1.864 | 8 `VERIFICATION_FAILED` | yes | 7.782 / 7.989 |
| `merkle32_x2` | 21 `INVALID_CURVE_POINT` | yes | 1.739 / 1.852 | 8 `VERIFICATION_FAILED` | yes | 8.108 / 9.845 |

- tampered proof は proof 末尾 1 byte（C の G1 compressed 表現）を反転した。
  拒否は point の decode/validation 段階で起きるため、pairing まで到達しない。
  したがってこの値は「不正 proof の decode 拒否コスト」であり、pairing を含む
  検証コストではない。
- wrong public は canonical なまま 1 byte を反転した値で、pairing 方程式まで
  到達して `VERIFICATION_FAILED (8)` になる。こちらの値が full verify に近い。
- どちらも部分的な proof / secret を返さず fail closed。

## 8. 生データ（JSON）

```json
{
  "profile": "groth16-bls12381-rccirb2-rcg16b2",
  "setup": "development-fixed-seed-NOT-PRODUCTION",
  "runs": 20,
  "warmup": 2,
  "rustc": "rustc 1.99.1 (58cf8f9c3 2026-10-13)",
  "icp_instructions": "261272556 (PocketIC, square fixture)",
  "mobile": "NOT MEASURED",
  "security_note": "experimental; no independent audit; not a production approval",
  "cases": [
    {
      "name": "arithmetic",
      "statement": "bounded_sum(values, 64) + equality (hash-free synthetic)",
      "public_inputs": 1,
      "private_inputs": 4,
      "constraints": 6155,
      "circuit_bytes": 180,
      "proof_bytes": 276,
      "vk_bytes": 484,
      "pk_bytes": 1250660,
      "setup_ms_p50": 1865.2478050000002,
      "setup_ms_p95": 2462.990078,
      "setup_ms_mean": 1666.9621245500002,
      "prove_ms_p50": 4193.389305000001,
      "prove_ms_p95": 5067.589119,
      "prove_ms_mean": 4298.08217275,
      "verify_ms_p50": 8.671438,
      "verify_ms_p95": 11.266081000000002,
      "verify_ms_mean": 8.390152650000001,
      "invalid_status": 21,
      "invalid_rejected": true,
      "invalid_verify_ms_p50": 2.374793,
      "invalid_verify_ms_p95": 2.439593,
      "invalid_verify_ms_mean": 2.378626,
      "wrong_public_status": 8,
      "wrong_public_rejected": true,
      "wrong_public_verify_ms_p50": 8.695954,
      "wrong_public_verify_ms_p95": 8.753051,
      "wrong_public_verify_ms_mean": 8.546575999999998
    },
    {
      "name": "poseidon",
      "statement": "poseidon([private0, private1]) == public0 (arity 2)",
      "public_inputs": 1,
      "private_inputs": 2,
      "constraints": 236,
      "circuit_bytes": 44,
      "proof_bytes": 276,
      "vk_bytes": 484,
      "pk_bytes": 69916,
      "setup_ms_p50": 98.666012,
      "setup_ms_p95": 216.70635199999998,
      "setup_ms_mean": 119.0354156,
      "prove_ms_p50": 288.008396,
      "prove_ms_p95": 400.587056,
      "prove_ms_mean": 308.3577756,
      "verify_ms_p50": 7.2843350000000004,
      "verify_ms_p95": 16.325221,
      "verify_ms_mean": 8.555738000000002,
      "invalid_status": 21,
      "invalid_rejected": true,
      "invalid_verify_ms_p50": 1.845777,
      "invalid_verify_ms_p95": 2.35202,
      "invalid_verify_ms_mean": 1.9226340499999999,
      "wrong_public_status": 8,
      "wrong_public_rejected": true,
      "wrong_public_verify_ms_p50": 9.265745,
      "wrong_public_verify_ms_p95": 15.076103999999999,
      "wrong_public_verify_ms_mean": 10.620214999999998
    },
    {
      "name": "merkle32",
      "statement": "merkle_root32(leaf, 32 siblings, 32 directions) == public0",
      "public_inputs": 1,
      "private_inputs": 65,
      "constraints": 7586,
      "circuit_bytes": 296,
      "proof_bytes": 276,
      "vk_bytes": 484,
      "pk_bytes": 2222536,
      "setup_ms_p50": 2022.624729,
      "setup_ms_p95": 2316.691467,
      "setup_ms_mean": 1982.2302395999995,
      "prove_ms_p50": 7213.803593,
      "prove_ms_p95": 7815.010346,
      "prove_ms_mean": 7281.4948771,
      "verify_ms_p50": 6.870093,
      "verify_ms_p95": 8.384921,
      "verify_ms_mean": 7.1214397500000005,
      "invalid_status": 21,
      "invalid_rejected": true,
      "invalid_verify_ms_p50": 1.835859,
      "invalid_verify_ms_p95": 1.86355,
      "invalid_verify_ms_mean": 1.8350320999999998,
      "wrong_public_status": 8,
      "wrong_public_rejected": true,
      "wrong_public_verify_ms_p50": 7.7820290000000005,
      "wrong_public_verify_ms_p95": 7.988745000000001,
      "wrong_public_verify_ms_mean": 7.805933749999999
    },
    {
      "name": "merkle32_x2",
      "statement": "two depth-32 Merkle paths, each root == its public input",
      "public_inputs": 2,
      "private_inputs": 130,
      "constraints": 15172,
      "circuit_bytes": 572,
      "proof_bytes": 276,
      "vk_bytes": 532,
      "pk_bytes": 4444348,
      "setup_ms_p50": 3101.707557,
      "setup_ms_p95": 3421.055257,
      "setup_ms_mean": 3145.646476949999,
      "prove_ms_p50": 14223.228379,
      "prove_ms_p95": 14714.42143,
      "prove_ms_mean": 14295.522962400002,
      "verify_ms_p50": 7.51328,
      "verify_ms_p95": 10.051276,
      "verify_ms_mean": 7.8482309,
      "invalid_status": 21,
      "invalid_rejected": true,
      "invalid_verify_ms_p50": 1.739339,
      "invalid_verify_ms_p95": 1.852409,
      "invalid_verify_ms_mean": 1.7386345000000003,
      "wrong_public_status": 8,
      "wrong_public_rejected": true,
      "wrong_public_verify_ms_p50": 8.107797,
      "wrong_public_verify_ms_p95": 9.845162,
      "wrong_public_verify_ms_mean": 8.22551165
    }
  ]
}
```

## 9. 目標値との比較

目標値は **目標であり保証ではない**。本測定は単一 native 環境・fixed seed・
20 sample であり、目標達成を宣言する根拠にはならない。

| 目標 | 本測定での状態 |
|---|---|
| desktop warm `prove` p95 <= 5 s | `poseidon` **MET**（0.401 s）。`arithmetic` **EXCEEDED**（5.068 s）、`merkle32` **EXCEEDED**（7.815 s）、`merkle32_x2` **EXCEEDED**（14.714 s）。 |
| mobile <= 10 s | **NOT MEASURED**（実端末・mobile 未実行） |
| IC verify <= 5B instructions | **達成（v2 fixture）**: PocketIC で **261,272,556 instructions**（約 0.26B、5B 以下）。これは `ci/test_groth16_bls12381_web.sh` の square fixture（公開入力 1）の値であり、Merkle32 等の大きい circuit の値ではない。 |

V2-CUTOVER で prepared-key API は削除された。旧 v1 の `prove_prepared`
p95 0.478 s（下記参考値）は v2 の公開 API では利用できず、本表の比較対象外である。
Merkle32 / 2-path composite の p95 が 5 s を超える事実は、制約・depth・
canonical decoding を緩めて解消してはならない。改善する場合は profiling、
query/MSM の最適化、API 設計（prepared handle を再導入するなら V2-CUTOVER の
契約見直しが必要）として別途扱う。

## 10. 旧 v1 値（参考。v2 の実測と混同しない）

出典: [`groth16-bls12381-benchmark.md`](groth16-bls12381-benchmark.md)
（2026-12-09、v1 `RCG16B1P`/`RCG16B1K`、別 run）。

| 項目 | v1 参考値 |
|---|---:|
| circuit | public 1 + private 4、`bounded_sum(..., 64)` + equality |
| setup | 2,237.793 ms（単発） |
| prove（bytes API）p50 / p95 | 6,549.865 / 10,042.174 ms |
| verify p50 / p95 | 10.866 / 27.827 ms |
| prepared-key: setup / prepare / prove_prepared p50 / p95 | 1,028.550 / 3,307.351 / 389.379 / 477.589 ms |
| proof / VK / PK bytes | 276 / 484 / 1,250,642 |

これらは v1 の別測定であり、本稿の v2 値と同一視しない。特に
`prove_prepared` は v2 に存在しない API の値である。

## 11. NOT MEASURED / 残課題

- **ICP heap / cycles**: NOT MEASURED（instructions は PocketIC で
  261,272,556 を実測。heap/cycles は未取得）。
- **Browser Worker / WASM runtime / Node / WASI**: `ci/test_groth16_bls12381_web.sh`
  で Node WASM、Chromium 158 Worker、WASI、PocketIC の verify を実測済み。
  本稿の p50/p95 は native のみで、WASM の prove 性能は未測定。
- **mobile 実端末**: NOT MEASURED。
- **cold / warm の分離、fresh process、PK cache 有無**: NOT MEASURED。
- **case 別 peak RSS**: NOT MEASURED（プロセス全体のピークのみ）。
- **synthesis 後の case 別 `cs.num_constraints()`**: NOT MEASURED（本稿の
  `constraints` は builder cost。gadget 単体の 234 / 7,584 は test で実測済み）。
- **prove の内訳**（PK decode / synthesis / MSM / FFT / serialize）: NOT MEASURED。
- **H5 完全 composite**（2 Merkle32 + 2 PRF + u128 2-in/2-out value conservation）:
  単一 proof の T10 として実装・検証済み。constraints は estimated 21,808 /
  actual 21,212（<= 32,768）。PRF は ADR-0119 の keyed sponge（237 constraints）。
  cross-runtime は Node WASM prove 72,404 ms、Chromium Worker 71,135/69,432 ms、
  PocketIC 326,844,556 instructions。native p50/p95 は PRF prove p95 323.194 ms、
  T10 prove p95 21,421.492 ms、T10 peak RSS 110,304 KiB
  （[H3 benchmark](h3-prf-benchmarks.md)）。**WASM/Worker の p50/p95 は NOT MEASURED**
  （単発〜2 サンプル）。詳細は [H3 evidence](h3-poseidon-prf.md)。
- **macOS arm64 / 他 CPU**: NOT MEASURED。
- **独立監査 / Gate D**: NONE。

## 12. 非主張

- 本測定は production の性能・安全性承認ではない。
- fixed seed の development setup であり、本番鍵・ceremony の証拠ではない。
- 単一マシンの参考値であり、desktop / mobile / ICP の目標達成を保証しない。
- 暗号パラメータ、制約、Merkle depth、range、canonical 検査を性能のために
  弱めていない。
