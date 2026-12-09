# Groth16 / BLS12-381 開発環境ベンチマーク（native, fixed seed）

状態: **development benchmark**。production の性能承認ではない。独立監査は
**NONE**。測定は単一マシン・単一実行であり、hardware model は記録していない。

対象 profile: `groth16-bls12381-rccirb1-rcg16b1`
（codec v1、profile id 1、`RCCIRB1`、arkworks checked compressed）。

> この測定は `SETUP=development-fixed-seed-NOT-PRODUCTION` の fixture を使う。
> proof / VK / PK は本番鍵ではなく、ceremony の成果物でもない。数値はこの環境の
> 参考記録であり、他 machine / target / circuit へ一般化しない。

## 1. 測定条件

| 項目 | 値 |
|---|---|
| 日付 | 2026-12-09 |
| command | `bash ci/bench_groth16_bls12381.sh /tmp/opencode/groth16-bls12381-bench.json 20` |
| target | Linux x86_64（native） |
| build | Rust release、`--no-default-features --features groth16-bls12381-prover` |
| rustc | 1.99.1 |
| hardware model | **NOT RECORDED** |
| runs | 20 |
| warmup | 2 |
| cold / warm 分離 | なし（warmup 後の値のみ） |
| setup | `development-fixed-seed-NOT-PRODUCTION` |
| circuit | public 1 + private 4。`boundedSum(values, 64)` + equality（range-u64 value conservation synthetic） |
| security status | experimental、independent audit **NONE**、production 非承認 |

実体の benchmark は `rustcrypto-ffi/examples/groth16_bls12381_bench.rs`。
`ci/bench_groth16_bls12381.sh` は release build でこの example を実行する。

## 2. Evidence table（CSV-style）

```csv
metric,value,unit,notes
setup_ms,2237.793014,ms,development fixed-seed single-party setup
prove_ms_p50,6549.864543,ms,warmup excluded; 20 samples
prove_ms_p95,10042.174438,ms,warmup excluded; rounded index from 20 samples
prove_ms_mean,6867.861647,ms,warmup excluded; 20 samples
verify_ms_p50,10.865597,ms,includes proof/public-input decode
verify_ms_p95,27.826618,ms,warmup excluded; rounded index from 20 samples
verify_ms_mean,13.622206,ms,warmup excluded; 20 samples
proof_bytes,276,bytes,RCG16B1P envelope
vk_bytes,484,bytes,388 + 2 * 48 (ic_count = 2)
pk_bytes,1250642,bytes,RCG16B1K envelope
```

JSON-style record:

```json
{
  "profile": "groth16-bls12381-rccirb1-rcg16b1",
  "setup": "development-fixed-seed-NOT-PRODUCTION",
  "target": "linux-x86_64",
  "rustc": "1.99.1",
  "hardware_model": "NOT RECORDED",
  "runs": 20,
  "warmup": 2,
  "cold_warm_separated": false,
  "circuit": {
    "public_inputs": 1,
    "private_inputs": 4,
    "statement": "boundedSum(values, 64) + equality (range-u64 value conservation synthetic)"
  },
  "setup_ms": 2237.793014,
  "prove_ms": {
    "p50": 6549.864543,
    "p95": 10042.174438,
    "mean": 6867.861647
  },
  "verify_ms": {
    "p50": 10.865597,
    "p95": 27.826618,
    "mean": 13.622206
  },
  "proof_bytes": 276,
  "vk_bytes": 484,
  "pk_bytes": 1250642,
  "icp_instructions": "MEASURED in separate G2 smokes (261,265,498 and 261,269,233; see section 4)",
  "icp_heap": "wasm linear memory high-water 1310720 bytes (separate G2 smoke)",
  "icp_cycles": "268,824,298 and 268,828,033 update cycles debited (separate G2 smokes; includes fees)",
  "browser_node_wasi": "MEASURED in a separate G2 smoke (see section 5)",
  "mobile": "NOT MEASURED"
}
```

## 3. Target status

| 目標 | 状態 |
|---|---|
| desktop warm p95 `prove` <= 5 s | **EXCEEDED**（この synthetic circuit では p95 10.042 s） |
| mobile | **NOT MEASURED** |
| ICP instructions / heap / cycles | **MEASURED**（別 run の G2 smoke。verifier 261,265,498–261,274,383 instructions（3 run）、update cycles debited 268,824,298–268,833,183（3 run）、wasm memory high-water 1,310,720 bytes。mainnet quote ではない） |
| browser / Node / WASI | **MEASURED**（別 run の G2 smoke。Chromium 158.0.8127.18 / Node v24.22.1。詳細は section 5） |
| mobile | **NOT MEASURED** |

warmup を 2 回行っているが、cold / warm を分離した測定ではない。ここでの
p50 / p95 は「warmup を除いた 20 sample」の値であり、厳密な warm steady-state
を保証しない。desktop target の超過はこの測定条件に対する事実であり、
security 制約を緩めて目標に合わせることはしない。

## 4. G2 cross-target smoke（別 run、回路と PK が異なる）

`bash ci/test_groth16_bls12381_web.sh` を実行した。これは section 1–4 の
4-private range-u64 circuit ではなく、committed fixture の 1-public /
1-private square circuit（test-only PK 1,654 bytes、VK 484 bytes、proof 276
bytes）を使う。したがって section 2 の native 数値と直接比較しない。

| 項目 | 値 | 備考 |
|---|---|---|
| Chromium | 158.0.8127.18 | single-thread Browser Worker、`crossOriginIsolated=false`、`SharedArrayBuffer=false` |
| Node | v24.22.1 | WASI は experimental warning あり |
| browser `prove` | 73.10–137.70 ms（1回目）/ 51.70–57.50 ms（2回目、3 run） | 同一 Worker で proofs は異なる（fresh entropy） |
| browser negative checks | PASS | bad witness / entropy failure を拒否、witness zeroize 確認 |
| Node `prove` | 86.51–110.04 ms、peak RSS 57,452–70,756 KiB（3 run） | WASI verifier で proof を検証 |
| WASI verify | 40.34–47.64 ms（Node driver）/ 46.77–55.68 ms（browser driver、3 run） | ICP instruction ではない |
| wasm linear memory high-water | 1,310,720 bytes | browser / ICP / Node で同じ値 |
| PocketIC runtime | `@dfinity/pic` 0.25.0 | local PocketIC update |
| ICP verifier instructions | 261,265,498–261,274,383（3 run） | 5B design target 内（この smoke のみ） |
| ICP update cycles debited | 268,824,298–268,833,183（3 run） | ingress/execution fees を含む。mainnet quote ではない |
| ICP negative checks | PASS | malformed / tampered を拒否 |

この smoke は **単一 machine・single run** であり、p50/p95 の統計測定ではない。
browser / ICP の数値を native の p95 目標へ読み替えない。mobile は
**NOT MEASURED**。独立監査は引き続き **NONE**。

## 5. 考察（仮説。proven ではない）

prover の C ABI は `prove` 呼び出しごとに caller-owned の proving key を
parse / checked decode する。BLS12-381 の compressed point は on-curve /
subgroup 検査を含み、1,250,642 bytes の PK では query point の再 decode が
相対的に大きな固定コストになり得る。

これは **仮説** であり、profiling で確認していない。`prove` 全体に含まれる
要素（PK parse、circuit parse、R1CS synthesis、MSM / FFT、乱数、proof
serialize）の内訳は **NOT MEASURED**。

必要な follow-up:

- `prove` を PK parse / circuit synthesis / MSM / FFT / serialize に分けた
  profiling（CPU profile、区間計測）。
- 同一 PK を繰り返す workload での decode コストの分離。
- cached / opaque key-handle API の設計評価。**本ブランチでは未実装**であり、
  実装する場合も checked decode、承認済み鍵の同一性、handle の寿命・所有権・
  zeroization を維持する。
- cold / warm、fresh process、PK cache 有無の比較。
- native 以外（browser / WASI / ICP / mobile）の実測。

性能を理由に subgroup 検査、canonical encoding 検査、digest binding、
public-input binding を省略しない。

## 6. 再現性と限界

- 単一 machine・単一 run。hardware model、CPU governor、負荷、メモリ、
  コンテナ条件は **NOT RECORDED**。
- 20 sample のみ。p95 は丸め index による参考値であり、統計的な信頼区間を
  主張しない。
- fixed seed の開発用 fixture。本番鍵・ceremony・実回路の性能ではない。
- `proof_bytes` / `vk_bytes` / `pk_bytes` はこの circuit / key の値であり、
  回路規模を変えれば変わる。
- 結果 JSON の保存先 `/tmp/opencode/groth16-bls12381-bench.json` は一時領域で
  あり、リポジトリへ commit していない。
- 他 machine、他 target、他 circuit の数値と直接比較しない。native の時間を
  browser / WASM / ICP / mobile に換算しない。
- 独立監査は **NONE**。本測定は production 承認の根拠にならない。

## 7. 実行コマンド

```sh
cd /application
bash ci/bench_groth16_bls12381.sh /tmp/opencode/groth16-bls12381-bench.json 20
```

script が実行する本体（参考）:

```sh
cd /application/rustcrypto-ffi
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --example groth16_bls12381_bench -- 20
```

## 8. NOT MEASURED 一覧

- mobile（実端末）
- browser Worker / Node / WASI / ICP の p50/p95（3 run 程度の smoke のみ。
  section 4 の値は統計測定ではない）
- cold / warm の分離、fresh process、PK cache 有無
- PK parse / synthesis / MSM / FFT / serialize の内訳
- native の peak memory、binary / WASM / archive size（browser/ICP の wasm
  linear memory high-water は section 4 に記録）
- 他 circuit（cubic、Merkle32、2-in/2-out composite など）の性能
- 独立監査、第三者レビュー
- 本番 ceremony / 承認済み鍵 provenance

## 関連

- [ADR-0110: Groth16/BLS12-381 experimental profile](../adr/ADR-0110-groth16-bls12381.md)
- [verifier API / wire](../groth16-bls12381.md)
- [prover / circuit IR](../groth16-bls12381-prover.md)
- [dependency / ABI / fixture inventory](groth16-bls12381-inventory.md)
- [security review checklist（未実施）](groth16-bls12381-security-review.md)
- [snarkjs/Circom 外部実装ベクトル](groth16-bls12381-snarkjs-vector.md)
