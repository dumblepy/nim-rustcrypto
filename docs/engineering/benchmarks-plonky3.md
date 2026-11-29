# Plonky3 transparent STARK benchmarks（Branch 91, native）

- 測定日: 2026-11-29
- host: AMD EPYC Processor (with IBPB), 8 logical CPUs, Linux x86_64
- Rust: 1.99.1, `--release`
- profile: `0x50330001` revision 1
- FRI: log_blowup 5、48 queries、query/batch/OOD PoW 16 bits
- trace: 128 rows（committed degree 8）
- prover RNG: fixed seed（再現用）。本番は OS CSPRNG。

測定コマンド:

```sh
cd rustcrypto-ffi
cargo run --release --features plonky3 --example plonky3_bench
```

prove は 3 回の median、verify は 5 回の median。cold/warm の区別はせず、
同一プロセス内の 2 回目以降を含む。ICP instructions、browser、WASM 実行時間は
**未測定**であり、native 時間から外挿しない。

## 1. Native 実測

| case | AIR | proof bytes | prove ms | verify ms | verify |
|---|---:|---:|---:|---:|---|
| P0 preimage | 1 | 376,607 | 2,907.4 | 28.0 | true |
| P1 u128 gadget | 5 | 441,967 | 3,073.2 | 26.4 | true |
| P4 Merkle ×2 | 3 | 572,119 | 4,110.4 | 37.2 | true |
| P5 composite | 4 | 903,703 | 6,647.9 | 72.6 | true |

P3（1-path Merkle）は同じ 2-lane AIR の片 lane を未使用にして表現できるが、
独立した最適化 AIR は未実装。P2（secret hash chain）は preimage AIR の
単一 hash のみで、複数 arity/chain の独立 AIR は未提供。

## 1.1 WASI / wasm32 runtime smoke

`ci/test_plonky3.sh` は fixture を実際に wasm で検証する。

| host | target | 操作 | 時間 |
|---|---|---|---:|
| Node 24 WASI | `wasm32-wasip1` | P0 verify | 102 ms |
| Node 24 WebAssembly + wasm-bindgen | `wasm32-unknown-unknown` | P0 verify | 53 ms |
| Node 24 WebAssembly + wasm-bindgen | `wasm32-unknown-unknown` | P0 prove（entropy あり） | 4.1 s |

これらは Node ホストでの wasm 実行であり、実ブラウザ・Worker・スマートフォン
WebView の測定ではない。WASI は ICP 実測の代替にしない。

## 2. Halo2 IPA（branch 88）との比較

branch 88 の値は `docs/engineering/benchmarks-branch88.md` と
`docs/engineering/ic-range-lookup-branch88.md` の記録（ICP instructions）で、
本測定とは環境・statement・security が異なる。参考値として分離する。

| 項目 | Halo2 IPA u128 Lookup k=8 | Halo2 IPA 2-path k=13 | Plonky3 P5 |
|---|---:|---:|---:|
| proof | 4,364 B | 7,072 B (packed) | 888,887 B |
| PK / 配布 | 550,202 B | 12,191,534 B | 0（透明） |
| ICP warm verify | 719,411,260 inst | 約7.3B inst | 未測定 |
| native prove | — | — | 6,648 ms |

- Plonky3 は PK/SRS 配布が不要で、proof に公開前処理を含まない。
- 一方で proof が約 200 倍大きく、ICP ingress（2,000 cycles/byte 参考）だけで
  P5 は約 1.78B cycles 相当になる。verify instructions 単独で採否を決めない。
- Halo2 IPA の proof は BN254、Plonky3 は Goldilocks/Poseidon2 で、
  同じバイト列・同じ proof の互換性はない。hash security は別に評価する。

## 3. Branch 91 の目標に対する結果

| 指標 | Deposit 目標 | Transfer/Withdraw 目標 | 本実測 | 判定 |
|---|---:|---:|---:|---|
| Browser prove median | ≤300 ms | ≤1 s | 未測定 | 未達/未測定 |
| ICP verify instructions | ≤200M | ≤500M | 未測定 | 未達/未測定 |
| raw proof 理想 | ≤32 KiB | ≤128 KiB | 376,607–903,703 bytes | 未達 |
| raw proof 暫定 | ≤128 KiB | ≤512 KiB | P5 903,703 bytes | 未達 |
| 配布 | 秘密PK/SRS不要 | 同左 | 透明 | 達成 |

proof サイズの主因は、hiding FRI の query 数（48）と、hiding された trace の
全列 opening（P0 で約 377 列 × 48 query × 8 bytes）である。query を減らすと
proven security が 128-bit を下回るため、今回のパラメータでは 32/128 KiB は
達成できない。128-bit を維持したまま proof を小さくするには、より大きな
拡大体・別 PCS・recursive compression などの別設計が必要で、本 branch の
範囲外とする。

## 4. 再現性と制限

- 同じ seed の proof は同一バイト列になる。異なる seed の proof は異なるが、
  同じ public values で verify できる（native/Nim テスト）。
- 本測定は native のみ。WASI/Node wasm の smoke は別節に記録する。
  実ブラウザ測定と PocketIC/ICP 環境固有計測は本 branch のスコープ外。
- 最大 trace 長の worst-case invalid proof、peak memory、cold start、
  upgrade 時間は未測定。
- 独立監査前の experimental 値であり、本番採用の判断資料ではない。
