# Engineering records

実装時点の最終計測と考察のアーカイブ。公開 API の正規ドキュメントではない。

> **0.4.0 Stage C 注記:** 過去の記録にある「default `full` は BN254 を含む」
> 「34 archives」「327 passed（default full）」等は当時の履歴値である。0.4.0 では
> `full` / 標準 bundle から BN254 9 archive を除外し、legacy / field-only は明示 opt-in
> である。現行の Stage C 実装と検証結果は
> [migration-priority-evidence.md](migration-priority-evidence.md) の §4h を参照する。

- 正規の暗号プリミティブ／プロトコルドキュメントは [`../README.md`](../README.md)
- Halo2 IPA の正規 API は [`../halo2-ipa.md`](../halo2-ipa.md)
- Halo2 KZG は [`../halo2-kzg.md`](../halo2-kzg.md)

## 読む順序

1. **性能の全体像**
   [`halo2-ipa-performance.md`](halo2-ipa-performance.md)
   Params artifact・Poseidon2 17列/packed・Range Lookup・Browser/WASM・MSM の
   最終結果と考察。

2. **ICP の実測**
   [`ic-performance.md`](ic-performance.md)
   PocketIC の cold/warm、複合回路、Range Lookup、k scaling、wasm、負例、
   目標未達の分析。

3. **安全性・非回帰**
   [`security-and-regression.md`](security-and-regression.md)
   内部レビュー、VK pinning、verify-only、既存方式の回帰、未監査範囲。

4. **Bulletproofs R1CS native/WASI**
   [`benchmarks-bulletproofs-r1cs.md`](benchmarks-bulletproofs-r1cs.md)
   single profile の gadget / u128 composite、capacity sweep、Node/Worker/WASI、
   ICP `not_run` の記録。

5. **Plonky3 native/WASI**
   [`benchmarks-plonky3.md`](benchmarks-plonky3.md)
   hiding FRI の全 AIR native 測定、WASI/Node wasm smoke、parameter sweep、
   目標未達の分析。
   [`plonky3-constraint-coverage.md`](plonky3-constraint-coverage.md)
   9 AIR の制約カバレッジと直接 `check_constraints` テスト。
   [`plonky3-adoption-review.md`](plonky3-adoption-review.md)
   experimental 判定、実測、制限、引き渡し条件。

6. **leanEthereum post-quantum**
   [`benchmarks-lean-pq-106.md`](benchmarks-lean-pq-106.md)
   leanSPHINCS / leanXMSS の keygen/sign/verify、leanVM aggregate 1/16/128/512、
   proof bytes、peak RSS、archive/executable サイズ。実験的・opt-in。
   [`lean-pq-review.md`](lean-pq-review.md)
   内部レビュー、状態安全性、既知の制約、第三者監査ではないことの明記。

7. **その他**
   [`misc/groth16-prover-validation.md`](misc/groth16-prover-validation.md)
   Groth16 prover の実装検証記録。

## 注意

- 数値は記録時点のもので、現在の HEAD で再現する保証はない。
- native 時間、Browser 時間、WASM 時間、ICP instructions/cycles は
  相互換算できない。
- 単発 run の数値が多く、median/p95 は限定的。
- 監査記録は内部レビューであり、第三者監査ではない。
