# Engineering records

実装時点の最終計測と考察のアーカイブ。公開 API の正規ドキュメントではない。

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

6. **その他**
   [`misc/groth16-prover-validation.md`](misc/groth16-prover-validation.md)
   Groth16 prover の実装検証記録。

## 注意

- 数値は記録時点のもので、現在の HEAD で再現する保証はない。
- native 時間、Browser 時間、WASM 時間、ICP instructions/cycles は
  相互換算できない。
- 単発 run の数値が多く、median/p95 は限定的。
- 監査記録は内部レビューであり、第三者監査ではない。
