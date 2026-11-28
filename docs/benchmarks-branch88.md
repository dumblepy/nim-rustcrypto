# branch 88 性能最適化の実測

このドキュメントは、branch 88 で行った次の最適化の前後比較をまとめる。

1. 公開 `ParamsIPA` artifact の事前生成・検証済みロード
2. 複数 `k` params キャッシュと、検証成功後にだけ挿入する prepared-VK キャッシュ
3. Poseidon2 Halo2 Chip の 25 → 17 advice 列化

対象 profile は `halo2-axiom 0.5.3 (vendored) / BN254 G1 / Fr / IPA(BGH19) /
Blake2b`。SRS ceremony・trusted setup は導入していない。

> 数値は同一ホスト上の少数実行であり、CPU 負荷・allocator・toolchain に依存
> する。native と ICP を混同しない。PocketIC の instructions は canister 内の
> `performance_counter` 差分であり、mainnet の cycle quote ではない。

## 1. Poseidon2 回路の前後比較（native k=10、3 入力）

同一 statement `[1, 2, 3]`、同一 IPA profile。

| 項目 | 旧 25 列 | branch 88 17 列 | 差 |
|---|---:|---:|---:|
| advice columns | 25 | **17** | -8 |
| selectors | 5 | 5 | ±0 |
| equality / permutation columns | 26 | **10** | -16 |
| gate degree | 4 | 4 | ±0 |
| hash3 rows | 65 | 66 | +1（IV 行） |
| VK payload | 1,194 B | **682 B** | -42.9% |
| PK | 2,524,654 B | **1,475,438 B** | -41.6% |
| proof | 5,728 B | **3,840 B** | -33.0% |
| keygen | — | 251.8 ms | — |
| prove | — | 570.4 ms | — |
| verify | — | 14.2 ms | — |

再現:

```bash
cd /application/rustcrypto-ffi
cargo run --locked --release --example poseidon1_halo2_ipa
cargo run --locked --release --example poseidon2_halo2_ipa
```

同じ k=10 の Poseidon1（12 advice / 65 rows）は VK 682 B、PK 1,475,438 B、
proof 3,488 B。Poseidon2 は 17 列でも VK/PK は Poseidon1 と同程度まで下がり、
proof は +352 B（余分な advice commitment）に収まった。行数 +1 の影響は
k=8/9 の最小 `k` を変えない。

fixture は `cargo run --locked --release --example halo2_ipa_poseidon2_fixture`
で再生成した。

- hash3: VK envelope 702 B、proof 3,724 B、instances 144 B
- arity12: VK 702 B、proof 3,788 B、instances 432 B、k=9

## 2. params artifact（native k=8、1 run）

```bash
cd /application/rustcrypto-ffi
cargo run --locked --release --example halo2_ipa_cache_bench
```

| 項目 | 値 |
|---|---:|
| `ParamsIPA::new(8)` | 241.7 ms |
| full payload | 16,452 B |
| verifier artifact（full point set） | 16,516 B |
| artifact の parse + point decode | 11.7 ms |
| cubic verify cold（params 生成 + VK decode） | 214.9 ms |
| cubic verify warm（params/VK cache hit） | 13.7 ms |
| Poseidon2 verify（params warm、VK decode 含む） | 12.2 ms |
| Poseidon2 verify warm | 29.6 ms（noise） |
| cubic / Poseidon2 を 8 回交互 verify | 190.3 ms（約 23.8 ms/回） |

`halo2-ipa-params-artifact` + `halo2-ipa-verify-only` で同じ benchmark を実行
すると、k=8 verifier artifact の parse は 15.0 ms、cubic cold verify は
46.2 ms（params 再生成なし）だった。full artifact は Lagrange 基底を含む。
IPA verifier は公開 instance を `commit_lagrange` でコミットするため、
`g_lagrange` を省く最小化はできない（詳細は
[`halo2-ipa-params.md`](halo2-ipa-params.md)）。

## 3. ICP PocketIC（k=8、verify-only + params artifact）

```bash
cd /application
bash ci/test_ic_branch85.sh /tmp/opencode/ic-branch88
```

同一 PocketIC / 同一 wasm profile（release + fat LTO + strip）。

| 項目 | cubic（旧 branch 85） | cubic（branch 88） | Poseidon2（旧 branch 85） | Poseidon2（branch 88） |
|---|---:|---:|---:|---:|
| cold instructions | 18,226,479,635 | **1,304,260,479** | 18,524,357,555 | **1,500,276,675** |
| warm instructions | 568,422,557 | **551,142,842** | 866,284,259 | **718,145,235** |
| memory pages | 53 | 53 | 54 | 54 |
| wasm size | — | 2,844,699 B | 2,820,730 B | 2,845,275 B |
| VK bytes | 126 | 126 | 1,214 | **702** |
| proof bytes | 1,164 | 1,164 | 5,612 | **3,724** |

- cold は params artifact のロード + VK decode + IPA verify。旧値の
  `ParamsIPA::new(8)` 支配が消え、cubic は約 14 倍、Poseidon2 は約 12 倍
  改善した。
- warm は multi-`k` params cache と VK cache の hit。Poseidon2 は proof と
  advice 列削減の効果を含む。
- wasm は artifact 16.5 KB の埋込で約 +24 KB。imports は `ic0` 5 関数のみで、
  `getrandom` / Web Crypto / wasm-bindgen の import は無い。
- 改変 proof / instance は status 8、oversized / bad envelope / bad length は
  9、非 canonical `Fr` は 20。負例は cache へ挿入されない。

生データ: `/tmp/opencode/ic-branch88/ic-measurements.json`。

## 4. 制約・未達

- ICP の cold は still 1.3–1.5B instructions であり、利用側 #91 の暫定目標
  （Deposit 250M / Transfer・Withdraw 300M）には未達。主な残りは IPA 最終
  MSM と proof transcript 検証、wasm 上の field/point arithmetic。
- Poseidon2 の行数は 66 のまま。round packing（複数 round/row）は安全性と
  custom gate degree の再設計が必要なため、本 branch では採用していない。
- ブラウザ Worker（Chromium 158、Node 24、wasm32-unknown-unknown release）でも
  branch 88 を再計測した。Poseidon2 は prepare 810.0 ms、prove 2,386.5 ms、
  verify 109.8 ms、VK 702 B、PK 369,538 B、proof 3,724 B、wasm 3,989,370 B。
  旧 25 列版の verify 1,608.2 ms / proof 5,612 B から改善した。詳細は
  [`poseidon2-halo2-browser-icp.md`](poseidon2-halo2-browser-icp.md)。
- `halo2-ipa` の params artifact は k=8 のみ埋込む。他の `k` は runtime 生成
  （multi-`k` cache 付き）へフォールバックする。k ごとの埋込は wasm サイズと
  の trade-off で、利用側が artifact を追加できる。
- 本実装は内部レビュー済みだが外部監査ではない。性能目標のために
  full-ZK・公開入力 binding・soundness を弱める変更は行っていない。
