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
- Groth16 / KZG / Poseidon1 / verify-only / wasm import / Nim の非回帰結果は
  [`regression-branch88.md`](regression-branch88.md) を参照。

## 5. アプリ非依存の k scaling（native release）

追加した `rustcrypto-ffi/examples/halo2_ipa_scaling_bench.rs` は、アプリ固有の
Note/Nullifier/台帳を持たない合成回路だけを測る。stdout は 1 個の JSON、
stderr は人間向けの表。proving RNG はテスト専用の固定 seed で、本番の
C ABI / prover は従来どおり `OsRng`。`hash_output` は公開 instance 値と、
回路自身が拘束する witness cell の値にだけ使い、digest を gate の代わりに
する短絡はしていない。

固定行数の `Poseidon2HashCircuit`（17 advice 列、1 permutation = 65 行）を、
必要な最小 `k` 以上の各 `k` で測った。`k` を上げても回路の行数は変わらない
ため、この表は「小さい回路を大きい IPA domain に載せたときの PK/proof/時間」
を示す。

| circuit | k | rows | VK B | PK B | proof B | keygen ms | prove ms | verify ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| hash3 | 7 | 66 | 682 | 185,198 | 3,648 | 157.9 | 801.1 | 22.4 |
| hash3 | 8 | 66 | 682 | 369,518 | 3,712 | 342.1 | 1,549.5 | 28.6 |
| hash3 | 9 | 66 | 682 | 738,158 | 3,776 | 364.7 | 1,582.1 | 22.9 |
| hash3 | 10 | 66 | 682 | 1,475,438 | 3,840 | 496.0 | 1,842.1 | 49.2 |
| hash3 | 11 | 66 | 682 | 2,949,998 | 3,904 | 845.5 | 2,863.7 | 59.9 |
| hash3 | 12 | 66 | 682 | 5,899,118 | 3,968 | 1,629.1 | 5,454.8 | 204.1 |
| hash3 | 13 | 66 | 682 | 11,797,358 | 4,032 | 1,668.3 | 6,846.1 | 190.9 |
| hash3 | 14 | 66 | 682 | 23,593,838 | 4,096 | 3,032.0 | 12,221.2 | 240.5 |
| hash3 | 15 | 66 | 682 | 47,186,798 | 4,160 | 2,668.1 | 10,962.2 | 145.2 |
| hash12 | 9 | 261 | 682 | 738,158 | 3,776 | 276.4 | 711.0 | 31.5 |
| hash12 | 10 | 261 | 682 | 1,475,438 | 3,840 | 312.6 | 966.0 | 36.4 |
| hash12 | 11 | 261 | 682 | 2,949,998 | 3,904 | 598.1 | 1,867.6 | 43.3 |
| hash12 | 12 | 261 | 682 | 5,899,118 | 3,968 | 780.3 | 3,080.6 | 115.4 |
| hash12 | 13 | 261 | 682 | 11,797,358 | 4,032 | 1,111.8 | 4,400.7 | 53.6 |
| hash12 | 14 | 261 | 682 | 23,593,838 | 4,096 | 1,471.5 | 4,864.3 | 73.2 |
| hash12 | 15 | 261 | 682 | 47,186,798 | 4,160 | 2,291.5 | 15,176.2 | 423.5 |

- hash3 rows = 1 permutation × 65 + IV 行 = 66、最小 `k=7`。hash12 は
  12 入力 = 4 permutation × 65 + 1 = 261 行、最小 `k=9`。どちらも
  `k` を上げても行数は一定。
- VK は 682 B で `k` に依存しない。proof は `k` ごとに 64 B ずつ増え、
  PK はおおよそ `k` が 1 増えるごとに倍になる。k=15 の PK は約 45.0 MiB。
- 同一実行内の時間は単発であり、`k=14` が `k=15` より遅いなど順序は保証
  しない。CPU 負荷・thermal・allocator の影響を含む。
- 参考: この run で `ParamsIPA::new(k)` にかかった時間は k=7 149.0 ms、
  k=8 460.3 ms、k=9 879.1 ms、k=10 1,598.1 ms、k=11 2,433.1 ms、
  k=12 4,857.5 ms、k=13 14,055.3 ms、k=14 30,090.7 ms、
  k=15 35,043.3 ms（各 k の初回のみ。以降は同一プロセス内でキャッシュ）。

## 6. 独立 hash の繰り返し（実 rows を埋める）

`RepeatedHashCircuit` は example 内だけで定義し、`Poseidon2Chip::hash` を
1 region に `hash_circuit_rows(3) = 66` 行間隔で `N` 個並べ、各 digest を
instance に公開する。ライブラリ変更はない。`k=13..15` は
`REPEATED_MAX_ROWS = 8,192` 行で cap しているため、k=15 でも 32,768 行の
domain を埋めない（k=14 と k=15 は同じ 8,184 行、124 hash）。

入力 cell は公開 API の `GadgetConfig::assign_value`（equality 有効な aux 列）
で割り当てる。このため回路には GadgetConfig の 16 advice 列も入り、
純粋な hash3（17 列 / VK 682 B）より VK 1,450 B、proof 6,560 B と大きい。
これは公開 API だけで「呼び出し側所有の equality-enabled cell」を用意する
ためのコストで、Poseidon2 の制約そのものではない。

| k | hashes | rows | VK B | PK B | proof B | keygen ms | prove ms | verify ms |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 8 | 3 | 198 | 1,450 | 763,694 | 6,560 | 728.6 | 1,299.8 | 35.7 |
| 9 | 7 | 462 | 1,450 | 1,525,550 | 6,624 | 632.8 | 1,095.0 | 28.9 |
| 10 | 15 | 990 | 1,450 | 3,049,262 | 6,688 | 772.0 | 1,858.2 | 37.8 |
| 11 | 30 | 1,980 | 1,450 | 6,096,686 | 6,752 | 956.4 | 2,075.5 | 57.9 |
| 12 | 61 | 4,026 | 1,450 | 12,191,534 | 6,816 | 1,714.9 | 4,217.9 | 77.3 |
| 13 | 123 | 8,118 | 1,450 | 24,381,230 | 6,880 | 1,809.3 | 6,351.2 | 116.8 |
| 14 | 124 | 8,184 | 1,450 | 48,760,622 | 6,944 | 5,768.8 | 13,513.9 | 302.9 |
| 15 | 124 | 8,184 | 1,450 | 97,519,406 | 7,008 | 10,437.4 | 15,066.1 | 216.7 |

- k=8..12 は domain に対してほぼ rows を埋める。k=13 以降は cap。
- k=15 は「k=15 domain で 8,184 行」の測定であり、domain 全体を埋めた
  最大回路ではない。上限を外すと PK / 時間 / メモリがさらに増えるため、
  本 benchmark では回さない。
- `k>16` は実行していない。timeout / OOM は発生していない（この run の
  scaling bench 全体で wall 274.2 s、peak RSS 488,788 KiB）。

## 7. 複合回路（アプリ非依存）

library の `Poseidon2U128ExampleCircuit` / `Poseidon2MerkleCircuit<32>` と、
example 内で公開 `Poseidon2Chip` + `GadgetConfig` だけを使って追加した
`TwoPathMerkleCircuit<32>` / `SecretChainedHashCircuit` を測った。

| circuit | k | rows | instance 数 | advice | VK B | PK B | proof B | keygen ms | prove ms | verify ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `Poseidon2U128ExampleCircuit`（u128 range×3、boolean/select、equality） | 9 | 418 | 2 | 16 | 810 | 869,390 | 5,088 | 332.8 | 662.9 | 15.8 |
| `Poseidon2MerkleCircuit<32>`（depth-32 path 1 本、秘密 sibling/direction） | 12 | 2,244 | 1 | 33 | 1,450 | 12,191,534 | 6,816 | 1,298.6 | 3,588.9 | 57.9 |
| `TwoPathMerkleCircuit<32>`（depth-32 path 2 本、両 root 公開） | 13 | 4,224 | 2 | 33 | 1,450 | 24,381,230 | 6,880 | 1,702.0 | 4,648.2 | 50.9 |
| `SecretChainedHashCircuit`（`h1=P2(preimage)`、`h2=P2(h1‖tail)`、`[h2,h1]` 公開） | 8 | 132 | 2 | 33 | 1,450 | 763,694 | 6,560 | 226.0 | 645.1 | 15.6 |

- `Poseidon2MerkleCircuit<32>` の rows は library の
  `merkle_rows(32) = 32×66 + 4×32 + 4 = 2,244`、最小 `k=12`。
- `TwoPathMerkleCircuit<32>` は 2 本目を
  `32×hash_circuit_rows(2) = 2,112` 行だけずらして同一 region に置く。
  rows = 2×32×66 = 4,224、最小 `k=13`。hash と gadget の列は互いに
  独立で、各 path の cell は非重複の絶対 offset に割り当てる。
- `SecretChainedHashCircuit` は preimage 3 入力（66 行）と
  `h1 + tail 2` の 3 入力（66 行）で合計 132 行、最小 `k=8`。
  instance は `[h2, h1]`、preimage/tail は非公開。
- 4 回路とも正しい instance で `verified=true`、instance 改変
  （先頭値 +1）と proof 最終 byte 反転の両方を拒否した。小〜中規模回路は
  `MockProver` でも layout を確認している（JSON の
  `mock_prover_checked` / `mock_prover_verified`）。

## 8. 汎用 shape scaling と Poseidon1 vs Poseidon2（再測定）

`halo2_ipa_bench` の synthetic `next = cur^2 + 1` 形状ベンチ。

| steps | k | n | usable | advice rows | VK B | PK B | proof B | params ms | keygen ms | prove ms | verify ms |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1,024 | 11 | 2,048 | 2,042 | 1,025 | 106 | 589,982 | 1,504 | 1,213.1 | 75.0 | 654.8 | 30.5 |
| 20,000 | 15 | 32,768 | 32,762 | 20,001 | 106 | 9,437,342 | 1,760 | 28,265.9 | 617.7 | 5,083.2 | 157.8 |

k=15 は `ParamsIPA::new(15)` が 28.3 s を占め、形状ベンチ全体（36.6 s）の
大半が params 生成。PK は約 9.0 MiB。

`poseidon1_halo2_ipa` / `poseidon2_halo2_ipa`（同一 k=10、3 入力、同一
IPA profile）の再測定。

| 項目 | Poseidon1 | Poseidon2 (17 列) |
|---|---:|---:|
| rows | 65 | 66 |
| advice columns | 12 | 17 |
| selectors | 4 | 5 |
| VK B | 682 | 682 |
| PK B | 1,475,438 | 1,475,438 |
| proof B | 3,488 | 3,840 |
| keygen ms | 471.4 | 2,092.1 |
| prove ms | 1,887.3 | 2,172.9 |
| verify ms | 55.7 | 41.1 |

この run では VK/PK は同値、proof は Poseidon2 が +352 B。keygen の差は
別プロセスで params 生成を含むかどうかと単発ノイズの影響が大きく、回路
形状だけの差として読まない。両者とも正しい proof を受理し、digest 改変と
proof 改変を拒否した。

## 9. 制約・未計測・再現手順

- すべて native Linux release。Browser Worker / wasm32 / PocketIC はこの
  benchmark では実行していない。**複合回路（u128 / depth-32 Merkle /
  two-path / chained hash）の ICP instructions・cycles は未計測**であり、
  本節に ICP 数値は載せない。既存の §3 の ICP 値は単一 hash3 / cubic の
  canister path に対するもので、これらの複合回路へ外挿しない。
- 数値は単一 run。timeout / OOM は発生していない。`k>16`、cap を外した
  k=15 の全 domain 回路、PocketIC は実行していない。
- peak RSS（`/proc/<pid>/status` の VmHWM、GNU time 不在時の fallback）:
  scaling bench 488,788 KiB、shape bench 84,420 KiB、
  poseidon1 15,600 KiB、poseidon2 13,988 KiB。
- proof bytes は raw IPA transcript であり、C ABI の envelope ではない。
  これらはアプリケーション非依存の合成回路であり、資産・台帳・
  Note/Nullifier の statement ではない。
- 再現コマンド:

```bash
cd /application/rustcrypto-ffi
cargo run --locked --release --example halo2_ipa_scaling_bench
cargo check --locked --example halo2_ipa_scaling_bench
rustfmt --edition 2024 --check examples/halo2_ipa_scaling_bench.rs

cd /application
bash ci/benchmarks_branch88.sh /tmp/opencode/bench-branch88
```

- artifact: `/tmp/opencode/bench-branch88/`。`environment.txt`、`rss.txt`、
  `scaling-bench.json` / `.stderr.txt`、`ipa-bench.json` / `.stderr.txt`、
  `poseidon1-vs-2.json`、`poseidon1_halo2_ipa.json`、
  `poseidon2_halo2_ipa.json` を含む。環境は rustc 1.99.1 / cargo 1.99.1、
  Linux x86_64、8 vCPU。

## 10. 追加最適化フェーズ（§6）の結果

branch rule §6 の追加フェーズで実装・実測した内容の要約。詳細は各ドキュメントを
参照する。

### 10.1 複数 k 公開 Params artifact / strict mode

- k=8..15 の prover/verifier artifact を生成（合計約 8.1 MiB、`g_lagrange` 保持）。
- `halo2-ipa-params-artifact-multi` で k=8..15 を埋込。
- `halo2-ipa-params-artifact-required` は未承認 k で `ParamsIPA::new(k)` を
  起動せず fail closed。registry の verify/keygen/prove も checked 経路。
- runtime 生成 vs artifact load（native、1 run）:

| k | `ParamsIPA::new(k)` | artifact load | artifact B |
|---:|---:|---:|---:|
| 8 | 269.3 ms | 15.7 ms | 16,516 |
| 12 | 2,689.2 ms | 255.5 ms | 262,276 |
| 13 | 5,550.5 ms | 320.1 ms | 524,420 |
| 14 | 9,691.9 ms | 674.7 ms | 1,048,708 |
| 15 | 23,998.3 ms | 1,636.5 ms | 2,097,284 |

詳細: [`halo2-ipa-params.md`](halo2-ipa-params.md)。

### 10.2 複合回路 PocketIC

verify-only Rust canister（VK build-time pin、外部 registry）で実測。

| 回路 | k | cold instructions | warm instructions | memory pages |
|---|---:|---:|---:|---:|
| chained hash | 8 | 1,658,918,867 | 841,131,655 | 118 |
| u128 | 9 | 2,581,923,913 | 1,065,051,303 | 121 |
| 2-path Merkle | 13 | 31,195,530,559 | 7,302,940,852 | 228 |
| 2-path Merkle + domain | 13 | 7,739,813,897 | 7,306,525,509 | 282 |

- k=8 artifact のみの build では u128 k=9 と Merkle k=13 が 40B instructions
  上限を超過。k≥9 の runtime Params 生成は不可。
- verify-only 専用埋込
  `halo2-ipa-params-artifact-multi-verifier-only` で wasm を
  11,257,137 B → **7,077,476 B** に削減。
- 4 VK / 3 k の交互呼出しで status 0、cache thrashing なし。
- 負例: tampered proof/instance 8、非canonical 20、trailing 9、
  cross-circuit 8、bad envelope/V1 22、oversized 9（copy 前拒否）。

詳細: [`ic-composite-branch88.md`](ic-composite-branch88.md)。

### 10.3 packed Poseidon2（partial round 2個/row）

既存17列版は default のまま、opt-in variant として追加。

| case | rows | min k | PK B | proof B |
|---|---:|---:|---:|---:|
| hash3 default | 66 | 7 | 185,198 | 3,648 |
| hash3 packed | 38 | **6** | 93,038 | 3,840 |
| hash12 default | 261 | 9 | 738,158 | 3,776 |
| hash12 packed | 149 | **8** | 369,518 | 3,968 |
| 2×depth-32 default | 4,224 | 13 | 24,381,230 | 6,880 |
| 2×depth-32 packed | 2,432 | **12** | 12,191,534 | 7,072 |

gate degree 4、advice 21、KAT・round/IV/padding/capacity/秘密入力の負例を維持。
2-path Merkle で k=13→12、PK 約半減。proof は約 +3〜5%。
詳細: [`poseidon2-round-packing.md`](poseidon2-round-packing.md)。

### 10.4 full-width / real-transcript MSM

native / wasm32-wasip1 で small/full-width/boundary scalar と full verify を分離。

| k | 点数 | native full ms | wasm full ms |
|---:|---:|---:|---:|
| 8 | 256 | 3.844 | 37.532 |
| 10 | 1,024 | 12.084 | 157.733 |
| 12 | 4,096 | 39.071 | 429.490 |
| 13 | 8,192 | 36.853 | 580.404 |
| 14 | 16,384 | 69.384 | 853.816 |

- full-width は small scalar の約 2〜6 倍。旧 k=12 wasm 95 ms は small scalar の
  値で、full-width では約 429 ms。
- full verify k=8: native cold 148.885 / warm 6.331 ms、wasm cold 1,964.385 /
  warm 94.976 ms。
- 実最終 MSM の厳密ベクトル抽出は未実施（`final_msm_extracted:false`）。
- 安全な追加 MSM/window 最適化は採用せず、既存実装を維持。
- wasm imports は WASI のみ、atomics/threads/JS なし。full verify の VK decode で
  HashMap seed 用 `random_get` が 1 回だけ発生（MSM probe は 0 回）。

詳細: [`halo2-ipa-msm-wasm.md`](halo2-ipa-msm-wasm.md)。

## 11. Range Lookup Chip（§9）

`RangeLookupChip<4/8>` を opt-in で追加し、既存 bit decomposition と比較した。
詳細は [`halo2-range-lookup.md`](halo2-range-lookup.md)、vendored Lookup の
IPA/wasm probe は [`halo2-lookup-probe.md`](halo2-lookup-probe.md)、ICP 統合は
[`ic-range-lookup-branch88.md`](ic-range-lookup-branch88.md) を参照。

### 11.1 native / wasm benchmark（最小 k）

| case | bit k / PK / proof | lookup4 k / PK / proof | lookup8 k / PK / proof |
|---|---|---|---|
| u64_range | 7 / 226,378 / 5,196 | **5 / 21,922 / 1,804** | 9 / 344,482 / 2,060 |
| u128_range | 8 / 451,658 / 5,260 | **6 / 43,426 / 1,868** | 9 / 344,482 / 2,060 |
| u128_add_select | 9 / 869,410 / 5,100 | **7 / 275,770 / 4,300** | 9 / 1,099,066 / 4,428 |
| secret_preimage_echo | 8 / 780,138 / 7,052 | **7 / 448,642 / 7,180** | 9 / 1,788,034 / 7,308 |
| two_path_packed_merkle | 12 / 12,191,554 / 7,084 | 12 / 14,026,842 / 7,276 | 12 / 14,026,842 / 7,276 |

- 4-bit は最小 k を 1〜2 下げ、最小 k 比較で PK を約 42〜90% 削減。
- 8-bit は 256 行 table のため k を下げられず、u64/u128 では bit より k が大きい。
- hash 支配の 2-path は全 variant k=12。lookup は PK +15% なので既存 bit 維持。

### 11.2 ICP（u128 same statement、fresh canister）

| variant | k | cold instructions | warm instructions | cold cycles | pages |
|---|---:|---:|---:|---:|---:|
| u128 bit | 9 | 2,582,492,821 | 1,065,542,461 | 2,599,816,074 | 118 |
| range_lookup8 | 9 | 2,599,711,547 | 1,059,098,210 | 2,615,707,456 | 120 |
| range_lookup4 | 8 | **1,515,685,512** | **719,411,260** | **1,531,553,293** | 117 |

- 4-bit: **warm -32.49% / cold -41.31% / proof -14.4% / PK -36.7%**（bit k=9 比）。
- 8-bit: warm -0.60% / cold +0.67%。ばらつき程度であり改善とは主張しない。
- 負例: tampered proof / wrong instance 8、非canonical 20、trailing 9、
  cross-circuit / cross-width 8、bad envelope / V1 magic / VK artifact 22、
  oversized 9（copy 前拒否）。
- wasm: 7,101,867 B、`ic0` 5 imports、prover/keygen シンボルなし。

### 11.3 採否

**4-bit Lookup を opt-in 第一候補**。8-bit は「既に k>=9 の大規模回路で行余裕が
必要な場合」に限定。2-path のような hash 支配回路は既存 bit を維持する。
Browser Worker、Nim staticlink ICP、同一回路の ICP k scaling、8-bit 大規模
composite、外部監査は未実施。

## 12. Range Lookup: count sweep / 8-bit composite / ICP k scaling

### 12.1 range-count sweep（native、最小 k）

| width | variant | count1 | count3 | count8 | count16 |
|---|---|---:|---:|---:|---:|
| u64 | bit | 7 | 8 | 10 | 11 |
| u64 | lookup4 | 5 | 6 | 8 | 9 |
| u64 | lookup8 | 9 | 9 | 9 | 9 |
| u128 | bit | 8 | 9 | 11 | 12 |
| u128 | lookup4 | 6 | 7 | 9 | 10 |
| u128 | lookup8 | 9 | 9 | 9 | 9 |

- 4-bit は count 1〜16 で bit より k を 1〜2 下げる。
- 8-bit は 256 行 table のため k=9 下限。u128 count16 では 4-bit k=10
  に対して 8-bit k=9 となり、table 下限が逆転する。
- u128 count16 同一 k=12: bit PK 7,210,058 / proof 5,516、
  lookup4/8 PK 2,752,930 / proof 2,252（PK −61.8% / proof −59.2%）。
- 詳細: [`halo2-range-lookup-sweep.md`](halo2-range-lookup-sweep.md)。

### 12.2 8-bit 大規模 composite（2-path packed Merkle + 7 ranges）

| variant | k | rows | table | PK B | proof B | prove ms | verify ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| bit | 12 | 3,082 | 0 | 12,191,554 | 7,084 | 4,961.7 | 121.6 |
| lookup4 | 12 | 2,602 | 16 | 14,026,842 | 7,276 | 5,054.7 | 102.2 |
| lookup8 | 12 | 2,522 | 256 | 14,026,842 | 7,276 | 4,700.6 | 87.0 |

hash 2,432 行が支配し全 variant k=12。lookup は PK +15.1% / proof +2.7% で、
2-path は既存 bit 維持が妥当。範囲外 witness 15 proof はすべて拒否。

### 12.3 ICP k scaling（同一 RangeU128Lookup 形状）

| k | lookup4 cold / warm | lookup8 cold / warm |
|---:|---:|---:|
| 8/9 | 1,517,070,934 / 720,785,143 | 2,600,881,855 / 1,060,272,790 |
| 10 | 4,675,889,342 / 1,646,581,409 | 4,677,121,256 / 1,647,810,075 |
| 11 | 8,889,890,226 / 2,883,331,862 | 8,888,631,933 / 2,882,072,588 |
| 12 | 16,968,083,356 / 5,006,542,729 | 16,968,303,972 / 5,006,762,009 |
| 13 | 31,118,561,393 / 7,247,362,446 | 31,118,267,703 / 7,247,074,496 |

- cold/warm とも k が 1 増えるごとにおよそ 2 倍/段。
- k=13 cold 31.12B は 40B instructions 上限の 78%。
- 同一 k=10〜13 では 4-bit/8-bit の verify はほぼ同じ。min k の差が支配的。
- PK: 4-bit k=8 550,202 B、k=13 17,564,986 B。proof は k あたり +64 B。
- 詳細: [`ic-range-lookup-kscaling.md`](ic-range-lookup-kscaling.md)。

### 12.4 未計測

Browser Worker、Nim staticlink ICP、k=14/15 ICP、8-bit 大規模 composite の
ICP、cold 内訳、12/16-bit table、外部監査。
