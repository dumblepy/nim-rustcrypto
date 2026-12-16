# ICP 実測結果（Halo2 IPA / verify-only canister）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


PocketIC 上での Halo2 IPA/BN254 verify-only canister の最終計測。
数値は canister 内 `performance_counter` の verify 区間差分（instructions）と、
PocketIC の update cycles 参考値。mainnet の cycle quote ではない。
native 時間からの換算は行っていない。

対象 profile は `halo2-axiom 0.5.3 (vendored) / BN254 G1 / Fr /
IPA(BGH19) / Blake2b`。Params は承認済み artifact を build-time 埋込し、
prover/keygen/RNG は canister に含めない。

## 1. 単体 arity 3 / cubic

| 回路 | cold instructions | warm instructions | cold cycles | wasm |
|---|---:|---:|---:|---:|
| cubic（旧） | 18,226,479,635 | 568,422,557 | — | — |
| cubic（branch 88） | **1,304,260,479** | **551,142,842** | 1,313,629,616 | 2,844,699 B |
| cubic（canonical） | 1,304,103,380 | 550,985,776 | — | 2,844,748 B |
| arity 3（旧） | 18,523,734,643 | 865,660,902 | 18,542,200,989 | 2,820,730 B |
| arity 3（branch 88） | **1,500,276,675** | **718,145,235** | 1,514,963,177 | 2,845,275 B |
| arity 3（canonical） | 1,501,172,523 | 719,197,327 | — | 2,845,324 B |

- cold は params artifact により約 12〜14 倍改善。
- warm は 1.2〜1.4 倍程度。IPA 最終 MSM と transcript が残る。
- arity 3 の proof は 3,724 B、VK 702 B（k=8）。

## 2. 複合回路（branch 88）

| 回路 | k | cold instructions | warm instructions | cold cycles | pages |
|---|---:|---:|---:|---:|---:|
| chained hash | 8 | 1,658,918,867 | 841,131,655 | 1,679,195,060 | 118 |
| u128 | 9 | 2,581,923,913 | 1,065,051,303 | 2,599,406,742 | 121 |
| 2-path Merkle | 13 | 31,195,530,559 | 7,302,940,852 | 31,216,606,726 | 228 |
| 2-path Merkle + domain | 13 | 7,739,813,897 | 7,306,525,509 | 7,760,904,191 | 282 |

- k=13 の初回 cold 31.2B は 40B instructions 上限の約 78%。
  params artifact 524 KB の parse を含む。
- domain 付きの cold が 7.74B と小さいのは、同じ k=13 の params が
  cache 済みだから。warm はどちらも約 7.3B。
- k=8 artifact のみの build では u128 k=9 / Merkle k=13 が
  40B instructions を超過する。k>=9 で runtime `ParamsIPA::new` に頼れない。

## 3. Range Lookup（同一 u128 statement）

| variant | k | cold instructions | warm instructions | cold cycles | pages |
|---|---:|---:|---:|---:|---:|
| u128 bit | 9 | 2,582,492,821 | 1,065,542,461 | 2,599,816,074 | 118 |
| lookup8 | 9 | 2,599,711,547 | 1,059,098,210 | 2,615,707,456 | 120 |
| lookup4 | 8 | **1,515,685,512** | **719,411,260** | **1,531,553,293** | 117 |

- 4-bit: warm −32.5% / cold −41.3% / proof −14.4% / PK −36.7%
  （bit k=9 比）。
- 8-bit: warm −0.6% / cold +0.7%。改善とは主張しない。
- 4-bit k=8 の PK 550,202 B、proof 4,364 B。
- 8-bit k=9 の PK 1,099,066 B、proof 4,428 B。

## 4. Range Lookup の ICP k scaling（同一回路）

4-bit:

| k | cold instructions | warm instructions | PK | proof |
|---:|---:|---:|---:|---:|
| 8 | 1,517,070,934 | 720,785,143 | 550,202 B | 4,364 B |
| 10 | 4,675,889,342 | 1,646,581,409 | 2,196,794 B | 4,492 B |
| 11 | 8,889,890,226 | 2,883,331,862 | 4,392,250 B | 4,556 B |
| 12 | 16,968,083,356 | 5,006,542,729 | 8,783,162 B | 4,620 B |
| 13 | 31,118,561,393 | 7,247,362,446 | 17,564,986 B | 4,684 B |

8-bit:

| k | cold instructions | warm instructions | PK | proof |
|---:|---:|---:|---:|---:|
| 9 | 2,600,881,855 | 1,060,272,790 | 1,099,066 B | 4,428 B |
| 10 | 4,677,121,256 | 1,647,810,075 | 2,196,794 B | 4,492 B |
| 11 | 8,888,631,933 | 2,882,072,588 | 4,392,250 B | 4,556 B |
| 12 | 16,968,303,972 | 5,006,762,009 | 8,783,162 B | 4,620 B |
| 13 | 31,118,267,703 | 7,247,074,496 | 17,564,986 B | 4,684 B |

- cold/warm とも k が 1 増えるごとにおよそ 2 倍/段。
- k=13 cold 31.12B は 40B 上限の 78%。
- 同一 k=10〜13 では 4-bit/8-bit の差は 0.1% 未満。
  **min k の差**が支配的。
- 6 k を交互に呼ぶと Params cache 4 entries を超え、evict された k は
  cold 相当へ戻る。cache 上限と交互運用はアプリ側の設計対象。

## 5. 負例

全回路で確認:

| 入力 | status |
|---|---:|
| 改変 proof | 8 (`VERIFICATION_FAILED`) |
| 改変 instance | 8 |
| 非 canonical Fr | 20 (`INVALID_FIELD_ELEMENT`) |
| trailing 1 byte | 9 (`INVALID_LENGTH`) |
| cross-circuit / cross-k / cross-width proof | 8 |
| bad envelope / 非正規 magic / VK artifact を proof 送信 | 22 |
| oversized 引数 | 9、`msg_arg_data_copy` 前拒否 |

失敗 proof は prepared-VK cache に挿入されない。

## 6. wasm / import

| 用途 | wasm | imports |
|---|---:|---|
| arity 3 | 2,845,275 B | `ic0` 5 |
| composite 6 回路 | 7,056,640 B | `ic0` 5 |
| composite + Range Lookup 2 回路 | 7,101,867 B | `ic0` 5 |
| composite + Range Lookup k scaling | 7,056,640 B | `ic0` 5 |

- prover/keygen シンボルなし。
- `wasm-bindgen` / Web Crypto / getrandom import なし。
- verifier-only 専用 artifact 埋込
  `halo2-ipa-params-artifact-multi-verifier-only` で wasm を
  11.26 MB → 7.08 MB に削減。

## 7. 考察

- **cold の支配要因は params load/VK decode**。k=13 では cold と warm の差
  約 23.9B が初回準備費用の概算。params artifact は必須。
- **warm の支配要因は IPA 最終 MSM と transcript**。k が 1 増えると
  domain が 2 倍になり、cold/warm ともほぼ 2 倍になる。
- **Range Lookup 4-bit は min k を下げることで有効**。同一 k では width の
  差はほぼない。8-bit は table 256 行のため、小規模では k を下げられない。
- **2-path Merkle は hash 行が支配**。range/select を最適化しても k=13
  （packed でも k=12）で、warm 7.3B instructions は大きい。
- **#91 暫定目標には未達**。verify-only 250〜300M cycles に対し、
  arity 3 warm 718M、u128 warm 1.07B、2-path warm 7.3B。
  現実的な改善には packed hash の採用、MSM/transcript の改善、
  回路形状の見直しが必要。
- cold 31.2B は 40B 上限内だが余裕は小さい。台帳処理を同一 update に
  追加する場合は、cold を別メッセージに分離する等の設計が必要。

## 8. 未計測・制約

- Nim staticlink ICP は未計測（Rust verify-only canister のみ）。
- Browser Worker は ICP 数値ではない。複合/Range Lookup の Browser は未計測。
- ICP k=14/15 は未計測。cold の倍々傾向から外挿しない。
- 8-bit 大規模 composite の ICP は未計測。
- cold の内訳（Params parse / VK decode / instance commitment / MSM）は
  個別 instrument していない。
- 各 k 1 cold + 1 warm が中心で、median/p95 は限定的。
- 外部監査は未実施。
