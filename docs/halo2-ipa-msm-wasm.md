# Halo2 IPA 最終 MSM / BN254 WASM 算術プロファイル

branch 88 の残ボトルネック「IPA 最終 MSM / wasm arithmetic」を切り分けるための
測定用 example と CI を追加した。**ライブラリコードは変更していない。** 既存の
安全な `best_multiexp` / halo2curves 実装をそのまま測定し、安全に採用できる
最適化があるかを評価した記録である。

- 対象: BN254 `G1Affine` / `Fr`、`halo2_axiom::arithmetic::best_multiexp`
- 対象 target: native (x86_64) と `wasm32-wasip1`
- 決定性: `ParamsIPA::<G1Affine>::new(k).get_g()`（vendored halo2 の
  `"Halo2-Parameters"` hash-to-curve。OS RNG・trusted setup なし）と、
  整数混合で作る `Fr` スカラーのみを使う。
- wasm-bindgen / JS / Web Crypto / OS RNG / atomics / threads は不使用。

## 追加物

| ファイル | 内容 |
|---|---|
| `rustcrypto-ffi/examples/halo2_ipa_msm_wasm.rs` | native / wasm32-wasip1 共通の決定的プロファイル |
| `ci/test_halo2_ipa_msm_wasm.sh` | 両 target のビルド・実行・JSON 検証・wasm import/メモリ監査 |
| `docs/halo2-ipa-msm-wasm.md` | 本ドキュメント |

## 測定条件

- `best_multiexp` は `k = 8, 10, 12` の実 `ParamsIPA` generator をそのまま使い、
  点数 256 / 1,024 / 4,096 を測る。スカラーは `Fr::from(i * 2654435761 + 1)`。
- MSM の繰り返しは 256: 7 回、1,024: 5 回、4,096: 3 回。min と median を記録。
- 算術ループ:
  - field mul: 100,000 回（`acc = acc * acc + 3`）
  - field add: 100,000 回（`acc = acc + 5`）
  - point add: 10,000 回（`G1` の加算）
  - scalar mul: 1,000 回（`G1::generator() * Fr`）
- clone: 最大サイズ 4,096 の `Vec<G1Affine>` と `Vec<Fr>` を 5 回ずつ。
- すべて `std::time::Instant`。結果は `std::hint::black_box` で消費。
- MSM の正しさ検証:
  - 256 点: 素朴な `sum(scalar_i * base_i)` と一致（`msm_verified`）
  - 4,096 点: `MSM(s) + MSM(-s) = identity`（`identity_verified`）
- 実行環境: Linux x86_64, rustc 1.99.1, Node v24.22.1。共有ホスト上の単発計測で
  あり、CPU 競合により native 値は変動する。以下は artifact に保存した 1 回分の
  median である。

## 実測結果（median, ms）

### IPA 最終 MSM（`best_multiexp`）

| k | 点数 | native min | native median | wasm min | wasm median | wasm/native |
|---:|---:|---:|---:|---:|---:|---:|
| 8 | 256 | 1.385 | 4.633 | 8.770 | 10.430 | 2.25x |
| 10 | 1,024 | 5.809 | 6.285 | 25.601 | 28.703 | 4.57x |
| 12 | 4,096 | 19.231 | 29.982 | 86.139 | 95.057 | 3.17x |

wasm の点数あたりコストは 256 点で約 40.7 µs、1,024 点で約 28.0 µs、
4,096 点で約 23.2 µs。点数が増えるほど固定オーバーヘッドが薄まり、
点数あたりは改善する。MSM は点数に対しほぼ線形に伸びる。

### 算術ループ・clone

| 項目 | 反復 | native median | wasm median | wasm/native | wasm 1 op あたり |
|---|---:|---:|---:|---:|---:|
| field mul | 100,000 | 6.927 ms | 48.604 ms | 7.02x | 約 486 ns |
| field add | 100,000 | 0.692 ms | 3.276 ms | 4.73x | 約 32.8 ns |
| point add | 10,000 | 13.397 ms | 46.633 ms | 3.48x | 約 4.66 µs |
| scalar mul | 1,000 | 398.352 ms | 2,579.995 ms | 6.48x | 約 2.58 ms |
| `Vec<G1Affine>` clone (4,096) | 5 | 0.008 ms | 0.012 ms | 1.5x | — |
| `Vec<Fr>` clone (4,096) | 5 | 0.004 ms | 0.006 ms | 1.5x | — |

参考: 256 点の素朴 MSM は native 282.5 ms / wasm 434.1 ms。個別スカラー倍 256 回
（各 254-bit）より `best_multiexp` の方がはるかに速く、MSM が有効に効いている。

## wasm import / サイズ監査

- wasm サイズ: **2,570,703 bytes（約 2.45 MiB）**
- SHA-256: `942ea6dd896498daa3639900fcc103d6ce2a80165ddc1253b220c6bf36b46abd`
- import 数: **6**。すべて `wasi_snapshot_preview1` の関数で、`env` / `js` /
  wasm-bindgen import は 0。
  - `environ_get`, `environ_sizes_get`, `clock_time_get`, `fd_write`,
    `proc_exit`, `sched_yield`
- `random_get`（OS entropy）import はなし。実行は決定的。
- メモリセクションの shared flag は false。atomics / threads / shared memory なし。
- `WebAssembly.Module.imports` と wasm バイナリのメモリセクション解析の両方で
  CI が検証する。

vendored `halo2-axiom` 0.5.3 は `multicore` を default feature から外しているため、
wasm32-wasip1 では `best_multiexp` は single-thread の `msm_parallel`（実質
`msm_serial` 1 chunk）として動作する。**`best_multiexp` は wasm32-wasip1 で
そのまま利用可能**であり、multicore 依存で別経路へ切り替える必要はなかった。

## 解釈: 時間はどこへ行くか

- **最終 MSM が主役**。k=12・4,096 点で wasm 95 ms。MSM は点加算
  （wasm 約 4.66 µs/回）と field 演算（mul 約 486 ns、add 約 32.8 ns）の
  バケット蓄積で構成され、wasm では native の約 3〜5 倍かかる。
- **field mul は field add の約 15 倍**。bucket の座標計算・batch inversion 系は
  mul 支配で、wasm の乗算コストが効く。
- **scalar mul は 1 回 2.58 ms** と非常に重い。最終 MSM は多数のスカラー倍を
  バケット法でまとめており、個別 scalar mul を避ける現在の実装が正しい。
- **alloc / clone は無視できる**。4,096 点の clone は wasm でも 0.012 ms で、
  MSM 95 ms の 0.01% 程度。clone 削減では verify 時間は改善しない。
- したがって WASM verify の削減余地は、MSM の bucket/window 戦略と
  halo2curves の点・field 演算そのものに限られる。

## 安全な最適化の評価

検討したが**採用しなかった**（ライブラリコードは変更していない）。

1. **bucket/window 幅の wasm 向け再調整**
   `msm_best` は点数から window 幅 `c = ceil(ln n)` を選び、`c < 10` では
   `msm_parallel`（wasm では 1 thread）を通る。single-thread wasm では window 幅を
   上げて window 数を減らす余地があるが、これは vendored halo2curves 側の変更で
   あり、bucket 数・メモリ・結果一致の再検証が必要。本タスクの所有範囲外であり、
   安全性・等価性を確認せずに採用しない。
2. **clone / 所有権の削減**
   clone は 0.012 ms で全体の 0.01% 程度。効果がないため不採用。
3. **base の affine 事前変換・on-curve check 省略**
   `msm_best` は大きい `c` の経路で既に `Affine` ラッパーへコピーして
   on-curve check を回避している。追加の省略は健全性・検証条件に触れるため不採用。
4. **field/point 演算の置き換え**
   halo2curves の実装は upstream 管理で、ローカルに安全な代替を入れる根拠がない。
   不採用。

結論: **既存の安全な実装を維持する。** 今回の測定は「削減余地の所在」を示すが、
この範囲で soundness を弱めずに確実に速くできる変更は見つからなかった。
上流の MSM bucket/window 実装比較は別タスクで、等価性テストと合わせて評価すべき
項目として残す。

## 健全性・セキュリティに関する明示

- MSM のステップを省略していない。bucket 蓄積・summation by parts・最終加算を
  すべて実行している。
- 未検証の accumulator を受け入れていない。MSM 結果は小サイズで素朴計算と、
  最大サイズで `MSM(s) + MSM(-s) = identity` と照合し、両方 true を CI が要求する。
- 証明・検証アルゴリズム、transcript、公開入力 binding、IPA の安全性パラメータは
  一切変更していない。本追加は測定コードのみで、既存 verify API の挙動を変えない。
- 乱数は使用しない。Params は vendored halo2 の決定的 hash-to-curve から生成する。

## 再現手順

```bash
cd /application/rustcrypto-ffi

# native（JSON を stdout に 1 行）
cargo run --locked --release --example halo2_ipa_msm_wasm

# 型チェック
cargo check --locked --example halo2_ipa_msm_wasm

# wasm ビルド
cargo build --locked --release --example halo2_ipa_msm_wasm --target wasm32-wasip1

cd /application

# native + Node 24 WASI 実行、JSON/import/サイズ検証、artifact 出力
bash ci/test_halo2_ipa_msm_wasm.sh /tmp/opencode/halo2-ipa-msm-wasm
```

artifact:

- `/tmp/opencode/halo2-ipa-msm-wasm/environment.txt`
- `/tmp/opencode/halo2-ipa-msm-wasm/native.json`
- `/tmp/opencode/halo2-ipa-msm-wasm/wasm.json`
- `/tmp/opencode/halo2-ipa-msm-wasm/wasm-imports.json`
- `/tmp/opencode/halo2-ipa-msm-wasm/measurements.json`

タイムアウトは `HALO2_IPA_MSM_WASM_TIMEOUT_SECONDS`（既定 900 秒）で変更できる。
ループ回数は wasm でも数分以内に収まるよう固定している。
