# Halo2 IPA 最終 MSM / BN254 WASM 算術プロファイル

branch 88 §6.3（P0）の「実 IPA scalar 分布を用いた MSM 再計測」の記録である。
**ライブラリコード（`src/*.rs`）と Cargo 依存は変更していない。** 既存の安全な
`best_multiexp` / halo2curves 実装をそのまま測定し、追加の安全な最適化が正当化
できるかを評価した。測定用 example と CI のみを追加・更新している。

- 対象: BN254 `G1Affine` / `Fr`、`halo2_axiom::arithmetic::best_multiexp`
- 対象 target: native (x86_64) と `wasm32-wasip1`（Node WASI preview1）
- 決定性: `ParamsIPA::<G1Affine>::new(k).get_g()`（vendored halo2 の
  `"Halo2-Parameters"` hash-to-curve。OS RNG・trusted setup なし）と、
  固定公開 seed からの SHA-256 wide reduction で作る `Fr` スカラーのみを使う。
- wasm-bindgen / JS / Web Crypto / atomics / threads は不使用。スカラー生成・
  MSM・境界ケースは `random_get` を呼ばない（下記の import 監査を参照）。
- full verification は committed Poseidon2 hash3 `k = 8` fixture
  `tests/fixtures/halo2_ipa_poseidon2_v1.hex` を実 C ABI
  `rustcrypto_halo2_ipa_bn254_verify` で検証して測る。

## 追加・更新物

| ファイル | 内容 |
|---|---|
| `rustcrypto-ffi/examples/halo2_ipa_msm_wasm.rs` | small / full-width / boundary MSM、full fixture verify、算術・clone の決定的プロファイル |
| `ci/test_halo2_ipa_msm_wasm.sh` | 両 target のビルド・実行・JSON 検証・wasm import/メモリ/OS entropy 監査 |
| `docs/halo2-ipa-msm-wasm.md` | 本ドキュメント |

## スカラー生成（seed・方法・分布）

### 比較用 small scalar（従来ケース）

```text
scalar_i = Fr::from((i * 2654435761 + 1) mod 2^64)
```

`i = 0` は 1、最大でも 47 bit（`k = 15`）にしかならない。旧測定はこの分布だけ
だったため、実 IPA の Fiat-Shamir challenge より著しく軽い可能性があった。

### full-width scalar（新規）

```text
seed = "branch88/halo2-ipa-msm-wasm/full-width/v1"   （公開固定 seed）
wide[0..32] = SHA-256(seed || i.to_be_bytes() || 0x00)
wide[32..64] = SHA-256(seed || i.to_be_bytes() || 0x01)
scalar_i = Fr::from_uniform_bytes(wide)              （512-bit wide reduction）
```

- `Fr::from_uniform_bytes` は transcript でも使われる 512-bit 一様還元で、
  rejection sampling は不要。値域は BN254 scalar field 全体。
- OS RNG・時刻・環境依存値は使わない。同じ index は常に同じ `Fr` になる。
- 観測分布（`k = 12`・4,096 個、artifact の `msm` エントリ）:
  - bit length: min 241 / median 253 / max 254 bit
  - `zero_scalars`: 0、`high_bit_scalars`（254 bit）: 1,383 / 4,096
  - `identity_points`: 0（`ParamsIPA` generator に identity は含まれない）
- `k = 15` でも min 240 / median 253 / max 254 bit で、small の 47 bit とは
  明確に異なる。

CI は full-width エントリに対して `max_bits >= 254`、`zero_scalars == 0`、
`high_bit_scalars > 0`、`identity_points == 0` を要求する。

### 境界ケース（`k = 12`・4,096 点で計測）

| ケース | 内容 |
|---|---|
| `zero` | 全スカラー 0（結果は identity） |
| `one` | 全スカラー 1（= generator の総和） |
| `p-1` | 全スカラー `-1`（254 bit、全 high-bit） |
| `high-bit-253` | 全スカラー `2^253`（最上位 bit のみ） |
| `sparse-single-bit` | index ごとに 1 bit だけ立つ値（`1 << (i mod 254)`） |
| `dense-full-width` | 位置ごとに独立な full-width Fr |
| `duplicate-pairs` | `full_width(i/2)` で 2 個ずつ重複 |

## 測定条件

- `PLAN = k = 8, 10, 12, 13, 14, 15`（点数 256 / 1,024 / 4,096 / 8,192 /
  16,384 / 32,768）。各 k で実際の `2^k` 個の `ParamsIPA` generator を使う。
- 各 `(k, distribution)` の MSM 反復: 256: 5、1,024: 4、4,096: 3、8,192: 3、
  16,384: 2、32,768: 2。min と median を記録。
- native は全 plan。wasm は `HALO2_IPA_MSM_WASM_MAX_K`（CI 既定 13）で上限を
  設ける。`k = 14` は補助実行で測定、`k = 15` の wasm は CI 予算（Params 生成が
  支配的）を超えるため未計測。
- 算術ループ:
  - field mul: 100,000 回（`acc = acc * acc + 3`）
  - field add: 100,000 回（`acc = acc + 5`）
  - point add: 10,000 回（`G1` の加算）
  - scalar mul: 1,000 回（`G1::generator() * Fr`）
- clone: 最大 k の `Vec<G1Affine>` と `Vec<Fr>` を 5 回ずつ。
- すべて `std::time::Instant`、結果は `std::hint::black_box` で消費。
- 実行環境: Linux x86_64、rustc 1.99.1、Node v24.22.1。共有ホスト上の単発計測で
  あり、CPU 競合で値は変動する。以下は artifact に保存した 1 回分の median。

## 実測結果（median, ms）

### small vs full-width MSM

| k | 点数 | native small | native full | full/small | wasm small | wasm full | full/small | wasm/native (full) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 8 | 256 | 0.943 | 3.844 | 4.08x | 7.310 | 37.532 | 5.13x | 9.76x |
| 10 | 1,024 | 2.133 | 12.084 | 5.67x | 24.242 | 157.733 | 6.51x | 13.05x |
| 12 | 4,096 | 6.370 | 39.071 | 6.13x | 90.309 | 429.490 | 4.76x | 10.99x |
| 13 | 8,192 | 17.503 | 36.853 | 2.11x | 212.208 | 580.404 | 2.74x | 15.75x |
| 14 | 16,384 | 20.440 | 69.384 | 3.39x | 252.184* | 853.816* | 3.39x* | 12.31x* |
| 15 | 32,768 | 40.134 | 92.600 | 2.31x | 未計測 | 未計測 | — | — |

`*` `k = 14` の wasm は CI と同じ binary を `HALO2_IPA_MSM_MAX_K=14` で実行した
補助実行 1 回の値（wall 320 s）。CI の main run とは別の単発計測であり、共有
ホストの負荷で変動する。参考値として扱う。

**最重要の観測:** full-width は small の概ね 2〜6 倍（native）／約 2.7〜6.5 倍
（wasm）かかる。旧測定の「k=12・wasm 95 ms」は small scalar に対する値であり、
同じ 4,096 点でも full-width では約 429 ms だった。**small scalar の値から実
IPA の検証費用を外挿してはならない。** また full-width の wasm/native 比は
10〜16 倍で、small の比より大きい。スカラーが広いと非ゼロ window が増え、
wasm の点加算・field 乗算がより多く走るためと解釈できる。

### 境界ケース（`k = 12`、4,096 点）

| ケース | native median | wasm median | 結果 identity |
|---|---:|---:|---|
| `zero` | 0.502 | 0.873 | true |
| `one` | 2.975 | 15.292 | false |
| `p-1` | 38.388 | 379.398 | false |
| `high-bit-253` | 9.061 | 44.978 | false |
| `sparse-single-bit` | 9.098 | 43.281 | false |
| `dense-full-width` | 44.669 | 432.926 | false |
| `duplicate-pairs` | 38.774 | 493.407 | false |

- `zero` は bucket 加算が不要なためほぼ無料。
- `high-bit-253` と `sparse-single-bit` は 1 window 程度しか非ゼロでなく、
  dense full-width より 5〜10 倍速い。**scalar のビット位置・window 使用率が
  実行時間に強く効く**ことを示す。
- `p-1`・dense・duplicate は worst-case に近い。実 IPA challenge は full-width
  に近い分布なので、dense full-width を主指標にすべきである。

### full fixture verification（Poseidon2 hash3 `k = 8`）

| 項目 | native | wasm32-wasip1 |
|---|---:|---:|
| fixture | `halo2_ipa_poseidon2_v1.hex` | 同左 |
| proof bytes（envelope） | 3,724 | 3,724 |
| cold（初回、Params 生成 + VK decode 含む） | 148.885 ms | 1,964.385 ms |
| warm reps | 5 | 5 |
| warm min | 6.095 ms | 60.687 ms |
| warm median | 6.331 ms | 94.976 ms |
| 正しい proof 受理 | true | true |
| 誤った instance 拒否 | true | true |

warm は thread-local の prepared VK / Params キャッシュが効いた状態で、canister の
warm verify に近い。cold は `ParamsIPA::new(8)` の hash-to-curve と VK decode を
含むため、canister の install/upgrade 直後に相当する。

**full verify と isolated MSM は別物である。** k=8 の synthetic full-width MSM は
native 3.844 ms / wasm 37.532 ms で、warm full verify の 6.331 / 94.976 ms とは
一致しない。full verify には複数の commitment/MSM、transcript、公開 instance の
`commit_lagrange` などが含まれる。

### 算術ループ・clone

| 項目 | 反復 | native median | wasm median | wasm/native |
|---|---:|---:|---:|---:|
| field mul | 100,000 | 4.245 ms | 24.710 ms | 5.82x |
| field add | 100,000 | 0.751 ms | 2.252 ms | 3.00x |
| point add | 10,000 | 9.034 ms | 42.728 ms | 4.73x |
| scalar mul | 1,000 | 240.782 ms | 1,401.922 ms | 5.82x |
| `Vec<G1Affine>` clone (k=15 native / k=13 wasm) | 5 | 0.112 ms | 0.016 ms | — |
| `Vec<Fr>` clone（同上） | 5 | 0.070 ms | 0.008 ms | — |

参考: 256 点の素朴 MSM（small）は native 77.4 ms / wasm 375.2 ms。個別 scalar mul
（1 回 240.8 / 1,401.9 ms）を 256 回行うより `best_multiexp` がはるかに速く、
MSM が有効に効いている。clone は最上位 k でも 0.1 ms 未満で、MSM 時間の 1% 未満。

## MSM 結果の独立検証

- **small サイズ（256 点、境界ケースは 16 点）**: 素朴な
  `sum(scalar_i * base_i)` と `best_multiexp` の結果を完全一致で比較。すべて true。
  `zero` ケースは結果が `G1::identity()` であることも明示的に確認。
- **最大サイズ（各 distribution の k=15）**: `MSM(s) + MSM(-s) = identity` を確認。
  これは**必要条件であり、完全な等価性証明ではない**（異なる点・scalar でも
  identity になり得る）。JSON の `identity_check_caveat` に明記している。
- **境界ケース**: 上表のとおり `zero` のみ identity、他は非 identity。既知の
  期待値（zero → identity）と一致。
- すべての MSM で bucket 蓄積・summation by parts・最終加算を省略していない。
  未検証 accumulator の受理もしない。

## 実 IPA verify について何が言えるか／言えないか

言えること:

- full-width scalar の MSM は small scalar より明確に高コストで、wasm では
  k=12・4,096 点で約 429 ms、k=13・8,192 点で約 580 ms かかる。
- 固定 seed の full-width 分布（median 253 bit、zero なし）は実 challenge の
  ビット幅に近く、旧 small 分布より保守的な見積もりを与える。
- committed k=8 fixture の full verify は warm で native 6.3 ms / wasm 95.0 ms、
  cold で 148.9 / 1,964.4 ms。fixture は正しく受理され、誤 instance は拒否される。

言えないこと（重要）:

- **実 proof の最終 MSM の厳密な scalar/base ベクトルは抽出していない。**
  `halo2_axiom::plonk::verifier::verify_proof` の最終 MSM は transcript challenge・
  各 commitment・multiopen/strategy の内部で構成され、release コードに侵襲的な
  hook を入れずに取り出すことはできない。synthetic full-width MSM は代理指標で
  あり、実最終 MSM そのものではない。JSON は `final_msm_extracted: false` を
  明示している。
- full verify の時間を「最終 MSM の時間」として分解していない。上記のとおり
  full verify には transcript・複数 commitment・公開 instance commitment が含ま
  れる。
- k=8 の結果を大規模回路（k=13/14/15）の full verify へ単純外挿しない。
- PocketIC の instructions/cycles は本タスクでは測っていない（§6.2 の複合回路
  ICP 計測の範囲）。安全な MSM-only canister を新設していない。

## 安全な MSM / window 最適化は正当化されるか

**現行の安全な実装を維持する。追加の MSM 実装変更は行わない。**

理由:

1. 測定で hotspot は「full-width scalar の非ゼロ window 数」と wasm の点加算・
   field 乗算にあると確認できたが、`best_multiexp` の window 幅 `c` は vendored
   halo2curves 側の実装で、変更には上流 patch・結果一致・bucket メモリ・
   soundness 非低下の再検証が必要。本タスクの所有範囲外であり、根拠なく
   再実装しない。
2. `sparse-single-bit` が dense より 5〜10 倍速いことは window/bucket 使用率の
   影響を示すが、実 challenge は dense に近い。sparse 向けの特別扱いを入れても
   実 proof の費用は下がらない。
3. clone・所有権の削減は最大 k でも 0.1 ms 未満で、MSM の 1% 未満。効果がない。
4. field/point 演算の置き換えは upstream 管理で、ローカルに安全な代替を入れる
   根拠がない。WASM SIMD 等も対象 ICP runtime で利用可と実証できていない。

したがって、bucket/window 幅の wasm 向け再調整や固定基底の事前計算は、別タスク
で上流実装・等価性テスト・ICP runtime 検証と合わせて評価する項目として残す。
本タスクではデータのみ提供する。

## wasm import / メモリ / サイズ監査

- wasm サイズ: **9,340,086 bytes（約 8.9 MiB）**。full fixture verify のため
  `rust_crypto_ffi` rlib を link するので、MSM 専用だった旧 2.57 MiB より大きい。
- SHA-256: `c735eb8548d4763d2c4038bcb55fcaee18fa69deaa4a1bf86071ea9657c8bca0`
- import 数: **7**。すべて `wasi_snapshot_preview1` の関数。`env` / `js` /
  wasm-bindgen import は 0。
  - `random_get`, `environ_get`, `environ_sizes_get`, `clock_time_get`,
    `fd_write`, `proc_exit`, `sched_yield`
- メモリセクションの shared flag は false。atomics / threads / shared memory なし。
- **OS entropy の扱い**:
  - MSM・境界ケース・scalar 生成だけを実行する probe run
    （`HALO2_IPA_MSM_SKIP_FULL_VERIFY=1`, max k=8）では `random_get` 呼び出しは
    **0 回**。CI が実際に `random_get` をラップして回数を検査する。
  - full fixture verify を含む main run では **1 回**だけ `random_get` が呼ばれる。
    これは Rust の `HashMap` が SipHash key を初期化する際の std の挙動で、
    `VerifyingKey::read` 内の `ConstraintSystem` 構築に由来する。暗号学的乱数
    ではなく、proof/instance の値にも影響しない。既存の `halo2_ipa_verify`
    wasm でも同じ 1 回が発生する（本タスクで確認）。
  - CI は main run で 2 回以上、probe run で 1 回以上を失敗とする。
- `WebAssembly.Module.imports` と wasm バイナリのメモリセクション解析の両方で
  CI が検証する。

vendored `halo2-axiom` 0.5.3 は `multicore` を default feature から外しているため、
wasm32-wasip1 では `best_multiexp` は single-thread の `msm_parallel`（実質
`msm_serial` 1 chunk）として動作する。`best_multiexp` は wasm32-wasip1 でそのまま
利用可能である。

## 再現手順

```bash
cd /application/rustcrypto-ffi

# native（JSON を stdout に 1 行、全 k）
cargo run --locked --release --example halo2_ipa_msm_wasm

# 型チェック
cargo check --locked --example halo2_ipa_msm_wasm

# wasm ビルド
cargo build --locked --release --example halo2_ipa_msm_wasm --target wasm32-wasip1

# 任意: wasm の k 上限を変える（例: 14）
#   HALO2_IPA_MSM_MAX_K=14 を WASI env で渡す

cd /application

# native + Node 24 WASI 実行、JSON/import/サイズ/entropy 検証、artifact 出力
bash ci/test_halo2_ipa_msm_wasm.sh /tmp/opencode/halo2-ipa-msm-wasm-full
```

`ci/test_halo2_ipa_msm_wasm.sh` の環境変数:

- `HALO2_IPA_MSM_WASM_MAX_K`（既定 13）: wasm の最大 k。
- `HALO2_IPA_MSM_WASM_TIMEOUT_SECONDS`（既定 900）: native/wasm 各実行の timeout。
- `HALO2_IPA_MSM_RUST_WASM_TARGETS_INSTALLED=1`: `rustup target add` を省略。

artifact:

- `/tmp/opencode/halo2-ipa-msm-wasm-full/environment.txt`
- `/tmp/opencode/halo2-ipa-msm-wasm-full/native.json`
- `/tmp/opencode/halo2-ipa-msm-wasm-full/wasm.json`
- `/tmp/opencode/halo2-ipa-msm-wasm-full/wasm-imports.json`
- `/tmp/opencode/halo2-ipa-msm-wasm-full/measurements.json`

本ドキュメントの数値は上記 artifact（`schema = branch88/halo2-ipa-msm-wasm-v2`）
の 1 回分である。共有ホストの負荷で median は変動するため、再計測時は同じ
artifact を比較すること。実測していない値を成果として記載しない。

## 制約・未実施

- PocketIC の instruction/cycles は未計測。canister の warm verify 費用は
  §6.2 の複合回路 ICP 計測で別途扱う。MSM-only の安全でない canister は追加
  していない。
- wasm `k = 15` は Params 生成が支配的で CI 予算を超えるため未計測。native の
  k=15 と wasm k=14 までの実測を記録した。k=15 の wasm 値を native から換算
  しない。
- `k = 14` wasm の数値は CI 外の補助実行 1 回であり、CI 実行と同一負荷では
  ない。
- 実 proof の最終 MSM ベクトルは抽出していない（`final_msm_extracted: false`）。
- 外部監査は未実施。本測定は資産用途の安全性保証ではない。
