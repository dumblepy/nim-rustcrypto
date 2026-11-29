# Halo2 IPA/BN254 公開 Params artifact と検証キャッシュ（branch 88）

このドキュメントは、branch 88 で追加した **決定論的 IPA params の事前生成・
検証付きロード**、**複数 `k` の params キャッシュ**、**検証成功後の VK
キャッシュ** をまとめる。対象 profile は `halo2-axiom 0.5.3 (vendored) /
BN254 G1 / Fr / IPA(BGH19) / Blake2b` であり、SRS ceremony・秘密 trapdoor・
trusted generator は導入していない。

関連:

- [`halo2-ipa.md`](../halo2-ipa.md) — C ABI / Nim API / wire format
- [`poseidon2-halo2-gate.md`](poseidon2-halo2-gate.md) — Poseidon2 回路の列/行
- [`ic-branch85.md`](ic-branch85.md) — ICP canister の実測
- [`benchmarks-branch88.md`](benchmarks-branch88.md) — 最適化前後の比較

## 1. なぜ artifact にするか

従来 `params_for(k)` は毎回 `ParamsIPA::new(k)` を実行していた。これは
`hash_to_curve("Halo2-Parameters")` で `2^k` 個の G1 点を生成し、さらに
Lagrange 基底への変換を行うため、cold path の費用が大きい。params は `k`
だけから決まる公開値であり、秘密情報ではない。

branch 88 では次の 2 段階で cold / warm 費用を下げる。

1. 承認済み `k` の `ParamsIPA` をオフラインで生成し、**curve / profile /
   derivation revision / k / codec version / length / SHA-256** を固定した
   artifact として配布する。
2. runtime では artifact を検証してロードし、`Rc` 共有の複数 `k` キャッシュに
   保持する。warm path では params の clone / 再生成 / Lagrange 変換を行わない。

artifact を使用しなくても、従来どおり `ParamsIPA::new(k)` へ安全に
フォールバックする。artifact の欠落・破損・digest 不一致は「未承認 artifact」
として扱い、間違った params を受け入れることはない。

## 2. artifact wire format

すべての整数は big-endian。

```text
magic "RCH2PAR1" (8)
profile_id u32                 (= 1: bn254 / ipa / halo2-axiom 0.5.3)
derivation_revision u32        (= 1: vendored ParamsIPA::new の導出)
codec_version u32              (= 1)
k u32                          (4..=16)
kind u8                        (0 = prover-full, 1 = verifier build)
flags [3]                      (すべて 0)
payload_len u32
payload
sha256(payload) [32]
```

header は 32 bytes、trailer digest は 32 bytes であり、全体長は
`64 + payload_len` に一致しなければならない。入力は最大
`HALO2_IPA_PARAMS_MAX_ARTIFACT_LEN` で bound し、magic / profile / revision /
codec / k / kind / flags / length / payload digest を decode 前に検査する。

### 2.1 prover-full payload

upstream `ParamsIPA::write` と同一のバイト列である。

```text
k u32 LE | g[2^k] | g_lagrange[2^k] | w | u
```

読み込みは `ParamsIPA::read` を使い、`k` と長さを事前検査したうえで、
再シリアライズしたバイト列が入力と完全一致することを確認する。これにより
非 canonical な点や trailing bytes を拒否する。BN254 G1 は cofactor 1
なので、on-curve かつ canonical な点はそのまま prime-order subgroup に属する。

### 2.2 verifier payload（full point set を保持）

当初は IPA の **検証** が `g`・`w`・`u` だけを参照するという前提で、`g_lagrange`
を省く「verifier-only 最小表現」を実装した。しかし vendored `halo2-axiom` の
`plonk::verifier::verify_proof` は、公開 instance を
`Params::commit_lagrange` でコミットするため **`g_lagrange` も読む**。実際に
`g` のみの params で検証すると `commit_lagrange` の MSM 長不一致で panic する
ことを確認した（native と wasm の両方）。

したがって verifier 用 artifact も prover-full と同じ
`k | g | g_lagrange | w | u` を持つ。kind=1 は「検証ビルド用」の意図と
埋め込み artifact の選択を表すが、点集合は削減しない。削減できるのは
`hash_to_curve` と Lagrange 変換の **再実行** であり、cold 費用の主因は
こちらである。`ParamsIPA::new` の導出・`read` / `write`・generator provenance
は変更していない。

| kind | payload | artifact 全体 | payload SHA-256 |
|---|---:|---:|---|
| prover-full (k=8) | 16,452 B | 16,516 B | `4c82d145210a552a027dd2658e07bd57056bfaae3f09803bf010f7eb779ed1d1` |
| verifier (k=8) | 16,452 B | 16,516 B | `4c82d145210a552a027dd2658e07bd57056bfaae3f09803bf010f7eb779ed1d1` |

承認済み payload SHA-256 は `halo2_ipa_params.rs` の定数テーブル
（`HALO2_IPA_PARAMS_PROVER_PAYLOAD_SHA256`）に固定している。生成される
`rustcrypto-ffi/artifacts/*.manifest.json` はその値を再確認するための
ローカル成果物であり、git にはコミットしない。

### 2.3 k=8..=15 の manifest / digest / サイズ

`cargo run --locked --release --example halo2_ipa_params_gen -- artifacts` は
`k = 8..=15` の prover-full / verifier artifact と、各 `k` の manifest、およ
び全件をまとめた `halo2_ipa_bn254.manifest.json` を出力する。両 kind は同じ
full point set（`g_lagrange` を含む）を持ち、payload は同一である。artifact
全体の差は header の kind バイトだけである。

| k | payload_len | encoded_len | payload SHA-256（prover/verifier 共通） |
|---:|---:|---:|---|
| 8 | 16,452 | 16,516 | `4c82d145210a552a027dd2658e07bd57056bfaae3f09803bf010f7eb779ed1d1` |
| 9 | 32,836 | 32,900 | `e5e3d65def33f04f57e982e7c75d14bd371aa1b252bb1efa5f3b9607a3dcf94f` |
| 10 | 65,604 | 65,668 | `cdc73811c97aca4ddd9c895510fd13a792bf8bb232c66193fb1277191bf0978d` |
| 11 | 131,140 | 131,204 | `f8066f78d53f9f53d3ab22362f15aba58b8a87f4d81750f6eef3fd1248af2313` |
| 12 | 262,212 | 262,276 | `3d99e109a2ad144c247d12708da4710b344f8318309cd296dd7be5e9c2c2fc25` |
| 13 | 524,356 | 524,420 | `d74a1c777a27c5148f16c2ee7d356106ba53e403c2784d29bae1f8b6deae02e0` |
| 14 | 1,048,644 | 1,048,708 | `d3e86a2fa3dc63e861f9e8f6ba78528b47418e859cd236ba0520e098311d34f7` |
| 15 | 2,097,220 | 2,097,284 | `ee8a94e0e3168a06a595b24f1f3b0fea410958f8ab9f2701641ef9bf26ab0077` |

prover + verifier の 2 kind × 8 k で約 8.1 MiB である。k を 1 増やすと
payload はほぼ倍になるため、アプリ側で必要な `k` だけを埋め込む
`halo2-ipa-params-artifact` / 多 k の `...-multi` を選択できる。


## 3. 生成と再現

artifact は承認済み `k` について、native のオフライン generator で生成する。
`rustcrypto-ffi/artifacts/` は**ビルド入力の生成物**であり、git には
コミットしない（`.gitignore` 対象）。承認済み payload SHA-256 は Rust の
定数テーブルに固定しており、生成時に必ず照合する。

```bash
cd /application
bash ci/halo2_ipa_params_artifacts.sh
# 強制再生成:
HALO2_IPA_PARAMS_REGENERATE=1 bash ci/halo2_ipa_params_artifacts.sh

# 個別に generator を直接実行する場合:
cd /application/rustcrypto-ffi
cargo run --locked --release --example halo2_ipa_params_gen -- artifacts
```

クリーン checkout で `halo2-ipa-params-artifact*` feature をビルドする場合は、
先に上記スクリプトを実行する必要がある。`ci/test_ic_branch85.sh` と
`ci/test_ic_branch88_composite.sh` は自動的に生成・検証する。

generator は `k = 8..=15` それぞれについて `ParamsIPA::new(k)` から決定的に
生成し、次を assert する。

- 2 回生成した artifact がバイト一致すること
- full payload が `ParamsIPA::new(k).write(...)` とバイト一致すること
- prover-full と verifier の payload が一致すること（full point set を保持）
- 埋め込み予定の artifact の payload SHA-256 が Rust の定数テーブルおよび
  manifest と一致すること

独立再生成の検証 API は `halo2_ipa_params::verify_regenerated(bytes, k, kind)`
である。これは artifact を parse / validate した後、同じ `(k, kind)` を再生成
して全体バイト列の一致を要求する。

## 4. runtime での安全なロード

### 4.1 feature

3 つの埋め込み feature がある。

| feature | 埋め込む k | 用途 |
|---|---|---|
| `halo2-ipa-params-artifact` | 8 のみ | 既存の k=8 専用挙動を維持 |
| `halo2-ipa-params-artifact-multi` | 8..=15 | 複数 k を runtime 生成なしで扱う |
| `halo2-ipa-params-artifact-required` | 8..=15 | 本番 strict。未承認 k は fail closed |
| `halo2-ipa-params-artifact-multi-verifier-only` | 8..=15 | verify-only build で verifier 配列だけを埋め込み、wasm を約 4 MiB 削減 |

`halo2-ipa-params-artifact-required` は `...-multi` を含意する。
`...-multi-verifier-only` は verify-only canister 用で、prover-full 配列を
`include_bytes!` しない（k=8..=15 の verifier 配列のみ）。Rust composite ICP
canister では wasm が 11,257,137 B → 7,077,476 B になった。
`halo2-ipa-verify-only` と併用した場合は **verifier** artifact を、通常
build では **prover-full** artifact を使う。kind は点集合ではなくビルド意図
を表す。

```bash
# verify-only canister（k=8 のみ）
cargo build --release --target wasm32-unknown-unknown \
  --features halo2-ipa-verify-only,halo2-ipa-params-artifact

# verify-only canister（k=8..15、本番 strict）
cargo build --release --target wasm32-unknown-unknown \
  --features halo2-ipa-verify-only,halo2-ipa-params-artifact-required

# prover / keygen を含む通常 build（k=8..15）
cargo build --release --features halo2-ipa-params-artifact-multi
```

`halo2-ipa-params-artifact` のみの build では `k != 8` または artifact 検証
失敗時に `ParamsIPA::new(k)` へフォールバックする。`...-multi` では
`k = 8..=15` の承認済み artifact をロードし、それ以外は従来どおり
フォールバックする。artifact は `include_bytes!` で固定されるため、差し替え
にはコード変更・再ビルド・レビューが必要である。canister の upgrade /
reinstall では heap キャッシュは失われるが、埋め込み artifact は wasm に
含まれるため再ロードできる。

### 4.2 strict fail-closed モード

`halo2-ipa-params-artifact-required` は本番用の厳格モードである。
`params_for_checked(k)` は次のように動作する。

- params キャッシュ hit: その `Rc` を返す。
- miss: `k` の承認済み埋め込み artifact だけを検証・ロードしてキャッシュする。
- 未承認 `k`、埋め込みなし、長さ/digest/profile 不一致: ただちに
  `RUSTCRYPTO_ERR_INVALID_PARAMETER` を返す。
  `ParamsIPA::new(k)` を起動せず、キャッシュにも挿入しない。

`keygen_blobs`、prove、`verify_impl` はこの checked 経路を使うため、未承認
`k` の VK は高コストの params 生成へ進まず失敗する。互換 API である
`params_for(k) -> Rc` は外部 registry の既存呼び出しのために残しており、
strict モードの保証は checked 経路（`halo2_ipa.rs` の keygen/prove/verify）
に適用される。strict build の互換 `params_for` が未承認 `k` に到達した場合は
その呼び出しだけ runtime 生成し、**キャッシュには挿入しない**。registry 側の
呼び出しを strict 化する場合は、registry の `params_for` を
`params_for_checked` に置き換える必要がある。

### 4.3 検証項目

`parse_and_validate(bytes, expected_payload_sha256)` は次をすべて満たす場合
だけ `ParamsIPA` を返す。

- total length が `64 + payload_len`、上限以内
- magic / profile_id / derivation_revision / codec_version が固定値
- `k` が 4..=16、kind が既知、flags がすべて 0
- payload の SHA-256 が trailer と一致し、caller 指定 digest とも一致
- full payload: 先頭 `k`（LE）が header と一致し、`ParamsIPA::read` 後の
  再シリアライズが完全一致
- verifier payload: full payload と同じく `g` / `g_lagrange` が各 `2^k` 点、
  `w` / `u` が各 1 点で、各点が canonical compressed encoding
- 異なる curve / profile / k / derivation / codec / 改変 artifact を拒否
- 無制限 allocate や panic を起こさない（全長・全切断・先頭破損の負例テスト）

caller が独自に配布する artifact をロードする場合も、承認済み payload
SHA-256 を必ず渡す。C ABI / Nim API は artifact を caller から受け取らない
（既存 `verify` API の挙動は維持）。

## 5. キャッシュ

### 5.1 params

`params_for(k)` は thread-local の bounded LRU キャッシュを使う。

- 最大 4 エントリ / 64 MiB（full params を保守的に見積もる）
- hit 時は `Rc<ParamsIPA>` の clone のみ。`ParamsIPA` の clone・再生成なし
- 異なる `k`（例: 8 / 12 / 13 / 14 / 15）を交互に使っても単一スロット
  thrashing を起こさない
- 上限を超える場合は最も古いエントリを eviction。k=15 でも 1 エントリは
  約 2 MiB の見積りなので 4 エントリは 64 MiB 内に収まる
- 成功した artifact load もキャッシュ対象。通常モードの fallback 生成も
  同じキャッシュに入る
- strict モードでは承認済み artifact のロード成功だけをキャッシュし、
  未承認 `k` をキャッシュしない
- thread / canister instance 単位の heap であり、upgrade で失われる。
  stable memory へ永続化しない。trusted SRS ではない

upgrade / cold 時は埋め込み artifact を各 `k` につき 1 回 parse/decode する。
multi-k build でも実際に使う `k` の artifact だけをロードするため、未使用
`k` の decode 費用は発生しない。wasm サイズは k ごとに約 2 倍ずつ増えるので、
不要な `k` を含む multi build は配布サイズとの trade-off になる。

`halo2-ipa-params-cache` feature は互換のために受理するが、branch 88 以降は
multi-k キャッシュが常に有効なため no-op である。

### 5.2 VK（prepared verifier）

warm verify では VK の `VerifyingKey::read` も省略する。

- key: complete VK envelope の SHA-256 + circuit scope / `circuit_id` / `k`
- 最大 4 エントリ / 8 MiB、LRU
- 完全な envelope 検証（magic / circuit id / k / serialized prefix /
  trailing bytes）は **毎回** 実行する
- cache hit 時だけ VK decode を省略する
- **検証成功後にだけ挿入**する。不正 proof・decode 失敗・digest pin 不一致では
  挿入しない
- `validate_vk` / `validate_vk_pinned` はキャッシュへ挿入しない
- `verify_pinned` の digest 照合は VK decode と params 生成より前に行う
- 外部 registry 回路も circuit type scope で分離して同じ cache を使う

### 5.3 寿命と上限

params / VK キャッシュはどちらも通常の thread-local heap であり、raw pointer
や FFI handle を永続化しない。reentrancy は `RefCell` の短い borrow で完結し、
borrow 中に外部コードを呼ばない。上限を超える artifact / VK はキャッシュせず、
検証自体は継続する。

## 6. 実測（native、1 run）

測定環境: Linux x86_64、`rustc 1.99.1`、release。数値は 1 回の実行であり、
CPU 負荷・ツールチェーン・allocator に依存する。ICP / browser の数値ではない。

```bash
cd /application/rustcrypto-ffi
cargo run --locked --release --example halo2_ipa_cache_bench
```

| 項目 | 値 |
|---|---:|
| `ParamsIPA::new(8)` | 241.7 ms（1 run） |
| k=8 full payload | 16,452 B |
| k=8 verifier artifact | 16,516 B（full point set） |
| verifier artifact の parse+decode | 15.0 ms（例: 16516 B） |
| cubic verify（cold: params + VK decode） | 214.9 ms |
| cubic verify（warm: 両キャッシュ hit） | 13.7 ms |
| Poseidon2 verify（params は既に warm、VK decode 含む） | 12.2 ms |
| Poseidon2 verify（warm） | 29.6 ms（1 run、ノイズ大） |
| cubic / Poseidon2 を 8 回交互 verify | 190.3 ms（約 23.8 ms/回） |

artifact の parse は点の canonical 検査を含むため、生成より軽いがゼロではない。
それでも cold verify の支配要因だった `hash_to_curve` + Lagrange 変換を
避けられる。warm では params/VK の再生成・decode がなく、verify 本体（IPA
最終 MSM と transcript）だけになる。

### 6.1 k=8/12/13/14/15: runtime 生成 vs artifact ロード

`halo2-ipa-params-artifact-multi` を有効にした release build で、
`ParamsIPA::new(k)` と埋め込み artifact の parse/decode を同一 run で測った
（Linux x86_64、1 run。ノイズを含む）。

```bash
cd /application/rustcrypto-ffi
cargo run --locked --release --features halo2-ipa-params-artifact-multi \
  --example halo2_ipa_cache_bench
```

| k | `ParamsIPA::new(k)` | artifact 全体 | artifact load | runtime 生成回避 |
|---:|---:|---:|---:|---|
| 8 | 269.3 ms | 16,516 B | 15.7 ms | はい |
| 12 | 2,689.2 ms | 262,276 B | 255.5 ms | はい |
| 13 | 5,550.5 ms | 524,420 B | 320.1 ms | はい |
| 14 | 9,691.9 ms | 1,048,708 B | 674.7 ms | はい |
| 15 | 23,998.3 ms | 2,097,284 B | 1,636.5 ms | はい |

同環境の別 run では k=15 が生成 37.0 s / load 3.6 s まで振れた。数値は
1 run の参考値であり、artifact load の方が生成より一桁小さいという順序は
安定している。

k=15 の runtime 生成は 1 run で 37 秒かかり、cold verify の上限として現実的
ではない。埋め込み artifact のロードは同じ full point set を検証しつつ、
k=15 でも約 3.6 秒に収まる。`ParamsIPA::new` を避けられることが multi-k
埋め込みの主目的である。artifact load は point の canonical/on-curve 検査と
再シリアライズ一致を含むため、生成より軽いがゼロではない。

### 6.2 PocketIC（k=8、verify-only + artifact）

`ci/test_ic_branch85.sh` は `halo2-ipa-verify-only` と
`halo2-ipa-params-artifact` を同時に有効にして canister をビルドする。

| 項目 | cubic | Poseidon2 hash3 |
|---|---:|---:|
| cold instructions | 1,304,260,479 | 1,500,276,675 |
| warm instructions | 551,142,842 | 718,145,235 |
| memory | 53 pages | 54 pages |
| wasm size | 2,844,699 B | 2,845,275 B |
| VK / proof | 126 / 1,164 B | 702 / 3,724 B |

artifact 埋込により cold は旧 18B 級から 1.3–1.5B instructions へ下がった。
warm は params / VK cache の hit で、旧 warm と同程度以下。詳細は
[`benchmarks-branch88.md`](benchmarks-branch88.md) を参照。

## 7. ICP / Browser との相互運用

- C ABI / Nim API のシグネチャは変更しない。artifact は Rust crate の
  build-time feature として選択する。
- verify-only ICP canister は `halo2-ipa-verify-only,halo2-ipa-params-artifact`
  （k=8）または `halo2-ipa-verify-only,halo2-ipa-params-artifact-required`
  （k=8..15、strict）でビルドでき、prover / compiler / RNG をリンクしない。
- Browser Worker は既存の `halo2-ipa-params-cache` 相当の multi-k cache を
  そのまま使う。wasm では thread-local が単一 thread に閉じる。
- params artifact を配布物に含める場合も、revision / k / kind / length /
  SHA-256 を release note と manifest に固定する。

## 8. セキュリティ上の制約

- artifact は **公開値** であり、SRS ceremony ではない。秘密 trapdoor を
  含まない。
- artifact の digest を pin しない場合、攻撃者は別 `k` / 別 profile の
  params を渡そうとするが、header の `k` / profile / codec と点の canonical
  検査、VK の構造検査、proof の検証で拒否される。承認済み配布物では
  digest pin を必須とする。
- caller-provided params / `k` は信頼しない。`k` は VK header から読み、
  4..=16 に制限する。artifact の `k` と VK の `k` が異なる場合は、その VK に
  対する proof が検証できない。
- verifier 用 artifact も full point set を持つ。`g_lagrange` を省いた
  params は `commit_lagrange` で失敗するため、検証に使ってはならない。
- 旧 Poseidon2 artifact は現行回路形状では decode できない。
  それでも magic は認可境界ではないため、承認済み VK digest の pin を維持する。
- 本実装は内部レビュー済みだが外部監査ではない。性能上限・未達条件は
  [`benchmarks-branch88.md`](benchmarks-branch88.md) を参照。
