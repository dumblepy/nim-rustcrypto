# Halo2 IPA/BN254 公開 Params artifact と検証キャッシュ（branch 88）

このドキュメントは、branch 88 で追加した **決定論的 IPA params の事前生成・
検証付きロード**、**複数 `k` の params キャッシュ**、**検証成功後の VK
キャッシュ** をまとめる。対象 profile は `halo2-axiom 0.5.3 (vendored) /
BN254 G1 / Fr / IPA(BGH19) / Blake2b` であり、SRS ceremony・秘密 trapdoor・
trusted generator は導入していない。

関連:

- [`halo2-ipa.md`](halo2-ipa.md) — C ABI / Nim API / wire format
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

`rustcrypto-ffi/artifacts/halo2_ipa_bn254_k8.manifest.json` に同じ metadata と
SHA-256 を固定している。

## 3. 生成と再現

artifact は承認済み `k` について、native のオフライン generator で生成する。

```bash
cd /application/rustcrypto-ffi
cargo run --locked --release --example halo2_ipa_params_gen -- artifacts
```

generator は `ParamsIPA::new(k)` から決定的に生成し、次を assert する。

- 2 回生成した artifact がバイト一致すること
- full payload が `ParamsIPA::new(k).write(...)` とバイト一致すること
- 埋め込み予定の k=8 artifact の payload SHA-256 が manifest と一致すること

独立再生成の検証 API は `halo2_ipa_params::verify_regenerated(bytes, k, kind)`
である。これは artifact を parse / validate した後、同じ `(k, kind)` を再生成
して全体バイト列の一致を要求する。

## 4. runtime での安全なロード

### 4.1 feature

`halo2-ipa-params-artifact` を有効にすると、k=8 の承認済み artifact を
build-time で埋め込む。`halo2-ipa-verify-only` と併用した場合は
**verifier** artifact（16,516 B）を、通常 build では **prover-full**
artifact（16,516 B）を使う。kind は点集合ではなくビルド意図を表す。

```bash
# verify-only canister
cargo build --release --target wasm32-unknown-unknown \
  --features halo2-ipa-verify-only,halo2-ipa-params-artifact

# prover / keygen を含む通常 build
cargo build --release --features halo2-ipa-params-artifact
```

feature が無効、`k != 8`、または artifact の検証に失敗した場合は
`ParamsIPA::new(k)` へフォールバックする。artifact は `include_bytes!` で
固定されるため、差し替えにはコード変更・再ビルド・レビューが必要である。
canister の upgrade / reinstall では heap キャッシュは失われるが、埋め込み
artifact は wasm に含まれるため再ロードできる。

### 4.2 検証項目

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
- 異なる `k`（例: 8 / 9 / 10 / 11）を交互に使っても単一スロット thrashing を
  起こさない
- 上限を超える場合は最も古いエントリを eviction
- 成功した artifact load もキャッシュ対象。fallback 生成も同じキャッシュに入る
- thread / canister instance 単位の heap であり、upgrade で失われる。
  stable memory へ永続化しない。trusted SRS ではない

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

## 6.1 PocketIC（k=8、verify-only + artifact）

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
  でビルドでき、prover / compiler / RNG をリンクしない。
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
