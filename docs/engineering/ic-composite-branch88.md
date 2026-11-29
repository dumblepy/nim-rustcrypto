# branch 88 補足: 複合回路の verify-only ICP 実測

このドキュメントは、branch 88 追加最適化フェーズ §6.2（P0）として、
アプリケーション非依存の複合回路を **verify-only ICP canister** に載せ、
PocketIC 上で instructions / cycles / memory / wasm サイズ / 負例を実測した
結果をまとめる。

対象 profile は `halo2-axiom 0.5.3 (vendored) / BN254 G1 / Fr / IPA(BGH19) /
Blake2b`、Poseidon2 は branch 88 の 17 advice 列・66 rows/permutation。SRS
ceremony・trusted setup は導入していない。

> 数値は同一ホスト・同一 PocketIC・同一 wasm profile（release + fat LTO +
> strip）での実測である。canister 内 `performance_counter` の差分を
> instructions として記録し、PocketIC の update cycles 差は参考値として別記
> する。mainnet の cycle quote ではない。**native 時間から ICP 命令数を
> 換算していない。**

## 1. 成果物

| 種別 | パス |
|---|---|
| 回路 + canister crate | `examples/halo2-ipa-composite-ic-verifier/` |
| fixture generator | `examples/halo2-ipa-composite-ic-verifier/examples/generate_fixture.rs` |
| wasm link script | `examples/halo2-ipa-composite-ic-verifier/link-canister.sh` |
| CI / PocketIC スクリプト | `ci/test_ic_branch88_composite.sh` |
| PocketIC 計測 | `web/ic-branch88-composite/ic-smoke.cjs` |
| 本ドキュメント | `docs/ic-composite-branch88.md` |

回路はすべて合成・アプリ非依存で、Note / Nullifier / 台帳 / 金額保存則を
含まない。`rustcrypto-ffi` の公開 API（`Poseidon2Chip`,
`Poseidon2Halo2Config`, `Poseidon2Input`, `hash_circuit_rows`,
`GadgetConfig`, `Poseidon2U128ExampleCircuit`）と
`halo2_ipa_registry::{ApprovedCircuit, verify}` をそのまま使う。既存の
`src/*.rs`、既存 example、fixture、`docs/benchmarks-branch88.md` は変更して
いない。

## 2. 計測した回路

| 回路 | circuit id | 最小 k | rows | 公開 instance | 内容 |
|---|---:|---:|---:|---|---|
| `U128Circuit` | `0x10010` | 9 | 418 | `[a+b, cond ? a : b]` | secret `a,b` の u128 range x3、add、boolean/select、equality |
| `TwoPathMerkleCircuit<32,false>` | `0x10011` | 13 | 4,224 | `[root_a, root_b]` | 独立な depth-32 path x2、`H(left,right)` |
| `TwoPathMerkleCircuit<32,true>` | `0x10013` | 13 | 4,224 | `[root_a, root_b]` | 同上、`H(domain,left,right)`、domain = `0x42523838444f4d31` |
| `SecretChainedHashCircuit` | `0x10012` | 8 | 132 | `[h2, h1]` | `h1=Poseidon2(preimage3)`, `h2=Poseidon2(h1,tail2)` |

- `U128Circuit` は library の `Poseidon2U128ExampleCircuit` を newtype で
  包むだけ（orphan rule 対応）。回路形状は native scaling bench と同一。
- 2-path Merkle は path A を hash/gadget base 0、path B を
  `32 * hash_circuit_rows(2)` に置き、列・行の衝突がない
  witness-independent layout にしている。arity 2 と arity 3 はどちらも
  1 permutation = 66 rows なので、plain と domain 付きは同じ 4,224 rows。
- direction は回路内で boolean 制約される。fixture 生成側でも 0/1 以外を
  拒否する。
- 2-path の `H(left,right)` と `H(domain,left,right)` は別 circuit id / VK
  であり、proof の相互流用はできない（§7 の cross-circuit 負例）。

## 3. 再現コマンド

```bash
cd /application
bash ci/test_ic_branch88_composite.sh /tmp/opencode/ic-branch88-composite
```

`rustcrypto-ffi/artifacts/` は git 管理外の生成物である。スクリプトは最初に
`ci/halo2_ipa_params_artifacts.sh` を実行し、Rust 定数に固定した SHA-256 と
照合してから k=8..15 の params artifact を wasm に埋め込む。

スクリプトは次を行う。

1. native fixture generator を release build し、`--out-dir` に 4 回路分の
   `vk / pk / proof / instances / witness` を生成（各 fixture は書込み前に
   同じ registry verifier で自己検証）。
2. `HALO2_IPA_COMPOSITE_*_VK` に生成した VK を渡し、
   `canister,halo2-ipa-verify-only,halo2-ipa-params-cache,halo2-ipa-params-artifact-multi-verifier-only`
   で wasm32-unknown-unknown を build。
3. `link-canister.sh` で staticlib から 4 つの update だけを export する
   wasm を link。
4. `llvm-nm` で verifier 4 メソッドの存在と prover/keygen シンボル不在を
   確認。
5. PocketIC で cold/warm、負例、circuit 交互呼出しを実行し、
   `ic-measurements.json` を出力。

fixture の個別生成:

```bash
cd /application
cargo run --locked --release --example generate_fixture \
  --manifest-path examples/halo2-ipa-composite-ic-verifier/Cargo.toml \
  -- --out-dir /tmp/opencode/ic-branch88-composite
```

### 3.1 wasm build と link

```bash
bash ci/halo2_ipa_params_artifacts.sh

HALO2_IPA_COMPOSITE_U128_VK=$artifacts/u128.vk \
HALO2_IPA_COMPOSITE_MERKLE2_VK=$artifacts/merkle2.vk \
HALO2_IPA_COMPOSITE_MERKLE2_DOMAIN_VK=$artifacts/merkle2_domain.vk \
HALO2_IPA_COMPOSITE_CHAINED_VK=$artifacts/chained.vk \
  cargo build --locked --release \
    --features canister,halo2-ipa-verify-only,halo2-ipa-params-cache,halo2-ipa-params-artifact-multi-verifier-only \
    --manifest-path examples/halo2-ipa-composite-ic-verifier/Cargo.toml \
    --target wasm32-unknown-unknown

bash examples/halo2-ipa-composite-ic-verifier/link-canister.sh \
  "$artifacts/composite.wasm"
```

## 4. fixture（native、固定 seed）

生成結果（1 run）:

| 回路 | k | rows | VK | PK | proof | instances | witness |
|---|---:|---:|---:|---:|---:|---:|---:|
| u128 | 9 | 418 | 830 B | 869,410 B | 5,100 B | 80 B | 96 B |
| merkle2 | 13 | 4,224 | 1,470 B | 24,381,250 B | 6,892 B | 80 B | 4,160 B |
| merkle2_domain | 13 | 4,224 | 1,470 B | 24,381,250 B | 6,892 B | 80 B | 4,160 B |
| chained | 8 | 132 | 1,470 B | 763,714 B | 6,572 B | 80 B | 160 B |

proof は V1 envelope（`RCH2IPF1` + length + transcript）を含む。VK は V2
envelope（`RCH2IPV2` + circuit id + k + length）。VK SHA-256:

```text
u128            10aea03d257099b73a5fdc6696a7580a1ee259ccc59081a5be254ed2591cc9e9
merkle2         fbb516add9cbda04968196df0e36ee6127aa0b152917b17770930a2eceb390f6
merkle2_domain  66b5d650eff44d477cd3f4f5a2a51512d66c36d79ae4e9eab93087964e4b797c
chained         3cbaa93c7f45c39c092f6f15c8911064701844c788f5033bf76df731d28865b4
```

`halo2-axiom` の vendored fork は vanishing argument の一部を
`rand::thread_rng()` から取るため、固定 seed でも proof は run 間で
バイト一致しない。VK/PK/instances/witness は同じ k・同じ回路形状で決定的。

## 5. wasm

`halo2-ipa-params-artifact-multi-verifier-only` build:

| 項目 | 値 |
|---|---:|
| wasm bytes | 7,077,476 |
| functions | imported 5 / defined 598 / total 603 |
| imports | `ic0` 5 関数のみ（`msg_arg_data_size`, `msg_arg_data_copy`, `performance_counter`, `msg_reply_data_append`, `msg_reply`） |
| exports | `memory` と 4 つの `canister_update verify_*` のみ |
| prover/keygen シンボル | なし |

`getrandom` は wasm32 でのみ `custom` 機能と fail-closed stub を使う。
`wasm-bindgen` / Web Crypto / OS RNG / atomics の import は無い。

`halo2-ipa-params-artifact-multi`（prover + verifier 両配列）では
11,257,137 B だったが、verify-only 専用の
`halo2-ipa-params-artifact-multi-verifier-only` で prover 配列を除外し、
**7,077,476 B** まで削減した。PocketIC はこの wasm を install・実行できた。
mainnet の module 上限を本計測だけで保証するものではない。

## 6. PocketIC 実測（multi-artifact、min k）

cold は canister 内で初回にその circuit を検証した呼出し。warm は同じ
canister で同じ circuit を再度検証した呼出し。instructions は
`performance_counter` の verify 区間差分で、入力 copy は含まない。
memory pages は reply 時点の used wasm pages（1 page = 65,536 B）。

| 回路 | k | cold instructions | warm instructions | memory pages | memory bytes | cold update cycles |
|---|---:|---:|---:|---:|---:|---:|
| chained | 8 | 1,658,918,867 | 841,131,655 | 118 | 7,733,248 | 1,679,195,060 |
| u128 | 9 | 2,581,923,913 | 1,065,051,303 | 121 | 7,929,856 | 2,599,406,742 |
| merkle2 | 13 | 31,195,530,559 | 7,302,940,852 | 228 | 14,942,208 | 31,216,606,726 |
| merkle2_domain | 13 | 7,739,813,897 | 7,306,525,509 | 282 | 18,481,152 | 7,760,904,191 |

- `merkle2` の cold 31.2B は、k=13 params artifact（524,420 B）の parse・点検査
  を初回に含むため。warm との差（約 23.9B）が artifact load + VK decode の
  概算になる。`merkle2_domain` は同じ k=13 の params が既にキャッシュ済み
  なので cold でも 7.74B。
- **k=13 の初回 31.2B は ICP の 1 update 40B 上限の 78%** を占める。台帳処理
  や ingress を含む実アプリでは余裕が小さい。install/upgrade 時の params
  事前ロードを別メッセージに分ける場合も、合計費用と原子性を別途評価する
  必要がある。
- memory は params / VK / proof の一時確保を含む。multi build は埋込 data の
  ため single build（54 pages）より初期 pages が多い。ピークは 282 pages
  （約 18.5 MB）で、OOM は発生していない。
- cold/warm とも実行上限超過・timeout は発生しなかった（multi build）。

生データは CI の artifact dir の `ic-measurements.json`（本計測では
`/tmp/opencode/ic-branch88-composite-verify-only/ic-measurements.json`）。

### 6.1 異なる VK / k の交互呼出し

同一 canister で次を順に実行した（warm 後）。すべて status 0。

```text
u128 1,066,034,010 / merkle2 7,303,971,486 / chained 842,212,782 /
merkle2_domain 7,306,523,615 / u128 1,066,034,045 /
merkle2_domain 7,306,523,588 / chained 842,212,802 / merkle2 7,303,971,531
```

4 回路・3 種類の k（8/9/13）を交互に呼んでも、params cache（4 entries /
64 MiB）と prepared-VK cache（4 entries / 8 MiB）が thrashing せず、
各回路の warm 値程度に収まった。全呼出しで 282 pages まで増加したが、
これは主に heap の高水位であり OOM ではない。

## 7. 負例

| 入力 | status |
|---|---:|
| 改変 proof（末尾 1 bit） | 8（`VERIFICATION_FAILED`） |
| 改変 instances（末尾 1 bit） | 8 |
| 非 canonical Fr（最後の 32 B を `0xff`） | 20（`INVALID_FIELD_ELEMENT`） |
| 末尾 1 byte 追加 | 9（`INVALID_LENGTH`） |
| 別回路の proof（u128 proof を merkle2 で検証） | 8 |
| proof 長 `0xffffffff` の envelope | 22（`INVALID_PROOF_FORMAT`） |
| V1 magic artifact（`RCH2IPV1`）を proof として送信 | 22 |
| 固定 VK artifact を proof として送信 | 22 |
| 過大引数（2 MiB + 131,116 + 13 B、mock `ic0`） | 9、`msg_arg_data_copy` 前に拒否（`copied=false`） |

失敗した proof / instance は prepared-VK cache に挿入されない
（`verify` の success-only 挿入）。未知 VK / params / witness を受け取る
入口は無い。

## 8. runtime params の 40B 上限（重要）

comparison として `halo2-ipa-params-artifact-multi` を外し、k=8 のみを
埋め込む `halo2-ipa-params-artifact` build（wasm 2,915,281 B）も実行した。
build は同じ fixture VK と `--features canister,halo2-ipa-verify-only,halo2-ipa-params-cache,halo2-ipa-params-artifact`
で行い、`link-canister.sh` で link した。u128 / merkle2 の call は
`CanisterInstructionLimitExceeded` で終了する。

| 回路 | k | 結果 |
|---|---:|---|
| chained | 8 | cold 1,658,695,571 / warm 840,925,408、54 pages、status 0 |
| u128 | 9 | **cold が 40,000,000,000 instructions 上限超過** |
| merkle2 | 13 | **cold が 40,000,000,000 instructions 上限超過** |

正確なエラー:

```text
Canister exceeded the limit of 40000000000 instructions for single message
execution.
Reject code: CanisterError. Error code: CanisterInstructionLimitExceeded.
```

これは §6.4 の「k≥9 の runtime `ParamsIPA::new(k)` fallback を残さない」ことの
実測根拠である。k=8 artifact だけでは u128 すら 1 update で検証できない。
multi-artifact（または同等の事前ロード）が必須で、runtime 生成のまま
「cold が重い」だけで済ませる設計は不可。

## 9. セキュリティ上の注意

- VK は build 時に `include_bytes!(env!(...))` で固定し、caller から VK /
  params / witness / RNG を受け取らない。pinned VK の magic・circuit id・k
  範囲・payload 長を proof copy 前に検査する。
- proof / instances は V1 envelope の長さヘッダで分割し、全体長を
  `max_proof + max_instances + 12` で先に制限する。過大引数は
  `msg_arg_data_copy` 前に拒否する。
- canister は `ic0` 5 関数だけを import し、filesystem / clock / network /
  threads / atomics / OS RNG を使わない。`getrandom` は fail-closed stub。
- 回路は合成ベンチ用であり、資産用途の Note / 台帳ロジックを含まない。
  外部監査は未実施。本計測を資産用途の安全性保証としない。
- params / PK / VK は公開値で、秘密 trapdoor を含まない。fixture の固定
  seed はテスト専用で、本番 prover の CSPRNG を変更しない。

## 10. 未実施・残課題

1. **Nim staticlink canister は未計測。** 本ドキュメントの数値は Rust 製
   verify-only canister のものであり、Nim C ABI/staticlib 統合の代替では
   ない。`examples/halo2-ipa-external-circuit-ic-verifier` と同じ
   staticlib + explicit export 方式を Rust 側で実測したに留まる。
2. **同一回路の k scaling（k=9..15）は ICP 未計測。** native scaling は
   `docs/benchmarks-branch88.md` §6–9 にある。ICP では各 k ごとに VK を
   固定した wasm build が必要で、本 P0 では min k と 3 種類の k の交互
   呼出しを優先した。
3. **cold の内訳分離は不完全。** `performance_counter` は verify 区間全体
   のみで、artifact parse / VK decode / instance commitment / transcript /
    final MSM を個別には分離していない。warm との差から params artifact
   load が支配的と推定している。
4. **full-width / real-transcript MSM の ICP 再計測は §6.3 の範囲**で、
   本ドキュメントでは未実施。
5. **wasm サイズ。** `halo2-ipa-params-artifact-multi-verifier-only` で
   prover 配列を除外し 7,077,476 B。PocketIC で install・実行を確認したが、
   mainnet の module 上限を本計測だけで保証しない。
6. **1-path Merkle と 4 分木は未計測。** 2-path の plain / domain 付きのみ。
7. **Browser Worker の同一 fixture 計測は本 P0 では未実施。** 既存の
   `docs/poseidon2-halo2-browser-icp.md` は単体 hash の計測であり、複合回路
   の Browser prove/verify は別途必要。
8. **k=13 cold 31.2B は 40B 上限に近い。** 実アプリでは params の
   install-time preload、k 削減、round packing（§6.5）等の追加対策が必要。
