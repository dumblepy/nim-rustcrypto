# branch 88 §9 R4 残項目: 同一 Range Lookup 回路の ICP k scaling

このドキュメントは branch 88 §9.2、§9.5–9.8 の R4 で未計測だった
**同一論理回路・同一回路形状を複数の `k` に載せたときの ICP 検証費用**を
実測した記録である。目的は、Range Lookup による「最小 k の引下げ」の効果と、
「より大きい k に載せたときの scaling」を分離することにある。

- 対象: `halo2-axiom 0.5.3 (vendored) / BN254 G1 / Fr / IPA(BGH19) / Blake2b`
- Trusted Setup / KZG / SRS ceremony は導入していない
- 既存 6 回路（u128 bit-decomposition、2-path Merkle ×2、chained hash、
  Range Lookup 4-bit / 8-bit の min k）は**変更していない**。呼出し順・
  cold/warm の意味も維持している
- **native の時間から ICP instructions を換算していない。** 値は canister 内
  `performance_counter(0)` の verify 区間差分である
- この計測は 1 run の実測であり、median / p95 ではない。§10 に制約を明記する

## 1. 成果物

| 種別 | パス |
|---|---|
| 回路 + canister（k 固定メソッド追加） | `examples/halo2-ipa-composite-ic-verifier/src/lib.rs` |
| fixture generator（k sweep 追加） | `examples/halo2-ipa-composite-ic-verifier/examples/generate_fixture.rs` |
| wasm export list（8 メソッド追加） | `examples/halo2-ipa-composite-ic-verifier/link-canister.sh` |
| CI / PocketIC | `ci/test_ic_branch88_composite.sh` |
| PocketIC 計測 | `web/ic-branch88-composite/ic-smoke.cjs` |
| 本ドキュメント | `docs/engineering/ic-range-lookup-kscaling.md` |

`rustcrypto-ffi/src/*.rs`、`RangeLookupChip` 本体、既存 benchmark、fixture、
他の docs、branch rule は変更していない。既存 6 メソッドの VK/PK/proof 形状も
変更していない（§5 の VK digest 一致で確認）。

## 2. 何を固定し、何を変えたか

### 2.1 回路形状と circuit id は同一

`RangeU128LookupCircuit<4>` / `<8>` の論理 statement とレイアウトは
`docs/engineering/ic-range-lookup-branch88.md` のままである。

```text
secret : a, b (u128), cond (boolean)
public : [a + b, cond ? a : b]
制約   : a < 2^128、b < 2^128、a + b < 2^128（overflow 拒否）
```

| variant | circuit id | W | table | 1 lookup 行数 | 合計 rows | 承認済み最小 k |
|---|---:|---:|---:|---:|---:|---:|
| `RangeU128LookupCircuit<8>` | `0x10014` | 8 | 256 | 17 | 55 | 9 |
| `RangeU128LookupCircuit<4>` | `0x10015` | 4 | 16 | 33 | 103 | 8 |

`k` を変えても回路形状・circuit id・rows は変わらない。変わるのは
ParamsIPA（domain size）・VK・PK・proof のドメインだけである。

**circuit id だけでは `k` を表現できない。** そのため、`k` ごとに
別の C ABI update メソッドを追加し、それぞれが build 時に別の VK を
`include_bytes!(env!(...))` で固定する。メソッドは VK バイト列に加えて
**VK header の `k` を完全一致で検査**する（`run_update_at_k`）。caller が
`k` を指定する入口はない。env var の取り違えで VK の `k` がメソッド名と
一致しない場合も、proof を copy する前に `INVALID_VERIFYING_KEY` で拒否する。

既存の `verify_range_lookup4` / `verify_range_lookup8` は互換のため残し、
それぞれ min k（8 / 9）を固定したままである。新メソッドだけが `k=10..13` を
明示的に固定する。

### 2.2 追加した 8 メソッド

| メソッド | circuit | W | 固定 k | VK env var | fixture |
|---|---|---:|---:|---|---|
| `verify_range_lookup4`（既存） | `0x10015` | 4 | 8 | `HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_VK` | `range_lookup4` |
| `verify_range_lookup4_k10` | `0x10015` | 4 | 10 | `..._RANGE_LOOKUP4_K10_VK` | `range_lookup4_k10` |
| `verify_range_lookup4_k11` | `0x10015` | 4 | 11 | `..._RANGE_LOOKUP4_K11_VK` | `range_lookup4_k11` |
| `verify_range_lookup4_k12` | `0x10015` | 4 | 12 | `..._RANGE_LOOKUP4_K12_VK` | `range_lookup4_k12` |
| `verify_range_lookup4_k13` | `0x10015` | 4 | 13 | `..._RANGE_LOOKUP4_K13_VK` | `range_lookup4_k13` |
| `verify_range_lookup8`（既存） | `0x10014` | 8 | 9 | `HALO2_IPA_COMPOSITE_RANGE_LOOKUP_VK` | `range_lookup8` |
| `verify_range_lookup8_k10` | `0x10014` | 8 | 10 | `..._RANGE_LOOKUP8_K10_VK` | `range_lookup8_k10` |
| `verify_range_lookup8_k11` | `0x10014` | 8 | 11 | `..._RANGE_LOOKUP8_K11_VK` | `range_lookup8_k11` |
| `verify_range_lookup8_k12` | `0x10014` | 8 | 12 | `..._RANGE_LOOKUP8_K12_VK` | `range_lookup8_k12` |
| `verify_range_lookup8_k13` | `0x10014` | 8 | 13 | `..._RANGE_LOOKUP8_K13_VK` | `range_lookup8_k13` |

`..._RANGE_LOOKUP*` は `HALO2_IPA_COMPOSITE_` prefix を省略した表記。
`link-canister.sh` の export は 14 メソッド（既存 6 + 追加 8）である。

計測した k の集合（コード上の定数）:

```text
RANGE_LOOKUP4_K_SWEEP = [8, 10, 11, 12, 13]
RANGE_LOOKUP8_K_SWEEP = [9, 10, 11, 12, 13]
```

4-bit の k=9 と 8-bit の k=8 は計測していない。8-bit は 256 行 table のため
k=8 を構成できず、4-bit は k=9 が最小 k ではないため sweep に含めていない。
k=14/15 も本計測の対象外である（§10）。

### 2.3 fixture generator の k sweep

`generate_fixture` に `--range-lookup-ks` / `--range-lookup4-ks`
（comma separated、既定は上記集合）を追加した。各 k について
`<name>_k<K>.{vk,pk,proof,instances,witness}` を出力する。sweep の k が
base fixture（`--range-lookup-k` / `--range-lookup4-k`）と同じ場合は、
二重に keygen/prove せず base の VK/PK/instances（および同じ proving run の
proof）を別名で再利用する。したがって `range_lookup4_k8.*` は
`range_lookup4.*` とバイト一致する。

生成時、各 fixture は書き出す前に canister と同じ registry verifier
（`verify::<C>`）で自己検証される。

## 3. 再現コマンド

```bash
cd /application

# fixture のみ（16 fixture sets = 既存 6 + k sweep 10）
cargo run --locked --release --example generate_fixture \
  --manifest-path examples/halo2-ipa-composite-ic-verifier/Cargo.toml \
  -- --out-dir /tmp/opencode/ic-range-lookup-kscaling

# fixture 生成 + wasm build/link + 記号検査 + PocketIC 計測（全体）
bash ci/test_ic_branch88_composite.sh /tmp/opencode/ic-branch88-composite-kscaling

# host 型検査（wasm 用 env は不要）
cargo check \
  --manifest-path examples/halo2-ipa-composite-ic-verifier/Cargo.toml \
  --features canister,halo2-ipa-verify-only,halo2-ipa-params-artifact-multi-verifier-only

# 構文・整形
cargo fmt --manifest-path examples/halo2-ipa-composite-ic-verifier/Cargo.toml -- --check
bash -n ci/test_ic_branch88_composite.sh
bash -n examples/halo2-ipa-composite-ic-verifier/link-canister.sh
node --check web/ic-branch88-composite/ic-smoke.cjs
```

CI の wasm build は verifier-only の k=8..15 artifact に加えて、
`rustcrypto-ffi/halo2-ipa-params-artifact-required` を有効にした
**strict mode** で行う。

```text
--features canister,halo2-ipa-verify-only,halo2-ipa-params-cache,halo2-ipa-params-artifact-multi-verifier-only,rustcrypto-ffi/halo2-ipa-params-artifact-required
```

これにより、承認済み artifact が無い k は runtime の `ParamsIPA::new(k)` へ
fallback せず fail-closed になる。本計測の全 k（8, 9, 10, 11, 12, 13）は
埋め込み済みのため、runtime 生成は発生しない。strict を付けない同一ソースの
wasm は 7,122,625 B、strict 版は 7,056,640 B で、strict 版の方が
fallback コード（`params_for`）の分だけ小さい（§6）。

## 4. fixture（native、1 run）

`k` ごとの VK / PK / proof / instances / witness。`rows` は回路形状で不変。
proof は vendored fork が vanishing argument の一部を `rand::thread_rng()` から
取るため run 間でバイト一致しない。VK / PK / instances / witness は同じ
（circuit, k）で決定的である。

### 4.1 4-bit Lookup（circuit id `0x10015`、rows 103）

| k | VK | PK | proof | instances | witness |
|---:|---:|---:|---:|---:|---:|
| 8 | 1,054 B | 550,202 B | 4,364 B | 80 B | 96 B |
| 10 | 1,054 B | 2,196,794 B | 4,492 B | 80 B | 96 B |
| 11 | 1,054 B | 4,392,250 B | 4,556 B | 80 B | 96 B |
| 12 | 1,054 B | 8,783,162 B | 4,620 B | 80 B | 96 B |
| 13 | 1,054 B | 17,564,986 B | 4,684 B | 80 B | 96 B |

### 4.2 8-bit Lookup（circuit id `0x10014`、rows 55）

| k | VK | PK | proof | instances | witness |
|---:|---:|---:|---:|---:|---:|
| 9 | 1,054 B | 1,099,066 B | 4,428 B | 80 B | 96 B |
| 10 | 1,054 B | 2,196,794 B | 4,492 B | 80 B | 96 B |
| 11 | 1,054 B | 4,392,250 B | 4,556 B | 80 B | 96 B |
| 12 | 1,054 B | 8,783,162 B | 4,620 B | 80 B | 96 B |
| 13 | 1,054 B | 17,564,986 B | 4,684 B | 80 B | 96 B |

- PK は k が 1 増えるごとに約 2 倍になる。k は domain size を決めるため、
  同一回路形状でも PK 配布サイズへの影響が大きい。
- proof は k あたり +64 B（4,364 → 4,684 B）。sweep 全体では +320 B（+7.3%）。
- VK は 1,054 B で全 k 一定だが内容（digest）は k ごとに異なる。
- `instance[0]` は全行で同じ `...3ade98ea`（`a + b`）。論理 statement が
  同一であることの確認である。

### 4.3 VK digest（SHA-256、V2 envelope 全体）

```text
lookup4 k=8   75f710cc20364eb11362138a6d900913c2381f70e66154bc877d5eb0b18d19e2
lookup4 k=10  d5330e5f96ff9a29f81d721f49eedf3b3f52b72f88b603549421a0e21a09db01
lookup4 k=11  279e8f4a9632dfd9b4b566226dc19f3cd098ecc167c332a9bbd7aa5699fada5e
lookup4 k=12  9f3286e82ba16a01b0af1127748997b7995f7f83eb75dda35e354a89b15ee7de
lookup4 k=13  09e391e0d8dea7cbb305c5ad1f640558937d6c4ff97f7016dab6c340bd84b94c

lookup8 k=9   a9c9b3c43396ac8f66721a5d1bf09624458c168f866fea00a421d1124b4d887a
lookup8 k=10  ac3889a96c07c5f56606464232c1baa7b4aee698e0de8f7dfd183c8f1b62b177
lookup8 k=11  21f5a2a3773a4e5dfe5f1351e316cd590cd3efc4347a65eb4544d0ff2af859e3
lookup8 k=12  5600a6e05282aff8b567aa42bdb08c231469fc1fbbc4523ac5b46c2ffc9c52ad
lookup8 k=13  ddfbddba35ad6aba54c1a450637bdb383c8c7c47cfad7211705d125538d09d6e
```

`params_digest(k)`（profile tag + k の SHA-256。artifact 内容の digest では
ない）は次のとおり。

```text
k=8   402b00d632aca9d8e36c610cb3e4c7c617715b4e1aee6576478410044430bbce
k=9   d77ad0314568b82c1e17d0a9f273e2fca7f8a315392a3ae06e3b56b45a786b89
k=10  e2f7e61659eaf6ba0f5b8fd1cf1ea20a7fd378f8aa7a083ec4725b03d29d7adc
k=11  8ec49d6df24bb77db579ad87da9aa9488a593ba670972ea4c9a94b28e04e89b6
k=12  6f66f8f93815157288aceab88deafc444c14d33a9b1413bc9e010fc09609acbb
k=13  4b6ab1e863074cac9e65c77a9eea3fc21512c46abd54b042d98fdb029cea4508
```

### 4.4 PK digest

```text
lookup4 k=8   451f502ce53be62fa70a2a7145d100fedd34187d9de3c76a828ae82fa7776897
lookup4 k=10  c12f5cd4628005e2f80dec70c27acc5db6ce9ddded5c27615a6cf967124cc2a8
lookup4 k=11  16dc4ecb582a26652e05f8248f283841e342fd2c3708b0db3e3b980c9f474f92
lookup4 k=12  fa8986864f104207202097fb8f1139085230ad005550abb01bbbb84f3adf7933
lookup4 k=13  eba1887a6eae60fc511f31d316f7b4c09e4fbdf7fb81cff5def7a9c931f42b62

lookup8 k=9   d06e8d2cbdccdec0232c0a8b79023b23f553befdf94110f895221cc18fb915a8
lookup8 k=10  ceb0e7ba2689025b01264f2c02383ccd2a0e44a5b0660d34b0c88a4631ac0a53
lookup8 k=11  76985c28006ac6bc8d83c31d09d7680ab8bdec1deee80e3af29df118dbbcda88
lookup8 k=12  00798e9f7f8c2d6826a6f15b8f8dd7d02d84ed0397c80cbc750c372a9ad9cad2
lookup8 k=13  1c2939adcbeea11a95ca046ab0b5d5f419127c56b2ad9fb61bf7005ba19aa07e
```

## 5. 既存 6 回路の非回帰

同じ wasm・同一 canister で、既存の呼出し順
`chained → u128 → merkle2 → merkle2_domain → range_lookup4 → range_lookup8`
を維持して計測した。値は今回の run のもので、R4 記録値とは実行ノイズの範囲で
わずかに異なる。**VK digest は R4 の記録と一致**しており、既存回路の形状・
VK を変更していない。

| 回路 | circuit id | k | cold instructions | warm instructions | memory pages | cold update cycles |
|---|---:|---:|---:|---:|---:|---:|
| chained | `0x10012` | 8 | 1,658,462,055 | 840,676,454 | 118 | 1,678,738,248 |
| u128 (bit) | `0x10010` | 9 | 2,582,782,481 | 1,065,907,577 | 121 | 2,600,265,310 |
| merkle2 | `0x10011` | 13 | 31,194,231,239 | 7,301,641,598 | 228 | 31,215,307,406 |
| merkle2_domain | `0x10013` | 13 | 7,740,653,070 | 7,307,362,770 | 282 | 7,761,743,364 |
| range_lookup4 | `0x10015` | 8 | 783,173,102 | 721,848,023 | 282 | 799,200,582 |
| range_lookup8 | `0x10014` | 9 | 1,133,694,292 | 1,061,585,206 | 282 | 1,149,689,826 |

VK digest（既存回路、R4 記録と一致）:

```text
chained          3cbaa93c7f45c39c092f6f15c8911064701844c788f5033bf76df731d28865b4
u128             10aea03d257099b73a5fdc6696a7580a1ee259ccc59081a5be254ed2591cc9e9
merkle2          fbb516add9cbda04968196df0e36ee6127aa0b152917b17770930a2eceb390f6
merkle2_domain   66b5d650eff44d477cd3f4f5a2a51512d66c36d79ae4e9eab93087964e4b797c
range_lookup4    75f710cc20364eb11362138a6d900913c2381f70e66154bc877d5eb0b18d19e2
range_lookup8    a9c9b3c43396ac8f66721a5d1bf09624458c168f866fea00a421d1124b4d887a
```

この表の lookup 2 回路の cold は「VK は初回、Params は k=8/k=9 が既に
cache 済み」の値である（先行して chained k=8 と u128 k=9 を検証している）。
k ごとの独立した cold は §7 の fresh canister 計測を参照。

### 5.1 同一 statement の min k 分離比較（fresh canister）

heap 高水位の影響を除くため、min k の 3 variant を 1 回路 1 canister で
測り直した。各 cold はその k の Params artifact load を含む。

| 回路 | k | cold instructions | warm instructions | memory pages | cold update cycles |
|---|---:|---:|---:|---:|---:|
| u128 (bit-decomposition) | 9 | 2,582,473,902 | 1,065,523,203 | 118 | 2,599,797,155 |
| range_lookup8 | 9 | 2,600,881,855 | 1,060,272,790 | 120 | 2,616,877,822 |
| range_lookup4 | 8 | 1,517,070,934 | 720,785,143 | 117 | 1,532,938,773 |

min k（4-bit k=8）と 8-bit min k（k=9）の比較:

| 指標 | 4-bit k=8 | 8-bit k=9 | 差 |
|---|---:|---:|---:|
| warm instructions | 720,785,143 | 1,060,272,790 | **-32.02%** |
| cold instructions | 1,517,070,934 | 2,600,881,855 | **-41.67%** |
| proof | 4,364 B | 4,428 B | -1.45% |
| PK | 550,202 B | 1,099,066 B | -49.94% |
| VK | 1,054 B | 1,054 B | 0% |

これは **異なる k の比較**であり、「4-bit が同じ k で 8-bit より速い」という
主張ではない。4-bit は 16 行 table のため k=8 を構成でき、8-bit は 256 行
table のため最小 k が 9 に固定される、という **min k の差**が主因である。
8-bit の k=8 は構成できないため、同一 k=8 での width 比較は存在しない。

## 6. wasm

最終 CI（strict params）の build/link 結果:

| 項目 | 値 |
|---|---:|
| wasm bytes | 7,056,640 |
| SHA-256 | `dcb06e63b851357d3f07feb56f37c25b67503677de138b1f88bf458625dadac7` |
| functions | imported 5 / defined 606 / total 611 |
| exports | `memory` + 14 `canister_update verify_*` |
| imports | `ic0` 5 関数のみ |

import の内訳:

```text
ic0.msg_arg_data_size
ic0.msg_arg_data_copy
ic0.performance_counter
ic0.msg_reply_data_append
ic0.msg_reply
```

filesystem / clock / network / threads / atomics / OS RNG /
`crypto.getRandomValues` の import はない。`getrandom` は wasm32 で
fail-closed stub。`llvm-nm` で 14 メソッドの存在と
`prepare` / `prove` / `keygen` / `create_proof` 系シンボル不在を確認した。

同一ソースで strict を付けない build は 7,122,625 B、SHA-256
`4893c3246a3b8598fa3ab2ae5d9c6e1d957be064dfffcb61cc5e161f0848cd4f`、
functions 633 だった。strict 版は fallback の `params_for` が dead code に
なるため 65,985 B 小さい。8 個の追加 VK（各 1,054 B）と adapter を含めて
このサイズである。mainnet の module 上限をこの計測だけで保証しない。

strict build では `rustcrypto-ffi` 側の互換関数 `params_for` が未使用になり、
`warning: function params_for is never used` が出る。警告のみで build/link は
成功しており、本 wasm の挙動には影響しない（`rustcrypto-ffi/src/*.rs` は
本タスクの所有外のため変更していない）。

## 7. PocketIC k scaling 実測

環境: PocketIC 0.25.0、Node v24.22.1、release + fat LTO + strip。

- `cold`: その canister に wasm を install した後、**その k のメソッドを
  初めて呼ぶ** update。Params artifact の parse/decode/点検査と VK decode を
  含む
- `warm`: 同じ canister で直後に同じ引数をもう一度呼ぶ update
- 各 k は **専用の fresh canister** に install して測る。したがって cold は
  その k の artifact load を含み、memory pages は他回路の heap 高水位に
  汚染されない
- instructions は canister 内 `performance_counter(0)` の verify 区間差分。
  入力 `msg_arg_data_copy` と reply は含まない
- update cycles は `getCyclesBalance` の差。ingress/execution を含む参考値で、
  mainnet の cycle quote ではない

### 7.1 4-bit Lookup（circuit id `0x10015`、rows 103）

| k | cold instructions | warm instructions | cold - warm | cold update cycles | warm update cycles | cold memory pages |
|---:|---:|---:|---:|---:|---:|---:|
| 8 | 1,517,070,934 | 720,785,143 | 796,285,791 | 1,532,938,773 | 736,652,518 | 117 |
| 10 | 4,675,889,342 | 1,646,581,409 | 3,029,307,933 | 4,692,023,438 | 1,662,875,039 | 126 |
| 11 | 8,889,890,226 | 2,883,331,862 | 6,006,558,364 | 8,906,152,454 | 2,899,593,626 | 138 |
| 12 | 16,968,083,356 | 5,006,542,729 | 11,961,540,627 | 16,984,473,712 | 5,022,932,621 | 163 |
| 13 | 31,118,561,393 | 7,247,362,446 | 23,871,198,947 | 31,135,079,877 | 7,263,880,466 | 222 |

min k=8 に対する比率（この run の同一 canister 内の値）:

| k | cold / k8 | warm / k8 |
|---:|---:|---:|
| 8 | 100.0% | 100.0% |
| 10 | 308.2% | 228.4% |
| 11 | 586.0% | 400.0% |
| 12 | 1,118.5% | 694.6% |
| 13 | 2,051.2% | 1,005.5% |

### 7.2 8-bit Lookup（circuit id `0x10014`、rows 55）

| k | cold instructions | warm instructions | cold - warm | cold update cycles | warm update cycles | cold memory pages |
|---:|---:|---:|---:|---:|---:|---:|
| 9 | 2,600,881,855 | 1,060,272,790 | 1,540,609,065 | 2,616,877,822 | 1,076,268,293 | 120 |
| 10 | 4,677,121,256 | 1,647,810,075 | 3,029,311,181 | 4,693,255,352 | 1,664,103,705 | 126 |
| 11 | 8,888,631,933 | 2,882,072,588 | 6,006,559,345 | 8,904,894,161 | 2,898,334,352 | 138 |
| 12 | 16,968,303,972 | 5,006,762,009 | 11,961,541,963 | 16,984,694,328 | 5,023,151,901 | 163 |
| 13 | 31,118,267,703 | 7,247,074,496 | 23,871,193,207 | 31,134,786,187 | 7,263,592,516 | 222 |

min k=9 に対する比率:

| k | cold / k9 | warm / k9 |
|---:|---:|---:|
| 9 | 100.0% | 100.0% |
| 10 | 179.8% | 155.4% |
| 11 | 341.8% | 271.8% |
| 12 | 652.4% | 472.2% |
| 13 | 1,196.5% | 683.5% |

### 7.3 観測（外挿しない範囲）

1. **cold は k が 1 増えるごとにおよそ 2 倍になる。** 4-bit の cold は
   1.52B → 4.68B → 8.89B → 16.97B → 31.12B、8-bit は 2.60B → 4.68B →
   8.89B → 16.97B → 31.12B。k=10 以降は width に関係なくほぼ同じ値である。
2. **cold - warm の差も k ごとにおよそ 2 倍になる。** 4-bit は
   0.80B → 3.03B → 6.01B → 11.96B → 23.87B、8-bit は
   1.54B → 3.03B → 6.01B → 11.96B → 23.87B。k>=10 では 4-bit と 8-bit が
   ほぼ一致する。この差は Params artifact の k 依存 load/点検査が支配的で
   あることを示唆するが、**内訳を instrument した値ではない**（§10）。
3. **warm は cold ほど急ではない。** 4-bit の warm は k=8 の 0.72B から
   k=13 の 7.25B へ約 10.1 倍、8-bit は k=9 の 1.06B から k=13 の 7.25B へ
   約 6.8 倍。k=13 では両 width がほぼ同じ 7.25B に収束する。この形状では
   55/103 rows の差より、domain size に依存する最終 MSM / transcript が
   支配的になるためである（内訳の個別計測はしていない）。
4. **同一 k では 4-bit と 8-bit の verify はほぼ同じ。** k=10 の cold
   4,675,889,342 対 4,677,121,256（-0.026%）、warm 1,646,581,409 対
   1,647,810,075（-0.075%）。k=11〜13 も差は 0.08% 未満で、run ノイズと
   区別できない。**同じ k で width による verify 改善を主張しない。**
5. **min k の効果は大きい。** 4-bit k=8 は 8-bit k=9 に対して warm
   -32.02%、cold -41.67%、PK -49.94%。ただしこれは k が 1 小さいこと
   （domain が半分）と table が小さいことの合成であり、同一 k の width 差
   ではない。
6. k=13 の cold は 31.12B instructions で、このリポジトリの smoke test が
   使う 60B の self-imposed cap 内だった。mainnet の 40B update limit を
   この run で検証したわけではない（§10）。warm は 7.25B。

## 8. 負例

### 8.1 k ごとの負例（fresh canister 内）

各 k について cold/warm の後に、改変 proof と誤 instance を送り、
その後に正しい proof を再送して cache が汚染されないことを確認した。

| 入力 | status | 意味 |
|---|---:|---|
| 改変 proof（末尾 1 bit） | 8 | `VERIFICATION_FAILED` |
| 改変 instances（末尾 1 bit） | 8 | `VERIFICATION_FAILED` |
| 負例後の正しい proof（recovery） | 0 | 受理。失敗 proof は cache に挿入されない |

10 k すべてで同じ結果（`recoveryInstructions` は warm と同値）。
例: lookup4 k=13 は tampered 8 / wrong-instance 8 / recovery 0
（7,247,362,464 instructions）。

### 8.2 cross-k / cross-width 再送

同じ circuit id・同じ形状でも、proof は自分の k の Params/VK ドメインに
束縛される。別 k・別 width のメソッドへ再送すると拒否される。

| 再送 | 送信先 | status |
|---|---|---:|
| lookup4 k=8 proof | `verify_range_lookup4_k10` | 8 |
| lookup4 k=13 proof | `verify_range_lookup4_k10` | 8 |
| lookup4 k=10 proof | `verify_range_lookup4_k13` | 8 |
| lookup4 k=13 proof | `verify_range_lookup4`（k=8） | 8 |
| lookup8 k=9 proof | `verify_range_lookup8_k12` | 8 |
| lookup8 k=13 proof | `verify_range_lookup8`（k=9） | 8 |
| lookup4 k=10 proof | `verify_range_lookup8_k10`（同 k・別 width） | 8 |
| lookup8 k=12 proof | `verify_range_lookup4_k12`（同 k・別 width） | 8 |

### 8.3 framing / oversized

| 入力 | status |
|---|---:|
| proof 長 `0xffffffff` の envelope を k=13 メソッドへ | 22 (`INVALID_PROOF_FORMAT`) |
| 過大引数 2,228,281 B を `verify_range_lookup8_k13` へ（mock `ic0`） | 9、copy 前に拒否（`copied=false`） |
| 既存 framing（cross-circuit / cross-circuit-lookup / cross-circuit-bit / cross-width） | 8 / 8 / 8 / 8 |
| 既存 bad-envelope / V1 magic / VK artifact / oversized | 22 / 22 / 22 / 9（copy 前拒否） |

pinned VK は proof copy 前に magic・circuit id・k 範囲・**メソッドが固定した
k との完全一致**・payload 長を検査する。VK / Params / witness / RNG / k を
caller から受け取る入口はない。

## 9. k を交互に呼ぶ操作

同一 canister で、k と width を交互に呼んだ（すべて status 0）。値は
`performance_counter` の verify 区間差分。

| 順 | メソッド | k | instructions | memory pages |
|---:|---|---:|---:|---:|
| 1 | `verify_range_lookup4` | 8 | 723,530,982 | 291 |
| 2 | `verify_range_lookup4_k10` | 10 | 1,744,612,155 | 291 |
| 3 | `verify_range_lookup8` | 9 | 1,063,026,448 | 291 |
| 4 | `verify_range_lookup8_k10` | 10 | 1,748,679,165 | 291 |
| 5 | `verify_range_lookup4_k11` | 11 | 8,893,521,560 | 291 |
| 6 | `verify_range_lookup8_k11` | 11 | 3,026,103,785 | 291 |
| 7 | `verify_range_lookup4_k12` | 12 | 16,972,834,074 | 291 |
| 8 | `verify_range_lookup8_k12` | 12 | 5,242,224,719 | 291 |
| 9 | `verify_range_lookup4_k13` | 13 | 31,123,629,137 | 323 |
| 10 | `verify_range_lookup8_k13` | 13 | 7,665,930,964 | 367 |
| 11 | `verify_range_lookup4` | 8 | 1,524,963,296 | 367 |
| 12 | `verify_range_lookup8` | 9 | 2,608,695,766 | 367 |
| 13 | `verify_range_lookup4_k13` | 13 | 7,251,578,646 | 367 |
| 14 | `verify_range_lookup8_k13` | 13 | 7,251,060,803 | 367 |

解釈（実測の範囲）:

- Params は **k 単位で共有**される（`Rc` cache、最大 4 entries / 64 MiB）。
  4-bit の k=11 の直後の 8-bit k=11 は 3.03B で、8-bit k=11 の cold
  8.89B ではなく warm 2.88B に近い。k が同じなら width が違っても Params は
  hit する。
- 逆に、cache から evict された k は cold に近い費用へ戻る。11 番目の
  k=8 は 1.52B（cold 1.52B）、12 番目の k=9 は 2.61B（cold 2.60B）で、
  それぞれ 1 回目の 0.72B / 1.06B ではない。
- 13/14 番目の k=13 は 7.25B で warm のまま。直前に k=13 をロードしたため
  4 entry に残っていた。
- **6 種類の k を交互に使うと 4 entry の Params cache では足りない。**
  アプリが多くの k を交互に使う場合、evict された k の artifact load が
  再発する。cache 容量・entry 数の見直しは本タスクの範囲外であり、
  ここでは制約として記録する。
- memory pages は 291 → 323 → 367 に増えた。複数 k の Params と heap 高水位を
  含む値で、OOM ではない。

## 10. 制約・未実施

1. **1 run・各 k 1 cold + 1 warm** の計測であり、median / p95 / 信頼区間は
   ない。高コスト（k=13 cold 31B instructions）のため反復を増やしていない。
   既存回路の min k 値も R4 記録から 0.1〜0.2% 程度ずれており、run 間ノイズが
   ある。比率の 1% 未満の差を改善・悪化として扱わない。
2. **cold の内訳は分離していない。** `performance_counter` は verify 全体で、
   Params artifact parse/decode、点検査、VK decode、instance commitment、
   transcript、最終 MSM を個別に instrument していない。`cold - warm` は
   算術差であり、Params load だけを切り出した値ではない。
3. **mainnet の instruction / memory / ingress limit を検証していない。**
   local PocketIC の smoke test は 60B instructions / 512 MiB の self-imposed
   cap を使った。k=13 の cold 31.12B はこの cap 内だったが、対象 subnet の
   実上限・課金・replica 構成は別途確認が必要である。
4. **update cycles は mainnet quote ではない。** ingress/execution を含む
   local PocketIC の balance 差である。
5. **k=14/15 は計測していない。** cold が k ごとにおよそ 2 倍になる傾向から
   k=14/15 はさらに大きくなると考えられるが、実測していないため数値・
   合否を主張しない。
6. **4-bit k=9 / 8-bit k=8 は計測していない。** 8-bit k=8 は 256 行 table の
   ため構成できない。4-bit k=9 は sweep に含めていない。
7. **Browser Worker / Nim staticlink ICP は未計測。** 本計測は Rust 製
   verify-only canister のものである。
8. **width の同一 k 比較は k=10〜13 のみ。** k=8 は 8-bit が構成できず、
   k=9 は 4-bit を測っていない。
9. **外部監査・第三者レビューは未実施。** 本回路は合成ベンチ用で、
   Note / Nullifier / 台帳 / 金額保存則を含まない。
10. 既存 6 メソッドのうち `verify_range_lookup4` / `verify_range_lookup8` は
    VK の k 範囲（min..max）を検査する従来方式のままである。VK バイト列は
    build 時固定なので caller は k を選べないが、新メソッドのような
    「メソッド名の k との完全一致」検査は行わない。新メソッドは完全一致で
    fail-closed する。

## 11. 非主張

- native / WASI の実行時間から ICP instructions を換算していない。
- 4-bit Lookup が同一 k で 8-bit より verify が速いとは主張しない。
  k=10〜13 の同一 k 比較は run ノイズ内でほぼ同じだった。
- 4-bit k=8 の warm -32.02% / cold -41.67% は、この特定の小規模 statement・
  この toolchain・この PocketIC 環境・この run の実測であり、他の回路形状や
  本番資産へ一般化しない。主因は min k の差（と table 行数）である。
- k=13 の 31.12B cold が mainnet で受理されるとは主張しない。
- 既存 4 回路（u128 bit、Merkle ×2、chained）の測定値・VK/PK/proof・
  安全性水準を変更していない。
- k=14/15 の費用、Browser/Nim の費用、Params load の内訳は未計測であり、
  本ドキュメントの数値から外挿しない。

## 12. 実行結果（CI 全体）

`bash ci/test_ic_branch88_composite.sh /tmp/opencode/ic-branch88-composite-kscaling`
は exit code 0。最終ログ全文は
`/tmp/opencode/ic-range-lookup-kscaling-ci-final.log`、fixture 生成ログは
`/tmp/opencode/ic-range-lookup-kscaling-gen.log`、生データは
`/tmp/opencode/ic-branch88-composite-kscaling/ic-measurements.json`。

主要な標準出力（最終 run、サマリ全体）:

```text
Halo2 IPA params artifacts: reusing existing files in /application/rustcrypto-ffi/artifacts
Halo2 IPA params artifacts verified: 16 files
[1/4] generating deterministic native fixtures
wrote 16 fixture sets to /tmp/opencode/ic-branch88-composite-kscaling
[2/4] building verify-only canister wasm
linked /tmp/opencode/ic-branch88-composite-kscaling/composite.wasm (7056640 bytes)
[3/4] inspecting wasm symbols and imports
wasm symbols: 14 exports, six circuits + eight k-scaled range-lookup update methods present, prover absent
[4/4] running PocketIC measurements

IC branch-88 composite verify measurements
  wasm: 7056640 bytes, 611 functions, imports: ic0.msg_arg_data_size, ic0.msg_arg_data_copy, ic0.performance_counter, ic0.msg_reply_data_append, ic0.msg_reply
  chained (id 0x10012, k=8): VK 1470 B, proof 6572 B, instances 80 B
    cold 1658462055 instructions, warm 840676454 instructions, memory 118 pages (7733248 B), update cycles 1678738248
  u128 (id 0x10010, k=9): VK 830 B, proof 5100 B, instances 80 B
    cold 2582782481 instructions, warm 1065907577 instructions, memory 121 pages (7929856 B), update cycles 2600265310
  merkle2 (id 0x10011, k=13): VK 1470 B, proof 6892 B, instances 80 B
    cold 31194231239 instructions, warm 7301641598 instructions, memory 228 pages (14942208 B), update cycles 31215307406
  merkle2_domain (id 0x10013, k=13): VK 1470 B, proof 6892 B, instances 80 B
    cold 7740653070 instructions, warm 7307362770 instructions, memory 282 pages (18481152 B), update cycles 7761743364
  range_lookup4 (id 0x10015, k=8): VK 1054 B, proof 4364 B, instances 80 B
    cold 783173102 instructions, warm 721848023 instructions, memory 282 pages (18481152 B), update cycles 799200582
  range_lookup8 (id 0x10014, k=9): VK 1054 B, proof 4428 B, instances 80 B
    cold 1133694292 instructions, warm 1061585206 instructions, memory 282 pages (18481152 B), update cycles 1149689826
  fresh-canister same-statement comparison (independent memory):
    u128 (id 0x10010, k=9): cold 2582473902, warm 1065523203, memory 118 pages (7733248 B), update cycles 2599797155
    range_lookup8 (id 0x10014, k=9): cold 2600881855, warm 1060272790, memory 120 pages (7864320 B), update cycles 2616877822
    range_lookup4 (id 0x10015, k=8): cold 1517070934, warm 720785143, memory 117 pages (7667712 B), update cycles 1532938773
  framing negatives: cross-circuit 8, cross-circuit-lookup 8, cross-circuit-bit 8, cross-width 8, bad-envelope 22, v1-magic 22, vk-artifact 22, oversized 9 (copied=false), oversized-lookup 9 (copied=false)
  alternating calls: u128=1119335048, merkle2=7303015594, chained=924924430, merkle2_domain=7741101445, u128=1068044097, merkle2_domain=7308262690, chained=842703700, merkle2=7303574688, range_lookup8=1134736399, u128=1119235334, range_lookup4=784010343, merkle2_domain=7745302124, range_lookup8=1063429543
  range-lookup k scaling (fresh canister per point; cold includes the Params artifact load and VK decode for that k):
    lookup4 k=8 (verify_range_lookup4): VK 1054 B, PK 550202 B, proof 4364 B, instances 80 B
      cold 1517070934 (100.0% of k8), warm 720785143 (100.0% of k8), memory 117 pages (7667712 B), warm memory 117 pages
      cold update cycles 1532938773, warm update cycles 736652518, tampered 8, wrong-instance 8, recovery 0@720785143
    lookup4 k=10 (verify_range_lookup4_k10): VK 1054 B, PK 2196794 B, proof 4492 B, instances 80 B
      cold 4675889342 (308.2% of k8), warm 1646581409 (228.4% of k8), memory 126 pages (8257536 B), warm memory 126 pages
      cold update cycles 4692023438, warm update cycles 1662875039, tampered 8, wrong-instance 8, recovery 0@1646581409
    lookup4 k=11 (verify_range_lookup4_k11): VK 1054 B, PK 4392250 B, proof 4556 B, instances 80 B
      cold 8889890226 (586.0% of k8), warm 2883331862 (400.0% of k8), memory 138 pages (9043968 B), warm memory 138 pages
      cold update cycles 8906152454, warm update cycles 2899593626, tampered 8, wrong-instance 8, recovery 0@2883331862
    lookup4 k=12 (verify_range_lookup4_k12): VK 1054 B, PK 8783162 B, proof 4620 B, instances 80 B
      cold 16968083356 (1118.5% of k8), warm 5006542729 (694.6% of k8), memory 163 pages (10682368 B), warm memory 163 pages
      cold update cycles 16984473712, warm update cycles 5022932621, tampered 8, wrong-instance 8, recovery 0@5006542729
    lookup4 k=13 (verify_range_lookup4_k13): VK 1054 B, PK 17564986 B, proof 4684 B, instances 80 B
      cold 31118561393 (2051.2% of k8), warm 7247362446 (1005.5% of k8), memory 222 pages (14548992 B), warm memory 222 pages
      cold update cycles 31135079877, warm update cycles 7263880466, tampered 8, wrong-instance 8, recovery 0@7247362464
    lookup8 k=9 (verify_range_lookup8): VK 1054 B, PK 1099066 B, proof 4428 B, instances 80 B
      cold 2600881855 (100.0% of k9), warm 1060272790 (100.0% of k9), memory 120 pages (7864320 B), warm memory 120 pages
      cold update cycles 2616877822, warm update cycles 1076268293, tampered 8, wrong-instance 8, recovery 0@1060272790
    lookup8 k=10 (verify_range_lookup8_k10): VK 1054 B, PK 2196794 B, proof 4492 B, instances 80 B
      cold 4677121256 (179.8% of k9), warm 1647810075 (155.4% of k9), memory 126 pages (8257536 B), warm memory 126 pages
      cold update cycles 4693255352, warm update cycles 1664103705, tampered 8, wrong-instance 8, recovery 0@1647810075
    lookup8 k=11 (verify_range_lookup8_k11): VK 1054 B, PK 4392250 B, proof 4556 B, instances 80 B
      cold 8888631933 (341.8% of k9), warm 2882072588 (271.8% of k9), memory 138 pages (9043968 B), warm memory 138 pages
      cold update cycles 8904894161, warm update cycles 2898334352, tampered 8, wrong-instance 8, recovery 0@2882072588
    lookup8 k=12 (verify_range_lookup8_k12): VK 1054 B, PK 8783162 B, proof 4620 B, instances 80 B
      cold 16968303972 (652.4% of k9), warm 5006762009 (472.2% of k9), memory 163 pages (10682368 B), warm memory 163 pages
      cold update cycles 16984694328, warm update cycles 5023151901, tampered 8, wrong-instance 8, recovery 0@5006762009
    lookup8 k=13 (verify_range_lookup8_k13): VK 1054 B, PK 17564986 B, proof 4684 B, instances 80 B
      cold 31118267703 (1196.5% of k9), warm 7247074496 (683.5% of k9), memory 222 pages (14548992 B), warm memory 222 pages
      cold update cycles 31134786187, warm update cycles 7263592516, tampered 8, wrong-instance 8, recovery 0@7247074514
  k-scaling framing negatives: bad-envelope 22, oversized 9 (copied=false)
  cross-k / cross-width replays: lookup4_k8_proof_on_k10=8, lookup4_k13_proof_on_k10=8, lookup4_k10_proof_on_k13=8, lookup4_k13_proof_on_k8=8, lookup8_k9_proof_on_k12=8, lookup8_k13_proof_on_k9=8, lookup4_k10_proof_on_lookup8_k10=8, lookup8_k12_proof_on_lookup4_k12=8
  alternating calls across k: range_lookup4_k8=723530982, range_lookup4_k10=1744612155, range_lookup8_k9=1063026448, range_lookup8_k10=1748679165, range_lookup4_k11=8893521560, range_lookup8_k11=3026103785, range_lookup4_k12=16972834074, range_lookup8_k12=5242224719, range_lookup4_k13=31123629137, range_lookup8_k13=7665930964, range_lookup4_k8=1524963296, range_lookup8_k9=2608695766, range_lookup4_k13=7251578646, range_lookup8_k13=7251060803
Measurements: /tmp/opencode/ic-branch88-composite-kscaling/ic-measurements.json
```

補助コマンド:

```text
cargo check --manifest-path examples/halo2-ipa-composite-ic-verifier/Cargo.toml \
  --features canister,halo2-ipa-verify-only,halo2-ipa-params-artifact-multi-verifier-only
  → Finished (exit 0)

cargo fmt --manifest-path examples/halo2-ipa-composite-ic-verifier/Cargo.toml -- --check
  → clean
bash -n ci/test_ic_branch88_composite.sh
bash -n examples/halo2-ipa-composite-ic-verifier/link-canister.sh
node --check web/ic-branch88-composite/ic-smoke.cjs
  → ok
```
