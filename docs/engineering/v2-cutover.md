# Groth16 / BLS12-381 V2-CUTOVER — 実装・移行・再生成手順

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


対象: `groth16_bls12381` を v2（`RCCIRB2` / `RCG16B2K` / `RCG16B2P` / `RCG16B2V`）
のみに一本化し、revision 1（`RCCIRB1` / `RCG16B1K` / `RCG16B1P` / `RCG16B1V`）を
後方互換なしで廃止する移行。

設計判断は [ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md) を正規情報源とする。
公開 API の仕様は [docs/groth16-bls12381-prover.md](../groth16-bls12381-prover.md) を参照する。

> **本稿の状態（2026-12-11 統合検証）**
>
> V2-CUTOVER は実装・統合検証済み。Rust の v2-only 統合、C header、
> `archives.json`、CI、Nim wrapper/define、fixture、verifier 公開 doc は
> v2 へ同期した。Rust/Nim/FFI tests、Node WASM、Chromium Worker、WASI、
> PocketIC、性能計測を実行済み（詳細は §10 と [H5](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h5-v2-benchmarks.md) /
> [H6](h6-t01-t14-evidence.md)）。**experimental のまま**であり、第三者監査・
> ceremony/key provenance・production/release 承認は Gate D として未了。

---

## 1. 基準と用語

| 項目 | 内容 |
|---|---|
| 決定日 | 2026-12-11 |
| 契機 | Branch 124 maintainer 規範方針 V2-CUTOVER |
| 正規 circuit | `RCCIRB2`（magic `RCCIRB2\0`） |
| 正規 PK | `RCG16B2K`（key codec version 2） |
| 正規 proof | `RCG16B2P`（codec version 2、profile id 2、276 bytes） |
| 正規 VK | `RCG16B2V`（codec version 2、profile id 2） |
| 位置づけ | experimental / opt-in。production・監査・ceremony は Gate D |

v1 は「廃止」であり、「非推奨だが利用可能」ではない。v1 を受理する経路、
互換 alias、shim、実行時 fallback、自動変換は存在してはならない。

## 2. ファイル対応表

### 2.1 Rust

| 現行（v1/v2 並存） | 移行後（v2-only） | 扱い |
|---|---|---|
| `rustcrypto-ffi/src/groth16_circuit_v2.rs` | `rustcrypto-ffi/src/groth16_circuit.rs` | v2 の parser / builder / synthesis を正規名へ移動。旧 revision-1 の内容は削除 |
| `rustcrypto-ffi/src/groth16_bls12381_prover_v2.rs` | `rustcrypto-ffi/src/groth16_bls12381_prover.rs` | v2 setup/prove/verify と C ABI を正規名へ移動。旧 revision-1 prover は削除 |
| `rustcrypto-ffi/src/groth16_bls12381_hash.rs` | 同名 | Poseidon / Merkle32 native + gadget。feature gate を `groth16-bls12381-prover` へ変更 |
| `rustcrypto-ffi/src/groth16_bls12381_codec.rs` | 同名 | 共有 Fr codec / サイズ定数。変更なし |
| `rustcrypto-ffi/src/groth16_bls12381_rng.rs` | 同名 | `ProverRng` / host RNG。prover feature 配下 |
| `rustcrypto-ffi/src/groth16_bls12381.rs` | 同名 | verifier envelope を `RCG16B2P` / `RCG16B2V` / version 2 / profile 2 へ変更。`PROOF_V1_LEN` を `PROOF_LEN` に改名 |
| `rustcrypto-ffi/tests/groth16_bls12381_v2.rs` | `rustcrypto-ffi/tests/groth16_bls12381_prover.rs` | v2 IR / setup / prove / v1 拒否 |
| `rustcrypto-ffi/tests/groth16_bls12381_v2_ffi.rs` | `rustcrypto-ffi/tests/groth16_bls12381_ffi.rs` | 正規 C ABI 名での FFI test |
| `rustcrypto-ffi/tests/groth16_bls12381_hash.rs` | 同名 | gadget / KAT |
| `rustcrypto-ffi/src/lib.rs` | 同名 | `_v2` module 宣言を削除し、正規 module を feature gate |

### 2.2 Nim

| 現行 | 移行後 | 扱い |
|---|---|---|
| `src/rustcrypto/algorithm/groth16_bls12381_prover_v2.nim` | `src/rustcrypto/algorithm/groth16_bls12381_prover.nim` | v2 builder/setup/prove を正規 module へ移動。旧 v1 内容は削除 |
| `src/rustcrypto/algorithm/ffi/groth16_bls12381_prover_v2.nim` | `src/rustcrypto/algorithm/ffi/groth16_bls12381_prover.nim` | raw FFI を正規名へ移動 |
| `tests/algorithm/test_groth16_bls12381_prover_v2.nim` | `tests/algorithm/test_groth16_bls12381_prover.nim` | v2 正方向 + v1 拒否 |
| `tests/algorithm/test_groth16_bls12381.nim` | 同名 | 再生成した v2 fixture を使用。snarkjs 旧 vector は拒否専用 |
| `src/rustcrypto.nim` | 同名 | export / define を v2-only に更新 |

### 2.3 fixture / 配布

| 現行 | 移行後 | 扱い |
|---|---|---|
| `tests/fixtures/groth16_bls12381_v1.hex` | 同名（内容を再生成） | ファイル名は履歴名を維持。中身は v2 envelope。`PROFILE=groth16-bls12381-rccirb2-rcg16b2` を付す |
| `tests/fixtures/groth16_bls12381_snarkjs_v1.hex` | 同名 | 正方向の回帰に使わない。拒否専用の固定 bytes としてのみ保持 |
| `rustcrypto-ffi/tools/archives.json` | 別担当（更新済み） | v2 root 名・forbidden symbol・archive ownership を更新 |
| `docs/groth16-bls12381.h` | 別担当（更新済み） | v2 magic / version / profile / C ABI 名へ更新 |
| `docs/groth16-bls12381.md`（verifier 公開 doc） | 未同期（本書執筆時点） | v2 envelope へ同期が必要。未同期の間は現行仕様として案内しない |

fixture の `SETUP` は引き続き開発用 single-party setup であり、本番鍵・ceremony
transcript ではない。fixture は回帰用で、security / performance の証拠ではない。

## 3. 削除する旧経路

- Rust の revision-1 circuit IR parser / serializer / builder / synthesis / prover と
  その専用型。
- `groth16_circuit_v2` / `groth16_bls12381_prover_v2` という `_v2` module 名。
- C ABI `rustcrypto_groth16_bls12381_v2_setup` / `_v2_prove`。
- prepared-key API: `rustcrypto_groth16_bls12381_key_prepare` / `_key_release` /
  `_prove_prepared`、Nim `prepare` / `release`。
- Cargo feature `groth16-bls12381-hash`（`groth16-bls12381-prover` に集約）。
- Nim define `rustcryptoGroth16Bls12381ProverV2` と `_prover_v2.nim` 系ファイル。
- `PROOF_V1_LEN` という公開名（`PROOF_LEN` へ）。
- v1 を受理する verifier / prover / Nim wrapper / C ABI / archive 経路。

旧 fixture・旧 snarkjs vector・旧 proof/VK/PK bytes は、**拒否試験の入力としてのみ**
保持してよい。正方向のテストや consumer example に使わない。

## 4. wire / envelope レイアウト

### 4.1 定数

| 定数 | 値 |
|---|---|
| `PROOF_MAGIC` | `RCG16B2P` |
| `VK_MAGIC` | `RCG16B2V` |
| `PK_MAGIC` | `RCG16B2K` |
| `CIRCUIT_MAGIC` | `RCCIRB2\0`（8 bytes） |
| `CODEC_VERSION` | `2` |
| `PROFILE_ID` | `2` |
| `KEY_CODEC_VERSION` | `2` |
| `PROOF_LEN` | `276` |
| `HASH_PROFILE_ID` / `REVISION` / `AUX` | `1` / `1` / `1` |

### 4.2 proof（276 bytes）

```text
magic            8   "RCG16B2P"
codec version    u32 2
profile id       u32 2
circuit digest   32
vk digest        32
body length      u32 192
body                  A:G1 48 || B:G2 96 || C:G1 48
```

### 4.3 VK

```text
magic            8   "RCG16B2V"
codec version    u32 2
profile id       u32 2
circuit digest   32
alpha_g1         48
beta_g2          96
gamma_g2         96
delta_g2         96
ic count         u32
ic[]             48 each
```

固定部 388 bytes。`ic_count` は `1..=4096`。

### 4.4 PK

```text
magic                 8   "RCG16B2K"
key codec version     u32 2
hash profile id       u32
hash profile revision u32
circuit digest        32
circuit length        u32
circuit bytes             canonical RCCIRB2
alpha_g1              48
beta_g2               96
gamma_g2              96
delta_g2              96
ic count              u32
ic[]                  48 each
beta_g1               48
delta_g1              48
a_query               u32 count + 48 each
b_g1_query            u32 count + 48 each
b_g2_query            u32 count + 96 each
h_query               u32 count + 48 each
l_query               u32 count + 48 each
```

最終形は実装コードと C header を正とする。PK は magic / key codec version /
hash profile id・revision / circuit digest / canonical circuit bytes を照合する。

### 4.5 circuit IR と digest

```text
magic            8   "RCCIRB2\0"
public count     u32 big-endian
private count    u32 big-endian
operation count  u32 big-endian
operations[]     tag u8 | aux u8 | argc u16 BE | args u32 BE * argc | constant 32 (tag 0)
```

```text
digest = SHA-256(
    "RCG16B2-CIRC-v1-neptune-filecoin-poseidon13\0"
    || hash profile id (u32 BE)
    || hash profile revision (u32 BE)
    || canonical RCCIRB2 bytes)
```

opcode は constant / add / mul / equal / range / select / poseidon / merkle32
（tag 0,1,2,3,5,6,7,8）。`poseidon` は 2 入力固定、`merkle32` は leaf + 32
sibling + 32 direction の 65 引数。未知 tag / arity / aux / 非 boolean direction /
非 canonical 定数 / 前方参照 / trailing bytes を拒否する。

cap は `MAX_NODES=1024`、`MAX_CONSTRAINTS=32768`、`MAX_CIRCUIT_BYTES=64 KiB`、
`MAX_KEY_BYTES=16 MiB`、`MAX_INPUTS=256`（public/private 各）、range `1..=128`、
Merkle depth 32。Merkle32 は 1 op 7584 constraints のため 1 回路あたり最大 4 op。

## 5. C ABI

### 5.1 正規シンボル

```c
int rustcrypto_groth16_bls12381_setup(
    const uint8_t *circuit, size_t circuit_len,
    Groth16Bls12381RandomCallback random,
    uint8_t *key, size_t key_cap, size_t *key_len,
    uint8_t *vk, size_t vk_cap, size_t *vk_len);

int rustcrypto_groth16_bls12381_prove(
    const uint8_t *circuit, size_t circuit_len,
    const uint8_t *key, size_t key_len,
    const uint8_t *public_inputs, size_t public_len,
    const uint8_t *witness, size_t witness_len,
    Groth16Bls12381RandomCallback random,
    uint8_t *proof, size_t proof_cap);
```

verifier 側は従来どおり `_verify` / `_vk_validate` / `_proof_validate` /
`_vk_digest` / `_profile_id` / `_codec_version`。`_profile_id` は `2`、
`_codec_version` は `2` を返す。

- 入力 buffer はすべて caller-owned。成功時だけ出力を書く。
- `setup` は不足時に必要長を書き戻し `OUTPUT_TOO_SHORT` を返す。再試行は
  fresh setup（同じ RNG 出力を再利用しない）。
- `prove` は成功時だけ 276-byte proof を書く。失敗時に部分 proof を残さない。
- `random` callback は要求長を全埋めして `0` を返す。NULL / 失敗は
  `RANDOM_FAILED`。固定 seed・時刻・`Math.random` への fallback は禁止。
- 旧 `RCG16B1P` / `RCG16B1V` / `RCG16B1K` / `RCCIRB1` bytes は fail closed。

### 5.2 削除するシンボル

`rustcrypto_groth16_bls12381_v2_setup`、`_v2_prove`、`_key_prepare`、
`_key_release`、`_prove_prepared`。同名の再導入・alias は行わない。

## 6. Cargo feature / archive / Nim define

| 項目 | 契約 |
|---|---|
| `groth16-bls12381` | verifier のみ。prover / R1CS frontend / hash gadget をリンクしない |
| `groth16-bls12381-prover` | v2 の setup/prove と hash gadget。`ark-r1cs-std`、`ark-relations`、`chacha20`、`rand_core`、`neptune`、`blstrs`、`generic-array` を含む |
| `groth16-bls12381-hash` | 削除 |
| 既定 `full` / 標準 release bundle | どちらの feature も含めない（従来どおり） |
| archive `groth16_bls12381` | verifier root のみ。setup / prove / hash / R1CS root を持たない |
| archive `groth16_bls12381_prover` | setup / prove root を所有。verifier archive に additive |
| Nim define | `-d:rustcryptoGroth16Bls12381Prover`（`...ProverV2` は削除） |

verify-only closure は `neptune` / `blstrs` / `ark-r1cs-std` / `chacha20` を
含まないこと。archive の forbidden symbol / ownership の最終定義は
`rustcrypto-ffi/tools/archives.json` と `build_archives.py` を正とする（別担当）。

## 7. ビルド・テスト

以下は統合検証で実行済み。個別の結果とログは §10、[H5](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h5-v2-benchmarks.md)、
[H6](h6-t01-t14-evidence.md) に記録する。

```sh
cd /application/rustcrypto-ffi

# verify-only / prover の compile
cargo check --locked --lib --no-default-features \
  --features minimal,groth16-bls12381
cargo check --locked --lib --no-default-features \
  --features minimal,groth16-bls12381-prover

# wasm の type check（runtime ではない）
cargo check --locked --lib --no-default-features \
  --features minimal,groth16-bls12381-prover --target wasm32-unknown-unknown
cargo check --locked --lib --no-default-features \
  --features minimal,groth16-bls12381-prover --target wasm32-wasip1

# Rust tests
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_hash
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_prover
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_ffi
cargo test --locked --no-default-features \
  --features groth16-bls12381 --lib groth16_bls12381

# verify-only の closure に prover/hash が入らないこと
cargo tree --locked --no-default-features \
  --features minimal,groth16-bls12381 -e features

# archive invariant（実装・manifest 更新後）
python3 tools/build_archives.py --target linux-x86_64 --profile release --check-only
```

```sh
cd /application

# Nim（v2 archive bundle を用意した後）
nim c -r tests/algorithm/test_groth16_bls12381_prover.nim
nim c -r tests/algorithm/test_groth16_bls12381.nim

# 既存の統合 smoke（CI 担当が v2 化した後）
bash ci/test_groth16_bls12381.sh
```

追加で、T01–T14 のうち v2 cutover に関わる負例（v1 circuit / PK / VK / proof、
旧 manifest、異なる circuit/key/public input、tampered bytes）を Rust / Nim / FFI
で実行する。実行できなかった項目は NOT MEASURED と再開条件を記録する。

## 8. fresh setup / 再生成手順

v1 の成果物は再利用できない。次の順で新しい成果物を作る。

1. **circuit を確定する。** v2 builder で回路を構築し、`RCCIRB2` bytes と
   circuit digest を固定する。回路を 1 byte でも変えたら setup からやり直す。
2. **fresh setup を行う。** 新しい CSPRNG で `rustcrypto_groth16_bls12381_setup`
   （Nim は `Groth16Bls12381Prover.setup`）を実行し、`RCG16B2K` PK と
   `RCG16B2V` VK を得る。開発用 single-party setup であり、本番 ceremony ではない。
3. **PK と VK を分離して配布する。** PK は prover にだけ渡す。verifier は VK と
   circuit digest だけを持つ。PK を verifier の信頼根拠にしない。
4. **独立に pin する。** circuit digest / VK digest / VK bytes / public input
   schema を verifier 側の manifest に記録し、caller が独立取得した値と照合する。
5. **再証明する。** v2 circuit / PK で全 statement を再生成し、pin 済み VK で
   verify する。旧 `RCG16B1P` proof は使わない。
6. **fixture / manifest を再生成する。** fixture は v2 envelope で作り直し、
   `PROFILE=groth16-bls12381-rccirb2-rcg16b2` を付す。旧 fixture は拒否専用に
   降格する。manifest の最終形式は archives 担当の結果を正とする。
7. **拒否試験を追加する。** 旧 magic / version / profile、旧 circuit、旧 PK/VK、
   tampered proof が各入口で fail closed になることを確認する。

magic の書き換え、旧 proof の再ラップ、旧 PK/VK の再ラベル、circuit bytes だけの
差し替えによる「移行」は禁止する。

## 9. consumer 移行チェックリスト

- [ ] Cargo feature を `groth16-bls12381-hash` から `groth16-bls12381-prover` へ変更した。
- [ ] Nim define を `rustcryptoGroth16Bls12381ProverV2` から
      `rustcryptoGroth16Bls12381Prover` へ変更した。
- [ ] `_v2_setup` / `_v2_prove` の直接宣言を正規名へ変更した。
- [ ] `key_prepare` / `key_release` / `prove_prepared` / `prepare` / `release` の
      呼び出しを削除し、`prove` に circuit と PK を渡す形へ変更した。
- [ ] 旧 `RCCIRB1` circuit / `RCG16B1K` PK / `RCG16B1P` proof / `RCG16B1V` VK を
      すべて破棄した。
- [ ] v2 circuit から fresh setup を行い、新しい PK / VK を配布した。
- [ ] circuit digest / VK digest / manifest / fixture / public input の pin を
      更新した。
- [ ] verifier は verify-only archive のみをリンクし、prover root を持たない。
- [ ] v1 bytes を拒否する負例テストを追加した。

## 10. Evidence

| 項目 | status | note |
|---|---|---|
| 契約決定（ADR / 本稿） | **DONE** | [ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md) |
| Rust の v2-only 統合 | **PASS** | canonical `groth16_circuit` / `groth16_bls12381_prover`、v1 file 削除 |
| C header の v2 同期 | **PASS** | `docs/groth16-bls12381.h`、canonical ABI のみ |
| archives / manifest の v2 同期 | **PASS** | `rustcrypto-ffi/tools/archives.json`、root ownership 検査 |
| CI の v2 同期 | **PASS** | `.github/workflows/test.yml`、`ci/test_groth16_bls12381*.sh` |
| Nim wrapper / define の v2 同期 | **PASS** | `_prover_v2.nim` 削除、`...ProverV2` 削除、11 + 14 tests |
| fixture / snarkjs vector の再生成 | **PASS** | v2 fixture 再生成、旧 v1 は拒否専用 |
| verifier 公開 doc（`docs/groth16-bls12381.md`） | **PASS** | `RCG16B2P/V` / codec 2 / `RCCIRB2` に更新 |
| `cargo check`（verify-only / prover / wasm type check） | **PASS** | native + wasm32 unknown/wasip1 |
| Rust tests（hash / prover / ffi / verifier） | **PASS** | lib 53、integration 31（1 ignored）、reject 4 |
| Nim tests | **PASS** | prover 11、verifier 14 |
| v1 fail-closed（全入口） | **PASS** | 固定 bytes を C ABI / verifier / fixture test で拒否 |
| archive split / fresh consumer / symbol closure | **PASS** | verify-only closure に prover/hash/R1CS なし |
| WASM runtime / Browser Worker / WASI / PocketIC | **PASS** | Node WASM、Chromium 158、WASI、PocketIC 261,272,556 instructions |
| 性能（v2-only、prepared-key 削除後） | **PASS（measured）** | [H5](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h5-v2-benchmarks.md)。未達 p95 case は残課題 |
| H3 PRF（field-native, opcode 9） | **implemented / measured（experimental）** | Rust/C ABI 実装済み。237 constraints、T07/T08、T10 est 21,808 / actual 21,212、PRF C ABI fixture PASS。Node WASM/Chromium 158 Worker/WASI/PocketIC も PRF T10 fixture で PASS（PocketIC 326,844,556 instructions、browser linear memory 89,325,568 B）。p50/p95 は NOT MEASURED。[ADR-0117](../adr/ADR-0117-h3-hmac-constraint-cap.md) / [ADR-0119](../adr/ADR-0119-h3-poseidon-keyed-sponge-prf.md) |
| HMAC-SHA-256 統合 | **NOT IMPLEMENTED（比較 evidence のみ）** | 200,368 constraints で cap 超過。統合しない |
| 独立監査 / Gate D | **NONE** | production 承認ではない |

過去の additive 実装 evidence（v1/v2 並存時）:

- [H1/H2 RCCIRB2 IR / setup-prove](h1-h2-rccirb2-experimental.md): Poseidon 234、
  Merkle32 7584 constraints、proof 276 B。
- [H1/H2 RCCIRB2 C ABI](h1-h2-rccirb2-c-abi.md)
- [H1/H2 RCCIRB2 Nim wrapper](h1-h2-rccirb2-nim.md)

これらは当時の実装に対する記録であり、v2-only 統合後の再実行を代替しない。

## 11. 既知の未完了

- Nim wrapper / define / raw FFI の v2-only 統合（ワーキングツリーでは未同期）。
- fixture と snarkjs vector の再生成・拒否専用化。
- `docs/groth16-bls12381.md`（verifier 公開 doc）の v2 同期。
- Rust / Nim / C ABI / archive の build・test 実行と結果記録。
- WASM runtime、Browser Worker、WASI、ICP/PocketIC の実測。
- v2-only の性能再測定（setup / prove / verify、PK load、RSS、proof bytes）。
- H3（field-native PRF, opcode 9）は Rust/C ABI と Node WASM/Chromium/WASI/
  PocketIC まで実測済み。p50/p95 分布、mobile/desktop 実機、mainnet ICP、第三者 KAT・
  外部監査が残る（ADR-0117 / ADR-0119）。HMAC-SHA-256 は比較 evidence のみ。
- Gate D（第三者監査、audit mapping、ceremony / key provenance、release 承認、
  strict 128-bit の再評価）。
- macOS arm64、fresh consumer、fuzz、T01–T14 の完全実行。

再開条件・実測結果は本稿へ追記し、branch rule の進捗と一致させる。

## 12. 参照

- [ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md)
- [ADR-0116](../adr/ADR-0116-experimental-hash-profile-selection.md)
- [ADR-0117](../adr/ADR-0117-h3-hmac-constraint-cap.md)
- [groth16-bls12381-prover.md](../groth16-bls12381-prover.md)
- [zkp-dependencies.md](../zkp-dependencies.md)
- [H1/H2 RCCIRB2 IR / setup-prove](h1-h2-rccirb2-experimental.md)
- [H1/H2 RCCIRB2 C ABI](h1-h2-rccirb2-c-abi.md)
- [H1/H2 RCCIRB2 Nim wrapper](h1-h2-rccirb2-nim.md)
- [migration priority evidence](migration-priority-evidence.md)
