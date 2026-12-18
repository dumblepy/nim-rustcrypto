# ADR 0118 — Groth16 / BLS12-381 を v2 専用契約へ移行（RCCIRB2 / RCG16B2K / RCG16B2P / RCG16B2V）

状態: **Accepted / implemented（v2-only 契約・実装・統合検証済み。ただし experimental のまま。production / 実資産利用 / 独立監査 / ceremony は未承認）**

日付: 2026-12-11

関連:

- Branch 124 ルール（2026-12-11 maintainer 規範方針 V2-CUTOVER）
- [ADR 0110](ADR-0110-groth16-bls12381.md)（Groth16/BLS12-381 experimental profile。v1 wire/API 部分は本 ADR で置換）
- [ADR 0114](ADR-0114-migration-priority.md)（BN254 廃止 → Goldilocks / Pasta → BLS fallback）
- [ADR 0116](ADR-0116-experimental-hash-profile-selection.md)（Neptune / Filecoin Poseidon の experimental profile）
- [ADR 0117](ADR-0117-h3-hmac-constraint-cap.md)（H3 HMAC-SHA-256 の constraint cap。v2 に統合しない）
- [docs/groth16-bls12381-prover.md](../groth16-bls12381-prover.md)（v2-only の prover / circuit IR 仕様）
- [docs/engineering/v2-cutover.md](../engineering/v2-cutover.md)（移行・再生成・evidence の正規記録）
- [H1/H2 RCCIRB2 IR / setup-prove](../engineering/h1-h2-rccirb2-experimental.md)（v2 の experimental 実装記録）
- [H1/H2 RCCIRB2 C ABI](../engineering/h1-h2-rccirb2-c-abi.md)
- [H1/H2 RCCIRB2 Nim wrapper](../engineering/h1-h2-rccirb2-nim.md)

## Context

`groth16_bls12381` はこれまで revision 1（`RCCIRB1` circuit、`RCG16B1K`
proving key、`RCG16B1P` / `RCG16B1V` proof / VK envelope）を正規実装とし、
revision 2（`RCCIRB2`、`RCG16B2K`）を additive な experimental 経路
（`_v2_*` C ABI、`...ProverV2` Nim define、`groth16-bls12381-hash` feature）として
並存させていた。

この並存には次の問題がある。

- 公開名が v1 / v2 で分裂し、`_v2` 接頭辞と version suffix なしの旧名が同じ
  capability の別契約として存在する。
- proof / VK envelope が `RCG16B1P` / `RCG16B1V` を共有し、circuit と PK だけが
  分離されている。v2 の proof/VK を v1 の magic で配布でき、profile の一意性が
  wire 上で保証されない。
- v1 の prover/circuit/parser と prepared-key API が残り、旧契約を黙って
  受け入れる経路になり得る。
- v2 専用の C ABI、Nim define、feature が二重に存在し、consumer のリンクと
  ビルド構成が実装ごとに分かれる。

2026-12-11 の maintainer 規範方針（V2-CUTOVER）は、`groth16_bls12381` を v2 の
みに一本化し、v1 を後方互換なしで廃止することを最優先の実装責務とした。
本 ADR はその破壊的移行の契約を確定する。ADR の決定は方式・profile の選定
（ADR 0116 の Neptune / Filecoin Poseidon、L2、experimental）と Gate D の非主張を
変更しない。

## Decision

### 1. v2 を唯一の正規実装とする

正規の実装は次の 1 組だけとする。

| 層 | 正規契約 |
|---|---|
| circuit IR | `RCCIRB2`（magic `RCCIRB2\0`） |
| proving key | `RCG16B2K` |
| proof envelope | `RCG16B2P` |
| verifying key envelope | `RCG16B2V` |
| Rust module | `groth16_bls12381`（verifier）/ `groth16_circuit` / `groth16_bls12381_prover` / `groth16_bls12381_hash` |
| Cargo feature | `groth16-bls12381`（verify-only）/ `groth16-bls12381-prover`（v2 prover） |
| Nim module | `rustcrypto/algorithm/groth16_bls12381_prover` |
| Nim define | `rustcryptoGroth16Bls12381Prover` |

- Rust の `_v2` module / 型 / 関数名は廃止し、version suffix のない正規名へ統合する。
- C ABI は version suffix のない既存名
  `rustcrypto_groth16_bls12381_setup` / `_prove` を **v2 の契約として再利用**する。
  `_v2_setup` / `_v2_prove` は削除する。旧名は v1 を受け付けない。
- Nim の `...ProverV2` define と `groth16_bls12381_prover_v2.nim` /
  `ffi/groth16_bls12381_prover_v2.nim` は削除し、`...Prover` に一本化する。
- `groth16-bls12381-hash` Cargo feature は削除し、v2 prover と hash gadget は
  `groth16-bls12381-prover` に集約する。
- prepared-key API（`key_prepare` / `key_release` / `prove_prepared`、Nim の
  `prepare` / `release`）は削除する。`prove` は毎回 PK を checked decode する。
- 互換 alias、shim、実行時 fallback、旧データの自動変換は提供しない。

### 2. wire 契約

proof envelope:

```text
magic            8   "RCG16B2P"
codec version    u32 2
profile id       u32 2
circuit digest   32
vk digest        32
body length      u32 192
body                  A:G1 48 || B:G2 96 || C:G1 48
```

合計 276 bytes。旧名 `PROOF_V1_LEN` は廃止し、`PROOF_LEN` を正規名とする。
layout は v1 と同一で、magic / codec version / profile id だけが異なる。

VK envelope:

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

固定部 388 bytes + `48 * ic_count`。`ic_count` は `1..=4096`。

PK envelope:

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

PK は magic、key codec version、hash profile id / revision、circuit digest、
canonical circuit bytes を照合する。構造の最終形は実装コードと
[docs/groth16-bls12381.h](../groth16-bls12381.h) を正とする。

circuit digest は v2 の domain で計算する。

```text
digest = SHA-256(
    "RCG16B2-CIRC-v1-neptune-filecoin-poseidon13\0"
    || hash profile id (u32 BE)
    || hash profile revision (u32 BE)
    || canonical RCCIRB2 bytes)
```

v1 の `RCG16B1-CIRC-v1\0` とは domain が異なるため、v1/v2 の digest は
構造的に交差しない。magic の書き換えだけで旧鍵・旧回路・旧証明を移行しては
ならない。

### 3. v1 は全入口で fail closed

`RCCIRB1` circuit と `RCG16B1K` / `RCG16B1P` / `RCG16B1V` は、Rust API、
C ABI、Nim wrapper、verifier、prover、archive consumer のすべての入口で拒否する。
受理して v2 として再解釈する経路を作らない。

代表的な status:

| 入力 | 期待 status |
|---|---|
| `RCG16B1P` / version 1 proof | `RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT` または `..._VERSION_MISMATCH` |
| `RCG16B1V` / version 1 VK | `RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY` または `..._VERSION_MISMATCH` |
| `RCG16B1K` PK | `RUSTCRYPTO_ERR_VERSION_MISMATCH` または `..._INVALID_CIRCUIT_DATA` |
| `RCCIRB1` circuit bytes | `RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA` |
| 未知 profile / aux | `RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE` |

status の割り当ては入口（parse / validate / verify / prove）ごとに実装で固定し、
負例テストで確認する。エラーに秘密値や部分 proof を含めない。

### 4. 破壊的変更（consumer に必須の作業）

旧 v1 consumer は次をすべて行う必要がある。これは source / ABI / wire の
いずれでも後方互換ではない。

1. 再ビルド: `groth16-bls12381-hash` を使っていたビルドは
   `groth16-bls12381-prover` に切り替える。Nim の `...ProverV2` define は
   `...Prover` に置き換える。`_v2_*` シンボルを直接宣言していた C consumer は
   正規名へ変更する。
2. 再 setup: `RCCIRB1` から生成した PK/VK は使用できない。v2 circuit から
   fresh setup を行い、新しい `RCG16B2K` / `RCG16B2V` を生成する。
3. 再証明: 旧 `RCG16B1P` proof は検証できない。v2 PK と v2 circuit で
   すべての statement を再証明する。
4. 再 pin: circuit digest、VK digest、manifest、fixture、公開 input の pin を
   新しい成果物へ更新する。旧 manifest を流用しない。
5. prepared-key handle を使っていた consumer は、`prove` に circuit と PK を
   渡す形へ変更する。prepared handle の永続化・移送はできない。

旧 proof / root / PK / VK の転用、magic の書き換え、自動変換、silent fallback は
禁止する。

### 5. 変更しないもの

- verify-only closure: `groth16-bls12381` は prover / R1CS frontend / hash gadget
  をリンクしない。verify-only archive に prover root を含めない。
- 暗号プリミティブ: BLS12-381 `Fr` / G1 / G2 / pairing、arkworks checked
  compressed encoding、Neptune / Filecoin Poseidon parameter set は変更しない。
- resource cap: `MAX_NODES=1024`、`MAX_CONSTRAINTS=32768`、`MAX_CIRCUIT_BYTES=64 KiB`、
  `MAX_KEY_BYTES=16 MiB`、Merkle depth 32、range 1..=128 を維持する。
- 位置づけ: Groth16/BLS12-381 は引き続き明示 opt-in の experimental fallback で
  あり、既定 `full` / 標準 release bundle に含めない。
- Gate D: 第三者監査、audit mapping、ceremony / key provenance、release 承認、
  strict 128-bit の再評価は未完了のまま分離する。

## Migration requirements

- v2 circuit / PK / VK / proof / manifest / fixture は、承認済み v2 circuit から
  再生成する。既存 v2 の旧共有 envelope 成果物も再生成対象とする。
- 旧 fixture は拒否試験専用に限り保持してよい。正方向の回帰に使わない。
- Rust / Nim / FFI / archive / native / wasm / Browser / WASI / ICP の各経路で、
  v2 の正方向テストと v1 / tampered bytes の負例を実行する（T01–T14）。
- 実装・再生成・検証の記録は
  [docs/engineering/v2-cutover.md](../engineering/v2-cutover.md) に残す。
- 未測定の項目を PASS と書かない。数値・テスト結果を捏造しない。

## Evidence status

| evidence | status | note |
|---|---|---|
| v2 契約（本 ADR） | **DECIDED** | 2026-12-11 maintainer 方針に基づく |
| v2 IR / setup-prove（experimental 実装） | **PASS（過去の additive 実装）** | [H1/H2 RCCIRB2](../engineering/h1-h2-rccirb2-experimental.md)。234 / 7584 constraints、proof 276 B |
| v2 C ABI / Nim additive 実装 | **PASS（過去の additive 実装）** | [C ABI](../engineering/h1-h2-rccirb2-c-abi.md) / [Nim](../engineering/h1-h2-rccirb2-nim.md) |
| v2-only 統合後の build | **PASS** | `groth16-bls12381` / `groth16-bls12381-prover` / `full` の cargo check、wasm32 unknown/wasip1 |
| v2-only 統合後の Rust / Nim / FFI tests | **PASS** | Rust lib 53 + integration 31（1 ignored）、Nim prover 11 + verifier 14、T01–T14 evidence |
| v1 fail-closed の全入口テスト | **PASS** | `RCG16B1P/V`、`RCG16B1K`、`RCCIRB1`、`RCCIR01` の固定 bytes を拒否 |
| archive split / fresh consumer | **PASS** | root ownership / forbidden symbol 検査、Nim manifest resolver、verify-only closure |
| WASM runtime / Browser Worker / PocketIC | **PASS** | Node WASM、Chromium 158 Worker、WASI、PocketIC（261,272,556 instructions） |
| 性能（v2-only、prepared-key 削除後） | **PASS（measured）** | [H5](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h5-v2-benchmarks.md)。desktop p95 未達 case は残課題 |
| H3 PRF | **NOT IMPLEMENTED** | ADR 0117 C 選択済み。field-native PRF の選定・実装・検証は未完了。HMAC は v2 IR に統合しない |
| 独立監査 / Gate D | **NONE** | production 承認ではない |

## Supersedes / superseded

- 本 ADR は [ADR 0110](ADR-0110-groth16-bls12381.md) の revision 1 wire / API /
  feature / prepared-key 契約を置換する。ADR 0110 自体は履歴として削除しない。
- [ADR 0113](ADR-0113-bls12381-hash-gadget-blocked.md) の「hash gadget blocked」判断は
  履歴として保持する。ADR 0116 の experimental 選定と本 ADR の v2 統合が現在の
  実装契約である。
- [ADR 0116](ADR-0116-experimental-hash-profile-selection.md) の profile 選定
  （Neptune / Filecoin Poseidon、L2）は維持する。H1/H2 の実装先が v2 正規面へ
  移る点だけを本 ADR が更新する。
- [ADR 0117](ADR-0117-h3-hmac-constraint-cap.md) の決定（32,768 cap を維持し、
  HMAC を `RCCIRB2` に統合しない）は維持する。H3 は ADR-0117 の C 方針に従い、field-native PRF を別 capability として選定・実装・検証する。
- 過去の ADR / engineering 文書に残る v1 の実装・測定値は履歴 evidence であり、
  現行仕様ではない。

## Non-goals / non-claims

- 本 ADR は v2 の production / 実資産利用を承認しない。
- 第三者監査済み、ceremony 済み、strict 128-bit を主張しない。
- H3 の exact PRF 仕様・統合は ADR-0117 C の後続作業。本 ADR は HMAC-SHA-256 の product 統合・cap 引き上げを承認しない。
- BN254 の削除（ADR 0114 Stage C/D）を本 ADR で完了させない。
- Goldilocks / Pasta の production 採用を主張しない。
- 旧 v1 資産・proof・root・nullifier の移行を提供しない。

## Consequences

### 正の影響

- 公開名・wire・feature・Nim define が 1 組になり、consumer の契約が一意になる。
- proof / VK の magic と profile id が v2 を明示し、v1 との混在を wire で検出できる。
- 旧互換経路と prepared-key handle を削除でき、監査対象とリンク closure が縮小する。
- verify-only closure を維持したまま、v2 の hash capability を prover feature に
  集約できる。

### 負の影響・制約

- 旧 consumer は再ビルド・再 setup・再証明・再 pin が必須であり、移行コストは
  後方互換を提供しない分だけ大きい。
- 既存 fixture / manifest / benchmark / evidence のうち v1 前提のものは失効する。
- PK の checked decode を毎回行うため、prepared-key API 前提の性能値は再測定が
  必要になる。
- 実装・文書・C header・archive・CI を同時に同期する必要があり、過渡期は
  不一致が残り得る。不一致は未完了として扱う。

## References

- Branch 124 ルール（2026-12-11 V2-CUTOVER）
- [ADR 0110](ADR-0110-groth16-bls12381.md)
- [ADR 0114](ADR-0114-migration-priority.md)
- [ADR 0116](ADR-0116-experimental-hash-profile-selection.md)
- [ADR 0117](ADR-0117-h3-hmac-constraint-cap.md)
- [docs/groth16-bls12381-prover.md](../groth16-bls12381-prover.md)
- [docs/engineering/v2-cutover.md](../engineering/v2-cutover.md)
- [H1/H2 RCCIRB2 IR / setup-prove](../engineering/h1-h2-rccirb2-experimental.md)
- [H1/H2 RCCIRB2 C ABI](../engineering/h1-h2-rccirb2-c-abi.md)
- [H1/H2 RCCIRB2 Nim wrapper](../engineering/h1-h2-rccirb2-nim.md)
- [docs/zkp-dependencies.md](../zkp-dependencies.md)
