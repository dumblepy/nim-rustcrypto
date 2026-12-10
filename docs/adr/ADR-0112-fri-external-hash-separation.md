# ADR 0112 — FRI external hash separation PoC（PCS Merkle / Fiat–Shamir の分離）

- 状態: **BLOCKED（research PoC。experimental profile への採用は未決定）**
- 日付: 2026-12-10
- 対象 HEAD: `d44f2c348607f07e69f1f94812bd60fc3f49278e`
- 関連:
  - Branch 123 ルール H4「FRI のリスク分散 PoC（baseline を壊さない）」
  - [ADR-0091](ADR-0091-plonky3.md)（Plonky3 透明 STARK）
  - [ADR-0103](ADR-0103-plonky3-upstream-first.md)（Upstream First）
  - [ADR-0107](ADR-0107-plonky3-application-profile-r1-cutover.md)（application profile r1）
  - [ADR-0108](ADR-0108-plonky3-air-framework-boundary.md)（AIR framework boundary）
  - [ADR-0109](ADR-0109-plonky3-air-framework-ownership.md)（AIR framework ownership）
  - [docs/plonky3.md](../plonky3.md)
  - [FRI 外部ハッシュ分離 PoC 調査レポート](../engineering/fri-external-hash-poc.md)

## Context

H4 は、既存の `HidingFriPcs` + `MerkleTreeHidingMmcs` +
`DuplexChallenger(Poseidon2 Goldilocks width 12)` を起点に、**回路内の
Poseidon2 と application hash は維持したまま**、外部 PCS Merkle と
Fiat–Shamir を SHA-256 / Keccak 等へ分離する PoC を比較検討する。

現行 baseline は次の実値で固定されている（詳細は
[調査レポート](../engineering/fri-external-hash-poc.md) §1）。

- base field: Goldilocks `p = 2^64 - 2^32 + 1`
- challenge: degree-5 binomial extension（320-bit）
- PCS: `HidingFriPcs`、log_blowup 5、48 queries、final poly 0、
  binary folding（max log arity 1）、batch/query/OOD grinding 16 bits、
  commit grinding 0
- hiding: random codewords 5、per-leaf salt 4 Goldilocks
- trace: 128 rows 以上 16,384 rows 以下、committed degree bits は
  `log2(rows) + 1`
- proof cap: global 1 MiB、per-AIR は descriptor の `max_proof_bytes`
- application profile: `0x5033_0003` / revision 1、`RCP3PRF2` /
  `RCP3PUB2`、`RCP3AIR2`、62-byte header
- security: application は collision cap 127 / floor 127。
  profile の report は challenge 320-bit / collision 128。
  いずれもモデル内の proven analysis であり、hash 関数の解析ではない。

H4 の目的は「hash を差し替えると安全になる」と主張することではない。
PCS commitment と Fiat–Shamir の暗号仮定を Poseidon2 から分離できるかを、
proof size、ZK/hiding、soundness、WASM/ICP 実行、独立監査の観点で
比較可能にすることである。現時点ではコード変更を行わず、設計・調査・
採否判断までを対象とする。

## Decision

### D1. baseline を凍結し、silent fallback を禁止する

- 現行の `HidingFriPcs`、`MerkleTreeHidingMmcs`、`DuplexChallenger`、
  `Pad10Sponge`、AIR 制約、profile `0x5033_0003/1` を変更しない。
- 非 hiding の `TwoAdicFriPcs`、別 hash、別 PCS への自動 fallback を
  追加しない。
- entropy 取得失敗、hash 不在、target 非対応を理由に固定 seed や
  別 profile へ切り替えない。fail closed とする。
- security parameter（queries、blowup、grinding、random codewords、
  salt、trace 下限）を下げる変更を H4 の理由で行わない。

### D2. H4 は research BLOCKED とし、custom crypto を実装しない

p3 0.8.0 には `p3-sha256::Sha256`、`p3-sha256::Sha256Compress`、
`p3-keccak::Keccak256Hash`、`p3_symmetric::SerializingHasher`、
`MerkleTreeHidingMmcs`、`HashChallenger`、`SerializingChallenger64` が
存在する。しかし、**Goldilocks 64-bit + HidingFriPcs + byte digest MMCS +
`SerializingChallenger64` + uni-STARK の end-to-end 検証済み adapter は
存在しない**。upstream の前例は BabyBear（32-bit）+ Keccak +
`SerializingChallenger32` の test に限られる。

したがって、独自の hash / challenger / MMCS / codec を実装せず、
H4 を research BLOCKED とする。将来の PoC でも、まず upstream の型組合せを
out-of-tree の実験 crate で検証し、baseline の library へ直接差し込まない。

### D3. 分離する範囲を限定する

将来の experimental profile で分離するのは、**外部 PCS の Merkle
commitment と Fiat–Shamir transcript** だけとする。

- 維持する: application の `Pad10Sponge` / Merkle compression、
  in-circuit Poseidon2 制約、AIR の意味論、statement の public/witness
  schema、note/root/nullifier を扱う consumer の責務。
- 分離候補: PCS leaf hash、MMCS internal compression、commitment digest、
  challenger / hash-to-field sampling。
- 分離しない: application の hash 値を新しい field へ cast/reduce する
  こと。既存 note/root/nullifier の再解釈。

### D4. 新 profile は非互換 identity を持つ

外部 hash 化は proof body の型と transcript を変えるため、既存 profile の
revision 流用ではなく、新しい experimental profile とする。

- 新 profile id / revision を固定する。現行 source には `0x5033_0004` を
  使う profile は見当たらないが、**最終 ID は実装前の profile ADR で
  registry を再検索して固定する**。本 ADR は候補を提示するだけであり、
  ID を確定しない。
- 新 envelope magic / version / descriptor digest を固定し、旧
  `RCP3PRF2` / `RCP3PUB2` / `RCP3AIR2` と混在させない。
- `AirKey` の `profile_id` / `profile_revision` / `descriptor_digest` を
  新 identity にし、旧 proof / VK / descriptor を新 profile として
  受理しない。
- 旧 proof / public / state の変換・移行・自動書換えを提供しない。

### D5. transcript と codec の要件を先に固定する

新 profile の実装前に、少なくとも次を仕様として固定する。

1. **domain separation**: profile/version/AIR id/revision/descriptor digest/
   PCS hash を、長さと型を含む byte framing で transcript に absorb する。
2. **hash-to-field sampling**: 外部 hash の bytes から Goldilocks 要素を
   得る方法（rejection の有無、消費 bytes、challenge 5 係数の生成順）を
   固定する。
3. **challenge extension**: degree-5 binomial extension の各係数の
   sampling を固定し、Poseidon2 duplex の sampling と混同しない。
4. **commitment digest encoding**: SHA-256/Keccak の 32 bytes を
   4 Goldilocks へ非注入に再解釈しない。`[u8; 32]` を保持するか、
   注入的な別表現を定義する。
5. **hiding**: random codewords 5 以上、per-leaf salt 4 Goldilocks 以上、
   PCS/MMCS の独立 RNG、entropy fail-closed を維持する。
6. **query/grinding**: 48 queries、blowup 5、batch/query/OOD 16 bits、
   commit 0 を維持し、新 challenger の witness 型と codec を一致させる。
7. **AIR dimensions**: 各登録 AIR の actual width / height / degree /
   quotient chunks / lookup 有無を記録し、`p3-security` を再評価する。
8. **multi-instance**: `HidingFriPcs` の prover data を複数 proof で
   再利用しない。proof ごとに新しい prover randomness と challenger を
   使う。

### D6. #107/#109 の AIR framework 境界を維持する

- library は汎用 AIR framework のままとし、wallet-owned AIR、example の
  DepositLike / Spend、固定 schema、fixture、consumer 固有 C ABI を
  library へ戻さない。
- H4 は PCS/transcript の profile 研究であり、application AIR の追加では
  ない。external AIR の所有権は ADR-0108 / ADR-0109 のままとする。
- 新 profile を使う consumer は、自分の AIR / schema / domain / FFI を
  所有する。library は暗号 profile と codec の契約だけを提供する。

### D7. 安全性の主張を制限する

- 外部 hash 化だけで「安全性が向上した」「128-bit を達成した」
  「full-ZK である」と主張しない。
- SHA-256/Keccak の collision/preimage、hash-to-field sampling、
  commitment digest の注入性、hiding、multi-target、union bound を
  個別に評価する。
- FRI の soundness は queries/blowup/grinding/challenge field と
  AIR shape に依存する。hash の変更はその代替ではない。
- 独立監査、native/browser/IC 実測、proof size 比較が完了するまで
  experimental / production blocked を維持する。

### D8. 再開条件

H4 の実装検討を再開するには、次を満たす。

- upstream の pinned commit/tag に、Goldilocks + `HidingFriPcs` +
  byte-digest MMCS + `SerializingChallenger64` の integration test /
  fixture がある。または out-of-tree PoC で同等の positive/negative/
  tamper 再現が得られる。
- transcript framing / domain separation の仕様と KAT が固定されている。
- `[u8; 32]` digest 用の codec / envelope / descriptor が設計され、
  cross-profile 拒否テストがある。
- `p3-sha256` / `p3-keccak` の direct dependency、checksum、SBOM、
  archive closure が固定されている。Plonky3 v0.8.0 tag の完全 commit SHA は
  本調査では未取得であり、固定時に記録する。
- 同一 AIR / security target の native/browser/IC 実測と独立レビューが
  ある。必要な upstream issue は本調査では未特定であり、Plonky3
  repository で追跡 issue を特定または起票する。

## Alternatives

| 候補 | 内容 | 評価 |
|---|---|---|
| baseline 維持 | Poseidon2 MMCS + Poseidon2 FS を維持 | **現時点の採用**。既存テスト・実測・境界を壊さない |
| Keccak-256 外部化 | `Keccak256Hash` + `SerializingHasher` + `SerializingChallenger64` | 部品はあるが Goldilocks 64-bit の end-to-end 未検証。BLOCKED |
| SHA-256 外部化 | `p3-sha256::Sha256` + `Sha256Compress` + `SerializingChallenger64` | 部品は 0.8.0 として公開済みだが、同じく未検証。BLOCKED |
| hybrid | MMCS のみ、または FS のみを外部化 | upstream に一貫した profile がなく、transcript/codec の部分変更が必要。非推奨 |
| custom adapter | 独自 hash/challenger/MMCS を実装 | **禁止**。監査・再現性・upstream 追従の根拠がない |

## Consequences

### 正の影響

- baseline を変更せず、H4 の調査結果と再開条件を明示できる。
- upstream のどの部品が使え、どこが未検証かを切り分けられる。
- 将来の experimental profile で必要な codec / transcript / envelope の
  非互換条件を先に固定できる。
- #107/#109 の AIR ownership を維持したまま、PCS/hash の議論を分離できる。

### 負の影響・リスク

- H4 の実装・実測・採否は完了していない。BLOCKED のままである。
- SHA-256/Keccak の採用には、direct dependency、codec 変更、proof size
  増加の可能性、WASM/ICP 性能の再測定が必要である。
- `p3-sha256` / `p3-keccak` の upstream test は crates.io 単体で完全再現
  できない部分があり、pinned source と CI の整備が必要である。
- 新しい profile は既存 proof / VK / state と非互換であり、consumer の
  再生成・移行設計が必要である。

## Security claims / non-claims

### 主張しない

- 外部 hash 化によって安全性が向上したこと。
- full-ZK、総合 128-bit security、union bound / multi-target の達成。
- proof size、WASM/ICP 性能、hiding の実測値。
- 独立監査済みであること。
- 既存 proof / VK / state との互換性。
- mainnet / 資産 custody での利用承認。

### 維持する

- experimental / production blocked。
- baseline の security parameter を弱めない。
- 旧 proof / VK / state を新 profile と混同しない。
- 独自 crypto を実装しない。
- #107/#109 の external AIR framework とアプリ固有 AIR の所有権を
  逆流させない。

## 検証計画

| 検証 | 方法 | 状態 |
|---|---|---|
| baseline 回帰 | 既存 `ci/test_plonky3.sh`、`ci/test_plonky3_application.sh`、framework boundary | 本調査では NOT RUN |
| native Rust | 新 profile の KAT、positive/negative、tamper、cross-profile | NOT MEASURED |
| Nim FFI | manifest/archive、verify-only、wrong profile/AIR/revision | NOT MEASURED |
| browser | headless Chromium Worker での real WASM prove/verify | NOT MEASURED |
| ICP | PocketIC / local IC の verify-only、instructions/heap/cycles | NOT MEASURED |
| malformed / resource | truncated、trailing、oversize、non-canonical、overflow、entropy failure | NOT MEASURED |
| proof size | baseline と同一 AIR/security target で比較 | NOT MEASURED |
| security | hash-to-field、collision cap、hiding、multi-target、union bound | NOT DONE |
| independent audit | 暗号・codec・実回路の第三者レビュー | NOT DONE |

## Gate との関係

| Gate | 本 ADR との関係 |
|---|---|
| Gate A（design / legacy isolation） | baseline 不変、新 profile 分離、#107/#109 境界維持を設計で満たす。実装は未着手 |
| Gate B（new profile / consumer / negative tests） | 新 profile の codec/envelope/cross-profile 拒否が必要。未実装 |
| Gate C（real target performance） | native/browser/IC 実測が必要。NOT MEASURED |
| Gate D（independent security review / release approval） | 独立監査が必要。NOT DONE |

A–C を満たしても D が未完なら experimental/staging のみであり、
production-ready とは表示しない。

## References

- `rustcrypto-ffi/src/plonky3/config.rs:7-43`（PCS/MMCS/challenger 型）
- `rustcrypto-ffi/src/plonky3/config.rs:96-112`（prover entropy）
- `rustcrypto-ffi/src/plonky3/config.rs:142-148`（descriptor transcript 束縛）
- `rustcrypto-ffi/src/plonky3/profile.rs:15-71`（profile 定数）
- `rustcrypto-ffi/src/plonky3/security.rs:18-90`（security report 入力）
- `rustcrypto-ffi/src/plonky3/descriptor.rs:22-31`（profile/wire identity）
- `rustcrypto-ffi/src/plonky3/descriptor.rs:309-321`（manifest digest / AirKey）
- `rustcrypto-ffi/src/plonky3/codec.rs:95-100`（commitment/salt 型）
- `rustcrypto-ffi/src/plonky3/codec.rs:130-242`（bounded body decode）
- `rustcrypto-ffi/src/plonky3/engine.rs:98-125`（registration shape 検査）
- `rustcrypto-ffi/src/plonky3/engine.rs:164-197`（security params）
- `rustcrypto-ffi/src/plonky3/application.rs:277-305`（prove と entropy）
- `rustcrypto-ffi/src/plonky3/application_hash.rs:1-58`（application hash 境界）
- `rustcrypto-ffi/src/plonky3/poseidon2_constraints.rs:68-144`（in-circuit Poseidon2）
- `docs/plonky3.md:50-70`（profile 表）、`docs/plonky3.md:323-340`（制限）
- upstream `p3-sha256` 0.8.0、`p3-keccak` 0.8.0、
  `p3-symmetric::SerializingHasher`、`p3-challenger::SerializingChallenger64`、
  `p3-uni-stark-0.8.0/tests/fib_air.rs:158-193`（BabyBear 前例）
- [FRI 外部ハッシュ分離 PoC 調査レポート](../engineering/fri-external-hash-poc.md)
