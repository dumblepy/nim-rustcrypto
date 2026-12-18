# Migration guide — BN254 廃止と field/hash profile 移行（0.4.0）

この文書は、BN254 `Fr` を前提にした proof / hash / note commitment / nullifier /
Merkle root / state を、0.4.0 の非 BN254 正規 API へ移行する **consumer 向けの設計
ガイド** である。

このリポジトリ（ライブラリ）は canonical codec、profile descriptor、KAT/fixture、
fail-closed verification までを提供する。**資産・台帳・note の移行処理そのものは
実装しない。** 移行の認可、二重書き、snapshot、claim、rollback は consumer の独立した
責務である。

規範的な位置づけ:

- 本ガイドは experimental な設計契約に基づく。production-ready / 監査済みではない。
- 旧 BN254 proof の検証成功を**新規発行・支出認可の根拠にしない**。旧 proof の再帰
  ラップ、旧 VK の再利用、旧 root の cast/reduce で安全性は回復しない。
- 本ガイドは特定の asset/note 仕様を標準化しない。consumer の仕様が優先する。

## 0. 0.4.0 breaking cutover の結論

**BN254 依存の proof / hash / circuit / gadget は 0.4.0 で完全削除された。**
動作する legacy opt-in・互換 shim・silent fallback・旧 asset は存在しない。旧 feature /
define / module / C ABI / archive はすべて拒否される。

| 削除対象（0.4.0 REMOVED） | 旧 surface | 移行先（正規 API） |
|---|---|---|
| Groth16/BN254 verifier / prover | `Groth16Bn254`, `Groth16Bn254Prover`, `groth16` / `groth16_prover` archive、C ABI `rustcrypto_groth16_bn254_*` | `Plonky3Backend[P]` external AIR（Goldilocks/HP-4、第一候補）または `Groth16Bls12381` / `Groth16Bls12381Prover` v2 |
| PLONK/BN254（genshi KZG / `RCPLK1`） | `PlonkBn254`, `plonk_bn254` archive、C ABI `rustcrypto_plonk_bn254_*` | Plonky3 Hiding FRI external AIR、または `Zakura` `ApprovedCircuit` + pinned VK/params |
| Halo2 KZG/BN254 SHPLONK | `Halo2KzgBn254`, `halo2_kzg` archive、C ABI `rustcrypto_halo2_kzg_bn254_*` | Plonky3 external AIR または `Zakura`。data-only KZG VK/SRS/SHPLONK 互換なし |
| Halo2 IPA/BN254 | `Halo2IpaBn254`, `halo2_ipa` archive、C ABI `rustcrypto_halo2_ipa_bn254_*`、Poseidon2 chip/circuit | `Zakura` の型付き proof / instances / params / `ApprovedCircuit`（または Plonky3 AIR へ再記述） |
| Poseidon/BN254（HP-1） | `PoseidonBn254`, `poseidon` archive、C ABI `rustcrypto_poseidon_bn254_*` | HP-4 `Plonky3Backend[P]` sponge/Merkle/preimage、または HP-3 `Zakura.poseidonPreimageDigest` |
| Poseidon2/BN254（HP-2） | `Poseidon2Bn254`, `poseidon2` archive、C ABI `rustcrypto_poseidon2_bn254_*`、R1CS/Halo2 gadget | 同上（HP-4 Poseidon2 width 12 / HP-3 Pasta Poseidon） |
| BN254 hash circuit / gadget / Merkle / PRF | 旧 Halo2 / R1CS gadget 群 | Plonky3 application AIR / Zakura circuits / 必要な場合のみ BLS12-381 v2 experimental gadget |
| 旧 Cargo features | `bn254-legacy`, `bn254-field-only`, `halo2-ipa-*` | 指定すると Cargo が unknown feature として失敗 |
| 旧 Nim defines | `rustcryptoBn254Legacy`, `rustcryptoBn254FieldOnly` | warning + 明示 compile-time error。独立 Fr/G1/G2 は `-d:rustcryptoBn254` |
| 旧 fetch tasks / assets | `fetchRustFfiBn254Legacy`, `fetchRustFfiBn254FieldOnly`、`rustcrypto-ffi-bn254-legacy-*` / `-field-only-*` | 削除。独立 BN254 は `fetchRustFfiBn254` / `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz` |
| 退役 7 archive IDs | `poseidon`, `poseidon2`, `groth16`, `groth16_prover`, `plonk_bn254`, `halo2_kzg`, `halo2_ipa` | manifest / dist / asset から削除。混入は fail closed |

旧 proof / hash ID・wire magic・status は別方式へ再割当しない。旧 profile の proof /
PK / VK / SRS / params / digest / root / nullifier を cast・reduce・truncate・
再解釈・再帰ラップして新方式として受理しない。

### 残る BN254 の範囲（独立 opt-in のみ）

独立 BN254 モジュールは **Fr canonical codec と G1/G2 validation だけ** を保持する。
標準 `default` / `full` / 標準 bundle / 既定 `import rustcrypto` には含まれない。

| Surface | 0.4.0 |
|---|---|
| Cargo | `bn254` feature。単体最小構成 `--no-default-features --features minimal,bn254` |
| Nim | `-d:rustcryptoBn254`。module `rustcrypto/algorithm/bn254` / `bn254_field` |
| Archive | `bn254`, `bn254_field`（独立 minimal は共有 `field_profile`, `common` と計 4 archive のみ） |
| 配布 | 独立 bundle `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz` + `.sha256`（profile label `bn254`） |
| Nimble | `nimble fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254` |
| 維持される契約 | Fr 32B BE canonical codec、G1/G2 encoding / point-at-infinity / on-curve / subgroup validation、既存 error contract。新規 arithmetic / pairing / 署名 / proof API は追加しない |

```nim
# 独立 BN254 の Fr codec / G1/G2 validation（新規ハッシュ/proof API は含まれない）
# nimble fetchRustFfiBn254 && nim c -d:rustcryptoBn254 ...
import rustcrypto/algorithm/bn254
import rustcrypto/algorithm/bn254_field
```

`field_profile` の ID=1（BN254 Fr、32B BE）は **純粋な canonical codec** として標準
bundle に残る。BN254 backend / `bn254` / `bn254_field` archive を必要とせず、hash /
curve / proof 実装でもない。ID=1 の validation 成功は退役 hash/proof profile の受理を
意味しない。詳細は [field-profiles.md](field-profiles.md) と [bn254.md](bn254.md)。

## 1. 移行先の優先順位（ADR-0114）

BN254 廃止を最優先とし、新規 statement は **Goldilocks / Plonky3（HP-4）** を第一
候補、**Pasta / Zakura（HP-3）** を第二候補、**BLS12-381 / Groth16（v2）** を
experimental / opt-in fallback とする。優先順位は無条件採用ではなく、statement /
target / security の個別評価を要求する。

| 優先 | 正規 API | 移行例 | 非対応・制約 |
|---|---|---|---|
| P1 | `Plonky3Backend[P]` external AIR、Goldilocks Poseidon2 / application sponge / Merkle / preimage、Hiding FRI | `examples/plonky3-external-air`、`examples/plonk-bn254-migration`、`examples/halo2-kzg-migration` | FRI は自動的に PQ-safe ではない。hash / Fiat-Shamir / soundness / parameter / 量子攻撃を個別評価。未監査・production 未承認 |
| P2 | `Zakura` marker namespace、12 built-in circuits、`ApprovedCircuit` + pinned VK/params、poseidon preimage digest（fixed arity 2） | `examples/zakura-external-circuit`、`examples/plonk-bn254-migration`、`examples/halo2-kzg-migration` | Pasta IPA と BLS12-381 は古典的暗号仮定に依存し PQ-safe ではない。BN254 Halo2 wire と非互換 |
| P3 | `Groth16Bls12381` / `Groth16Bls12381Prover` v2（`RCCIRB2`, `RCG16B2K/P/V`、prepared key lifecycle） | `examples/groth16-bls12381-ic-verifier` 等 | pairing/R1CS 依存。experimental / 未監査。BLS hash gadget は experimental。旧 v1 / BN254 からの暗黙移行なし |

- BLS12-381 の hash gadget は experimental であり、残検証・監査 gate がある。
  独立監査・production 承認・AI-proof / PQ-safe / 128-bit security は主張しない。
- 旧 BN254 の BLS12-381 KZG への移行は NOT ADOPTED / unsupported（data-only KZG 互換を
  提供しない）。BN254 へ rollback しない。

## 2. 何が変わるか

field profile または hash profile を変えると、同じ「入力値」から得られる digest が
変わる。したがって、少なくとも次の値が変わる。

| 対象 | 変わる理由 |
|---|---|
| note commitment | commitment の field、hash profile、domain separation、arity、入力 framing が変わる |
| nullifier | nullifier の field、hash/PRF profile、domain、secret/commitment の入力順が変わる |
| Merkle root | leaf の commitment encoding と内部 node の hash profile が変わる。tree domain も変わる |
| state root / accumulator | 上記 root と note 集合の正規化規則が変わる |
| address / owner / key derivation（hash を使う場合） | hash profile と domain が変わる。既存 key の意味を暗黙に再利用しない |
| proof / public input | circuit、VK、params、public input schema、transcript が変わる |
| witness / fixture | canonical field encoding（BE/LE、長さ、modulus）が変わる |

同じ 32 byte の digest に見えても、profile が違えば別の値である。**byte 列の一致を
意味の一致とみなさない。**

## 3. 禁止する移行

以下を **MUST NOT** とする。

1. 旧 digest を新 field の要素へ `mod p` で reduce する。
2. 旧 digest を truncate する、zero-pad する、endianness を反転する。
3. 旧 digest の一部 limb だけを新 digest として使う。
4. 旧 Merkle root を新 tree の root としてそのまま再利用する。
5. 旧 nullifier を新 profile の nullifier として再利用する。
6. 旧 note commitment を新 profile の commitment として再解釈する。
7. 旧 proof の検証成功を、新規発行・支出認可・残高の根拠にする。
8. 旧 proof を再帰ラップして「新 profile で安全になった」と表示する。
9. profile ID / version / domain を proof 内の自己申告だけから採用する。
10. 未知 profile を既定 profile へ silent fallback する。
11. 旧 BN254 の proof / root / PK / VK / SRS / params / digest を、別曲線・別 field・
    別 profile へ再利用・変換・cast・mod reduction・再解釈する（旧 proof の再帰ラップを
    含む）。新 profile では新しい circuit・鍵・SRS/params（必要な場合）・proof・
    domain separation を独立に生成・pin する。
12. 削除済み BN254 API / archive / feature / define を復活させたり、隠蔽したりする。

理由:

- `mod p` は異なる byte 列を同じ field 要素へ写像し得る。canonical codec の単射性を
  壊し、commitment/nullifier の binding を弱める。
- endianness の反転や truncate は、値の意味を保存しない。
- 旧 proof は旧 circuit / 旧 VK / 旧 profile に対する statement の証明であり、
  新 profile の statement を証明しない。
- 再帰ラップは旧 proof の仮定を置き換えない。旧 profile の健全性が破れた場合、
  ラップしても回復しない。

## 4. Consumer が設計するもの

新しい profile へ移行する consumer は、少なくとも次を**独立に**設計・承認する。

### 4.1 新しい pool / profile / tree

- 新しい field profile（例: ID 2 Pasta `Fp`、ID 3 BLS12-381 scalar、ID 4 Goldilocks）と
  hash profile（HP-3 Pasta / HP-4 Goldilocks、または将来の承認済み profile）を選ぶ。
  HP-1 / HP-2 は削除済みであり選択肢ではない。
- 新しい pool ID、profile ID、codec version、circuit revision、VK/params digest、
  AIR descriptor digest を固定する。旧 pool と新 pool を同じ ID 空間で混ぜない。
- 新しい Merkle tree の leaf encoding、node hash、depth、padding、empty leaf、
  domain separation を固定する。
- 新規 note の commitment/nullifier の入力順、domain tag、arity、長さ framing を
  固定する。

### 4.2 domain separation

- 用途ごとに domain を分ける。例: note commitment、nullifier、Merkle internal、
  Merkle leaf、address、encryption key derivation。
- domain は profile の framing と衝突しない形で固定する。HP-3 / HP-4 の framing 差を
  無視せず、呼出側の domain 規約を明示する。
- domain の文字列や整数を、hash の入力 field 要素へ **単射**に写像する。可変長 byte
  列をそのまま field に詰めない。長さ・型・順序を固定する。

### 4.3 移行の認可

- 新規発行・支出認可は、新 profile の circuit / VK / params / AIR descriptor /
  public input schema に対する proof と、consumer の外部承認（ガバナンス、multisig、
  migration contract 等）の両方で行う。
- 旧 proof の検証成功は履歴の参照にだけ使う。0.4.0 では旧 BN254 verifier 自体が
  削除されているため、履歴検証が必要な場合は過去の固定版 artifact を隔離参照する
  （現行 tree に旧 verifier を戻さない）。
- snapshot、二重書き、claim 期間、重複防止、rollback 条件を consumer が定義する。
- 旧 note と新 note の対応が必要な場合は、consumer が明示的な migration statement を
  設計する。ライブラリの hash を「移行用の暗黙変換」に使わない。

### 4.4 検証と fixture

- 新 profile の KAT を
  [engineering/hash-profile-kat.md](engineering/hash-profile-kat.md) の schema で
  固定する。
- native 実装と circuit/gadget の一致を、upstream が独立に生成した vector または
  differential test で確認する。自己生成 vector だけに依存しない。
- edge case（0, 1, p-1, p, p+1、wrong endian/arity/domain、all-zero、
  wrong profile、limb overflow）を negative test に含める。
- 新方式の proof / circuit / VK / params / AIR descriptor / fixture を独立に生成・pin
  し、旧 BN254 の wire / fixture と混ぜない。

## 5. ライブラリの責務境界

| ライブラリが提供する | ライブラリが提供しない |
|---|---|
| canonical field codec（profile ごとの modulus/encoding/length） | 資産の移行、snapshot、claim、二重書き |
| field/hash profile の descriptor と version | 新しい pool/tree/note 仕様の決定 |
| KAT/fixture と test schema | consumer 固有の domain の承認 |
| fail-closed な validation / verification | 旧 proof の新規発行・支出認可への転用 |
| 明示的な unsupported error / 退役 API 拒否 | 未知 profile の既定 profile への fallback |
| cross-profile rejection の試験 | 旧 digest の cast/reduce による移行 |

ライブラリは「profile を選ぶ」「canonical でない入力を拒否する」「未知 profile を
拒否する」ところまで。**どの profile を資産に使うか、いつ切り替えるか、旧資産を
どう扱うかは consumer の責任**である。

## 6. 推奨手順（consumer のチェックリスト）

以下は実装のテンプレートであり、資産移行の自動化ではない。

1. **棚卸し**: 旧 BN254 の proof / hash / note commitment / nullifier / Merkle root /
   state / VK / params / fixture / domain を列挙する。
2. **固定**: 新 field/hash profile、profile ID/version、domain、arity、encoding、
   circuit/VK/params/AIR descriptor digest を決定し、文書と manifest に固定する。
3. **分離**: 新 pool/tree を旧 pool/tree と別 ID 空間で作る。旧 root を新 root として
   再利用しない。
4. **KAT**: 新 profile の KAT と negative test を作る。native/circuit の一致を
   upstream 独立 vector または differential test で確認する。
5. **二重検証**: 移行期間中も旧 proof を新規認可に使わない。新規発行・支出は新 profile
   の proof と consumer の承認で行う。旧 verifier が必要なら履歴用の固定版 artifact の
   みを隔離使用する。
6. **cutover**: 新規発行を新 profile に切り替える。旧 BN254 の新規発行を停止する。
   旧 proof の検証成功を新規認可に使わない。
7. **監視**: cross-profile 混入、wrong endian/profile、未知 profile、旧 digest の
   再利用、旧 feature/define/archive の混入を検出して fail closed にする。
8. **rollback 条件**: 新 profile に問題がある場合の停止条件を定義する。0.4.0 の
   library で BN254 へ戻すことはできず、必要なら過去 release（0.3.x 等）の固定版を
   隔離参照する。BN254 への rollback を新規発行・支出認可・note/root 生成の再開と
   混同しない。
9. **監査**: 独立暗号レビュー、circuit/VK/params 監査、FFI/codec 監査、Gate D を
   完了するまで production-ready と表示しない。

## 7. Profile 別の注意

### BN254 `Fr`（field profile 1 / HP-1・HP-2 は REMOVED）

- `field_profile` の ID=1 は 32B BE の pure canonical codec としてのみ標準に残る。
  これは数値表現の互換性であり、proof / curve / hash backend ではない。
- 独立 BN254 opt-in（`-d:rustcryptoBn254` / Cargo `minimal,bn254`）は Fr codec と
  G1/G2 validation を提供するが、hash / proof 実装を含まない。
- HP-1（Poseidon/BN254）と HP-2（Poseidon2/BN254）は 0.4.0 で削除された。旧 digest /
  parameter / KAT / gadget を新 profile として再利用・変換しない。
- BN254 曲線の安全性警告は維持される。新規 ZKP で BN254 を選ばず、Goldilocks /
  Pasta を優先する。BN254 hash が ECDLP 非依存であることは曲線警告の否定でも、
  新規利用の推奨でもない。

### Pasta `Fp`（field profile 2、HP-3）

- 32B BE。`Zakura.poseidonPreimageDigest` は `ConstantLength<2>` の fixed arity と、
  note/nullifier 用の別 circuit（`<3>` / `<4>`）を混同しない。
- Pasta IPA の採否・security は #122 と別評価であり、古典的暗号仮定に依存して
  PQ-safe ではない。Poseidon `P128Pow5T3` の実装は Pasta IPA 全体の安全性を保証しない。
- 旧 BN254 Halo2 IPA からの consumer 移行手順・回路対応・params artifact・rollback
  policy は [Zakura migration guide](engineering/zakura-migration-guide.md) と
  [ADR-0127](adr/ADR-0127-zakura-pasta-migration.md) を参照する（experimental /
  未監査。旧 proof / root / VK / PK / params の cast/reduce/再解釈は禁止）。

### BLS12-381 scalar（field profile 3）

- field codec は提供するが、BLS12-381 `Fr` の hash は experimental / provisional
  （HP-5）であり、runtime の未検証項目がある。field codec があることを hash の完成と
  誤認しない。BN254 の定数を変換しない。
- #119 の Groth16/BLS12-381 は v2-only（`RCCIRB2` / `RCG16B2K/P/V`）で experimental。
  #124 の hash-dependent gadget（Poseidon / Merkle32 / PRF）は experimental である。
  独自 parameter や BN254 parameter の変換は行わない。BLS12-381 も PQ-safe ではない。

### Goldilocks（field profile 4、HP-4）

- 8B LE。32B BE の値を同じ数値として扱わない。
- application sponge、Merkle compression、preimage profile で framing が異なる。
  domain と用途を固定する。
- 旧 BN254 Poseidon2（HP-2、削除済み）と digest を相互変換しない。
- FRI は自動的に PQ-safe ではなく、hash / Fiat-Shamir / parameter / 量子攻撃を個別に
  評価する。128-bit security を自動主張しない。

## 8. 例: 禁止と許容

### 禁止

```text
old_root_be32
  -> mod BN254_Fr::MODULUS      # 禁止: reduction
  -> 32B BE のまま新 tree root  # 禁止: 意味の再解釈
  -> 旧 proof の verify 成功を新規 spend の認可に使う  # 禁止
```

```text
old_digest[0..16] を新 digest の先頭 16 byte にコピー  # 禁止: truncate
```

```text
BLS12-381 Fr 用に BN254 の round constants を modulus 変換  # 禁止: 独自 parameter
```

### 許容（consumer が独立に設計する場合）

```text
新 profile の domain D_new と arity を固定
  -> 新 note commitment を新規に計算
  -> 新 tree に新規に挿入
  -> 新 circuit/VK/params/AIR の proof を検証
  -> consumer の移行承認と組み合わせて新規発行
```

旧 note の残高を新 note に移す場合も、consumer の明示的な migration statement と
承認を使う。ライブラリの hash を「旧 root から新 root への変換関数」として使わない。

## 9. 履歴との区別

- 0.4.0（Branch 129 / #129）より前の Stage C では、BN254 legacy / field-only を
  0.4.x migration window の opt-in として残していたが、**この 0.4.0 breaking cutover
  では旧 opt-in 経路（`bn254-legacy`, `bn254-field-only`,
  `rustcryptoBn254Legacy`, `rustcryptoBn254FieldOnly`, 旧 fetch task / asset）を
  すべて削除した**。これらを現行手順として記載した過去文書・evidence は historical /
  superseded であり、利用手順として使わない。
- Stage C–D の設計・経緯は
  [ADR-0114](adr/ADR-0114-migration-priority.md)、
  [ADR-0111](adr/ADR-0111-bn254-field-only-and-hash-profiles.md)、
  [Stage C–D plan](engineering/bn254-stage-c-d-plan.md)、
  [Stage D inventory](engineering/bn254-stage-d-inventory.md) を参照する。
- 独立 BN254 の実装・検証・制約は
  [bn254-stage-d-evidence.md](engineering/bn254-stage-d-evidence.md) を参照する。

## 10. 関連

- [v0.4.0 release notes](releases/v0.4.0.md)
- [release artifacts](release-artifacts.md)
- [Zakura/Pasta migration guide](engineering/zakura-migration-guide.md) /
  [ADR-0127](adr/ADR-0127-zakura-pasta-migration.md)
- [ADR-0114](adr/ADR-0114-migration-priority.md) /
  [Stage C–D plan](engineering/bn254-stage-c-d-plan.md) /
  [Stage D inventory](engineering/bn254-stage-d-inventory.md)
- [ADR-0111](adr/ADR-0111-bn254-field-only-and-hash-profiles.md)
- [field-profiles.md](field-profiles.md) / [hash-profiles.md](hash-profiles.md)
- [bn254.md](bn254.md)
- [poseidon-bn254.md](poseidon-bn254.md) / [poseidon2-bn254.md](poseidon2-bn254.md)
- [groth16-bn254.md](groth16-bn254.md) / [groth16-prover.md](groth16-prover.md)
- [plonk-bn254.md](plonk-bn254.md) / [halo2-kzg.md](halo2-kzg.md) /
  [halo2-ipa.md](halo2-ipa.md) / [plonk-bn254-migration-guide.md](engineering/plonk-bn254-migration-guide.md) /
  [halo2-kzg-migration-guide.md](engineering/halo2-kzg-migration-guide.md)
- [engineering/hash-profile-kat.md](engineering/hash-profile-kat.md)
- [engineering/bn254-stage-d-evidence.md](engineering/bn254-stage-d-evidence.md)
