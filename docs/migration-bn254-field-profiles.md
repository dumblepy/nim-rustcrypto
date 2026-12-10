# Migration guide — BN254 field profiles と hash profile

この文書は、BN254 `Fr` を前提にした note commitment / nullifier / Merkle root /
state を、新しい field/hash profile へ移行する **consumer 向けの設計ガイド** である。

このリポジトリ（ライブラリ）は、canonical codec、profile descriptor、KAT/fixture、
fail-closed verification までを提供する。**資産・台帳・note の移行処理そのものは
実装しない。** 移行の認可、二重書き、snapshot、claim、rollback は consumer の
独立した責務である。

規範的な位置づけ:

- 本ガイドは experimental な設計契約に基づく。production-ready / 監査済みではない。
- 旧 BN254 proof の検証成功は**履歴互換**であり、新規発行・支出認可の根拠にしない。
- 旧 proof の再帰ラップ、旧 VK の再利用、旧 root の cast/reduce で安全性は回復しない。
- 本ガイドは特定の asset/note 仕様を標準化しない。consumer の仕様が優先する。

**移行先の優先順位（ADR-0114）:** BN254 廃止を最優先とし、新規 statement は
**Goldilocks / Plonky3（HP-4）** を第一候補、**Pasta / Zakura（HP-3）** を第二候補、
**BLS12-381（HP-5）** を fallback とする。BLS12-381 の hash-dependent gadget は
#123 未承認のため [ADR-0113](adr/ADR-0113-bls12381-hash-gadget-blocked.md) で
blocked である。優先順位は無条件採用ではなく、statement / target / security の
個別評価を要求する。詳細は [ADR-0114](adr/ADR-0114-migration-priority.md) を参照する。

## 1. 何が変わるか

field profile または hash profile を変えると、同じ「入力値」から得られる
digest が変わる。したがって、少なくとも次の値が変わる。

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

## 2. 禁止する移行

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

理由:

- `mod p` は異なる byte 列を同じ field 要素へ写像し得る。canonical codec の単射性を
  壊し、commitment/nullifier の binding を弱める。
- endianness の反転や truncate は、値の意味を保存しない。
- 旧 proof は旧 circuit / 旧 VK / 旧 profile に対する statement の証明であり、
  新 profile の statement を証明しない。
- 再帰ラップは旧 proof の仮定を置き換えない。旧 profile の健全性が破れた場合、
  ラップしても回復しない。

## 3. Consumer が設計するもの

新しい profile へ移行する consumer は、少なくとも次を**独立に**設計・承認する。

### 3.1 新しい pool / profile / tree

- 新しい field profile（例: ID 2 Pasta `Fp`、ID 3 BLS12-381 scalar、ID 4
  Goldilocks）と hash profile（HP-1〜HP-4 のいずれか、または将来の承認済み
  profile）を選ぶ。
- 新しい pool ID、profile ID、codec version、circuit revision、VK/params digest を
  固定する。旧 pool と新 pool を同じ ID 空間で混ぜない。
- 新しい Merkle tree の leaf encoding、node hash、depth、padding、empty leaf、
  domain separation を固定する。
- 新規 note の commitment/nullifier の入力順、domain tag、arity、長さ framing を
  固定する。

### 3.2 domain separation

- 用途ごとに domain を分ける。例: note commitment、nullifier、Merkle internal、
  Merkle leaf、address、encryption key derivation。
- domain は profile の framing と衝突しない形で固定する。Poseidon の「呼出側が
  domain tag を付ける」規約を守る。
- domain の文字列や整数を、hash の入力 field 要素へ **単射**に写像する。
  可変長 byte 列をそのまま field に詰めない。長さ・型・順序を固定する。

### 3.3 移行の認可

- 新規発行・支出認可は、新 profile の circuit / VK / params / public input schema に
  対する proof と、consumer の外部承認（ガバナンス、multisig、migration contract 等）
  の両方で行う。
- 旧 proof の検証成功は履歴の参照にだけ使う。新規発行・支出の唯一の根拠にしない。
- snapshot、二重書き、claim 期間、重複防止、rollback 条件を consumer が定義する。
- 旧 note と新 note の対応が必要な場合は、consumer が明示的な migration statement を
  設計する。ライブラリの hash を「移行用の暗黙変換」に使わない。

### 3.4 検証と fixture

- 新 profile の KAT を
  [engineering/hash-profile-kat.md](engineering/hash-profile-kat.md) の schema で
  固定する。
- native 実装と circuit/gadget の一致を、upstream が独立に生成した vector または
  differential test で確認する。自己生成 vector だけに依存しない。
- edge case（0, 1, p-1, p, p+1、wrong endian/arity/domain、all-zero、
  wrong profile、limb overflow）を negative test に含める。
- 旧 KAT は legacy regression として維持し、新 profile の KAT と混ぜない。

## 4. ライブラリの責務境界

| ライブラリが提供する | ライブラリが提供しない |
|---|---|
| canonical field codec（profile ごとの modulus/encoding/length） | 資産の移行、snapshot、claim、二重書き |
| field/hash profile の descriptor と version | 新しい pool/tree/note 仕様の決定 |
| KAT/fixture と test schema | consumer 固有の domain の承認 |
| fail-closed な validation / verification | 旧 proof の新規発行・支出認可への転用 |
| 明示的な unsupported error | 未知 profile の既定 profile への fallback |
| cross-profile rejection の試験 | 旧 digest の cast/reduce による移行 |

ライブラリは「profile を選ぶ」「canonical でない入力を拒否する」「未知 profile を
拒否する」ところまで。**どの profile を資産に使うか、いつ切り替えるか、旧資産を
どう扱うかは consumer の責任**である。

## 5. 推奨手順（consumer のチェックリスト）

以下は実装のテンプレートであり、資産移行の自動化ではない。

1. **棚卸し**: 旧 profile の note commitment、nullifier、Merkle root、state、
   VK、params、fixture、domain を列挙する。
2. **固定**: 新 field/hash profile、profile ID/version、domain、arity、encoding、
   circuit/VK/params digest を決定し、文書と manifest に固定する。
3. **分離**: 新 pool/tree を旧 pool/tree と別 ID 空間で作る。旧 root を新 root として
   再利用しない。
4. **KAT**: 新 profile の KAT と negative test を作る。native/circuit の一致を
   upstream 独立 vector または differential test で確認する。
5. **二重検証**: 移行期間中、旧 proof は履歴互換としてのみ検証し、新規発行・支出は
   新 profile の proof と consumer の承認で行う。
6. **cutover**: 新規発行を新 profile に切り替える。旧 profile の新規発行を停止する。
   旧 proof の検証成功を新規認可に使わない。
7. **監視**: cross-profile 混入、wrong endian/profile、未知 profile、旧 digest の
   再利用を検出して fail closed にする。
8. **rollback 条件**: 新 profile に問題がある場合の停止条件と、履歴検証のみの
   legacy 参照を定義する。資産の rollback は consumer の独立承認で行う。
9. **監査**: 独立暗号レビュー、circuit/VK/params 監査、FFI/codec 監査、Gate D を
   完了するまで production-ready と表示しない。

## 6. Profile 別の注意

### BN254 `Fr`（field profile 1、HP-1/HP-2）

- legacy wire は 32B BE。既存 KAT と既存 API の意味を変更しない。
- BN254 Fr hash は ECDLP 非依存だが、BN254 を新規資産の安全性根拠にしない。
- 新規 ZKP で BN254 を選ぶ場合は、#115 の legacy policy と proof system の
  採否に従う。field-only 分離は BN254 の安全性を向上させない。

### Pasta `Fp`（field profile 2、HP-3）

- 32B BE。`ConstantLength<2>` の fixed arity と、note/nullifier 用の別 circuit を
  混同しない。
- Pasta IPA の採否・security は #122 と別評価。Poseidon `P128Pow5T3` の実装は
  Pasta IPA 全体の安全性を保証しない。

### BLS12-381 scalar（field profile 3）

- field codec は提供するが、**BLS12-381 `Fr` の hash は unsupported** である。
- field codec があることを hash の提供と誤認しない。BN254 の定数を変換しない。
- #119 の Groth16/BLS12-381 の採否と、hash opcode の未提供は別項目である。
- #124 は hash-dependent gadget（Poseidon / Merkle32 / PRF）を blocked とし、
  [ADR-0113](adr/ADR-0113-bls12381-hash-gadget-blocked.md) に記録した。BN254
  parameter の変換や独自 parameter は行わない。

### Goldilocks（field profile 4、HP-4）

- 8B LE。32B BE の値を同じ数値として扱わない。
- application sponge、Merkle compression、preimage profile で framing が異なる。
  domain と用途を固定する。
- BN254 Poseidon2 と digest を相互変換しない。

## 7. 例: 禁止と許容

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
  -> 新 circuit/VK/params の proof を検証
  -> consumer の移行承認と組み合わせて新規発行
```

旧 note の残高を新 note に移す場合も、consumer の明示的な migration statement と
承認を使う。ライブラリの hash を「旧 root から新 root への変換関数」として
使わない。

## 8. Rollout / rollback

- Rollout は opt-in の新 profile で行う。既存 legacy は明示 opt-in で維持する。
- 新 profile の gate（KAT、cross-profile rejection、archive closure、target 実測、
  独立監査）が完了するまで experimental と表示する。
- Rollback は「新 profile の利用停止」と「legacy の履歴検証」を分ける。
  legacy への rollback を新規発行・支出認可の再開と混同しない。
- 旧 digest を新 field に cast/reduce したデータを rollback で再利用しない。
- 資産の rollback は consumer の独立した承認・手順で行う。ライブラリは関与しない。

## 9. 関連

- [ADR-0111](adr/ADR-0111-bn254-field-only-and-hash-profiles.md)
- [field-profiles.md](field-profiles.md)
- [hash-profiles.md](hash-profiles.md)
- [engineering/hash-profile-kat.md](engineering/hash-profile-kat.md)
- [engineering/bn254-field-hash-inventory.md](engineering/bn254-field-hash-inventory.md)
- [bn254.md](bn254.md)
- [poseidon-bn254.md](poseidon-bn254.md)
- [poseidon2-bn254.md](poseidon2-bn254.md)
