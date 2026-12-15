# Field profiles — canonical field-element codec

この文書は、このリポジトリが複数の ZKP field を扱うときの **field element の canonical
byte encoding** と C ABI / Nim API の契約を固定する。hash / curve / proof の
profile とは別の層であり、field profile を切り替えても hash や proof の互換性は
自動では得られない。

規範的な位置づけ:

- 本表は **設計契約** である。field profile C ABI と `bn254-field-only` feature は
  Branch 123 で Rust / Nim / archive に実装され、0.4.0（Stage C）で
  `bn254_field` / `poseidon` / `poseidon2` は明示 opt-in の別 archive に移動した。
  実行した検証は [engineering/hash-profile-kat.md](engineering/hash-profile-kat.md) に
  記録する。
- **0.4.0 の配布境界:** 標準 default bundle に BN254 の curve / field / proof archive は
  含まれない。標準に残る `field_profile` archive は複数 field の純粋な canonical
  codec であり、BN254 legacy profile ID 1（32B BE）の codec validation を提供する。
  これは proof / curve backend でも hash 実装でもなく、BN254 archive を必要としない。
  `bn254_field`（`rustcrypto_bn254_field_*`）と `poseidon` / `poseidon2` は opt-in
  （Cargo `bn254-field-only` / `full,bn254-field-only` または legacy 全体の
  `full,bn254-legacy` / `minimal,bn254-legacy`、Nim `-d:rustcryptoBn254FieldOnly` /
  `-d:rustcryptoBn254Legacy` + 対応 fetch task / asset）でのみ利用できる。
  define なしの直接 import は compile-time fail closed、archive 欠落は link resolver
  が fail closed し、silent fallback しない。
- 本表の field profile は experimental であり、production-ready / 監査済みではない。
  BN254 は deprecated legacy であり、新規資産には Goldilocks / Pasta を優先する。
- 暗号学的な推奨や 128-bit security の保証ではない。AI-proof / PQ-safe でもない。
  hash profile は [hash-profiles.md](hash-profiles.md)、移行は
  [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)、release は
  [v0.4.0 release notes](releases/v0.4.0.md) を参照する。

## 1. Profile table

| ID | 名前 | modulus | encoding | canonical length | canonical rule | 状態 |
|---:|---|---|---|---:|---|---|
| 1 | BN254 `Fr` legacy | `0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`<br>（10 進: `21888242871839275222246405745257275088548364400416034343698204186575808495617`） | 32 byte **big-endian** unsigned integer | 32 | `value < p` を厳格に要求。`p` 以上、長さ不正、trailing bytes は拒否 | supported legacy codec（`field_profile` で validation 可）。BN254 archive / proof は opt-in |
| 2 | Pasta `Fp` | `0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001` | 32 byte **big-endian** unsigned integer | 32 | `value < p` を厳格に要求。`p` 以上、長さ不正、trailing bytes は拒否 | supported |
| 3 | BLS12-381 scalar | `0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001` | 32 byte **big-endian** unsigned integer | 32 | `value < p` を厳格に要求。`p` 以上、長さ不正、trailing bytes は拒否 | supported |
| 4 | Goldilocks | `0xffffffff00000001`<br>（`2^64 - 2^32 + 1`、10 進: `18446744069414584321`） | 8 byte **little-endian** `u64` | 8 | `u64::from_le_bytes(value) < p` を厳格に要求。`p` 以上、長さ不正、trailing bytes は拒否 | supported |
| その他 | 未知 profile | — | — | — | 受理しない | **unsupported / fail closed** |

補足:

- BN254 `Fr` の 32B BE は既存 `rustcrypto_bn254_fr_validate` /
  `Bn254Fr` の legacy wire と同じである。profile ID 1 はその意味を変更しない。
- Pasta の field は Pasta 曲線系の base field `Fp` であり、32B BE で扱う。
  Pasta の scalar field や Vesta 側と混同しない。
- BLS12-381 の **scalar field** の modulus である。BLS12-381 の base field
  `Fq` ではない。
- Goldilocks は 8 byte little-endian の単一 `u64` である。32 byte big-endian の
  値を「同じ数値」として受理しない。Goldilocks の複数 limb/digest は、この
  profile の 8 byte element を要素ごとに canonical check する。digest 全体を
  1 個の 256-bit integer として reduction しない。

## 2. Canonical rule（全 profile 共通）

1. 入力長は profile の canonical length と **完全一致**しなければならない。
   - 短い入力、長い入力、trailing bytes は拒否する。
   - `input_len == 0` は、zero-length が canonical でない限り拒否する。
2. 入力は unsigned integer として読み、`value < p` を要求する。
   - `value == p` は拒否する。
   - `value > p` は拒否する。
   - 負数は表現しない（符号付き整数として解釈しない）。最上位 bit が立っていても、
     符号として扱わず、unsigned の `value >= p` として拒否する。
3. **reduction しない。** `value mod p` を暗黙に計算しない。`p` 以上の入力を
   「正規化」して受理しない。
4. endianness は profile ごとに固定する。自動判定しない。
   - profile 1/2/3 は big-endian。
   - profile 4 は little-endian。
5. profile をまたぐ暗黙変換をしない。同じ 32 byte 列でも、profile が異なれば
   別の値として解釈し、cross-profile の受理をしない。

## 3. C ABI

宣言は [field-profiles.h](field-profiles.h) にもある。新 field-only の C ABI は
次の 5 本である。既存 status 番号を再利用せず、必要な
status を追加する。未知 profile は既存の `RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE`
（27）で fail closed する。

```c
/* BN254 Fr field-only roots. Do not require the BN254 G1/G2 curve archive. */
int rustcrypto_bn254_field_fr_validate(const uint8_t *input, size_t input_len);
uint32_t rustcrypto_bn254_field_profile_id(void);      /* always 1 */
uint32_t rustcrypto_bn254_field_codec_version(void);   /* always 1 */

/* Multi-field profile codec. */
size_t rustcrypto_field_profile_canonical_len(uint32_t profile_id);
int rustcrypto_field_profile_validate(
    uint32_t profile_id,
    const uint8_t *input,
    size_t input_len);
```

### 戻り値

| 条件 | 戻り値 |
|---|---|
| canonical | `RUSTCRYPTO_OK`（0） |
| 長さ不正（短い・長い・trailing bytes） | `RUSTCRYPTO_ERR_INVALID_LENGTH`（9） |
| `p` 以上・非 canonical（reduction しない） | `RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT`（20） |
| 未知 `profile_id` | `RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE`（27） |
| 非 `NULL` 長の入力に `NULL` | `RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA` |
| 内部 panic | `RUSTCRYPTO_ERR_PANIC`（-1） |

`rustcrypto_field_profile_canonical_len` は、profile 1/2/3 に `32`、profile 4 に `8`、
未知 profile に `0` を返す。`0` は「canonical length が 0」ではなく
**unsupported の sentinel** である。呼出側は `0` を長さとして使わない。

`rustcrypto_bn254_field_fr_validate` は既存
`rustcrypto_bn254_fr_validate` と同じ受理意味を持つ field-only root である。
既存 root は `bn254` curve archive 側に残り、意味・status を変更しない。

### ownership / archive（0.4.0）

- `field_profile` archive は `rustcrypto_field_profile_canonical_len`、
  `rustcrypto_field_profile_validate` を所有する。**標準 bundle に含まれる**純粋な
  codec であり、BN254 の curve / proof archive を必要とせず、profile ID 1 の
  canonical validation を提供する。proof / curve / hash backend ではない。
- `bn254_field` archive は `rustcrypto_bn254_field_fr_validate`、
  `rustcrypto_bn254_field_profile_id`、`rustcrypto_bn254_field_codec_version` を所有する。
  0.4.0 で `optional: true` となり、標準 bundle には含まれない（field-only / legacy opt-in）。
- `poseidon` / `poseidon2` は `bn254_field` に依存してよい。`bn254`（G1/G2）や
  Groth16 / Halo2 の archive に依存してはならない。0.4.0 で両方とも `optional: true`
  となり、標準 bundle には含まれない。
- `bn254`（curve）と proof archive も `optional: true` で標準 bundle 外。
  明示 opt-in（Cargo feature / Nim define / 専用 asset / fetch task）が必要。
- 各 C ABI root はちょうど 1 つの archive が所有する。重複定義を作らない。

> 実装状態: 上記 ABI と archive は Branch 123 で実装され、0.4.0 Stage C で
> 標準 bundle から BN254 archive を除外して `field_profile` のみ標準に残した。
> Rust/Nim テストと fresh consumer の symbol 検査は
> [engineering/hash-profile-kat.md](engineering/hash-profile-kat.md) §5 に記録する。
> Stage C の最終統合検証結果は
> [migration-priority-evidence.md](engineering/migration-priority-evidence.md) §4h に
> 記録する。

## 4. Nim API（実装済み）

module は `rustcrypto/algorithm/field_profile`（raw FFI は
`rustcrypto/algorithm/ffi/field_profile`）。

```nim
type
  FieldProfileId* = enum
    fpBn254FrLegacy = 1'u32  ## ID 1, 32B BE
    fpPastaFp = 2'u32        ## ID 2, 32B BE
    fpBls12381Scalar = 3'u32 ## ID 3, 32B BE
    fpGoldilocks = 4'u32     ## ID 4, 8B LE

  FieldProfileStatus* = enum
    fpsCanonical
    fpsNonCanonical
    fpsInvalidLength
    fpsUnsupportedProfile
    fpsFfiError

  FieldProfile* = object
```

操作:

```nim
proc canonicalLength*(T: type FieldProfile; profile: FieldProfileId): int
proc status*(T: type FieldProfile; profile: FieldProfileId;
             encoding: openArray[byte]): FieldProfileStatus
proc statusRaw*(T: type FieldProfile; profileId: uint32;
                encoding: openArray[byte]): FieldProfileStatus
proc validate*(T: type FieldProfile; profile: FieldProfileId;
               encoding: openArray[byte]): bool
proc requireCanonical*(T: type FieldProfile; profile: FieldProfileId;
                       encoding: openArray[byte]): void
proc name*(profile: FieldProfileId): string
```

契約:

- `validate` は canonical のときだけ `true`。`false` は非canonical・長さ不正・
  unsupported のいずれかであり、例外と混同しない。
- `status` / `statusRaw` は理由を区別する。空入力は非 NULL ポインタ＋長さ 0 で
  FFI に渡し、`fpsInvalidLength` を返す。
- 未知 `profile_id` は `fpsUnsupportedProfile`。既定 profile へ fallback しない。
- `requireCanonical` は非canonical・長さ不正・unsupported で `ValueError` を
  raise する。メッセージに profile 名と status を含める。
- `canonicalLength` は profile 1/2/3 で 32、profile 4 で 8 を返す。
- 旧 `Bn254Fr` / `Bn254.isCanonicalFr` の意味は変更しない。`Bn254` は
  `Bn254Field` の alias であり、legacy API は opt-in 時の profile 1 の既存 surface
  として意味を維持する。0.4.0 の既定 `import rustcrypto` は BN254 module を公開せず、
  `bn254` / `bn254_field` の直接 import は対応 define なしで compile-time fail closed
  する（`field_profile` は標準で利用可能）。
- field-only の `bn254_field` module は `Bn254Field`、`Bn254Fr`、`fromHexFr`、
  `frToHex`、`isCanonicalFr`、`fieldProfileId()`、`codecVersion()` を提供する。
  field-only opt-in は `-d:rustcryptoBn254FieldOnly`（または `-d:rustcryptoBn254Legacy`）
  と対応 fetch task / asset を必要とする。

## 5. Edge cases

すべて **reject**（fail closed）が正しい。受理して正規化・縮小しない。

| 入力 | profile 1/2/3 | profile 4 | 期待 |
|---|---|---|---|
| 空列 `[]` | 長さ 0 | 長さ 0 | `INVALID_LENGTH` |
| `0`（canonical length） | `0x00..00` | `0x00..00` | `OK` |
| `1` | `0x00..01` | `01 00 00 00 00 00 00 00` | `OK` |
| `p - 1` | modulus - 1 の BE | `p - 1` の LE | `OK` |
| `p` | modulus の BE | `01 00 00 00 ff ff ff ff` | `INVALID_FIELD_ELEMENT` |
| `p + 1` | modulus + 1 の BE | `02 00 00 00 ff ff ff ff` | `INVALID_FIELD_ELEMENT` |
| all `0xff` | 32B all `0xff` | 8B all `0xff` | `INVALID_FIELD_ELEMENT`（`>= p`） |
| 31 byte / 33 byte | 長さ不一致 | 長さ不一致 | `INVALID_LENGTH` |
| trailing bytes | canonical + 余分 | canonical + 余分 | `INVALID_LENGTH` |
| big-endian の Goldilocks `p` | — | `ff ff ff ff 00 00 00 01` | `INVALID_FIELD_ELEMENT`（LE として `> p`） |
| little-endian の BN254 値 | 誤った数値として解釈 | — | 原則 reject（`>= p` になるか、別値として非canonical） |
| 未知 profile ID | — | — | `UNSUPPORTED_PROFILE` |
| `NULL` + 非 0 長 | — | — | `NULL_INPUT_WITH_DATA` |

注意:

- 「little-endian の BN254 値」は、たまたま `p` 未満の別の整数になることがある。
  その場合でも **cross-profile/endianness の誤用を検出するのは呼出側の profile
  選択責務**であり、codec は「その profile の canonical encoding か」だけを判定する。
  誤った endianness で生成した値を別 profile で受理しないよう、producer と
  consumer は profile ID と encoding を manifest に固定する。
- Goldilocks の `p` は 8 byte に収まるが、32 byte BE の `p` は 8 byte LE として
  読むと `p` を超える。長さが合っていても値の解釈が違えば reject される。

## 6. Reduction API との区別

本契約の validate/codec は **reduction API ではない**。

- `validate` は「canonical encoding か」を返すだけで、値を field 要素へ
  正規化しない。
- `p` 以上の入力を受け取って `mod p` する API は提供しない。
- 将来 reduction が必要になった場合は、`validate` とは別名の明示 API とし、
  profile/endianness/長さを引数で固定する。validate の既定動作として reduction を
  追加してはならない。
- hash / commitment / nullifier の入力に reduction を使うと、異なる byte 列が同じ
  field 要素に写像され得る。canonical codec の単射性を壊すため、暗黙 reduction を
  禁止する。

## 7. 関連

- [v0.4.0 release notes](releases/v0.4.0.md)
- [ADR-0114](adr/ADR-0114-migration-priority.md)
- [ADR-0111](adr/ADR-0111-bn254-field-only-and-hash-profiles.md)
- [hash-profiles.md](hash-profiles.md)
- [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)
- [bn254.md](bn254.md)
- [engineering/bn254-field-hash-inventory.md](engineering/bn254-field-hash-inventory.md)
- [engineering/hash-profile-kat.md](engineering/hash-profile-kat.md)
