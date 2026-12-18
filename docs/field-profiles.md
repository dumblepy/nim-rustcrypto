# Field profiles — canonical field-element codec

この文書は、このリポジトリが複数の ZKP field を扱うときの **field element の canonical
byte encoding** と C ABI / Nim API の契約を固定する。hash / curve / proof の profile とは
別の層であり、field profile を切り替えても hash や proof の互換性は自動では得られない。

規範的な位置づけ:

- 本表は **設計契約** である。field profile C ABI と `field_profile` archive は標準
  bundle に含まれ、BN254 非依存である。BN254 Fr codec / G1/G2 は 0.4.0 の独立 opt-in
  `bn254` feature（Nim `-d:rustcryptoBn254`、archive `bn254` / `bn254_field`）で提供
  される。実装・検証結果は
  [engineering/bn254-stage-d-evidence.md](engineering/bn254-stage-d-evidence.md) を
  参照する（未実行の結果は主張しない）。
- **0.4.0 の配布境界:** 標準 default bundle に `bn254` / `bn254_field` archive は
  含まれない。標準に残る `field_profile` archive は複数 field の純粋な canonical codec
  であり、BN254 legacy profile ID=1（32B BE）の codec validation を提供する。これは
  proof / curve / hash backend でもなく、BN254 backend / `bn254` / `bn254_field` archive
  を import・link・呼び出ししない。
- 旧 Cargo feature `bn254-legacy` / `bn254-field-only`、旧 Nim define
  `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly`、旧 module `poseidon` /
  `poseidon2`、旧 fetch task / asset は削除済み。旧 define は warning + 明示
  compile-time error、旧 module import は removed 診断で compile fail、旧 archive の
  参照は fail closed する。silent fallback はない。
- 本表の field profile は experimental であり、production-ready / 監査済みではない。
  BN254 は廃止方針に従い、新規資産には Goldilocks / Pasta を優先する。
- 暗号学的な推奨や 128-bit security の保証ではない。AI-proof / PQ-safe でもない。
  hash profile は [hash-profiles.md](hash-profiles.md)、移行は
  [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)、release は
  [v0.4.0 release notes](releases/v0.4.0.md) を参照する。

## 1. Profile table

| ID | 名前 | modulus | encoding | canonical length | canonical rule | 状態 |
|---:|---|---|---|---:|---|---|
| 1 | BN254 `Fr` legacy | `0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`<br>（10 進: `21888242871839275222246405745257275088548364400416034343698204186575808495617`） | 32 byte **big-endian** unsigned integer | 32 | `value < p` を厳格に要求。`p` 以上、長さ不正、trailing bytes は拒否 | pure codec として supported（`field_profile` の標準 codec。BN254 backend 不要）。ID=1 は退役 hash/proof profile の受理を意味しない |
| 2 | Pasta `Fp` | `0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001` | 32 byte **big-endian** unsigned integer | 32 | `value < p` を厳格に要求。`p` 以上、長さ不正、trailing bytes は拒否 | supported |
| 3 | BLS12-381 scalar | `0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001` | 32 byte **big-endian** unsigned integer | 32 | `value < p` を厳格に要求。`p` 以上、長さ不正、trailing bytes は拒否 | supported |
| 4 | Goldilocks | `0xffffffff00000001`<br>（`2^64 - 2^32 + 1`、10 進: `18446744069414584321`） | 8 byte **little-endian** `u64` | 8 | `u64::from_le_bytes(value) < p` を厳格に要求。`p` 以上、長さ不正、trailing bytes は拒否 | supported |
| その他 | 未知 profile | — | — | — | 受理しない | **unsupported / fail closed** |

補足:

- ID=1 の 32B BE は独立 BN254 の `rustcrypto_bn254_fr_validate` /
  `Bn254Fr` と同じ canonical 意味を持つが、`field_profile` は数値表現の codec
  validation だけを行う。BN254 curve / hash / proof API を提供せず、`bn254` /
  `bn254_field` archive を必要としない。
- Pasta の field は Pasta 曲線系の base field `Fp` であり、32B BE で扱う。
  Pasta の scalar field や Vesta 側と混同しない。
- BLS12-381 の **scalar field** の modulus である。BLS12-381 の base field `Fq` では
  ない。BLS12-381 hash は experimental / provisional の別 profile である。
- Goldilocks は 8 byte little-endian の単一 `u64` である。32 byte big-endian の値を
  「同じ数値」として受理しない。Goldilocks の複数 limb/digest は、この profile の
  8 byte element を要素ごとに canonical check する。digest 全体を 1 個の 256-bit
  integer として reduction しない。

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
6. 旧 BN254 hash/profile の wire・digest を新 profile として受理・変換しない。

## 3. C ABI

宣言は [field-profiles.h](field-profiles.h) にもある。status 番号は既存契約を維持し、
未知 profile は `RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE`（27）で fail closed する。

```c
/* BN254 Fr standalone roots (owned by bn254_field archive; opt-in bn254 only).
 * Do not require the BN254 G1/G2 curve archive. */
int rustcrypto_bn254_field_fr_validate(const uint8_t *input, size_t input_len);
uint32_t rustcrypto_bn254_field_profile_id(void);      /* always 1 */
uint32_t rustcrypto_bn254_field_codec_version(void);   /* always 1 */

/* Multi-field profile codec (standard bundle, pure codec, no BN254 backend). */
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
`rustcrypto_bn254_fr_validate` と同じ受理意味を持つ standalone root である。既存 root は
`bn254` curve archive 側に残り、意味・status を変更しない。

### ownership / archive（0.4.0）

- `field_profile` archive は `rustcrypto_field_profile_canonical_len`、
  `rustcrypto_field_profile_validate` を所有する。**標準 bundle に含まれる**純粋な
  codec であり、BN254 backend / `bn254` / `bn254_field` archive を必要とせず、
  profile ID=1 の canonical validation を提供する。proof / curve / hash backend ではない。
- `bn254_field` archive は `rustcrypto_bn254_field_fr_validate`、
  `rustcrypto_bn254_field_profile_id`、`rustcrypto_bn254_field_codec_version` を所有する。
  0.4.0 では独立 BN254 opt-in bundle の一部であり、標準 bundle には含まれない。単独の
  field-only bundle / feature は存在しない。
- `bn254` archive（G1/G2 / Fr validation）も独立 BN254 opt-in bundle の一部である。
  独立 minimal 構成は `bn254`, `bn254_field`, `field_profile`, `common` の 4 archive
  のみで、退役 proof/hash backend や他方式 archive を含まない。
- 退役 archives `poseidon` / `poseidon2`（および `groth16`, `groth16_prover`,
  `plonk_bn254`, `halo2_kzg`, `halo2_ipa`）は 0.4.0 で manifest と配布物から削除された。
  `bn254_field` が依存してよいのは共有 helper（`common` / `field_profile`）のみで、
  他方式 archive への依存や逆参照はない。
- 各 C ABI root はちょうど 1 つの archive が所有する。重複定義を作らない。
- 独立 BN254 の Cargo 構成は `--no-default-features --features minimal,bn254`、Nim は
  `-d:rustcryptoBn254` + `nimble fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`。
  詳細は [bn254.md](bn254.md) と [release-artifacts.md](release-artifacts.md)。

> 実装・検証状態: Rust/Nim tests・fresh consumer・symbol closure・bundle listing の
> 実行結果は [engineering/bn254-stage-d-evidence.md](engineering/bn254-stage-d-evidence.md)
> を参照する。旧時点の記録は
> [engineering/hash-profile-kat.md](engineering/hash-profile-kat.md) に historical として
> 残る。

## 4. Nim API

module は `rustcrypto/algorithm/field_profile`（raw FFI は
`rustcrypto/algorithm/ffi/field_profile`）。標準 bundle で利用でき、BN254 define を
要求しない。

```nim
type
  FieldProfileId* = enum
    fpBn254FrLegacy = 1'u32  ## ID 1, 32B BE (pure codec only)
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
- 独立 BN254 の `bn254_field` module は `Bn254Field`、`Bn254Fr`、`fromHexFr`、
  `frToHex`、`isCanonicalFr`、`fieldProfileId()`、`codecVersion()` を提供する。
  利用には `-d:rustcryptoBn254` と独立 BN254 bundle が必要である。旧
  `rustcryptoBn254FieldOnly` / `rustcryptoBn254Legacy` では有効化できない。
- `field_profile` の ID=1 validation 成功は BN254 curve / proof / hash の受理を意味
  しない。旧 `Bn254` / `Poseidon` / `Poseidon2` API は 0.4.0 で削除された。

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
  禁止する。旧 digest の削減・再解釈も同様に禁止する。

## 7. 関連

- [v0.4.0 release notes](releases/v0.4.0.md)
- [ADR-0114](adr/ADR-0114-migration-priority.md)
- [ADR-0111](adr/ADR-0111-bn254-field-only-and-hash-profiles.md)
- [hash-profiles.md](hash-profiles.md)
- [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)
- [bn254.md](bn254.md)
- [engineering/bn254-stage-d-inventory.md](engineering/bn254-stage-d-inventory.md)
- [engineering/bn254-stage-d-evidence.md](engineering/bn254-stage-d-evidence.md)
