# Hash profiles — field/hash compatibility registry

この文書は、このリポジトリが提供する **field 上の hash profile** の registry と
0.4.0 の契約を固定する。hash profile は field modulus/encoding、permutation、sponge、
arity、domain separation、定数 provenance、出力長、実装 adapter をひとまとめにした
互換性単位である。同じ field でも profile が違えば digest は相互運用できない。

規範的な位置づけ:

- 本 registry は **設計・互換性の契約** であり、暗号学的な推奨や production-ready の
  表示ではない。すべての profile は独立監査前であり Gate D 未了、AI-proof / PQ-safe /
  128-bit security を無条件に主張しない。
- HashProfile ID は本文書上の識別子である。field profile ID
  （[field-profiles.md](field-profiles.md)）とは別の名前空間であり、同じ番号でも
  意味を共有しない。C ABI は field profile ID/version を公開するが、hash profile ID の
  C ABI は本契約に含めない。
- **0.4.0 breaking cutover（Branch 129 / #129）:**
  - **HP-1（Poseidon/BN254）と HP-2（Poseidon2/BN254）は REMOVED。** 実装、Nim
    module `poseidon` / `poseidon2`、archive `poseidon` / `poseidon2`、C ABI、R1CS /
    Halo2 gadget / circuit、Cargo feature `bn254-legacy` / `bn254-field-only`、
    Nim define `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly`、旧 fetch task /
    asset は現行 tree と配布物から完全削除された。legacy shim / silent fallback はない。
    旧 define は warning + 明示 compile-time error、旧 module は removed 診断で
    compile に失敗する。
  - 独立 BN254 opt-in（Cargo `bn254`、Nim `-d:rustcryptoBn254`、archive `bn254` /
    `bn254_field`）は Fr canonical codec と G1/G2 validation のみを提供し、hash API を
    含まない。標準の `field_profile` は BN254 Fr profile ID=1 を純粋な canonical codec
    として検証できるが、hash 実装でも proof/curve backend でもなく、BN254 archive を
    必要としない。
  - 新規 hash / Merkle / PRF / circuit は **HP-4 Goldilocks/Plonky3（第一候補）**、
    **HP-3 Pasta/Zakura（第二候補）** を使う。HP-5 BLS12-381 は experimental /
    provisional であり、無条件に使用可能とは扱わない。
  - 旧 BN254 digest を新 profile の digest として **変換・cast・truncate・reduce・
    再解釈しない**。移行は
    [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md) を参照。
- 既存実装を維持する。本 registry のために新しい独自ハッシュを追加しない。

## 0. 選択優先順位（ADR-0114）

BN254 廃止を最優先とし、hash-dependent / transparent な新規 statement の移行先は
次の順で評価する。

1. **Goldilocks / Plonky3（HP-4）** — FRI、Poseidon2、application sponge / Merkle /
   preimage。実装済み（opt-in `plonky3`）。BN254 非依存。
2. **Pasta / Zakura（HP-3）** — Pasta `Fp` Poseidon `P128Pow5T3`。実装済み（opt-in
   `zakura`）。BN254 非依存。
3. **BLS12-381（HP-5）** — Groth16 fallback。experimental / provisional として
   Neptune / Filecoin Poseidon を選定（ADR-0116）。runtime API は限定的で、hash gadget
   は experimental。Goldilocks / Pasta を優先する。

優先順位は無条件の採用ではない。statement、field、hash、proof size、target、監査・
性能 gate を個別に評価する。profile 間の digest / proof / root の変換は行わない。
詳細は [ADR-0114](adr/ADR-0114-migration-priority.md)。

## 1. Matrix

`HP-n` の `n` は [KAT schema](engineering/hash-profile-kat.md) の `profile_id` と
一致する。`revision` は既存実装では `1` である。HP-1/HP-2 の設計値は historical
registry として残すが、0.4.0 の実装・API は存在しない。

### 1.1 identity / parameters

| ID / rev | profile | field modulus | upstream origin（repo/tag/commit/checksum） | permutation | width / rate / capacity | output | exponent / rounds |
|---|---|---|---|---|---|---|---|
| HP-1 / rev 1（**REMOVED in 0.4.0**） | Poseidon BN254（Circom-compatible） | BN254 `Fr`<br>`0x30644e72...f0000001` | historical: `light-poseidon` 0.4.1 `bn254_x5` | Poseidon（x^5） | width = `arity + 1`、rate = `arity`、capacity = 1（arity 1..12） | 32 byte BE `Fr` | `x^5`、full 8、partial は width ごとの upstream 定義 |
| HP-2 / rev 1（**REMOVED in 0.4.0**） | Poseidon2 BN254（Noir / Barretenberg） | BN254 `Fr`<br>`0x30644e72...f0000001` | historical: `pso-poseidon` 0.5.0 / Noir `v1.0.0-beta.22` constants | Poseidon2（x^5、external/internal linear layer） | width 4 / rate 3 / capacity 1 | 32 byte BE `Fr` | `x^5`、`R_F = 8`、`R_P = 56` |
| HP-3 / rev 1 | Poseidon Pasta `P128Pow5T3`（Zakura upstream） | Pasta `Fp`<br>`0x40000000...00000001` | `zakura-halo2-poseidon` 4.0.0、lock checksum `dd0834743e66872b7d4fb793eec6e04792fa4bf8820247ba2a074827dd9e081b`。upstream `P128Pow5T3` / `ConstantLength`。git commit は固定していない | Poseidon（P128Pow5T3、x^5） | width 3 / rate 2 / capacity 1 | 32 byte BE `Fp`（単一 field element） | `x^5`、upstream round（8 full + 56 partial） |
| HP-4 / rev 1 | Poseidon2 Goldilocks（Plonky3 p3 0.8.0） | Goldilocks `2^64 - 2^32 + 1`<br>`0xffffffff00000001` | `p3-poseidon2` 0.8.0、lock checksum `3950061c69b220c60f76c72e6de54be97e2e5dc169a5374e9b57d6118114c8cf`；`p3-goldilocks` 0.8.0、checksum `325a854e1232dd1ce270245d9c978b71897c286f072d2fa31740956a800e70c5`。crates.io checksum で固定 | Poseidon2 width 12（p3 `default_goldilocks_poseidon2_12`） | width 12 / rate 8 / capacity 4 | 4 × Goldilocks element = 32 byte（各 8B LE） | 8 external + 22 internal（合計 30 round） |
| HP-5 | BLS12-381 `Fr` hash | BLS12-381 scalar<br>`0x73eda753...00000001` | Neptune / Filecoin Poseidon（experimental / provisional、L2） | Poseidon（t=3） | width 3 / R_F=8 / R_P=55 / domain tag 3 | 32B BE `Fr` | experimental / provisional。runtime API は限定、独立 KAT・audit mapping 未了 |

Field modulus の完全値（表の略記の展開）:

```text
BN254 Fr         0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
Pasta Fp         0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001
BLS12-381 scalar 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
Goldilocks       0xffffffff00000001  (2^64 - 2^32 + 1)
```

### 1.2 framing / security / adapters / status

| ID | constants provenance | padding / arity / domain separation | byte → field injectivity | security assumption（主張しないことを含む） | native / circuit adapter | 実装状態 |
|---|---|---|---|---|---|---|
| HP-1 | historical: `light-poseidon` 0.4.1 `bn254_x5`、Circom `Poseidon` | domain tag なし、exact arity 1..12、padding なし | 各入力 canonical 32B BE で単射。任意長 byte 列の単射は主張しない | Poseidon / BN254 `Fr`、capacity 1。generic collision 約 127.5-bit。監査なし | **削除済み** | **REMOVED in 0.4.0**。実装・API・archive なし |
| HP-2 | historical: `pso-poseidon` 0.5.0 / Noir `v1.0.0-beta.22` | historical: Noir/Barretenberg sponge、`iv = Fr(len) * Fr(1 << 64)`、state `[0,0,0,iv]`、rate 3、len が rate の非ゼロ倍数なら最終 permutation なし、入力 0..12 | 各入力 canonical 32B BE で単射。任意長 byte 列の単射は主張しない | Poseidon2 / BN254 `Fr`、capacity 1。generic collision 約 127.5-bit。監査なし | **削除済み**（R1CS/Halo2 含む） | **REMOVED in 0.4.0**。実装・API・archive なし |
| HP-3 | upstream `P128Pow5T3` / `zakura-halo2-poseidon` 4.0.0。定数を独自生成しない | `ConstantLength<2>` による固定 arity 2 の preimage circuit。upstream length padding を使いアプリ domain tag は付加しない。note/nullifier 用 `<3>` / `<4>` は別 circuit で混同しない | 各入力 canonical 32B BE `Fp` で単射。arity は `ConstantLength` で固定。任意長 byte 列の単射は主張しない | Pasta `Fp` 上の Poseidon `P128Pow5T3`、capacity 1。generic collision 約 127.5-bit。Pasta IPA の security は別評価。監査なし | native Rust `Zakura.poseidonPreimageDigest`、Halo2 circuit（upstream Poseidon chip）、Nim FFI digest。opt-in `zakura` | **implemented（opt-in canonical candidate）**。未監査 |
| HP-4 | Plonky3 p3 0.8.0 `default_goldilocks_poseidon2_12`。定数を独自生成しない | 用途で framing が異なる。(a) application sponge: upstream `Pad10Sponge` + per-domain `Increment`（normal domain `d` は `d + 1`）。(b) Merkle: sentinel `p - 1` の ordered binary compression。(c) preimage: `state = [input[0..8], domain, 0, 0, 0]`、`digest = permute(state)[0..4]`、capacity IV なし | 各 Goldilocks element は canonical 8B LE で単射。digest は 4 element 固定長。任意長 byte 列の吸収は framing に従う | Goldilocks（64-bit field）上の Poseidon2。4 element = 256-bit output でも collision/preimage bound は permutation・framing・algebraic attack を含め個別評価。STARK/PCS 評価を hash 監査に流用しない。128-bit を自動主張しない | native Rust `plonky3/hash.rs`、constraint core `plonky3/poseidon2_constraints.rs`、sponge/Merkle `plonky3/application_hash.rs`、Nim `Plonky3Backend[P]` digest。opt-in `plonky3` | **implemented（opt-in canonical candidate）**。未監査 |
| HP-5 | Neptune / Filecoin Poseidon（BLS12-381 Fr、t=3、R_F=8、R_P=55、domain tag 3、experimental / provisional L2）。BN254 定数は変換しない | MerkleTree tag 3、padding なし、arity 2 | 32B BE `Fr` | experimental / provisional。runtime API は限定的、独立 KAT・audit mapping 未了。PQ-safe ではない（BLS pairing/DLP 依存） | v2 BLS prover の experimental gadget | **experimental / provisional**（無条件利用不可） |

### 1.3 digest / encoding の要約

| ID | field element encoding | digest encoding | 入力数 | 出力長 | 相互運用 |
|---|---|---|---:|---:|---|
| HP-1 | 32B BE、`value < p` | 32B BE `Fr` | —（削除） | 32B | 削除済み。新 profile と非互換 |
| HP-2 | 32B BE、`value < p` | 32B BE `Fr` | —（削除） | 32B | 削除済み。新 profile と非互換 |
| HP-3 | 32B BE、`value < p` | 32B BE `Fp` | 2（fixed preimage circuit） | 32B | 他 profile と非互換 |
| HP-4 | 8B LE、`value < p` | 4 × 8B LE = 32B | profile 依存（sponge/Merkle/preimage） | 32B | 他 profile と非互換 |
| HP-5 | 32B BE `Fr` | 32B BE | 2 | 32B | experimental / provisional。他 profile と非互換 |

## 2. Profile details

### HP-1 / HP-2 — REMOVED in 0.4.0

- 実装、Nim module（`algorithm/poseidon` / `poseidon2`）、archive
  （`poseidon` / `poseidon2`）、C ABI（`rustcrypto_poseidon_bn254_*` /
  `rustcrypto_poseidon2_bn254_*`）、R1CS gadget、Halo2 chip/circuit、feature
  `bn254-legacy` / `bn254-field-only`、define
  `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly`、fetch task / asset は削除済み。
- 旧 module import は removed 診断で compile fail。旧 define は warning + compile-time
  error。旧 C ABI root の link は失敗する。旧 digest の再現・変換・fallback は提供しない。
- 旧設計・KAT・evidence は
  [engineering/bn254-field-only-evidence.md](engineering/bn254-field-only-evidence.md)、
  [engineering/bn254-field-hash-inventory.md](engineering/bn254-field-hash-inventory.md)、
  [engineering/hash-profile-kat.md](engineering/hash-profile-kat.md) に historical として
  のみ残る。現行 API ではない。
- 移行先は HP-4（第一候補）または HP-3（第二候補）。旧 digest を別 profile へ変換
  しない。詳細は [poseidon-bn254.md](poseidon-bn254.md) /
  [poseidon2-bn254.md](poseidon2-bn254.md)。

### HP-3 — Poseidon Pasta `P128Pow5T3` / Zakura

- Field: Pasta `Fp`。encoding は 32B BE。
- upstream `P128Pow5T3`、width 3、rate 2、capacity 1。S-box `x^5`、8 full + 56 partial
  rounds（upstream 定義）。
- 正規 API: native digest は `Zakura.poseidonPreimageDigest`（fixed arity 2 preimage）、
  module `rustcrypto/algorithm/zakura`、opt-in define `rustcryptoZakura` / Cargo
  feature `zakura` / archive `zakura`。circuit は upstream Poseidon chip を使う。
- `note_commitment` / `nullifier` 用の gadget circuit は `ConstantLength<4>` / `<3>` を
  使い、HP-3 の fixed-arity preimage API と混同しない。
- Pasta IPA の採否・security は #122 と別評価であり、本 profile の実装が Pasta IPA の
  安全性を保証しない。Pasta IPA / BLS12-381 は古典的暗号仮定に依存し PQ-safe ではない。
- 詳細は [zakura.md](zakura.md) / [zakura-migration-guide.md](engineering/zakura-migration-guide.md)。

### HP-4 — Poseidon2 Goldilocks / Plonky3

- Field: Goldilocks `2^64 - 2^32 + 1`。wire は 8B LE の canonical `u64`。
- width 12、rate 8、capacity 4、digest 4 elements（32B）、8 external + 22 internal
  rounds。permutation は p3 0.8.0 の `default_goldilocks_poseidon2_12`。
- 正規 API: `Plonky3Backend[P]`（module `rustcrypto/algorithm/plonky3_app` 系）、
  provider 契約、application sponge / Merkle / preimage profile、opt-in define
  `rustcryptoPlonky3` 相当の既存 Plonky3 opt-in / Cargo feature `plonky3` /
  archive `plonky3`。circuit 制約は Plonky3 application AIR。
- framing は用途で異なる。
  - application sponge: upstream `Pad10Sponge` + per-domain `Increment`。normal domain
    `d` は `d + 1` を sentinel に使う。capacity IV はない。
  - Merkle: ordered binary compression。sentinel は `p - 1` で通常 domain と衝突しない。
  - preimage profile: `state = [input[0..8] || domain || 0 || 0 || 0]`、
    `digest = permute(state)[0..4]`。sponge ではない。
- 旧 BN254 Poseidon2（HP-2）とは別 profile であり、digest を相互変換しない。
- p3-security の STARK/PCS 評価を hash の collision/preimage 保証として流用しない。
  FRI は hash / Fiat-Shamir / parameter / 量子攻撃を個別評価するまで PQ-safe ではない。
- 詳細は [plonky3.md](plonky3.md)、移行例は `examples/plonky3-external-air`。

### HP-5 — BLS12-381 Fr hash（experimental / provisional）

- [ADR-0115](adr/ADR-0115-bls12381-hash-profile-review.md) に従い選定・experimental
  実装を進める。現行 runtime の制約は実装禁止ではなく、未検証・未監査を監査済みと
  表示しない。
- Neptune/Filecoin PoC の 238 constraints、wrong-output rejection は既存 evidence。
  独立第三者 KAT NOT FOUND、audit mapping NOT VERIFIED 等の残検証がある。
- BLS12-381 hash gadget は experimental。BN254 定数の変換、独自 parameter/round 削減、
  silent fallback、旧 proof/root の再解釈は禁止。BLS12-381 も PQ-safe ではない。

## 3. Cross-profile rules

1. **digest の相互運用をしない。** HP-3/4/5 の出力は、たとえ同じ 32 byte でも別
   profile の digest として扱わない。HP-1/HP-2 は削除済みであり、その digest を
   新 profile として解釈しない。
2. **cast/reduce を禁止する。** 旧 BN254 digest を新 field の要素へ `mod p` で写像する、
   truncate する、zero-pad する、endianness を反転する、digest の一部 limb を捨てる、
   再帰ラップする、といった移行を禁止する。詳細は
   [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)。
3. **profile ID / version / domain / arity を manifest に固定する。** verifier /
   circuit / VK / params は、どの hash profile と domain を使ったかを外部から固定できる
   ようにする。proof 内の自己申告だけを承認根拠にしない。
4. **cross-profile rejection を試験する。** 別 profile の digest、別 domain、別 arity、
   wrong endian、`p` 以上、長さ不正を negative test に含める。
5. **silent fallback をしない。** 未知 profile、未対応 field、未対応 operation は明示
   エラーにする。既定 profile へ勝手に切り替えない。BN254 hash への fallback もない。

## 4. API naming

- 公開 API は field-specific marker を namespace にする。Pasta は `Zakura` namespace
  （`Zakura.poseidonPreimageDigest` 等）、Goldilocks は `Plonky3Backend[P]` の正規 API
  を使う。
- 「任意の byte 列 / 任意の field」を受け取って profile を暗黙選択する generic
  `hash(bytes)` を作らない。field・operation・profile は呼出側が明示する。
- 対応する field / operation / gadget がない場合は、既定 profile へ fallback せず
  明示的な unsupported error にする。
- 公開 hash helper と回路内 gadget の input framing は一致させる。private gadget が
  instance を暗黙に操作しない。

## 5. Security notes

- 単一の約 254/255-bit field element を digest とする HP-3 等の generic collision
  上限は約 **127.5 bit** である。128-bit の厳格要件を主張するには、出力長・capacity・
  permutation・algebraic cryptanalysis・quantum cost を分けて独立に評価する。
- HP-4 は 4 × 64-bit = 256-bit の digest を持つが、field が 64-bit であること、各 limb
  の canonical encoding、framing、permutation の解析を含めて評価する。出力長だけから
  128-bit collision を主張しない。
- **preimage/PRF と collision を混同しない。** Poseidon 系の preimage 困難性、PRF 用途、
  collision 困難性は別の仮定である。
- hash が曲線の ECDLP に依存しないことは、BN254 曲線を使う proof の安全性を回復しない。
  逆に曲線警告だけで BN254 `Fr` hash の出力が破られたとは主張しない。両者を分けて扱う。
- **FRI は自動的に PQ-safe ではない。** FRI の hash、Fiat–Shamir、soundness、parameter、
  量子攻撃の評価が別途必要である。
- 本 registry の profile はすべて独立監査前である。upstream crate の監査を本 wrapper、
  circuit、FFI、codec に流用しない。
- 旧 BN254 digest / proof / root の cast/reduce・再利用・再解釈は禁止し、新規プロジェクトは
  **HP-4 Goldilocks / Plonky3**、次に **HP-3 Pasta / Zakura** を優先する。

## 6. 関連

- [v0.4.0 release notes](releases/v0.4.0.md)
- [ADR-0114](adr/ADR-0114-migration-priority.md)
- [ADR-0111](adr/ADR-0111-bn254-field-only-and-hash-profiles.md)
- [ADR-0113](adr/ADR-0113-bls12381-hash-gadget-blocked.md)
- [field-profiles.md](field-profiles.md)
- [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)
- [engineering/hash-profile-kat.md](engineering/hash-profile-kat.md)
- [poseidon-bn254.md](poseidon-bn254.md) / [poseidon2-bn254.md](poseidon2-bn254.md)（REMOVED）
- [plonky3.md](plonky3.md) / [zakura.md](zakura.md)
- [zkp-dependencies.md](zkp-dependencies.md)
