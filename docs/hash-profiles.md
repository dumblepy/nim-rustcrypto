# Hash profiles — field/hash compatibility registry

この文書は、このリポジトリが提供する **field 上の hash profile** を固定する
registry である。hash profile は field modulus/encoding、permutation、sponge、
arity、domain separation、定数 provenance、出力長、実装 adapter をひとまとめに
した互換性単位である。同じ field でも profile が違えば digest は相互運用できない。

規範的な位置づけ:

- 本 registry は **設計・互換性の契約** であり、暗号学的な推奨や
  production-ready の表示ではない。
- HashProfile ID は本文書上の識別子である。field profile ID
  （[field-profiles.md](field-profiles.md)）とは別の名前空間であり、同じ番号でも
  意味を共有しない。現時点の C ABI は field profile ID/version を公開するが、
  hash profile ID の C ABI は本契約に含めない。
- すべての profile は独立監査前であり、Gate D 未了である。実装済みでも
  production-ready ではない。AI-proof / PQ-safe を主張しない。
- **0.4.0（Stage C）以降の配布境界:** BN254 の HP-1（Poseidon/BN254）と HP-2
  （Poseidon2/BN254）は deprecated legacy の **opt-in** である。標準 default bundle
  には `bn254_field` / `poseidon` / `poseidon2` archive が含まれず、既定の
  `import rustcrypto` もこれらを公開しない。opt-in には Cargo
  `bn254-field-only` / `full,bn254-field-only`（または legacy 全体の
  `full,bn254-legacy`）、Nim `-d:rustcryptoBn254FieldOnly` /
  `-d:rustcryptoBn254Legacy` と `nimble fetchRustFfiBn254FieldOnly` /
  `nimble fetchRustFfiBn254Legacy`（または対応 opt-in asset）が必要である。
  define なしの直接 import は compile-time fail closed、archive 欠落は link fail closed
  で silent fallback しない。legacy hash compatibility（wire / KAT / parameter）は
  opt-in 時に維持する。標準の `field_profile` は BN254 legacy profile ID 1 の
  codec validation を提供する pure codec であり、hash 実装でも proof/curve backend
  でもない。Stage D（legacy 完全削除）は未完了（earliest 0.5.0）。
- 既存実装を維持する。本 registry のために新しい独自ハッシュを追加しない。

## 0. 選択優先順位（ADR-0114）

BN254 廃止を最優先とし、hash-dependent / transparent な新規 statement の移行先は
次の順で評価する。

1. **Goldilocks / Plonky3（HP-4）** — FRI、Poseidon2、application sponge / Merkle。
   実装済み（opt-in）。BN254 非依存。
2. **Pasta / Zakura（HP-3）** — Halo2 IPA、Poseidon `P128Pow5T3`。実装済み（opt-in）。
   BN254 非依存。
3. **BLS12-381（HP-5）** — Groth16 fallback。**experimental / provisional** として
   Neptune / Filecoin Poseidon を選定（ADR-0116）。現行 runtime API は H1 実装まで
   unsupported。Goldilocks / Pasta を優先し、BLS fallback の整備は並行する。

優先順位は無条件の採用ではない。statement、field、hash、proof size、target、
監査・性能 gate を個別に評価する。profile 間の digest / proof / root の変換は
行わない。詳細は [ADR-0114](adr/ADR-0114-migration-priority.md) を参照する。

## 1. Matrix

`HP-n` の `n` は [KAT schema](engineering/hash-profile-kat.md) の `profile_id` と
一致する。`revision` は既存実装では `1` である。

### 1.1 identity / parameters

| ID / rev | profile | field modulus | upstream origin（repo/tag/commit/checksum） | permutation | width / rate / capacity | output | exponent / rounds |
|---|---|---|---|---|---|---|---|
| HP-1 / rev 1 | Poseidon BN254（Circom-compatible） | BN254 `Fr`<br>`0x30644e72...f0000001` | crates.io `light-poseidon` 0.4.1、lock checksum `29d3992daf44efce5f36b8e61dc5373ee5ff7485cc59d02f5d8afac8a57067eb`。git commit は固定していない。定数は Circom `Poseidon` 互換（`bn254_x5`） | Poseidon（x^5 S-box、full/partial rounds） | width = `arity + 1`、rate = `arity`、capacity = 1（arity 1..12） | 32 byte BE `Fr`（単一 field element） | `x^5`、full rounds 8、partial rounds は width ごとの upstream 定義 |
| HP-2 / rev 1 | Poseidon2 BN254（Noir / Barretenberg） | BN254 `Fr`<br>`0x30644e72...f0000001` | `pso-poseidon` 0.5.0（MIT）経由で Noir `bn254_blackbox_solver` tag `v1.0.0-beta.22` の定数を vendoring。`pso-poseidon` は runtime 依存ではない。git commit は固定していない | Poseidon2（x^5、external/internal linear layer） | width 4 / rate 3 / capacity 1 | 32 byte BE `Fr`（単一 field element） | `x^5`、`R_F = 8`、`R_P = 56`（合計 64 round） |
| HP-3 / rev 1 | Poseidon Pasta `P128Pow5T3`（Zakura upstream） | Pasta `Fp`<br>`0x40000000...00000001` | `zakura-halo2-poseidon` 4.0.0、lock checksum `dd0834743e66872b7d4fb793eec6e04792fa4bf8820247ba2a074827dd9e081b`。upstream `P128Pow5T3` / `ConstantLength`。git commit は固定していない | Poseidon（P128Pow5T3、x^5） | width 3 / rate 2 / capacity 1 | 32 byte BE `Fp`（単一 field element） | `x^5`、`P128Pow5T3` の upstream round（8 full + 56 partial） |
| HP-4 / rev 1 | Poseidon2 Goldilocks（Plonky3 p3 0.8.0） | Goldilocks `2^64 - 2^32 + 1`<br>`0xffffffff00000001` | `p3-poseidon2` 0.8.0、lock checksum `3950061c69b220c60f76c72e6de54be97e2e5dc169a5374e9b57d6118114c8cf`；`p3-goldilocks` 0.8.0、checksum `325a854e1232dd1ce270245d9c978b71897c286f072d2fa31740956a800e70c5`。git commit は固定していない（crates.io checksum で固定） | Poseidon2 width 12（p3 `default_goldilocks_poseidon2_12`） | width 12 / rate 8 / capacity 4 | 4 × Goldilocks element = 32 byte（各 8B LE） | 8 external + 22 internal（合計 30 round） |
| HP-5 | BLS12-381 `Fr` hash | BLS12-381 scalar<br>`0x73eda753...00000001` | — | — | — | — | — |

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
| HP-1 | `light-poseidon` 0.4.1 `bn254_x5`。Circom `Poseidon` の width 2..13 と互換。定数を本リポジトリで再生成しない | domain tag なし（plain Circom variant）。入力は exact arity 1..12、padding なし。width は `inputs.len + 1`。アプリ domain は呼出側 | 各入力は canonical 32B BE で単射。メッセージ全体は arity と入力順に依存し、任意長 byte 列の単射を主張しない | Poseidon permutation / BN254 `Fr`。capacity 1。単一約 255-bit digest の generic collision は約 127.5-bit。128-bit 厳格要件は独立評価。代数解析・監査なし | native Rust（`light-poseidon`）、Nim FFI、WASM。Halo2 の Poseidon1 comparison gate はあるが登録済み production circuit ではない | implemented legacy（**0.4.0 以降は opt-in のみ。標準 bundle 外**）。未監査 |
| HP-2 | `pso-poseidon` 0.5.0 が Noir tag `v1.0.0-beta.22` から verbatim 取得した 64×4 round constants、4 要素 internal diagonal、linear layer。16 進値を編集しない | Noir/Barretenberg sponge: `iv = Fr(len) * Fr(1 << 64)`、state `[0,0,0,iv]`、rate 3。`len` が rate の非ゼロ倍数のとき最終 permutation を行わない。入力 0..12。アプリ domain は呼出側 | 各入力は canonical 32B BE で単射。長さ IV と sponge framing により arity を分離するが、任意長 byte 列の単射を主張しない | Poseidon2 / BN254 `Fr`。capacity 1。単一約 255-bit digest の generic collision は約 127.5-bit。128-bit 厳格要件は独立評価。代数解析・監査なし | native Rust、Nim FFI、WASM、R1CS gadget（`poseidon2_gadget.rs`）、Halo2 circuit（`poseidon2_halo2.rs`、`halo2_ipa` archive） | implemented legacy（**0.4.0 以降は opt-in のみ。標準 bundle 外**）。未監査。Halo2 circuit は legacy opt-in |
| HP-3 | upstream `P128Pow5T3` / `zakura-halo2-poseidon` 4.0.0。定数を独自生成しない | `ConstantLength<2>` による固定 arity 2 の preimage circuit。upstream の length padding を使い、アプリ固有 domain tag は付加しない。note/nullifier 用の `ConstantLength<3>` / `<4>` は別 circuit であり、この fixed-arity profile と混同しない | 各入力は canonical 32B BE `Fp` で単射。arity は `ConstantLength` で固定。任意長 byte 列の単射を主張しない | Pasta `Fp` 上の Poseidon `P128Pow5T3`。capacity 1。単一約 255-bit digest の generic collision は約 127.5-bit。Pasta IPA の security は別評価。代数解析・監査なし | native Rust（`zakura::circuits::poseidon_preimage_digest`）、Halo2 circuit（upstream Poseidon chip）、Nim FFI digest。opt-in `zakura` | implemented（既存、opt-in）。未監査 |
| HP-4 | Plonky3 p3 0.8.0 の `default_goldilocks_poseidon2_12`、round constants / linear layers。定数を独自生成しない | 用途で framing が異なる。(a) application sponge は upstream `Pad10Sponge` + per-domain `Increment`（normal domain `d` は `d + 1`）。(b) Merkle compression は sentinel `p - 1` を使う ordered binary compression。(c) preimage profile は `state = [input[0..8], domain, 0, 0, 0]`（12 要素への連結）、`digest = permute(state)[0..4]`。capacity IV は置かない。domain は padding increment で運ぶ | 各 Goldilocks element は canonical 8B LE で単射。digest は 4 element の固定長。任意長 byte 列の吸収は profile の framing に従い、generic な byte→field 単射を主張しない | Goldilocks（64-bit field）上の Poseidon2。4 element = 256-bit output だが、collision/preimage bound は permutation・framing・algebraic attack を含めて独立評価する。p3-security の数値は STARK/PCS のモデル内評価であり hash の監査ではない。128-bit を自動的に主張しない | native Rust（`plonky3/hash.rs`）、constraint core（`plonky3/poseidon2_constraints.rs`）、application sponge/Merkle（`plonky3/application_hash.rs`）、Nim `plonky3_app` digest。opt-in `plonky3` | implemented（既存、opt-in）。未監査 |
| HP-5 | Neptune / Filecoin Poseidon（BLS12-381 Fr、t=3、R_F=8、R_P=55、domain tag 3）。experimental / provisional（L2）。BN254 定数は変換しない | MerkleTree tag 3、padding なし、arity 2 | 32B BE `Fr` | 2 | 32B | **experimental / provisional**。runtime API は H1 実装まで unsupported。[ADR-0115](adr/ADR-0115-bls12381-hash-profile-review.md) / [ADR-0116](adr/ADR-0116-experimental-hash-profile-selection.md) |

### 1.3 digest / encoding の要約

| ID | field element encoding | digest encoding | 入力数 | 出力長 | 相互運用 |
|---|---|---|---:|---:|---|
| HP-1 | 32B BE、`value < p` | 32B BE `Fr` | 1..12 | 32B | HP-2/3/4/5 と非互換 |
| HP-2 | 32B BE、`value < p` | 32B BE `Fr` | 0..12 | 32B | HP-1/3/4/5 と非互換 |
| HP-3 | 32B BE、`value < p` | 32B BE `Fp` | 2（fixed preimage circuit） | 32B | HP-1/2/4/5 と非互換 |
| HP-4 | 8B LE、`value < p` | 4 × 8B LE = 32B | profile 依存（sponge/Merkle/preimage） | 32B | HP-1/2/3/5 と非互換 |
| HP-5 | — | — | — | — | — |

## 2. Profile details

### HP-1 — Poseidon BN254 / Circom-compatible（legacy field-only opt-in since 0.4.0）

- 0.4.0 以降は標準 bundle 外。利用には `-d:rustcryptoBn254FieldOnly` または
  `-d:rustcryptoBn254Legacy` と対応 fetch task / asset、または Cargo
  `bn254-field-only` / `full,bn254-field-only` / `bn254-legacy` が必要。
- Field: BN254 scalar field `Fr`。
- `light-poseidon` 0.4.1 の `bn254_x5` を使う。S-box は `x^5`、8 full rounds、
  partial rounds は state width ごとの upstream 定義。
- 状態幅は `inputs.len + 1`。入力数は 1..12。rate は arity、capacity は 1。
- domain tag は zero（plain Circom `Poseidon` variant）。アプリ固有の domain
  separation は呼出側が行う。
- 出力は 32B BE `Fr`。
- 既知 vector と Rust/Nim の test 所在は
  [engineering/hash-profile-kat.md](engineering/hash-profile-kat.md) を参照する。

### HP-2 — Poseidon2 BN254 / Noir / Barretenberg（legacy field-only opt-in since 0.4.0）

- 0.4.0 以降は標準 bundle 外。利用には `-d:rustcryptoBn254FieldOnly` または
  `-d:rustcryptoBn254Legacy` と対応 fetch task / asset、または Cargo
  `bn254-field-only` / `full,bn254-field-only` / `bn254-legacy` が必要。
- Field: BN254 scalar field `Fr`。
- width `t = 4`、rate `3`、capacity `1`、S-box `x^5`、`R_F = 8`、`R_P = 56`。
- 外部線形層は Barretenberg/Noir の 4×4 行列、内部線形層は internal diagonal と
  全状態和。round 順序は初期行列 → full 4 → partial 56 → full 4。
- 定数は `pso-poseidon` 0.5.0 が Noir `v1.0.0-beta.22` から verbatim 取得したもの。
  `pso-poseidon` は runtime dependency ではない。
- sponge は Noir/Barretenberg framing。`iv = Fr(len) * Fr(1 << 64)`、
  `state = [0,0,0,iv]`、rate 3。`len` が rate の非ゼロ倍数のとき最終 permutation を
  **行わない**。これは psonet の「常に最終 permutation」framing と異なる。
- 入力 0..12、出力 32B BE `Fr`。
- Halo2 circuit は `halo2_ipa` archive が所有し、field-only archive ではない。

### HP-3 — Poseidon Pasta `P128Pow5T3` / Zakura

- Field: Pasta `Fp`。encoding は 32B BE。
- upstream `P128Pow5T3`、width 3、rate 2、capacity 1。S-box `x^5`、
  8 full + 56 partial rounds（upstream 定義）。
- 既存の private-preimage circuit は `ConstantLength<2>` の固定 arity 2。
  `note_commitment` / `nullifier` 用の gadget circuit は `ConstantLength<4>` /
  `<3>` を使うが、これは別 circuit であり、HP-3 の fixed-arity preimage API と
  同一視しない。
- native digest は `Zakura.poseidonPreimageDigest`、circuit は upstream
  Poseidon chip を使う。opt-in `zakura`。
- Pasta IPA の採否・security は #122 と別評価であり、本 profile の実装が
  Pasta IPA の安全性を保証しない。

### HP-4 — Poseidon2 Goldilocks / Plonky3

- Field: Goldilocks `2^64 - 2^32 + 1`。wire は 8B LE の canonical `u64`。
- width 12、rate 8、capacity 4、digest 4 elements（32B）、8 external + 22 internal
  rounds。permutation は p3 0.8.0 の `default_goldilocks_poseidon2_12`。
- framing は用途で異なる。
  - application sponge: upstream `Pad10Sponge` + per-domain `Increment`。
    normal domain `d` は `d + 1` を sentinel に使う。capacity IV はない。
  - Merkle: ordered binary compression。sentinel は `p - 1` で、通常 domain と
    衝突しない。
  - preimage profile: `state = [input[0..8] || domain || 0 || 0 || 0]`、
    `digest = permute(state)[0..4]`。sponge ではない。
- BN254 Poseidon2 とは別 profile であり、digest を相互変換しない。
- p3-security の STARK/PCS 評価を hash の collision/preimage 保証として流用しない。

### HP-5 — BLS12-381 Fr hash（現行 runtime unsupported、experimental 実装許可）

- [ADR-0115](adr/ADR-0115-bls12381-hash-profile-review.md) に従い L1/L2/L3 順で選定・実装する。現行 runtime の unsupported は実装禁止ではない。実装検証後に registry と同期する。
- Neptune/Filecoin PoC の 238 constraints、wrong-output rejection は既存 evidence。独立第三者 KAT NOT FOUND、audit mapping NOT VERIFIED、runtime WASM/FFI/性能 NOT MEASURED は残検証。未監査を監査済みと表示しない。
- H1–H6 は着手可能。独立参照 KAT、native/circuit equality、negative tests、canonical 境界、cross-runtime を検証する。Gate D 未了の実資産利用は禁止。
- BN254 定数の変換、独自 parameter/round 削減、silent fallback、旧 proof/root の再解釈は禁止。PRF は別 construction、必要なら HMAC-SHA-256 を別 typed digest/API として実装する。

## 3. Cross-profile rules

1. **digest の相互運用をしない。** HP-1/2/3/4 の出力は、たとえ同じ 32 byte でも
   別 profile の digest として扱わない。
2. **cast/reduce を禁止する。** 旧 digest を新 field の要素へ `mod p` で写像する、
   truncate する、endianness を反転する、digest の一部 limb を捨てる、といった
   移行を禁止する。詳細は
   [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)。
3. **profile ID / version / domain / arity を manifest に固定する。**
   verifier / circuit / VK / params は、どの hash profile と domain を使ったかを
   外部から固定できるようにする。proof 内の自己申告だけを承認根拠にしない。
4. **cross-profile rejection を試験する。** 別 profile の digest、別 domain、
   別 arity、wrong endian、`p` 以上、長さ不正を negative test に含める。
5. **silent fallback をしない。** 未知 profile、未対応 field、未対応 operation は
   明示エラーにする。既定 profile へ勝手に切り替えない。

## 4. API naming（H3）

- 公開 API は field-specific marker を namespace にする。既存の `PoseidonBn254` /
  `Poseidon2Bn254` は legacy profile の marker として維持し、Pasta は
  `PoseidonPasta`、Goldilocks は `Poseidon2Goldilocks` 等の field-specific marker を
  採用する。
- 「任意の byte 列 / 任意の field」を受け取って profile を暗黙選択する generic
  `hash(bytes)` を作らない。field・operation・profile は呼出側が明示する。
- 対応する field / operation / gadget がない場合は、既定 profile へ fallback せず
  明示的な unsupported error にする。
- 公開 hash helper と回路内 gadget の input framing は一致させる。private gadget が
  instance を暗黙に操作しない。

## 5. Security notes

- 単一の約 254/255-bit field element を digest とする HP-1/2/3 の generic
  collision 上限は約 **127.5 bit** である。128-bit の厳格要件を主張するには、
  出力長・capacity・permutation・algebraic cryptanalysis・quantum cost を分けて
  独立に評価する。必要なら upstream の別 profile を検討する。
- HP-4 は 4 × 64-bit = 256-bit の digest を持つが、field が 64-bit であること、
  各 limb の canonical encoding、framing、permutation の解析を含めて評価する。
  出力長だけから 128-bit collision を主張しない。
- **preimage/PRF と collision を混同しない。** Poseidon 系の preimage 困難性、
  PRF 用途、collision 困難性は別の仮定である。hash を PRF として使う場合は、
  domain separation と入力エンコーディングを別途固定する。
- hash が曲線の ECDLP に依存しないことは、BN254 曲線を使う proof の安全性を
  回復しない。逆に、曲線警告だけで BN254 `Fr` hash の出力を破壊されたと
  みなさない。両者を分けて扱う。
- 本 registry の profile はすべて独立監査前である。upstream crate の監査を
  本 wrapper、circuit、FFI、codec に流用しない。
- BN254 の曲線安全性警告は維持する。HP-1/HP-2 を opt-in で使う場合も、旧 digest /
  proof / root の cast/reduce・再利用・再解釈は禁止し、新規プロジェクトは
  **Goldilocks / Plonky3（HP-4）**、次に **Pasta / Zakura（HP-3）** を優先する。
  field-only 分離は BN254 の安全性を向上させない。

## 6. 関連

- [v0.4.0 release notes](releases/v0.4.0.md)
- [ADR-0114](adr/ADR-0114-migration-priority.md)
- [ADR-0111](adr/ADR-0111-bn254-field-only-and-hash-profiles.md)
- [ADR-0113](adr/ADR-0113-bls12381-hash-gadget-blocked.md)
- [field-profiles.md](field-profiles.md)
- [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)
- [engineering/hash-profile-kat.md](engineering/hash-profile-kat.md)
- [poseidon-bn254.md](poseidon-bn254.md)
- [poseidon2-bn254.md](poseidon2-bn254.md)
- [plonky3.md](plonky3.md)
- [zakura.md](zakura.md)
- [zkp-dependencies.md](zkp-dependencies.md)
