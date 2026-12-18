# Plonky3 transparent STARK と AIR framework（experimental）

- Generic Cargo feature: `plonky3`（汎用 AIR framework）
- Verify-only feature: `plonky3-verify-only`
- Fixed v1 compatibility package: `examples/plonky3-legacy-air`（library の feature ではない）
- 固定 v1 profile id / revision: `0x50330001` / `1`（独立 legacy package のみ）
- 現行 application profile: `0x50330003` / `1`（外部 AIR 用）
- 状態: **experimental / 未監査 / mainnet 資産用途で default enable しない**

> **テスト基盤の注記（ADR-0126）:** 本書の wasm-bindgen / Node / Chromium Worker /
> Playwright / PocketIC 実行手順と記録は、記録時点の歴史的証跡であり、現在のテスト
> 実行経路・継続保証としては superseded である。現在の検証は Native Nim tests、
> Wasmer/WASI（対応範囲は capability table）、Bare Wasm build/link validation only
> で行う。Wasmer/WASI は Browser / Web Crypto / ICP host API の実行を保証しない。
> 現在の手順は [test-platform-runbook.md](engineering/test-platform-runbook.md)、
> 対応は [wasi-capability-table.md](engineering/wasi-capability-table.md) を参照する。

Plonky3 0.8.0 の `p3-uni-stark` と `p3-fri::HidingFriPcs` を使う透明 STARK。
Trusted setup、SRS、秘密 PK は不要。既存の Groth16 / PLONK / Halo2 /
Plonky2 / Poseidon / Bulletproofs とは別 profile・別 namespace で、
wire format の互換性はない。

設計判断と security の根拠は
[ADR-0091](adr/ADR-0091-plonky3.md)、実測は
[benchmarks-plonky3](engineering/benchmarks-plonky3.md) を参照。
Halo2 KZG/BN254 からの AIR 移行は
[ADR-0130](adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md) と
[Halo2 KZG migration guide](engineering/halo2-kzg-migration-guide.md) を参照する。

## 0. Feature と責務境界（Branch 107 / ADR-0108）

nim-rustcrypto の Plonky3 実装は、完成 AIR の集合ではなく、AIR を構築・証明・
検証する汎用フレームワークである。決定は
[ADR-0108](adr/ADR-0108-plonky3-air-framework-boundary.md) を参照する。

| 区分 | 内容 | 固定 AIR registry |
|---|---|---|
| `plonky3` | engine、application、descriptor、bounded codec、profile r1、再利用可能な gadget、generic FFI / Nim 型 | **含まない** |
| `plonky3-verify-only` | 汎用 verifier-only。prove symbol / witness decoder / prover RNG を含めない | 含まない |
| `examples/plonky3-legacy-air` | 固定 v1 `0x50330001` / 1、9 AIR、legacy wire。独立 compatibility package | 含む（package 所有） |
| `plonky3-web` | 汎用 browser / Worker adapter | 含まない |

- 通常の `plonky3` build に固定 v1 registry、9 AIR、fixture、DepositLike /
  SpendLike の sample marker は含まれない。固定 v1 を使う場合は独立
  `examples/plonky3-legacy-air` package を明示するか、consumer 側で自分の AIR を
  実装する。library に `plonky3-legacy` feature は存在しない。
- `DepositLike`（3/1）と `Spend`（4/1）は
  `examples/plonky3-external-air` が所有する **example AIR** であり、library
  の標準 AIR ではない。その Nim marker / C ABI / fixture も example 所有である。
- `librust_crypto_ffi_plonky3_app.a` は example / consumer bundle であり、通常の
  library distribution ではない。生成は
  `ci/build_plonky3_example_bundle.sh <target> [prover|verify-only]` を使う。
- 新しい AIR の追加・変更は、library のソース変更、固定 ID 追加、Nim の
  case 分岐追加、example bundle の再配布を要求しない。必要な再コンパイルは
  consumer の prover / verifier に限定される。
- 独立 consumer（別 AIR ID / revision / schema）の native / Nim verify-only は
  ADR-0108 Phase B で実装し、F4 の headless Chromium / 公開 Git commit gate で
  real WASM と再現性を検査する。実行結果は ADR-0109 の Verification status に
  記録し、未実行の項目を成功として扱わない。

## 1. Profile パラメータ（固定 v1 / application 共通基盤）

以下は固定 v1 と application profile が共有する暗号パラメータである。固定 v1
の AIR 登録と legacy wire は独立 `examples/plonky3-legacy-air` package を
明示した場合だけ有効になる。

| 項目 | 値 |
|---|---|
| base field | Goldilocks `2^64 - 2^32 + 1` |
| challenge field | degree-5 binomial extension（320-bit） |
| hash | Poseidon2 Goldilocks width 12、rate 8、capacity 4 |
| app digest | 4 elements = 32 bytes（256-bit） |
| PCS | hiding FRI、log_blowup 5、48 queries |
| grinding | query 16 bits、batch 16 bits、OOD 16 bits |
| hiding | random codewords 5、Merkle salt 4 |
| trace | 固定 128 rows、committed degree 8 |
| proof cap | 1 MiB |

`p3-security` の proven analysis は登録 AIR すべてで 128-bit
（commitment collision cap）を返す。128-bit を超える余裕はない。
parameter を下げる caller 指定は存在しない。

## 2. 固定 v1 登録 AIR（独立 `examples/plonky3-legacy-air` package）

以下は独立 `examples/plonky3-legacy-air` package だけが提供する固定 v1 registry
である。通常の `plonky3` build と標準配布物には含まれない。

| id | 名称 | public values | witness bytes |
|---|---:|---:|---:|
| 1 | Poseidon2 preimage | 4 | 64 |
| 2 | Merkle path 1（1 lane 最適化 AIR） | 4 | 1060 |
| 3 | Merkle path 2（2 lane AIR） | 4 | 2120 |
| 4 | composite（Merkle2 + u128 gadget） | 8 | 1077 |
| 5 | u128 gadget | 4 | 49 |
| 6 | u64 checked add | 4 | 16 |
| 7 | u80 checked add | 4 | 20 |
| 8 | Poseidon2 secret hash chain（8 permutations） | 4 | 64 |
| 9 | u64 checked sub（underflow gadget） | 4 | 16 |

未知の id / revision は decode 前に拒否する。id 2 と id 3 は別 AIR で、
envelope の AIR id も別。相互に relabel できない。

### 2.1 Poseidon2 preimage（id 1）

- witness: 8 canonical field elements（各 8 bytes LE）= 64 bytes
- public: 4 elements
- 意味: `digest = H_preimage(preimage)`。
- 128 rows のうち first row だけを public digest に bind する。padding rows も
  有効な permutation でなければならない。
- profile の hash は sponge ではなく **compression**:
  `state = [input[0..8] || domain || 0 || 0 || 0]`、`digest = permute(state)[0..4]`。
  BN254 Poseidon2 の出力とは互換でない。

### 2.2 Merkle path 1（id 2）

- witness layout（little endian、計 1060 bytes）:
  - leaf: 4 elements = 32 bytes
  - path: 32 levels × 4 elements = 1024 bytes
  - direction: 32 bits = 4 bytes
- public: 4 elements（root）
- 1 lane の最適化 AIR。depth は periodic column で固定。

### 2.3 Merkle path 2（id 3）

- witness layout（little endian、計 2120 bytes）:
  - leaf0: 4 elements = 32 bytes
  - leaf1: 4 elements = 32 bytes
  - path0: 32 levels × 4 elements = 1024 bytes
  - path1: 32 levels × 4 elements = 1024 bytes
  - direction0: 32 bits = 4 bytes（bit i = level i）
  - direction1: 32 bits = 4 bytes
- public: 4 elements（共通 root）
- 各 level は `H_internal(left || right)`。`direction=0` は
  `left=current, right=sibling`、`direction=1` は逆。
- depth は AIR の periodic column で固定され、witness で短縮できない。
- padding bits は 0 でなければならない。

### 2.4 u128 gadget（id 5）

- witness layout（49 bytes）:
  - `u`: u128 LE 16 bytes
  - `v`: u128 LE 16 bytes
  - `b`: u128 LE 16 bytes
  - `select`: 1 byte（0 or 1）
- public: `x_lo`, `x_hi`, `out_lo`, `out_hi`（各 u64、4 elements）
- 制約:
  - `x = select(select, u, v)`
  - `out = x + b`（u128 checked、carry 連鎖、overflow 拒否）
  - `b != 0`（8 limb の非零 OR を inverse で拘束。`b=2^64` も有効）
  - 全 limb は 16-bit に分解・再構成される。
- 公開 `x_lo/x_hi/out_lo/out_hi` は canonical u64（`< p`）でなければならない。
  `[p, 2^64)` の値は field 上で alias するため受理しない。`p-1` は受理する。
- `out` が overflow する witness、`b=0`、非 canonical な公開 u64 は prover が拒否する。

### 2.5 u64 checked add（id 6）

- witness: `x` u64 LE 8 bytes、`b` u64 LE 8 bytes（計 16）
- public: `[x_lo, 0, out_lo, 0]`
- `out = x + b`（u64 checked、overflow 拒否）、`b != 0`、
  `x/out < p` の canonical binding。

### 2.6 u80 checked add（id 7）

- witness: `x` u80 LE 10 bytes、`b` u80 LE 10 bytes（計 20）
- public: `[x_lo, x_hi, out_lo, out_hi]`（low64 と top16）
- 5 limb、80-bit checked add、`b != 0`、low64 は canonical u64。

### 2.7 Poseidon2 secret hash chain（id 8）

- witness: 8 canonical field elements（64 bytes）の初期 rate
- public: 4 elements（最終 digest）
- `CHAIN_LEN=8` の固定長。`CHAIN_DOMAIN=6` で各 permutation を連結し、
  最終 digest を public に束縛。

### 2.8 u64 checked sub（id 9）

- witness: `a` u64 LE 8 bytes、`b` u64 LE 8 bytes（計 16）
- public: `[a_lo, 0, out_lo, 0]`
- `out = a - b`（u64 checked、underflow 拒否）。borrow chain の最終 borrow=0。

### 2.9 composite（id 4）

- witness layout（1077 bytes）:
  - gadget witness 49 bytes（u128 gadget と同じ）
  - leaf1: 4 elements = 32 bytes
  - path_upper: 31 levels × 4 elements = 992 bytes
  - direction_upper: 31 bits = 4 bytes
- public: root 4 elements + `x_lo`, `x_hi`, `out_lo`, `out_hi` = 8 elements
- lane0 の leaf は `[x_lo, x_hi, out_lo, out_hi]` に固定され、u128 gadget と
  Merkle root の両方に bind される。lane1 は同じ tree の別 leaf。
- これは P5 の合成 case であり、Synoria 固有の Note/Nullifier は含まない。

## 3. Wire format

すべて little endian。

### 3.1 Proof envelope（`RCP3PRF1`）

| offset | bytes | field |
|---:|---:|---|
| 0 | 8 | magic `RCP3PRF1` |
| 8 | 2 | version = 1 |
| 10 | 4 | profile id = `0x50330001` |
| 14 | 4 | AIR id |
| 18 | 4 | revision = 1 |
| 22 | 4 | body length |
| 26 | n | bincode body（≤ 1 MiB） |

trailing bytes、未知 version/profile/AIR/revision、長さ不一致は拒否する。

### 3.2 Public envelope（`RCP3PUB1`）

同じ 26-byte header を持ち、body は AIR ごとの固定個数の canonical field
elements。非 canonical 値（`>= p`）は reduce せず拒否する。

### 3.3 Field encoding

Goldilocks element は `u64` LE。`value < 2^64 - 2^32 + 1` を必須とする。
拡大体は proof 内部（bincode）にのみ現れ、C ABI の public/witness には
現れない。

## 4. Rust API（固定 v1、独立 legacy package）

以下の `registry` API は固定 v1 の legacy 面であり、独立
`examples/plonky3-legacy-air` package だけが公開する。通常の `plonky3` は固定
registry を公開せず、consumer は `ApprovedAir` / `ProverAir` と自分の AIR を使う。

```rust
use rust_crypto_ffi::plonky3::registry::{
    prove_with_os_entropy, verify_proof, PROFILE_REVISION,
};
use rust_crypto_ffi::plonky3::profile::AIR_POSEIDON2_PREIMAGE;

let proof = prove_with_os_entropy(
    AIR_POSEIDON2_PREIMAGE,
    PROFILE_REVISION,
    &witness_bytes,
    &public_envelope,
)?;
verify_proof(
    AIR_POSEIDON2_PREIMAGE,
    PROFILE_REVISION,
    &proof,
    &public_envelope,
)?;
```

- `prove_with_os_entropy`: OS/Web Crypto CSPRNG。entropy 取得失敗は
  `RandomFailed` で fail closed。固定 seed を使わない。
- `prove_with_seed`: fixture/テスト専用。本番経路では使わない。
- `verify_proof`: 独立 expected public values を必須にする。proof 内の
  public 値を信頼しない。
- `validate_proof_bytes` / `validate_public_bytes`: 構造検査のみ。
  暗号検証成功と誤認しないこと。

## 5. C ABI（固定 v1、独立 legacy package）

以下の `rustcrypto_plonky3_*` は固定 v1 の legacy C ABI である。独立
`examples/plonky3-legacy-air` package の legacy bundle でのみ提供し、通常の
`plonky3` framework の標準 C ABI ではない。外部 AIR は consumer 固有の C ABI を
export する。

```c
int rustcrypto_plonky3_prove(
    uint32_t profile_id, uint32_t air_id, uint32_t revision,
    const uint8_t *witness, size_t witness_len,
    const uint8_t *expected_values, size_t expected_len,
    uint8_t *output, size_t output_capacity, size_t *written_len);

int rustcrypto_plonky3_verify(
    uint32_t profile_id, uint32_t air_id, uint32_t revision,
    const uint8_t *proof, size_t proof_len,
    const uint8_t *expected_values, size_t expected_len);

int rustcrypto_plonky3_proof_validate(...);
int rustcrypto_plonky3_public_values_validate(...);
uint32_t rustcrypto_plonky3_profile_id(void);
uint32_t rustcrypto_plonky3_profile_revision(void);
size_t rustcrypto_plonky3_max_proof_len(void);
```

- すべて caller-owned buffer。Rust 側から所有権を返さない。
- null + 非 zero length は `NULL_INPUT_WITH_DATA`、output null は
  `NULL_OUTPUT`、capacity 不足は `OUTPUT_TOO_SHORT`。
- `plonky3-verify-only` build では `..._prove` symbol と witness decoder を
  除外する。trace 生成 helper は crate 内に残るが、ABI からは到達できない。
  `nm` で prove symbol 不在を確認済み。
- Rust panic は `catch_unwind` で `PANIC` に変換する。`panic=abort` の
  target では最後の砦にならないため、入力検査を先に行う。

## 6. Nim API（固定 v1、独立 legacy package）

以下の `Plonky3Stark` 例は固定 v1 の legacy API であり、独立 legacy archive を
明示的にリンクする場合だけ使う。通常の `plonky3` は汎用型・provider 検査を提供し、
外部 AIR は consumer の typed adapter / provider を使う。

```nim
import rustcrypto/algorithm/plonky3

let public = Plonky3Stark.encodePublicValues(
  Plonky3AirPoseidon2Preimage, [1'u64, 2, 3, 4]
)
let proof = Plonky3Stark.prove(
  Plonky3AirPoseidon2Preimage, witness, public
)
doAssert Plonky3Stark.verify(
  Plonky3AirPoseidon2Preimage, proof, public
)
```

`Plonky3Stark.verify` は構造的に正しい proof の暗号検証失敗だけ `false` を
返す。malformed envelope、未知 AIR、非 canonical field、長さ超過は
`ValueError`。`validateProof` は構造検査であり検証成功ではない。

Nim から plonky3 を含む bundle を使う場合は、`--features plonky3` で
build した staging staticlib を方式別 bundle に分割し、profile で選ぶ:

```sh
cd /application/rustcrypto-ffi
cargo build --locked --release --lib --features plonky3
python3 tools/build_archives.py --target linux-x86_64 --output dist/linux-x86_64/plonky3
cd /application
nimble buildRustFfiLocal   # 標準 bundle を復元・同期（legacy bundle は別 profile）
nim c -r --path:src \
  -d:rustcryptoPlonky3Legacy \
  -d:rustCryptoProfile=plonky3 \
  tests/algorithm/test_plonky3.nim
```

`-d:rustCryptoProfile=plonky3` は legacy bundle の profile を解決する。
`-d:rustcryptoPlonky3Legacy` は独立 legacy adapter を明示する。旧
`-d:rustCryptoPlonky3Archive` は移行エラーになる。

## 7. 制限・既知の残課題

- 独立監査なし。full-ZK を主張しない。
- WASI と wasm32-unknown-unknown の実行は Node ホストで確認済み
  （実行回により WASI verify 約64–192 ms、wasm verify 約62–143 ms、
  wasm prove 約4.1–4.2 s。Node/ホスト差を含む）。
  実ブラウザ Worker と PocketIC verify-only canister は本 branch のスコープ外。
- proof が大きい（native 実測で 371,295–904,503 bytes）。1 MiB cap には収まるが、
  32/128 KiB の raw proof 目標は未達。
- 128-bit は collision cap ちょうど。upstream の proven report は複数
  commitment/opening の厳密な union bound を含まないため、同等の bound を
  適用すると数 bit 下がり得る。digest を増やす場合は新 profile revision。
- u64/u80 の checked add、u64 checked sub、8-permutation hash chain、
  1-path Merkle は実装済み。equality/canonical encoding は helper と
  制約テストを提供するが、単独の equality AIR は未提供。
- bincode body は完全な独自 bounded visitor ではない。proof 最大長と
  decode 後 shape 検査で bound する。fuzz は今後の課題。
- zeroize は Rust の全コピーを保証しない。witness/proof を永続化しないこと。

## 8. Application AIR profile（experimental）

旧 v1 profile とは別の、外部 AIR 登録用 profile。仕様は
[plonky3-application-spec](engineering/plonky3-application-spec.md)、制約被覆は
[plonky3-application-coverage](engineering/plonky3-application-coverage.md)、
実測は [benchmarks-plonky3-application](engineering/benchmarks-plonky3-application.md)、
配布/引き渡しは [plonky3-application-release](engineering/plonky3-application-release.md)、
feature/依存は [plonky3-application-dependencies](engineering/plonky3-application-dependencies.md)、
実装状況は [ADR-0101](adr/ADR-0101-plonky3-application.md) を参照する。

| 項目 | 値 |
|---|---|
| profile id / revision | `0x50330003` / `1`（非互換 cutover。旧 `0x50330002` / 1・/2、`0x50330003` / 3 は retired） |
| envelope | `RCP3PRF2` / `RCP3PUB2`、version 2、62-byte header。profile id は offset 10、revision は 14 |
| descriptor manifest | `RCP3AIR2`、SHA-256 を transcript に束縛 |
| public | AIR ごとの exact count（4/8 固定ではない）。最大 128 fields |
| 登録 AIR（example 所有） | `examples/plonky3-external-air` の DepositLike `3/1`（public 17、witness 48 B、width 1,518）、Spend `4/1`（public 27、witness 2,210 B、width 1,684）。library の標準 registry ではない |
| 状態 | **experimental / 未監査 / 本番 blocked** |

旧 v1（`0x50330001`、`RCP3PRF1`/`RCP3PUB1`、26-byte header、9 AIR）とは wire も
registry も互換でない。同じ proof/public を相互に読み替えない。§7 の
「実ブラウザ Worker と PocketIC はスコープ外」は旧 v1（Branch 91）時点の記述で
あり、本節の application harness の状況とは別である。

cutover 注意: 現行 `0x50330003` / revision 1 は Pad10Sponge ベース実装に対する
識別子の cutover であり、旧 application r1 の復活ではない。旧
`0x50330002` / 1、`0x50330002` / 2、`0x50330003` / 3 の proof/public は body
decode 前に拒否し、互換 fallback・migration・multi-profile registry を持たない。
固定 legacy `0x50330001` / 1 は変更しない。example AIR の revision 1/2 は
profile revision と独立して維持する。詳細は
[ADR-0107](adr/ADR-0107-plonky3-application-profile-r1-cutover.md) を参照する。

### 8.1 配布（example / consumer bundle）

```sh
# example / consumer prover（linux-x86_64 の例）
bash ci/build_plonky3_example_bundle.sh linux-x86_64 prover
# example / consumer verify-only（prove symbol を含めない）
bash ci/build_plonky3_example_bundle.sh linux-x86_64 verify-only
```

- この bundle は example / consumer 所有であり、通常の library distribution
  ではない。`ci/build_plonky3_example_bundle.sh` は既存の
  `ci/build_plonky3_application_bundle.sh` を呼ぶ wrapper である。
- archive id は `plonky3_app`、成果物は
  `rustcrypto-ffi/dist/<target>/<profile>/librust_crypto_ffi_plonky3_app.a`。
- profile ディレクトリは prover が `plonky3-app`、verify-only が
  `plonky3-app-verify-only`。
- 集約 `.a` は作らない。Nim は manifest 経由で `plonky3_app` + `sha256` +
  `common` を同一 bundle から解決する。
- 標準 bundle（`nimble buildRustFfiLocal` が復元するもの）にこの archive が
  自動で含まれると仮定しない。固定 v1 archive も独立 legacy package の明示時
  以外は生成しない。

### 8.2 Nim（generic adapter と example adapter）

`src/rustcrypto/algorithm/plonky3_app.nim` は AIR ID / revision / schema を
固定しない **generic adapter** である。consumer は自分が所有する AIR ID /
revision、C ABI prefix、archive、provider capability と、独立に構築した expected
public values を渡す。`plonky3_app_provider.nim` が compile-time provider
contract を定義する。

```nim
import rustcrypto/algorithm/plonky3_app
import my_air_provider

# MyProvider / MyAirId / MyAirRevision / descriptorDigest / fields は
# consumer が所有する。MyBackend は Plonky3Backend[MyProvider]。
type MyBackend = Plonky3Backend[MyProvider]

let expectedValues = MyBackend.encodePublicValues(
  MyAirId, MyAirRevision, descriptorDigest, fields)
let proof = MyBackend.prove(
  MyAirId, MyAirRevision, witness, expectedValues)
doAssert MyBackend.validatePublicValues(
  MyAirId, MyAirRevision, expectedValues)
doAssert MyBackend.validateProof(MyAirId, MyAirRevision, proof.asBytes)
doAssert MyBackend.verify(
  MyAirId, MyAirRevision, proof.asBytes, expectedValues)
```

`validatePublicValues` / `validateProof` は構造検査であり、暗号検証成功では
ない。`verify` だけが expected public に対する暗号検証を行う。

`DepositLike` / `SpendLike` の固定 schema、marker、C ABI は
`examples/plonky3-external-air/nim/` の **example adapter** が所有し、
`src/rustcrypto.nim` の標準 export ではない。example bundle を使う consumer
だけがこの module を明示 import する。通常の `plonky3` framework は固定 AIR も
固定 schema も持たない。

| example module | 責務 |
|---|---|
| `plonky3_app_raw.nim` | 固定 `rustcrypto_plonky3_app_*` の raw `importc` 宣言のみ。link 副作用なし |
| `plonky3_app_example_provider.nim` | `Plonky3ExampleProvider` / `Plonky3ExampleBackend`、provider hook、`plonky3_app` archive の唯一の link |
| `plonky3_app_example.nim` | 固定 AIR marker / revision / schema。provider を import/export する typed adapter |

```nim
# example bundle を使う consumer（--path:examples/plonky3-external-air/nim が必要）
import rustcrypto/algorithm/plonky3_app
import plonky3_app_example_provider
# 固定 marker も使う場合は import plonky3_app_example（provider を re-export）

type ExampleBackend = Plonky3Backend[Plonky3ExampleProvider]
doAssert ExampleBackend.verify(
  trustedAirId, trustedRevision, proofBytes, expectedPublicBytes)
```

`linkRustCryptoArchive("plonky3_app")` は example provider の一箇所だけで実行する。
raw module を import しただけでは link されず、`-d:rustcryptoPlonky3App` も不要で
ある。旧 `plonky3_app_compat`、`AppPlonky3Stark`、`Plonky3AppCompatProvider`、
`AppCompatBackend` は 0.3.0 で完全削除済みであり、互換 alias / forwarding は
存在しない。

ビルド profile は用途で分ける。prove API は verify-only bundle では
コンパイルされない。

```sh
# example provider を使う verify-only consumer
nim c --path:src --path:examples/plonky3-external-air/nim \
  -d:rustCryptoProfile=plonky3-app-verify-only \
  your_verifier.nim
```

raw link だけを使う freestanding consumer は
`examples/plonky3-nim-ic-verifier/canister.nim` を参照する。通常のアプリコード
では generic adapter を使い、`--passL` や raw archive path を書かない。

### 8.3 Browser / ICP の入口（historical / superseded）

> 以下の表は旧テスト基盤の歴史的入口であり、現在のテスト実行経路ではない。
> T07/T08 で JS/ICP 実行経路は撤去予定/撤去対象であり、現在の入口は
> `nimble test -y` / `nimble testWasi` / `nimble buildWasm`（各 `ci/` script）である。
> 現在の検証は Native Nim tests、Wasmer/WASI（capability table 参照）、Bare Wasm
> build/link validation only。

| 用途 | 旧入口（historical） |
|---|---|
| wasm-bindgen adapter | `examples/plonky3-external-air-wasm/src/lib.rs`（`inspect`/`limits`/`prove`/`verify`/`sponge`/`merkle`） |
| fresh consumer wasm adapter | `examples/plonky3-fresh-consumer-wasm/src/lib.rs`（`inspect`/`limits`/`prove`/`verify`） |
| Worker client | `web/plonky3-external-air/client.mjs`、`worker.mjs` |
| 実 Chromium smoke | `bash ci/test_plonky3_application_web.sh <dir>`（Playwright、historical） |
| fresh consumer real WASM | `bash ci/test_plonky3_fresh_consumer_web.sh <dir>`（headless Chromium、historical） |
| Rust verify-only canister | `examples/plonky3-external-air-ic-verifier/canister.rs` |
| Nim verify-only canister | `examples/plonky3-nim-ic-verifier/canister.nim` |
| PocketIC smoke | `bash ci/test_plonky3_application_ic.sh <dir>`、`web/plonky3-ic/smoke.cjs`（historical） |
| 一括 regression | `bash ci/test_plonky3_application.sh <dir>`（historical） |

当時 Worker は witness を transfer で受け取り、prove 後に JS 側を 0 で埋めた。
`inspect` の manifest は利用側で SHA-256 を承認値に固定する。Browser で生成した
proof は native verifier（`examples/plonky3-external-air-wasm/examples/verify.rs`）
でも確認した。これらは現在の実行保証ではない。

### 8.4 本番利用の禁止

この profile は experimental であり、独立監査、full-ZK の評価、union bound/
multi-target の評価、実 Chromium と PocketIC の記録、Wallet 実 6 AIR と台帳 E2E
が揃っていない。**本番資産用途で enable してはならない**。自動 fallback
（非 hiding / Groth16 / IPA 等）も行わない。

### 8.5 Halo2 KZG/BN254 multi statement 移行例（#121、AIR `(10,2)` rev2、experimental）

`examples/plonky3-external-air/src/halo2_kzg_migration.rs` は、legacy Halo2 KZG/BN254
multi instance fixture の論理関係を Goldilocks / Hiding FRI の application AIR
（`0x5033_0003` / revision 1）上の **AIR id 10 / revision 2** として再記述する例です
（2026-12-17 実測は [Halo2 KZG migration evidence](engineering/halo2-kzg-migration-evidence.md)
§7、旧 2026-12-16 rev1 は §6.3 の履歴）。**experimental / 未監査 / production-blocked**。

- shape / limits: 256 logical rows、`committed_degree_bits = 9`、width 21、
  `next_row_columns = [0, 3, 4]`、public 4 fields（94 B）、witness 16 B、max constraint
  degree 2、constraint count bound 64、quotient chunks 4、max proof bytes 262,144。
- public schema は旧 2 列 × 2 値を固定順序に平坦化した
  `[col0_0, col0_1, col1_0, col1_1] = [1, 2, 2, 4]`。
- witness は 2 個の canonical little-endian Goldilocks 要素 `advice0_start = s` と
  冗長な `advice1_start = b_start = 2s`。`s in 0..=65280` を consumer/FFI 境界で検査し
  （`s=0/1/65280` 正例、`s=65281` 負例）、`b_start` は `advice1 = 2 * advice0` gate で拘束。
- 制約: 先頭 2 行の copy/equality binding（advice 2 列先頭 2 行を 4 public field へ
  equality 束縛）、全行 `b[r] = 2*a[r]` gate、`r=0..254` の next-row progression
  `a[r+1] = a[r] + 1`（最終行 wrap なし）、全行の 16-bit range decomposition
  （16 個の boolean bits と再構成不一致を AIR 制約で拘束し、witness decoder のみに依存
  しない）。`b` は最大 131070 の整数（16-bit ではない）。
- FFI registry（`examples/plonky3-external-air/src/ffi.rs`）は `(10,2) => Halo2KzgMigration`
  を登録し、既存 7 AIR `(3,1),(3,2),(4,1),(4,2),(6,1),(8,1),(9,1)` を維持、historical
  `(10,1)` rev1 は未登録で unknown/revision 拒否。`rustcrypto_plonky3_app_max_proof_len`
  は全 8 登録 descriptor の最大値から導出し、新 C ABI は追加しない。
- descriptor manifest `RCP3AIR2`（334 B）の SHA-256
  `35ef189838515e8df3e99c7116bec10ebcd82ed6fe2cd579d1c6bb9c15ad003d` を consumer pin と
  して独立保持し、`AirDescriptor` の source / layout / dependency / context digest、
  profile / AIR identity / schema 順序 / shape / limits を verify 前に検査する。proof や
  public の自己申告 digest を承認根拠にしない。historical rev1 source は
  `src/halo2_kzg_migration_v1.rs`、fixture は
  `tests/fixtures/halo2_kzg_migration/fri/{v1,v2,manifest.json}`（public-only、witness/PK
  なし、v2 proof 168,755 B / public 94 B / descriptor 334 B）。
- consumer Nim typed API `Halo2KzgMigrationFri`（`nim/halo2_kzg_migration_fri.nim`）は
  `inspect` / `validatePublicValues` / `validateProof` / `prove` / `verify` /
  `verifyPinned` / `expectedPublicValues` を提供する。Native/WASI 共通 prover suite は
  各 11 cases（WASI wasm 6,482,034 B）、proof interop は 3 cases×両方向、verify-only
  suite は Native/WASI 各 9 cases（prove compile-negative、反復検証の決定性、prover/PK/
  secret-RNG roots 不在、WASI `random_get` import なし）。Rust example は 14 tests /
  verify-only 6 tests、raw FFI は 8 / verify-only 5。Bare は verify-only Nim final link
  （**link-only、実行しない**）**1,921,876 B** / SHA-256
  `7b54fcaf81c411bac454891d459bcb08d66cc611117bb26516e536efe6741061`、imports 0 /
  exports 2、required roots 10、defined 531 / undefined 0 / sections 13、local manifest
  負例 39 / report 負例 15 PASS（prover-enabled Bare は主張しない）。
- 旧 BN254 `Fr` / KZG proof / VK / params は再利用せず、新規 witness / public / proof を
  生成する。従来 2026-12-16 rev1（128 rows、Rust 11 / verify-only 4 tests）は履歴。
  境界の詳細は
  [Groth16 → Plonky3 migration guide](engineering/groth16-to-plonky3-migration.md)、
  [Plonky3 application AIR spec](engineering/plonky3-application-spec.md)、
  [ADR-0130](adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md) を参照。

## 9. Upstream First リファクタリング（Issue 103）

Branch 103 の設計判断を追記する。固定 v1 profile は維持し、application
profile の Pad10Sponge 化を行った（現行 identity は §9.4 のとおり）。
詳細は
[ADR-0103](adr/ADR-0103-plonky3-upstream-first.md) と
[engineering/plonky3-upstream-refactor.md](engineering/plonky3-upstream-refactor.md)
を参照する。§1–§8 の profile パラメータ、AIR の意味、wire の説明は
本節の対象外であり、変更しない。

### 9.1 依存と Poseidon2 演算の委譲

- `p3-poseidon2 = "=0.8.0"` を optional 直接依存として追加し、`plonky3`
  feature に明示的に含める。transitive 依存への暗黙依存をやめる。
- `rustcrypto-ffi/src/plonky3/air.rs` は `mat4`、`external_linear`、
  `internal_linear` の独自実装を削除し、上流の
  `p3_poseidon2::GenericPoseidon2LinearLayers` と
  `p3_goldilocks::GenericPoseidon2LinearLayersGoldilocks` に委譲する。
  ラウンド定数は上流の `GOLDILOCKS_POSEIDON2_RC_12_*` を使う。
- S-box `x^7` は上流 `PrimeCharacteristicRing::exp_u64(7)` に委譲する。
  `add_rc_and_sbox_generic` は generic な `Air<AB>` の `AB::Expr` に対する
  `InjectiveMonomial<7>` bound を要求するため使わないが、べき乗式は独自実装
  しない。ネイティブ経路は上流 `default_goldilocks_poseidon2_12()` のままで
  あり、AIR 経路との一致をテストで拘束する。
- `p3-poseidon2-air` は採用しない（B2: primitive は上流、AIR 制約はローカル）。
  上流 README は v0.9.0 以降の deprecated crate に同 crate を含めており、
  固定 offline registry にも存在しない。AIR 列数は 372 のままである。

### 9.2 互換性の破壊

Branch 103 は後方互換性を設計制約にしない。

- 旧 proof、旧 public envelope、旧 hash、旧 Merkle root、旧 commitment、
  旧 fixture、旧 bundle、旧 Nim API を新形式として受理しない。自動 fallback
  も行わない。
- Phase C/E で sponge、整数 gadget、codec、C ABI を変更する場合、新 profile
  ID / revision / descriptor / wire version を付与する。旧 ID/revision を
  再利用しない。
- 今回の B2 は AIR 列数（372）と v1 wire を結果として維持するが、これを
  互換保証とはみなさない。永続データは新 profile の KAT・root・commitment
  で再生成し、旧値の移行・失効を利用側へ明示する。
- `validateProof` / `validateEncoding` は構造検査であり、暗号検証成功では
  ない。形式が正しいだけの proof を受理したと誤認しないこと。

### 9.3 Nim API の方向

- 正規 API は marker type + type-first とする。`Plonky3Proof`、
  `Plonky3PublicInputs`、`Plonky3Digest`、Goldilocks element を型で区別し、
  canonical constructor を提供する。
- 承認済み AIR は型または明示的な trusted descriptor で選ぶ。proof 内の
  AIR id や public 値から AIR を切り替えない。
- profile ID、AIR ID、digest 長、modulus、上限、schema、wire は Rust を正本と
  し、Nim 側の定数・型定義は生成または ABI introspection で同期する。
  Rust/Nim の定数重複を手作業で維持しない。
- 2026-12-02 時点の作業ツリーでは、application profile の typed adapter
  `src/rustcrypto/algorithm/plonky3_app.nim` が存在する。§8.2 の
  「未提供」はそれ以前の記述である。typed `prove` / `verify` / `validate`
  と distinct 型、FFI status 分離、C ABI introspection による profile/header/
  digest/max-public-fields の照合（`abiMatchesRust`）は実装済みである。
  ただし、Rust 正本からの定数の自動生成と CI での差分検査は未完了である。
- 旧 `Plonky3Stark` / `AppPlonky3Stark` の互換 wrapper を新設しない。
  `AppPlonky3Stark` と `plonky3_app_compat` は P3 で完全削除済みであり、
  alias / deprecated proc / forwarding module を復活させない。raw FFI は
  consumer / example の低水準用途に限定し、通常のアプリコードは generic な
  typed API を使う。

### 9.4 Application profile 現行 identity（sponge / engine / 整数helper）

- application sponge は独自の加算吸収・終端マーカーを廃止し、上流
  `p3_symmetric::Pad10Sponge` に置換した。domain 分離は容量 IV ではなく、
  domain ごとに異なる `Increment` derangement で行う。Merkle は
  `p − 1` を使う。AIR は overwrite 吸収、sentinel、容量パディング、
  全ラウンド、ブロック連結、最終 digest を拘束する。この Pad10Sponge 実装は
  現行 identity の下で維持する。
- `APPLICATION_PROFILE_ID` は `0x5033_0003`、revision は `1` である
  （Branch 107 の非互換 cutover）。旧 application identity
  （`0x50330002` / 1、`0x50330002` / 2、`0x50330003` / 3）の
  proof/public/fixture は body decode 前に拒否する。新 `0x50330003` / 1 は
  旧 r1 の復活ではなく、Pad10Sponge ベース実装の識別子 cutover である。
- `engine.rs` に registration / shape / constraint / security /
  `prove_body` / `verify_body` の単一 typed core を置き、固定 v1 registry と
  application engine の双方が利用する。本番コードの
  `p3_uni_stark::prove/verify` は engine の1箇所だけである。
- 整数 AIR の 16-bit limb、range、carry、non-zero、canonical helper は
  `application_uint.rs` に統合した。`limb.rs` は削除し、borrow/subtract と
  u128 statement のみ各 AIR の意味に合わせてローカルに残す。

### 9.5 状態と検証範囲

- 現行 application identity は `0x50330003` / revision 1。旧 identity は
  retired であり、旧 proof/public は fail-closed で拒否する。固定 legacy
  `0x50330001` / 1 と example AIR revision 1/2 は維持する。
- 本節の変更後も **experimental / 未監査 / production blocked** である。
  mainnet 資産用途、full-ZK、総合 128-bit、独立監査済みという主張を行わない。
- 固定 v1 の proven report は commitment collision cap として 128-bit を返すが、
  余裕はない。application profile の 127-bit は experimental gate であり、
  目標 128-bit に対する不足を隠さない。hash/commitment/opening/
  Fiat–Shamir/hiding/multi-target を含む union bound は未提示である。
- 本作業で `cargo test --locked --release --lib
  --no-default-features --features plonky3,minimal plonky3::air` を実行し、
  4 tests passed を確認した。境界値と決定的乱数 10,000 状態で AIR trace と
  上流ネイティブ permutation が一致し、symbolic constraint 368、degree 7、
  width 372 を確認している。最終時点で Plonky3 lib は 146 passed、
  verify-only は 112 passed、default full（非Plonky3回帰）は 314 passed である。
- 以下の結果は Branch 103 時点の historical な記録である:
  `ci/test_plonky3.sh` と `ci/test_plonky3_application.sh` は PASS し、
  実 Chromium Worker と PocketIC verify-only（`status=0`）、fresh consumer、
  bundle tamper を含んだ。WASM は 2.703 MiB（4 MiB budget 内）であった。現在の
  テスト基盤ではこれらの JS/ICP 実行を継続保証しない（ADR-0126）。
- 変更前 artifact が残っていないため WASM サイズの厳密 A/B は未実施である。
  独立監査、full-ZK、総合 128-bit union bound、Wallet 実台帳 E2E も未実施で
  あり、実行していない検証を成功扱いしない。
- 上記のテスト件数・CI 結果は Branch 103 時点の履歴であり、Branch 107 の
  identity cutover 後に再実行した結果ではない。cutover 後の release gate は
  [application release](engineering/plonky3-application-release.md) §4 と
  [ADR-0107](adr/ADR-0107-plonky3-application-profile-r1-cutover.md) に従う。

## 10. AIR framework boundary 追補（Branch 107 F4）

- 通常の `plonky3` は汎用 AIR framework であり、固定 v1 registry / 9 AIR /
  fixture / example AIR を含まない。固定 v1 は独立
  `examples/plonky3-legacy-air` package が所有する。library に
  `plonky3-legacy` feature はない。application profile `0x5033_0003` / 1 は
  現行のまま維持する。
- `DepositLike` / `Spend`、その Nim provider、C ABI、fixture、および
  `librust_crypto_ffi_plonky3_app.a` は example / consumer 所有であり、library
  の標準成果物ではない。生成は `ci/build_plonky3_example_bundle.sh` を使う。
- 新しい AIR の追加・変更は、library のソース変更、固定 ID 追加、Nim の
  case 分岐追加、example bundle の再配布を要求しない。
- 独立 consumer（別 AIR ID / revision / schema）は native / Nim verify-only を
  維持する。旧記録の `ci/test_plonky3_fresh_consumer_web.sh`（headless Chromium で
  real WASM prove/verify）は historical / superseded であり、現在のテスト経路
  ではない。`ci/test_plonky3_external_git_consumer.sh <full-sha>` は公開 Git commit
  からの再現性を検査する。
- `ci/test_plonky3_framework_boundary.sh` は library package、feature graph、
  non-test source、標準 archive、release manifest、Nim install tree / clean
  Nimble install inventory を fail-closed で監査する。旧 Nim API の module /
  type / define / example import は install tree から、example 所有の raw 宣言と
  archive link は `examples/plonky3-external-air/nim` から検査する。
- `ci/test_plonky3_removed_nim_api.sh` は旧 module / 3 型 / 旧 define の不存在、
  generic / example provider の正の compile、missing archive の fail closed、
  verify-only の prove hook / symbol 不在を compile-negative/positive で検査する。
- 実行結果と未確定項目は
  [ADR-0109](adr/ADR-0109-plonky3-air-framework-ownership.md) の Verification
  status に記録する。実行していない検証を成功扱いしない。
- 決定の詳細は
  [ADR-0108](adr/ADR-0108-plonky3-air-framework-boundary.md) と
  [ADR-0109](adr/ADR-0109-plonky3-air-framework-ownership.md) を参照する。
