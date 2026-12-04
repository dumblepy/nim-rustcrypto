# Plonky3 transparent STARK（experimental）

- Profile id: `0x50330001`
- Revision: `1`
- Cargo feature: `plonky3`
- Verify-only feature: `plonky3-verify-only`
- 状態: **experimental / 未監査 / mainnet 資産用途で default enable しない**

Plonky3 0.8.0 の `p3-uni-stark` と `p3-fri::HidingFriPcs` を使う透明 STARK。
Trusted setup、SRS、秘密 PK は不要。既存の Groth16 / PLONK / Halo2 /
Plonky2 / Poseidon / Bulletproofs とは別 profile・別 namespace で、
wire format の互換性はない。

設計判断と security の根拠は
[ADR-0091](adr/ADR-0091-plonky3.md)、実測は
[benchmarks-plonky3](engineering/benchmarks-plonky3.md) を参照。

## 1. 固定パラメータ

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

## 2. 登録 AIR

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

## 4. Rust API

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

## 5. C ABI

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

## 6. Nim API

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
nimble buildRustFfiLocal   # 標準 bundle を復元・同期（plonky3 bundle は別 profile）
nim c -r --path:src \
  -d:rustcryptoPlonky3 \
  -d:rustCryptoProfile=plonky3 \
  tests/algorithm/test_plonky3.nim
```

`-d:rustCryptoProfile=plonky3` は `dist/linux-x86_64/plonky3/`（または
vendor/cache の同名 profile）を解決する。旧 `-d:rustCryptoPlonky3Archive` は
移行エラーになる。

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
| 登録 AIR | DepositLike `3/1`（public 17、witness 48 B、width 1,518）、Spend `4/1`（public 27、witness 2,210 B、width 1,684） |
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

### 8.1 配布

```sh
# prover（linux-x86_64 の例）
bash ci/build_plonky3_application_bundle.sh linux-x86_64 prover
# verify-only（prove symbol を含めない）
bash ci/build_plonky3_application_bundle.sh linux-x86_64 verify-only
```

- archive id は `plonky3_app`、成果物は
  `rustcrypto-ffi/dist/<target>/<profile>/librust_crypto_ffi_plonky3_app.a`。
- profile ディレクトリは prover が `plonky3-app`、verify-only が
  `plonky3-app-verify-only`。
- 集約 `.a` は作らない。Nim は manifest 経由で `plonky3_app` + `sha256` +
  `common` を同一 bundle から解決する。
- 標準 bundle（`nimble buildRustFfiLocal` が復元するもの）にこの archive が
  自動で含まれると仮定しない。

### 8.2 Nim

目標とする最小利用は次の形。ただし 2026-12-01 時点で高レベル module
`src/rustcrypto/algorithm/plonky3_app.nim` は未提供で、`-d:rustcryptoPlonky3App`
を解釈するコードもない。CI は `tests/algorithm/test_plonky3_app.nim` が存在する
場合だけこの形で実行する（現状は SKIP）。

```nim
import rustcrypto/algorithm/plonky3_app

# air 3 = DepositLike、air 4 = Spend、revision は 1。
# expected public はアプリ側で独立に構築する（4/8 固定の旧 API は使わない）。
let proof = Plonky3App.prove(air = 3, revision = 1, witness, expected)
doAssert Plonky3App.verify(air = 3, revision = 1, proof, expected)
```

型名・メソッド名は module 実装時に確定する仮のもので、現時点のコードには存在しない。

ビルド profile は用途で分ける。

```sh
# verify-only canister / consumer
nim c --path:src \
  -d:rustcryptoPlonky3App \
  -d:rustCryptoProfile=plonky3-app-verify-only \
  your_verifier.nim
```

現時点で実際に動く Nim 側の例は raw link のみ:

```nim
import rustcrypto/algorithm/ffi/link
import rustcrypto/algorithm/ffi/sha256

linkRustCryptoArchive("plonky3_app")

proc verifyRaw(air, revision: uint32,
    proof: ptr uint8, proofLen: csize_t,
    expected: ptr uint8, expectedLen: csize_t): cint
  {.cdecl, importc: "rustcrypto_plonky3_app_verify".}
```

`examples/plonky3-nim-ic-verifier/canister.nim` がこの形で freestanding
canister を実装している。高レベル API の追加は別タスク。

### 8.3 Browser / ICP の入口

| 用途 | 入口 |
|---|---|
| wasm-bindgen adapter | `examples/plonky3-external-air-wasm/src/lib.rs`（`inspect`/`limits`/`prove`/`verify`/`sponge`/`merkle`） |
| Worker client | `web/plonky3-external-air/client.mjs`、`worker.mjs` |
| 実 Chromium smoke | `bash ci/test_plonky3_application_web.sh <dir>`（Playwright） |
| Rust verify-only canister | `examples/plonky3-external-air-ic-verifier/canister.rs` |
| Nim verify-only canister | `examples/plonky3-nim-ic-verifier/canister.nim` |
| PocketIC smoke | `bash ci/test_plonky3_application_ic.sh <dir>`、`web/plonky3-ic/smoke.cjs` |
| 一括 regression | `bash ci/test_plonky3_application.sh <dir>` |

Worker は witness を transfer で受け取り、prove 後に JS 側を 0 で埋める。
`inspect` の manifest は利用側で SHA-256 を承認値に固定する。Browser で生成した
proof は native verifier（`examples/plonky3-external-air-wasm/examples/verify.rs`）
でも確認する。

### 8.4 本番利用の禁止

この profile は experimental であり、独立監査、full-ZK の評価、union bound/
multi-target の評価、実 Chromium と PocketIC の記録、Wallet 実 6 AIR と台帳 E2E
が揃っていない。**本番資産用途で enable してはならない**。自動 fallback
（非 hiding / Groth16 / IPA 等）も行わない。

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
  raw FFI は低水準用途に限定し、通常のアプリコードは typed API を使う。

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
- `ci/test_plonky3.sh` と `ci/test_plonky3_application.sh` は PASS し、
  実 Chromium Worker と PocketIC verify-only（`status=0`）、fresh consumer、
  bundle tamper を含む。WASM は 2.703 MiB（4 MiB budget 内）である。
- 変更前 artifact が残っていないため WASM サイズの厳密 A/B は未実施である。
  独立監査、full-ZK、総合 128-bit union bound、Wallet 実台帳 E2E も未実施で
  あり、実行していない検証を成功扱いしない。
- 上記のテスト件数・CI 結果は Branch 103 時点の履歴であり、Branch 107 の
  identity cutover 後に再実行した結果ではない。cutover 後の release gate は
  [application release](engineering/plonky3-application-release.md) §4 と
  [ADR-0107](adr/ADR-0107-plonky3-application-profile-r1-cutover.md) に従う。
