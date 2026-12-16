# Zakura codec / raw FFI hardening (T07)

対象: ブランチ 122 の T07a–d（codec / raw FFI / malformed corpus）。
変更対象は `rustcrypto-ffi/src/zakura/{codec,ffi}.rs`、
`rustcrypto-ffi/tests/zakura_codec_props.rs`、
`rustcrypto-ffi/tests/zakura_ffi_hardening.rs` と本ドキュメント。
profile 1 / codec version 1 / 既存 wire format / C ABI status 番号 /
false と exception の区別は変更していない。§1–§6 は T07 時点の基準記録（当時 circuit ID
1–11）であり、現行 12 回路・T13–T20 の追補は §7（T14 transcript 完全消費）および
[`zakura-evidence-122.md`](zakura-evidence-122.md) §10 を参照する。
`external.rs` は担当外のため変更していないが、可視範囲の raw helper 意味
（入力 cap → NULL+長さ → 0 長、size query / short cap / out_len）を確認した。

## 1. 固定 corpus と再現条件

外部 fuzz dependency や JS runner は追加していない。すべて Rust の
integration test 内で固定 seed の xorshift64 により決定的に再現する。
秘密 witness は corpus に含めない（proof payload / public instances /
公開 params artifact のみ）。

| corpus | seed | 回数 / 範囲 | ファイル |
|---|---|---|---|
| random bytes no-panic | `0x2A6F_5E1D_9C83_47B1` | 20,000 回、長さ 0..=512 | `tests/zakura_codec_props.rs` |
| structured mutation (proof/instances) | `0xC0FF_EE00_1234_5678` | 4,000 回 | `tests/zakura_codec_props.rs` |
| structured envelope boundary corpus | `0x7A61_6B75_7261_3132` | 2,000 回 + 全 truncation 境界 | `tests/zakura_codec_props.rs` |
| params artifact corpus | 固定公開 `k=8` 正規 artifact | 全 truncation 境界 + header/body/rehash ケース | `tests/zakura_codec_props.rs` |
| raw FFI contract | 固定入力（乱数なし） | 6 tests（prover/verify-only で 1 test 差替） | `tests/zakura_ffi_hardening.rs` |

structured corpus が扱う入力:
proof / instances の magic・version・profile・circuit・circuit version・k・
length / column_count / value_count の境界値（`0`, `1`, `MIN_K-1`, `MIN_K`,
`MAX_K`, `MAX_K+1`, `MAX_PROOF_LEN+1`, `MAX_INSTANCE_*+1`, `u32::MAX`,
`0x8000_0000`）、全 truncation 境界、trailing bytes、非 canonical `Fp`
（modulus、`p-1`（canonical）、`0xff`）、複数列の合計値数超過。
params artifact は正規 `registry::params_artifact(8)` をもとに、全
truncation、各 header field（format/profile/derivation/upstream/k/body_len）、
body SHA-256 改ざん、body point 改変＋body hash / self digest 再計算、
embedded k 不一致＋hash 再計算を検証する。非正規 generator artifact は
pinned canonical digest 照合で curve decode 前に `InvalidCircuitData` になる。
`p-1` は canonical として round-trip し、`p` と `0xff` は
`InvalidFieldElement` で拒否する（`p = 0x4000...224698fc094cf91b992d30ed00000001`）。

## 2. T07a audit matrix

### 2.1 codec.rs

| 対象 | 検査 / 変更 | 失敗時 status（既存契約） |
|---|---|---|
| proof header | magic 8B、version=`CODEC_VERSION`、profile=`1`、circuit/version u32、k は `MIN_K..=MAX_K` を検査 | magic/version/profile/k 不正は `InvalidProofFormat` / `VersionMismatch` / `UnsupportedProfile` / `InvalidParameter` |
| proof length | `u32` を `usize::try_from`、`MAX_PROOF_LEN` cap を `take` 前に検査 | 上限超過 `ResourceLimit`、truncation `InvalidLength` |
| proof EOF | `reader.is_empty()` 必須。declared length と実長の不一致は trailing/truncation として拒否 | trailing `InvalidProofFormat`、不足 `InvalidLength` |
| instances header/count | header は proof と同じ。`column_count`/`value_count` は `usize::try_from` 後、`MAX_INSTANCE_COLUMNS` / `MAX_INSTANCE_VALUES` cap を `try_reserve_exact`・field decode より前に検査 | 上限超過 `InvalidPublicInputCount`、reserve 失敗 `ResourceLimit` |
| instances total/offset | 列合計値数は `checked_add`、各 `Reader::take` は `offset.checked_add(len)` と `get(..end)` | 合計超過 `InvalidPublicInputCount`、offset 異常/truncation `InvalidLength` |
| canonical field | 32B 固定 big-endian、`Fp::from_repr` で modulus 以上を拒否 | 長さ不正 `InvalidLength`、非 canonical `InvalidFieldElement` |
| instances EOF | 全列・全 field 読み切り後 `reader.is_empty()` 必須 | trailing `InvalidPublicInputCount` |
| params artifact header | 入力長 `<= MAX_PARAMS_ARTIFACT_LEN` かつ `>= HEADER_LEN`、magic/format/profile/derivation/upstream/k を厳密一致。`body_len` は `usize::try_from` 後に `params_artifact_body_len(k)` と一致、`header+body` は `checked_add`、hash 32B、`digest_eq`、embedded k は `body.get(..4)` | すべて `InvalidCircuitData`（k 範囲外のみ `InvalidParameter`） |
| params body decode | registry 側で canonical pinned digest を curve decode 前に照合し、`Params::read` 後 canonical 再 serialize 一致を確認（変更なし） | `InvalidCircuitData` |
| 共通 panic 回避 | `Reader::take`/`u32`、`decode_u64_le` の `expect`/直接 index を除去。encoding 側 capacity は既存の checked add/mul + `try_reserve_exact` を維持 | 既存 status 維持 |

`encode_proof` / `encode_instances` は proof/instance の長さ・列数・合計値を
checked arithmetic と `try_reserve_exact` で処理し、既存 wire bytes を変更しない。

### 2.2 ffi.rs raw C ABI

| 入口 / helper | 契約 |
|---|---|
| `read_input(ptr,len,max)` | まず `len > max` を `INVALID_LENGTH`、次に `len == 0` を NULL でも空 slice として受理、最後に `ptr == NULL` を `NULL_INPUT_WITH_DATA`。長さ 0 / エラー時は pointer を dereference しない |
| `write_output(out,cap,data,out_len)` | `out_len == NULL` は `NULL_OUTPUT`（何も書かない）。`*out_len = required` を設定後、`out == NULL` は size query として `NULL_OUTPUT`、`cap < required` は `OUTPUT_TOO_SHORT` で buffer 未変更、成功時は required bytes のみコピーし tail canary 不変。処理エラー時は `write_output` 未到達なので `out_len` / output とも不変 |
| `prove` | `proof_len == NULL` → `NULL_OUTPUT`。`proof_out == NULL` は prover を動かさず `MAX_PROOF_LEN + 64` を返す sizing 契約を維持（external adapter と同じ）。`witness`/`instances` は `MAX_WITNESS_LEN` / `MAX_INSTANCE_VALUES*FIELD_LEN+64` で cap |
| `verify` / `verify_pinned` / `verify_bool` | `verify` は valid `OK`、syntactically valid だが暗号学的 invalid proof は `VERIFICATION_FAILED (8)`、malformed は例外 status。`verify_bool` は valid=1 / invalid=0 / error=負の同 status。`verify_pinned` は digest 不一致 `INVALID_VERIFYING_KEY (23)` |
| `params_artifact*` | 生成/validate は `write_output` の size query / short / exact / out_len NULL 契約。validate は `out_digest` NULL で必要長 32 を設定、load は expected digest 長 32 と NULL+長さを既存順で検査 |
| `encode_instances` | `expected * FIELD_LEN` を `checked_mul`、`Vec` は `try_reserve_exact` で `RESOURCE_LIMIT`、非 canonical field は `INVALID_FIELD_ELEMENT`。out_len/output 契約は `write_output` 共通 |
| helpers | `field_reencode` / `cubic_output` / `u64_to_field` / `u128_to_field` / `field_to_u64` は NULL+長さ・長さ不正・NULL output・canary を検証。`field_to_u64` は valid input + NULL output を誤って `INVALID_LENGTH` にしていたため `NULL_OUTPUT (1)` に統一（長さ不正は従来どおり `INVALID_LENGTH`）。`arbitrary_merkle_root` の depth は `usize::try_from` |
| panic guard | 全 C ABI 入口の `catch_unwind(AssertUnwindSafe(...))` を維持。`cfg(test)` の params 生成 panic 注入（`k=15` cold miss）で `rustcrypto_zakura_prepare` が `RUSTCRYPTO_ERR_PANIC (-1)` を返し `handle_out` sentinel を変更しないことを unit test で回帰。test-only hook は製品 export に含めない |
| blob cap 定数 | `MAX_PROOF_LEN+64` / `MAX_INSTANCE_VALUES*FIELD_LEN+64` を const の `checked_add`/`checked_mul` match で評価。32-bit target でも静的に表現可能な値に収まる |

## 3. wasm32 checked arithmetic と S2

- `usize` が 32-bit の wasm32 でも全 u32→usize 変換は
  `usize::try_from` を使用し、失敗時は対象 decoder の既存 status に写像する
  （proof `ResourceLimit`、instances `InvalidPublicInputCount`、params
  `InvalidCircuitData`）。
- 入力由来の加算・乗算は codec の `Reader::take`/`checked_add`、instances の
  `checked_add`、params の `checked_add`/`checked_mul`、FFI の
  `checked_mul`/`checked_add` で行う。上限 cap は allocation / decode 前に
  検査し、`u32::MAX` や `MAX+1` でも overflow や巨大 allocation を起こさず
  既存 status で拒否する。
- `params_artifact_body_len(k)` は `k` を `MIN_K..=MAX_K` に制限してから
  `checked_shl` / `checked_mul` / `checked_add` を使う。k=15 の最大本文長は
  wasm32 の `usize` に収まり、`MAX_PARAMS_ARTIFACT_LEN` も 32-bit 内。
- 既存 profile / header / wire bytes は不変。wasm32-unknown-unknown と
  wasm32-wasip1 の `cargo check --locked --no-default-features --features zakura`
  は成功（実行保証ではない。S3 は build compatibility のみ）。
- S2（同一 Nim suite の Wasmer 実行）の結果は本ドキュメント末尾の検証記録に
  記載する。Rust の raw FFI / codec 負例は S1 の Rust テストで検証し、Nim
  公開 API 側の負例 suite は担当エージェントの Native/WASI 結果と合わせて
  確認する。

## 4. 既存 status / false-vs-exception mapping

数値は既存 `src/status.rs` のまま。新規 status は追加していない。

| status | 値 | 主な条件（今回の hardening を含む） |
|---|---:|---|
| `RUSTCRYPTO_OK` | 0 | 成功 |
| `NULL_OUTPUT` | 1 | output/out_len NULL、size query（params artifact / prove 等） |
| `OUTPUT_TOO_SHORT` | 2 | capacity < required（buffer 未変更、`*out_len=required`） |
| `NULL_INPUT_WITH_DATA` | 3 | pointer NULL かつ len > 0 |
| `VERIFICATION_FAILED` | 8 | syntactically valid だが invalid な proof（false 契約） |
| `INVALID_LENGTH` | 9 | 長さ不正、truncation、input cap 超過、固定長不一致 |
| `INVALID_PARAMETER` | 15 | k 範囲外、未知 handle、不正 digest kind、header k 不正、load pin 不一致 |
| `RANDOM_FAILED` | 19 | OS entropy 失敗（変更なし） |
| `INVALID_FIELD_ELEMENT` | 20 | 非 canonical / modulus 以上の `Fp`、u64 非収容 |
| `INVALID_PROOF_FORMAT` | 22 | proof magic 不一致、trailing bytes |
| `INVALID_VERIFYING_KEY` | 23 | pinned VK digest 不一致 |
| `INVALID_PUBLIC_INPUT_COUNT` | 24 | instances magic/shape/count/trailing/合計超過 |
| `INVALID_CIRCUIT_DATA` | 25 | params artifact header/body hash/embedded k/canonicality、未知 circuit、非 generator artifact |
| `INVALID_WITNESS` | 26 | witness / encode values 長不一致、proving 失敗 |
| `UNSUPPORTED_PROFILE` | 27 | profile 不一致、verify-only の prove |
| `RESOURCE_LIMIT` | 28 | proof/header 長上限超過、reserve 失敗、handle 上限 |
| `VERSION_MISMATCH` | 32 | codec version、header binding（circuit/version/k）不一致 |
| `PANIC` | -1 | `catch_unwind` 捕捉、内部 lock 失敗 |

`decode_field` 非 canonical と instances 非 canonical は `20`、proof
decoder の magic/trailing は `22`、instances decoder の magic/count/trailing
は `24` を維持する。`parse_proof`/`parse_instances` の header `k` が
global `MIN_K..=MAX_K` 外の場合は `15 InvalidParameter` で拒否する
（profile 固有の `min_k` 検査は従来どおり registry の `profile.validate_k`）。

## 5. 検証記録（2026-12-16）

環境: Linux x86_64、rustc 1.99.1、固定 `Cargo.lock`、WASM toolchain は
コンテナ内の固定パス。S2 は `WASI_SDK_PATH=/tmp/opencode/wasi-sdk`,
`WASMER=/tmp/opencode/wasmer-extract/bin/wasmer` (wasmer 7.6.0)。

- `cargo test --locked --release --no-default-features --features zakura --lib zakura::codec`
  → 7 passed, 0 failed。
- `cargo test --locked --release --no-default-features --features zakura --lib zakura::`
  → 111 passed, 0 failed, 1 ignored（既存 fixture regeneration helper）。
- `cargo test --locked --no-default-features --features zakura --test zakura_codec_props --test zakura_ffi_hardening`
  → 7 passed (codec_props) + 6 passed (ffi_hardening), 0 failed。
- `cargo test --locked --release --no-default-features --features zakura-verify-only --lib zakura::`
  → 88 passed, 0 failed。
- `cargo test --locked --no-default-features --features zakura-verify-only --test zakura_codec_props --test zakura_ffi_hardening`
  → 7 passed + 6 passed, 0 failed（prove サイズ契約 test は verify-only 用 rejection test に cfg 差替）。
- `cargo check --locked --target wasm32-unknown-unknown --no-default-features --features zakura`
  → 成功（S3 build-only、実行なし）。
- `cargo check --locked --target wasm32-wasip1 --no-default-features --features zakura`
  → 成功（S3 相当の build check）。
- S2 WASI suite: 実行結果は下記（コマンドは
  `WASI_SDK_PATH=/tmp/opencode/wasi-sdk WASMER=/tmp/opencode/wasmer-extract/bin/wasmer bash ci/test_wasi.sh --source tests/wasi/zakura_suite.nim --features full,zakura --profile-label zakura --policy any --nim-define rustcryptoZakura`）。

S2 実行結果（2026-12-16、最終統合、上記コマンド）:
- wasm32-wasip1 の `full,zakura` archive build / split / manifest・checksum 検証 / vendor sync PASS。
- T05/T06 統合後の同一 Nim suite を Native/WASI 共通 12 tests で実行し、`test inventory: PASS target=wasi profile=zakura entry=zakura_suite cases=12`、
  `PASS custom: tests_executed=12 failures=0 wasmer_exit=0`、wasm 6,167,460 bytes を確認した
  （`WASI_SDK_PATH=/tmp/opencode/wasi-sdk`, `WASMER=/tmp/opencode/wasmer-extract/bin/wasmer`, Wasmer 7.6.0）。
- したがって wasm32 の checked arithmetic は Rust の codec/FFI unit・integration test、wasm32 target の
  `cargo check`、S2 実実行の共通 Nim suite で確認済みである。Rust 内部 corpus の全境界検証は S1 Rust テストで実施する。

## 6. 制限・主張しないこと

- 任意の無効 pointer、未 align pointer、解放済み pointer、caller の buffer
  aliasing はテストせず、dereference もしない。呼び出し側は有効な
  caller-owned buffer を渡す契約のまま。
- allocator の OOM abort や OS OOM は捕捉できない。`try_reserve_exact` を
  追加したのは FFI の decode vector 等の明示箇所のみで、upstream
  `Params::read` / keygen 等の内部 allocation abort は既存どおり捕捉不能。
- bounded deterministic corpus は安全性の証明ではなく回帰・no-panic の
  限定的検証。外部 fuzz runner / 長時間 fuzz / coverage 計測は実施していない。
- corpus は公開 proof/instances/params のみで秘密 witness を含まない。
- `external.rs` の adapter 実装自体は担当外で未変更。共通 helper が別実装の
  ため、external 側の codec 利用は既存の `codec.rs` / `registry.rs` 経由で
  同じ検査を受けるが、external 独自 FFI helper の別途 audit は別タスク。
- upstream canonical VK/PK codec 不在など既存 production blocker は維持。

## 7. T14 追補: proof transcript payload の完全消費 / canonical framing（2026-12-16）

T07 の envelope codec / raw FFI hardening に加え、T14 で proof **内部 transcript**
payload の canonical framing を検証する。

- `registry.rs` の `verify_with_prepared` / `verify_prepared_snapshot` /
  `verify_pinned_prepared_snapshot` と external / verify-only の共通 snapshot verifier は、
  upstream `verify_proof` が成功した後も reader が payload をすべて消費したことを
  `CountingReader` で確認する。upstream cryptographic verify success だけで成功扱いしない。
- 合成 fixture proof の内部 transcript 末尾に 1 byte を追加し、envelope の `proof_len`
  と全体長を正しく更新したケースでは `parse_proof` / `validateProof` は構文的に成功し得るが、
  actual `verify` / `verifyPinned` / typed external / raw FFI は **false / status 8**
  (`VERIFICATION_FAILED`) で拒否する。未変更の正規 proof は成功する。
- malformed envelope（magic/version/profile/circuit/k/length/truncation/trailing 等）は
  従来どおり `InvalidProofFormat` (22) / `InvalidLength` (9) / `InvalidPublicInputCount` (24) /
  `VersionMismatch` (32) 等の既存 status で拒否され、暗号学的 invalid proof の false /
  status 8 と区別される。`proof_validate` は envelope 構造のみを検査する API であり、
  内部 transcript の検証・完全消費は保証しない。
- 既存 proof wire/framing、VK pin、params pin、独立 public inputs、codec version は不変。
  built-in / external / verify-only、Nim Native/WASI、T06 interop 両方向で同じ規則を適用し、
  Rust lib / Nim prover 13 cases / verify-only 9 cases / interop 12 cases 各方向 /
  `descriptor_binding` 3 passed を回帰確認した。詳細は
  [`zakura-evidence-122.md`](zakura-evidence-122.md) §10、branch rule §27 を参照。
