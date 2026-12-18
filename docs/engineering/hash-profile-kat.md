# Hash profile KAT — schema と実行状態

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


> **0.4.0 breaking cutover（#129、2026-12-18）追補 / 履歴注記:** 本文の HP-1 / HP-2
> KAT・`light-poseidon` / Noir 定数・旧 `bn254-field-only` feature・327 passed 等は
> **Historical / superseded** である。HP-1（Poseidon/BN254）と HP-2（Poseidon2/BN254）
> は 0.4.0 で **REMOVED** され、旧 module / archive / C ABI / gadget / feature / define /
> asset は現行 tree に存在しない。現行の hash profile 正規候補は HP-4 Goldilocks /
> Plonky3（`Plonky3Backend[P]`、application sponge / Merkle / preimage、constraint
> AIR）と HP-3 Pasta / Zakura（`Zakura.poseidonPreimageDigest`、fixed arity 2）であり、
> HP-5 BLS12-381 は experimental / provisional である。現行の KAT / 新 API 検証結果は
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) と
> [hash-profiles.md](../hash-profiles.md) を参照する。旧 BN254 digest を新 profile へ
> 変換・cast・reduce・truncate・再解釈してはならない。

この文書は、[hash-profiles.md](../hash-profiles.md) の HashProfile ごとの
Known-Answer Test（KAT）の正規 schema、既存 vector の所在、negative test、
実行状態を記録する。

規範的な位置づけ:

- KAT は profile の **互換性契約** を固定する。暗号学的な安全性の証明ではない。
- native 実装と circuit/gadget が同じ入力・同じ profile で同じ出力を返すことを
  確認するために使う。ただし両者が同じバグを持つ可能性があるため、KAT の一致だけでは
  正しさを保証しない。
- 本作業では新しいテストを実行していない。**実行していないものを PASS と書かない。**
- 既存文書に記録された過去の測定は、本作業の実行結果ではない。新 profile の
  PASS として流用しない。

## 1. Canonical KAT schema

1 件の KAT は次の field を持つ。JSON 等で配布する場合も、この意味を固定する。

| field | 型 | 必須 | 意味 |
|---|---|---:|---|
| `profile_id` | integer | yes | [hash-profiles.md](../hash-profiles.md) の HashProfile ID（1..5）。field profile ID とは別 |
| `revision` | integer | yes | profile の revision。既存実装は `1` |
| `field` | string | yes | field 名（例: `bn254_fr`, `pasta_fp`, `bls12_381_scalar`, `goldilocks`） |
| `domain` | string or null | yes | domain separation の識別子。domain なしは `null` または空文字で明示する。暗黙の default を作らない |
| `arity` | integer | yes | 入力 field 要素数。可変長 framing の場合は message length と framing を別 field に記録する |
| `input_hex` | string | yes | canonical field encoding を連結した hex。要素の区切り・endianness・長さを profile で固定する。大文字小文字は lowercase に正規化する |
| `output_hex` | string | yes | canonical digest encoding の hex。固定長。profile の出力長と一致しなければならない |
| `upstream_origin` | string | yes | vector の生成元（upstream repo/tag/commit、仕様、独立実装、differential test の相手）。自己生成の場合は `self-generated` と明記する |
| `field_profile_id` | integer | no | 入力の field profile ID（1..4）。`field` と矛盾してはならない |
| `encoding` | string | no | 要素 encoding（例: `be32`, `le8`）。`field_profile_id` から導ける場合も明記してよい |
| `message_len` | integer | no | sponge の全 message field 数。arity と block framing が異なる profile で必要 |
| `notes` | string | no | 既知の制約、未確認事項、negative test の別 |

例（HP-1 の既知 vector。値は既存 test のもの）:

```json
{
  "profile_id": 1,
  "revision": 1,
  "field": "bn254_fr",
  "field_profile_id": 1,
  "encoding": "be32",
  "domain": null,
  "arity": 2,
  "input_hex": "01010101010101010101010101010101010101010101010101010101010101010202020202020202020202020202020202020202020202020202020202020202",
  "output_hex": "0d54e1938f8a8c1c7deb5e0355f26319207b84fe9ca2ce1b26e735c829821990",
  "upstream_origin": "light-poseidon 0.4.1 README vector (bn254_x5)",
  "notes": "Rust src/poseidon.rs and Nim tests/algorithm/test_poseidon.nim"
}
```

例（HP-2 の length IV / framing を固定する場合）:

```json
{
  "profile_id": 2,
  "revision": 1,
  "field": "bn254_fr",
  "field_profile_id": 1,
  "encoding": "be32",
  "domain": null,
  "arity": 3,
  "message_len": 3,
  "input_hex": "000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000003",
  "output_hex": "23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8",
  "upstream_origin": "Noir v1.0.0-beta.22 / Barretenberg constants; existing repo KAT",
  "notes": "Noir sponge: final permutation is skipped for a non-zero multiple of rate 3"
}
```

正規化規則:

- `input_hex` は field 要素の canonical encoding を **入力順に連結** する。
  要素間に区切り文字を入れない。要素長は profile/field から決まる。
- `output_hex` は digest の canonical encoding。HP-1/2/3 は 32B BE、
  HP-4 は 4 × 8B LE の連結（32B）。
- `domain` は profile の内部 framing と混同しない。HP-2 の length IV は profile の
  framing であり、アプリ domain は `domain` で別に固定する。
- `upstream_origin` が `self-generated` の KAT は、実装の自己一致を示すだけで、
  独立した正しさの根拠にしない。

## 2. 既存 KAT の所在

| profile | 既存 vector / test の所在 | upstream origin | 実行状態（本作業） |
|---|---|---|---|
| HP-1 Poseidon BN254 | Rust `rustcrypto-ffi/src/poseidon.rs` の `matches_documented_light_poseidon_vector`。Nim `tests/algorithm/test_poseidon.nim`。入力 `[0x01 × 32, 0x02 × 32]`、出力 `0d54e1...1990` | `light-poseidon` 0.4.1 README vector（`bn254_x5`） | **PASS（native Rust / Nim / WASI / wasm32-unknown-unknown / field-only wasm32-wasip1）**: `cargo test --locked --lib` 327 passed、Nim 成功、`ci/test_poseidon1_wasm.sh` の各 smoke `ok` |
| HP-2 Poseidon2 BN254 | Rust `rustcrypto-ffi/src/poseidon2.rs` の permutation KAT と Noir sponge KAT（n = 0..7）。Nim `tests/algorithm/test_poseidon2.nim`、`test_poseidon2_umbrella.nim`。`ci/test_poseidon2_wasm.sh`、`ci/test_poseidon2_halo2_wasm.sh` | 既存 repo KAT。定数は `pso-poseidon` 0.5.0 / Noir `v1.0.0-beta.22`。独立 upstream vector との差分は未確認 | **PASS（native Rust / Nim / Halo2 unit / WASI / wasm32-unknown-unknown）**: full lib 327 passed、Nim 成功、`ci/test_poseidon2_wasm.sh` の Node WASI と WebAssembly で smoke `ok` |
| HP-3 Poseidon Pasta `P128Pow5T3` | Rust `rustcrypto-ffi/src/zakura/circuits.rs` の `poseidon_preimage_digest` と circuit test。Nim `tests/algorithm/test_zakura.nim` の preimage roundtrip。`Zakura.poseidonPreimageDigest`。`ci/test_zakura.sh` / `ci/test_zakura_isolation.sh` | upstream `P128Pow5T3` / `zakura-halo2-poseidon` 4.0.0。独立した固定 digest vector は本棚卸しでは特定していない | **PASS（native Rust / circuit / Nim）**: `ci/test_zakura.sh` で Rust 74+33+4+1、Nim `test_zakura.nim` 11/11、preimage prove/verify PASS。独立固定 digest vector は未確認 |
| HP-4 Poseidon2 Goldilocks | Rust `rustcrypto-ffi/src/plonky3/application_hash.rs` の `SPONGE_KATS` / Merkle KAT / constraint test。Nim `tests/algorithm/test_plonky3_app.nim` の恒久固定 KAT（`application hash fixed digests`）、`ci/test_plonky3*.sh` | Plonky3 p3 0.8.0 の `default_goldilocks_poseidon2_12` と application profile。KAT の一部は repo 内で固定。upstream differential の範囲は未確認 | **PASS（native Rust / AIR constraint / Nim / WASM / Browser Worker / PocketIC）**: application CI 20 PASS / 0 FAIL / 1 SKIP（external git consumer のみ SHA 未設定）。Nim 固定 digest KAT は fixture あり/なしで PASS |
| HP-5 BLS12-381 `Fr` hash | 既存 PoC の regression vector（独立 KAT ではない） | 独立第三者 KAT NOT FOUND | **現行 runtime unsupported**。ADR-0115 に従い公表仕様から独立参照 KAT を実装し、H1–H6 と並行して検証する。未実施は PASS としない。 |

補足:

- HP-1 の既知 vector は `light-poseidon` README 由来であり、本リポジトリの実装とは
  独立した来源である。ただし README vector が Poseidon の全 parameter を検証する
  わけではない。
- HP-2 の KAT は既存 repo の値であり、Noir/Barretenberg の独立実装との
  differential test を必須とする。定数の vendoring 元が同じでも、sponge framing の
  実装が独立であるとは限らない。
- HP-3 は circuit と native helper が同じ upstream permutation を使う。native と
  circuit の一致は確認できるが、同じバグを共有し得る。独立 vector が必要である。
- HP-4 は Plonky3 の permutation と application framing の両方を固定する。
  p3 の upstream test を本 wrapper の KAT と同一視しない。

## 3. Edge cases（必須 negative test）

すべて **reject** が正しい。受理して reduction・正規化しない。

| case | 入力例 | 期待 |
|---|---|---|
| zero | 0（canonical length） | accept（profile が zero を許す場合） |
| one | 1 | accept |
| `p - 1` | modulus - 1 | accept |
| `p` | modulus | reject（`INVALID_FIELD_ELEMENT`） |
| `p + 1` | modulus + 1 | reject（`INVALID_FIELD_ELEMENT`） |
| all-zero | 全 0 byte 列（canonical length） | profile の zero 入力として accept。ただし digest の all-zero を「空入力」と同一視しない |
| all-`0xff` | 全 `0xff` | reject（`>= p`） |
| wrong length | 31B / 33B（BN254）、7B / 9B（Goldilocks） | reject（`INVALID_LENGTH`） |
| trailing bytes | canonical + 余分 | reject（`INVALID_LENGTH`） |
| wrong endian | BN254 値を LE で渡す、Goldilocks 値を BE で渡す | reject（canonical でない）または別値として非canonical。profile を固定して検出する |
| wrong arity | HP-1 で 0 または 13、HP-2 で 13、HP-3 で 3 | reject（profile の arity 上限/固定 arity） |
| wrong domain | HP-4 の domain を 1 から 2 へ変える、アプリ domain tag を変える | digest が変わる。verifier は reject するか、別 statement として扱う |
| wrong profile | HP-1 の digest を HP-2 の入力に使う、field profile 1 の値を profile 2 で validate する | reject / cross-profile 非互換 |
| limb overflow | Goldilocks の 8B が `>= p`、複数 limb のうち 1 つが非canonical | reject |
| null pointer + non-zero length | C ABI | `NULL_INPUT_WITH_DATA` |
| unsupported profile | 未知の profile ID | `UNSUPPORTED_PROFILE`（fail closed） |

注意:

- 「all-zero 入力」と「空入力」は別である。HP-1 は空入力を受け付けない（1..12）。
  HP-2 は空入力（0）を受け付け、zero-state permutation の値を返す。
  HP-4 の sponge は空 message でも 1 padded block を処理する。profile ごとの
  framing を KAT に明記する。
- wrong domain は「同じ入力で別 digest」を確認する test であり、verifier が
  domain を外部から固定していることを前提にする。digest の一致だけを承認根拠に
  しない。
- wrong endian の値が偶然 `p` 未満になる場合がある。codec は「その profile の
  canonical encoding か」を判定する。producer/consumer は profile ID と encoding を
  manifest で固定し、誤用を検出する。

## 4. Native / gadget / WASM の比較

同じ KAT を次の adapter で実行し、`profile_id` / `revision` / `field` / `domain` /
`arity` / `input_hex` / `output_hex` を共有する。

| adapter | 対象 | 備考 |
|---|---|---|
| native Rust | `poseidon.rs`、`poseidon2.rs`、`zakura`、`plonky3` | 基準実装 |
| Nim FFI | `PoseidonBn254`、`Poseidon2Bn254`、`Zakura.poseidonPreimageDigest`、`plonky3_app` | C ABI 経由 |
| circuit / gadget | `poseidon2_gadget.rs`、`poseidon2_halo2.rs`、`zakura` circuit、`plonky3` constraints | 同じ制約/定数か確認する |
| WASM | `ci/test_poseidon2_wasm.sh`、`ci/test_poseidon2_halo2_wasm.sh`、`ci/test_plonky3*.sh` | Node/WASI/Worker の区別を記録する |

**独立 vector / differential test の必須性**:

- native と gadget が同じ実装・同じ定数・同じ framing を共有する場合、両者が同じ
  バグを持つ可能性がある。両者の一致は「adapter の一致」であり、正しさの独立証明
  ではない。
- 次のいずれかを必須とする。
  1. upstream が独立に生成した KAT（仕様の reference implementation、別言語の
     実装、公式 test vector）。
  2. 独立実装との differential test（入力生成・比較方法・seed を記録）。
- 自己生成 vector だけの場合、`upstream_origin` に `self-generated` と書き、
  独立検証済みと表示しない。
- circuit の KAT は、witness 生成、public input binding、domain/arity の制約を
  含めて確認する。digest の値だけを比較して終わらない。

## 5. 実行状態（2026-12-10、Linux x86_64）

実行したコマンドと結果:

| command | result |
|---|---|
| `cd rustcrypto-ffi && cargo test --locked --lib` | **327 passed / 0 failed**（default `full`） |
| `cargo test --locked --no-default-features --features bn254-field-only --lib` | **42 passed / 0 failed** |
| `cargo test --locked --no-default-features --features plonky3 --lib plonky3` | **45 passed / 0 failed**（HP-4） |
| `cargo test --locked --features zakura --lib zakura` | **49 passed / 0 failed**（HP-3） |
| `cargo check --locked --lib --no-default-features --features bn254-field-only --target wasm32-unknown-unknown` | **成功**（compile check。実行 KAT ではない） |
| `nimble test -y` | **全 suite 成功**（HP-1/HP-2、Nim 全体） |
| `bash ci/test_field_profiles.sh` | **passed**（field profile edge case、manifest、archive、fresh consumer の symbol closure） |
| `cargo test --locked --test field_profile_boundaries` | **9 passed / 0 failed**（default / field-only の両方） |
| `bash ci/test_field_profiles_c_header.sh` | **passed**（C11/C++17 header、archive link、symbol closure） |
| `bash ci/test_zakura.sh` | **passed**（Rust 74/33/4/1、Nim 11/11、preimage prove/verify） |
| `bash ci/test_plonky3_application.sh` | **20 PASS / 0 FAIL / 1 SKIP**。Nim application / real Web Worker / PocketIC / WASM / fresh consumer を含む。SKIP は external Git consumer（`PLONKY3_EXTERNAL_GIT_SHA` 未設定） |
| `bash ci/test_plonky3_minimal_deps.sh` | **17 PASS / 0 FAIL / 0 SKIP**。tree 194 lines / 62 packages、web wasm 2.124 MiB |
| `bash ci/test_archive_split.sh` | **passed**（native / wasm manifests、consumer 3 種） |
| `bash ci/test_poseidon2_wasm.sh` | **passed**。native smoke `ok`、`wasm32-wasip1` Node WASI `ok`、`wasm32-unknown-unknown` WebAssembly `ok` |
| `bash ci/test_poseidon1_wasm.sh` | **passed**。HP-1 の native / Node WASI / WebAssembly / field-only wasm32-wasip1 KAT |

したがって:

- HP-1: **PASS（native Rust / Nim / WASI / wasm32-unknown-unknown）**。
- HP-2: **PASS（native Rust / Nim / Halo2 unit / WASI / wasm32-unknown-unknown）**。
- HP-3: **PASS（native Rust / circuit / Nim）**。WASM / browser / ICP は NOT RUN。
- HP-4: **PASS（native Rust / AIR constraint / Nim / WASM / Browser Worker / PocketIC）**。
- HP-5: **unsupported（KAT なし）**。
- cross-profile / wrong endian / wrong length / unknown profile: **PASS**（Rust 7 tests + Nim 12 tests + fresh consumer）。
- fuzz / resource exhaustion: **NOT RUN**。
- macOS arm64 / ICP / mobile / browser Worker: **NOT MEASURED**。

`ci/test_poseidon2_wasm.sh` は HP-2 の native / WASI / `wasm32-unknown-unknown`
runtime KAT を実行済みである。既存の CI script や過去の文書の「pass」を、
実行していない target の結果として流用しない。

## 6. 再実行時のコマンド（参考）

リポジトリの既存 script の引数と prerequisites を先に確認する。以下は雛形であり、
実行していない。

```sh
git rev-parse HEAD

cd rustcrypto-ffi
cargo test --locked --lib poseidon
cargo test --locked --lib poseidon2
cargo test --locked --lib zakura
cargo test --locked --lib plonky3

cd ..
nimble test -y

bash ci/test_poseidon2_wasm.sh
bash ci/test_poseidon2_halo2_wasm.sh
bash ci/test_plonky3.sh
bash ci/test_plonky3_framework_boundary.sh
bash ci/test_plonky3_minimal_deps.sh
bash ci/test_zakura_isolation.sh
```

新 field profile の C ABI KAT は、`bn254_field` / `field_profile` の Rust unit
test（7 tests）、Nim unit test（12 + 6 tests）、`ci/test_field_profiles.sh` の
fresh consumer で実行済みである。詳細は §5 を参照する。

## 7. 関連

- [ADR-0111](../adr/ADR-0111-bn254-field-only-and-hash-profiles.md)
- [hash-profiles.md](../hash-profiles.md)
- [field-profiles.md](../field-profiles.md)
- [migration-bn254-field-profiles.md](../migration-bn254-field-profiles.md)
- [bn254-field-hash-inventory.md](bn254-field-hash-inventory.md)
- [poseidon-bn254.md](../poseidon-bn254.md)
- [poseidon2-bn254.md](../poseidon2-bn254.md)
