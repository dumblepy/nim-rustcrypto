# Plonky3 採用可否レビュー（Branch 91, experimental）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


- 対象: profile `0x50330001` revision `1`、`af78b7f` + 未コミット差分（2026-11-29）
- 関連: `docs/adr/ADR-0091-plonky3.md`、`docs/plonky3.md`、
  `docs/engineering/benchmarks-plonky3.md`、
  `docs/engineering/plonky3-constraint-coverage.md`
- 本メモの位置づけ: 実装済み範囲の**内部レビュー記録**。独立監査ではなく、
  本番採用の承認でもない。

## 1. 判定

**experimental として保持する。本番資産用途には採用しない。**

| 項目 | 判定 |
|---|---|
| 実装の有無 | 9 AIR の透明 STARK prove/verify、C ABI、Nim、native/WASI/wasm32 build は動作。`check_constraints` 直接テスト 7 件あり |
| default archive への搭載 | しない（`plonky3` は optional feature） |
| mainnet 資産用途 | 不可（experimental。本 branch の受け入れ対象外） |
| full-ZK の主張 | しない（hiding PCS の動作確認のみ） |
| 既存方式との互換性 | なし（別 profile・別 wire・別 namespace） |
| 採用の条件 | 試験利用に限定し、§7 の引き渡し条件を満たすこと |

## 2. 固定 profile と security

| 項目 | 固定値 | 根拠 |
|---|---|---|
| profile id / revision | `0x50330001` / `1` | `profile.rs:11`–`13` |
| base field | Goldilocks `p = 2^64 − 2^32 + 1` | `profile.rs:27`、`111`–`119` |
| challenge field | degree-5 binomial extension（320-bit） | `profile.rs:30`–`31` |
| hash | Poseidon2 width 12、rate 8、capacity 4 | `profile.rs:34`–`36` |
| app digest | 4 elements = 256-bit | `profile.rs:38` |
| PCS / MMCS | `HidingFriPcs` / `MerkleTreeHidingMmcs` salt 4 | `config.rs:29`–`43` |
| FRI | log_blowup 5、48 queries、max log arity 1（arity 2） | `profile.rs:57`–`60` |
| grinding | query 16 / batch 16 / OOD 16 bits | `profile.rs:61`–`64` |
| hiding | random codewords 5、salt 4 | `profile.rs:66`–`68` |
| trace | 128 rows、committed degree 8、上限 2^14 rows | `profile.rs:75`–`80` |
| proof cap | 1 MiB | `profile.rs:84` |
| RNG | native/WASI/Node は OS/Web Crypto CSPRNG、verifier は entropy 不要 | `config.rs:120`、`158` |

### 128-bit collision cap の注意

- `p3-security` の proven analysis は登録 9 AIR すべてで 128-bit
  （commitment collision cap）を返す（`security.rs:81`–`84`、テスト
  `security.rs:101`–`126`）。**128-bit を超える余裕はない。**
- これは 256-bit digest の birthday bound と一致する。digest を増やす場合は
  profile revision を上げる必要がある（`ADR-0091:78`–`85`）。
- upstream の proven report は複数 commitment/opening の厳密な union bound を
  追加では課していない。同等の bound を適用すると数 bit 下がり得る。
  したがって「128-bit を余裕を持って達成」とは主張しない。
- parameter を caller が下げる経路はない（`profile.rs` の定数のみ）。

## 3. 実装済み API / wire

### 3.1 登録 AIR（9 件）

| id | 名称 | width | public | witness bytes | 実装 |
|---:|---|---:|---:|---:|---|
| 1 | Poseidon2 preimage | 372 | 4 | 64 | `air.rs:212` |
| 2 | Merkle path 1（1 lane 最適化） | 381 | 4 | 1,060 | `merkle1.rs:35` |
| 3 | Merkle path 2（2 lane） | 762 | 4 | 2,120 | `merkle.rs:56` |
| 4 | composite（Merkle2 + u128） | 1,476 | 8 | 1,077 | `composite.rs:79` |
| 5 | u128 gadget | 714 | 4 | 49 | `gadget.rs:250` |
| 6 | u64 checked add | 221 | 4 | 16 | `uint.rs:638` |
| 7 | u80 checked add | 275 | 4 | 20 | `uint.rs:687` |
| 8 | secret hash chain（8 permutations） | 372 | 4 | 64 | `chain.rs:46` |
| 9 | u64 checked sub（underflow） | 221 | 4 | 16 | `uint.rs:738` |

未知の id / revision は decode 前に拒否する（`registry.rs:204`–`222`）。
id 2 と id 3 は**別 AIR**で、envelope の AIR id も別。1-path 用の短縮
witness は id 2 が提供し、id 3 の 2,120 bytes witness とは互換でない。
相互 relabel はできない（`e2e_tests.rs:435`）。

witness schema は AIR ごとに固定（`registry.rs:117`–`202`）:
id 2 = leaf 32 + path 1,024 + direction 4、id 3 = leaf 2 + path 2 + direction 2、
id 8 = initial rate 64、id 6/9 = x/b 各 8、id 7 = x/b 各 10。

### 3.2 Rust API

| API | 用途 | 根拠 |
|---|---|---|
| `prove_with_os_entropy` | 本番経路。entropy 失敗は `RandomFailed` で fail closed | `registry.rs:615` |
| `prove_with_seed` | fixture/テスト専用 | `registry.rs:629` |
| `verify_proof` | 独立 expected public values を必須にする | `registry.rs:670` |
| `validate_proof_bytes` / `validate_public_bytes` | 構造検査のみ。暗号検証成功ではない | `registry.rs:682`、`689` |

verify は width から proven security を再計算し、128-bit 未満なら拒否する
（`registry.rs:648`–`650`）。

### 3.3 C ABI

| symbol | 備考 |
|---|---|
| `rustcrypto_plonky3_prove` | caller-owned buffer。`plonky3-verify-only` では export しない |
| `rustcrypto_plonky3_verify` | public envelope を expected として要求 |
| `rustcrypto_plonky3_proof_validate` | 構造検査のみ |
| `rustcrypto_plonky3_public_values_validate` | 構造検査のみ |
| `rustcrypto_plonky3_profile_id` / `_profile_revision` / `_max_proof_len` | 定数返却 |

- null + 非 zero length は `NULL_INPUT_WITH_DATA`、output null は
  `NULL_OUTPUT`、容量不足は `OUTPUT_TOO_SHORT`（`ffi.rs:26`–`31`、
  `94`–`121`）。
- Rust panic は `catch_unwind` で `PANIC` に変換（`ffi.rs:26`–`31`）。
- native は `nm`、wasm は `llvm-nm` で verify-only archive の symbol を監査する
  （`ci/test_plonky3.sh` の archive / symbol audit ステップ）。wasm verify-only に `prove` がなく
  `verify` があることを CI で確認する。

### 3.4 Nim API

`src/rustcrypto/algorithm/plonky3.nim`:

| API | 備考 |
|---|---|
| `Plonky3Stark.prove` / `verify` | OS entropy。verify は暗号検証失敗のみ `false` |
| `validateProof` / `validatePublicValues` | 構造検査。bool のみ返す |
| `encodePublicValues` | `RCP3PUB1` envelope を構築。`>= p` と個数不一致を拒否 |
| `maxProofLen` | 1 MiB |

- AIR 定数は 9 件すべて公開（`plonky3.nim:28`–`48`）。`publicValueCount` は
  id 4 のみ 8、他は 4。
- id 2 を id 3 に正規化する処理はない。Nim からも id 2/3 は別物として扱う。
- Nim テストは P0 verify、P1 u128 prove/verify に加え、u64（id 6）と
  u80（id 7）を C ABI 経由で prove/verify する
  （`tests/algorithm/test_plonky3.nim:83`–`110`）。
- u64 sub / chain / merkle1 の witness/public は fixture にあるが、Nim 経路
  では未使用。id 2/4/8/9 の Nim prove/verify は未テスト。

### 3.5 Wire

| 項目 | 値 |
|---|---|
| proof magic | `RCP3PRF1`（8 bytes） |
| public magic | `RCP3PUB1`（8 bytes） |
| header | 26 bytes（magic 8 + version 2 + profile 4 + AIR 4 + revision 4 + length 4） |
| field | Goldilocks `u64` little endian、`value < p` のみ受理 |
| proof body | bincode。宣言 length を上限に decode（`codec.rs:143`–`165`） |
| 構造検証 | `degree_bits = 8`、両 commitment の root 数 1–2、trace width 一致、FRI shape（`codec.rs:169`–`242`） |
| 上限 | proof ≤ 1 MiB、witness ≤ 64 KiB（C ABI）、public envelope ≤ 90 B |

根拠: `codec.rs:43`、`profile.rs:84`–`90`、`docs/plonky3.md:147`–`170`。

### 3.6 KAT / fixture

| 項目 | 内容 | 根拠 |
|---|---|---|
| Poseidon2 compression KAT | domain 1、input `[1..8]`、4 element digest を固定 | `hash.rs:53`–`62`、テスト `hash.rs:93` |
| P0 fixture | `P0_WITNESS` 64 B、`P0_PUBLIC` 58 B、`P0_PROOF` 376,095 B | `tests/fixtures/plonky3_v1.hex:1`–`3` |
| P1 fixture | `P1_WITNESS` 49 B、`P1_PUBLIC` 58 B（u128） | `tests/fixtures/plonky3_v1.hex:4`–`5` |
| 追加 witness/public | u64（16/58）、u80（20/58）、u64 sub（16/58）、chain（64/58）、merkle1（1,060/58）。proof は含まない | `tests/fixtures/plonky3_v1.hex:6`–`15` |
| KAT の範囲 | P0 proof verify、P1 u128 prove/verify、u64/u80 の Nim prove/verify。Rust e2e は全 9 AIR。id 2/4/8/9 の proof fixture と負例 fixture は未固定 | `tests/algorithm/test_plonky3.nim:42`–`110` |

`P0_PROOF` の 376,095 B は固定 seed のサンプル。最新 bench の P0 は 371,295 B
（別 seed）で、hiding randomness により長さが変わる。同一視しない。

## 4. 対応ホスト

| ホスト | 状態 | 根拠 |
|---|---|---|
| native Linux x86_64 | build / test / bench の手順と実測記録あり | `ci/test_plonky3.sh`（`Native benchmark` / `FRI parameter sweep`）、`benchmarks-plonky3.md:23`–`46` |
| `wasm32-wasip1` | library build + Node 24 WASI で P0 verify（192 ms） | `benchmarks-plonky3.md:75`–`86` |
| `wasm32-unknown-unknown` | library build + Node 24 + wasm-bindgen で P0 verify（143 ms）/ prove（4.1 s） | `benchmarks-plonky3.md:75`–`86` |
| 実ブラウザ Worker | 未実施（スコープ外） | `docs/plonky3.md:268` |
| PocketIC / ICP canister | 未実施（スコープ外） | `docs/plonky3.md:268` |

atomics / threads / rayon / COOP/COEP を要求しない（`ADR-0091:43`–`46`）。

## 5. 実測

### 5.1 native（5 prove / 10 verify、fixed seed、p95・RSS 付き）

| case | AIR | proof bytes | prove median ms | prove p95 ms | verify median ms | verify p95 ms |
|---|---:|---:|---:|---:|---:|---:|
| P0 preimage | 1 | 371,295 | 2,914.192 | 3,326.995 | 25.818 | 31.399 |
| P1 u128 | 5 | 442,095 | 3,334.729 | 4,212.778 | 28.006 | 30.138 |
| P1 u64 | 6 | 232,167 | 1,670.517 | 1,934.918 | 17.177 | 19.077 |
| P1 u80 | 7 | 255,159 | 1,562.074 | 1,988.796 | 16.900 | 19.891 |
| P1 u64 sub | 9 | 233,383 | 1,513.240 | 1,696.847 | 15.342 | 17.511 |
| P2 chain | 8 | 389,303 | 2,674.534 | 2,984.343 | 27.650 | 32.449 |
| P3 merkle1 | 2 | 395,175 | 2,585.750 | 2,809.644 | 28.126 | 32.183 |
| P4 merkle2 | 3 | 572,311 | 4,469.674 | 5,073.660 | 39.817 | 43.894 |
| P5 composite | 4 | 904,503 | 6,734.659 | 7,164.427 | 68.927 | 74.303 |

- peak RSS（`VmHWM`）の全体最大は 143,328 KiB。case ごとの値は単調増加する
  プロセス high-water で、分離測定ではない（`benchmarks-plonky3.md:37`–`39`）。
- proof は 232,167–904,503 B。u64 が最小、composite が最大。
- warmup は行っていない。初回を含む 5 サンプル。
- 再現: `cd rustcrypto-ffi && cargo run --release --features plonky3 --example plonky3_bench`。
  出典は `./ci/test_plonky3.sh` の `native-bench.csv`。

### 5.2 FRI parameter sweep（P0、単発）

| log_blowup | queries | proven bits | proof bytes | prove ms | verify ms |
|---:|---:|---:|---:|---:|---:|
| **5** | **48** | **128** | **374,693** | **2,667.8** | **27.0** |
| 5 | 54 | 128 | 417,653 | 2,966.3 | 27.5 |
| 5 | 40 | 115 | 319,493 | 3,143.5 | 18.9 |
| 6 | 40 | 128 | 332,901 | 5,487.2 | 20.1 |
| 4 | 48 | 111 | 359,877 | 1,817.1 | 20.9 |

固定 profile は 5/48/16/16/16 のまま。5/40 と 4/48 は 128-bit を下回る。
6/40 は 128-bit を保ち proof は小さいが prove が約 2 倍。sweep の
`proof bytes` は envelope header を含まない。詳細は
`benchmarks-plonky3.md:51`–`73`。

### 5.3 WASI / wasm32（Node ホスト、P0）

| host / target | 操作 | 時間 |
|---|---|---:|
| Node 24 WASI / `wasm32-wasip1` | verify | 64–192 ms（run 差） |
| Node 24 wasm-bindgen / `wasm32-unknown-unknown` | verify | 62–143 ms（run 差） |
| Node 24 wasm-bindgen / `wasm32-unknown-unknown` | prove（entropy あり） | 4.1–4.2 s |

- 再現: `ci/test_plonky3.sh`（`WASI verifier smoke` と
  `wasm32-unknown-unknown adapter smoke` の各ステップ）。
- 出典: `benchmarks-plonky3.md:75`–`86`。
- WASI verify は前回 102 ms から 192 ms に増えた。Node/host/build 差を
  切り分けていないため、単一の比較に使わない。
- 実ブラウザ、ICP instructions/cycles、cold start は未測定。native 値から
  外挿しない。

## 6. 制限

| # | 制限 | 影響 |
|---:|---|---|
| 1 | proof size 目標未達（232,167–904,503 B）。P4 572,311 B と P5 904,503 B は暫定 512 KiB も超過 | ICP ingress コストが大きい。P5 は 2,000 cycles/byte 参考で約 1.81B cycles 相当 |
| 2 | 公開 u64 は `[p, 2^64)` を拒否、`p−1` は受理 | 利用側で値の正規化が必要。field 上で alias する値は受理しない |
| 3 | 128-bit は collision cap ちょうど、余裕なし。union bound で数 bit 下がり得る | 128-bit を「達成」と主張しない |
| 4 | experimental、独立監査なし、full-ZK を主張しない | mainnet 資産用途不可 |
| 5 | upstream advisory の修正版確認が独立完了していない | batch-stark/lookup/recursion/aggregation を使わない範囲で回避 |
| 6 | WASI/wasm は Node ホストのみ。WASI verify は 192 ms の単発 | ブラウザ・ICP の性能根拠にしない |
| 7 | bincode body は独自 bounded visitor ではない | header length + `with_limit` + decode 後 shape と FRI batch/round/sibling 上限で bound。11 件の fuzz test を実施。独自 visitor は追加 hardening 候補 |
| 8 | zeroize は Rust の全コピーを保証しない | witness/proof を永続化しない |
| 9 | id 2 と id 3 は別 AIR・別 envelope | relabel 不可。id 2 用に id 3 の witness を渡すことも不可 |
| 10 | `InvalidWitness` が `INVALID_PROOF_FORMAT` に写像される | gadget の非 canonical 失敗が proof 形式エラーとして見える（`registry.rs:64`） |
| 11 | composite の lane 1 は level 1..31 を lane 0 と共有 | statement の説明に注意（coverage 文書 §8.2） |
| 12 | fixture は P0 proof と 7 ケース分の witness/public（P0/P1/u64/u80/sub/chain/merkle1）のみ | id 2/4/8/9 の proof、負例 fixture は未固定 |
| 13 | 直接制約テストは 7 件だが単離負例が限定的 | uint 系は OUT limb 改変で bit 再構成が先に発火。carry/borrow/canonical/public hi の単離負例は未実装（coverage 文書 §9.2） |
| 14 | equality は helper のみ、canonical byte helper は registry 未接続 | 単独 statement としての equality、u64/u80 public の bytes 正規化は未提供 |
| 15 | Merkle 系の `active` periodic 列が未使用、padding 規約は生成時のみの AIR がある | 制約の意味がコメントと一致しない箇所が残る（coverage 文書 §8.1） |

## 7. 利用側への引き渡し条件

以下をすべて満たすこと。満たさない場合は採用しない。

1. **別 profile bundle**: `cargo build --release --features plonky3 --lib` の
   staging staticlib を `build_archives.py --output dist/<target>/plonky3` で
   方式別 bundle にし、Nim は `-d:rustcryptoPlonky3` と
   `-d:rustCryptoProfile=plonky3` で選ぶ。標準 release bundle には含めない。
   旧 `-d:rustCryptoPlonky3Archive` は移行エラーになる。
2. **profile 固定の確認**: 起動時に `rustcrypto_plonky3_profile_id` /
   `_profile_revision` が `0x50330001` / `1` であることを確認する。
   profile 変更は wire 非互換として扱う。
3. **期待値の独立性**: verify の expected public values は proof や witness
   から導出せず、アプリケーションの状態から独立に構築する。
4. **envelope 構築**: public は `encodePublicValues` で AIR ごとの個数
   （4 or 8）と `< p` を満たすこと。id 2/3 は別 AIR として扱い、
   envelope を relabel しない。
5. **u64 の範囲**: u64/u80/sub/gadget の公開 u64 は `[p, 2^64)` を生成しない。
   受理側も `p−1` を含む canonical 値だけを渡す。
6. **verifier 専用配備**: 信頼できないホストでは
   `--features plonky3-verify-only` の archive を使い、
   `rustcrypto_plonky3_prove` が存在しないことを native は `nm`、wasm は
   `llvm-nm` で確認する。
7. **entropy**: prove の `RANDOM_FAILED` は fail closed。固定 seed への
   フォールバックを実装しない。
8. **サイズ予算**: P5 で約 904 KB。transport / ingress の上限（1 MiB 以下）
   を事前に確認し、上限超過を通常エラーとして扱う。
9. **秘匿情報の扱い**: witness と proof を永続ログに残さない。
   zeroize は完全保証ではない。
10. **experimental 表示**: UI/API ドキュメントに experimental・未監査・
    full-ZK 非主張を明記する。mainnet 資産 custody に使わない。
11. **受入試験**: P0 fixture verify、P1 prove/verify、u64/u80 の C ABI
    prove/verify、誤 public・改竄 proof・truncated・cross-AIR の拒否を CI に
    含める。id 2/4/8/9 の Nim 経路と負例 fixture は未固定であることを認識する。
12. **非混在**: 既存の Groth16/PLONK/Halo2/Plonky2/Poseidon/Bulletproofs と
    proof/wire を混在させない。別 profile・別 namespace として扱う。

## 8. 受け入れ条件の充足状況

| ID | 受け入れ条件 | 状態 |
|---|---|---|
| P3-2 | u64/u80/equality/underflow/canonical gadget、hash chain、merkle1、悪意 trace テスト、registry/Nim/fixture | **充足**。u64（id 6）/u80（id 7）/sub（id 9）/chain（id 8）/merkle1（id 2）を実装・登録。`constraint_tests.rs` に `check_constraints` 直接テスト 7 件。equality は helper（`uint.rs`）、u64/u80 public は AIR の canonical 制約で束縛。Nim は全新 AIR を C ABI 経由で prove/verify。 |
| P3-3 | codec/FFI の property・fuzz、追加負例、bounded decoder 強化、エラー体系統一、C ABI 境界テスト | **充足**。`codec_fuzz_tests.rs` に 11 件。header/payload/public/truncation/large length/non-canonical/cross-profile/C ABI/random を網羅。FRI input batch / round / sibling 数も decode 前に上限検査。validation API は bool predicate として統一。 |
| P3-5 | P2/P3 bench、median/p95・peak RSS、FRI parameter sweep、WASI/wasm 再測定 | **充足**。native は 5 prove / 10 verify の median/p95 と `VmHWM`、全 9 AIR、5 行の sweep を記録。WASI / wasm32 を再測定。再現コマンドと未達理由を docs に記載。 |
| P3-6 | archive SHA-256 固定と release 手順、wasm verify-only symbol 検査、Nim 非回帰、docs 最終整合 | **充足**。CI は native/wasm の symbol 監査（`nm` / `llvm-nm`）、archive SHA-256 記録、parameter sweep を実行。`release-artifacts.md` に SHA を固定。`nimble test` 全非回帰が成功。 |
| P3-7 | 採用可否レビュー資料、引き渡し条件、未達性能の扱い | **充足**。本メモに experimental 判定、固定 profile、API/codec、KAT、実測、制限、security 根拠、引き渡し条件を記載。 |

追加で強化可能な項目（受け入れ条件外）:

- equality の standalone AIR、独立した負例 fixture ファイル。
- 独自 serde visitor による decoder の更なる hardening。
- padding/selector を含む全制約の単離負例マトリクス拡張。
- 拡張 parameter sweep。

## 9. 既存 s4-token / 非回帰

- 本ブランチは Synoria Wallet #91 の s4-token、Note/Nullifier、台帳を
  変更しない（`ADR-0091:20`、branch rule 14–15 行）。
- `plonky3` は optional Cargo feature であり、default の static archive、
  既存の公開 API・wire format・fixture は変更しない（`ADR-0091:16`–`18`、
  `docs/zkp-dependencies.md:71`–`73`）。
- 2026-11-29 時点の**未コミット差分**は `rustcrypto-ffi/src/plonky3/`
  （`air/merkle/merkle1/gadget/uint/chain/composite/codec/registry/config/
  security/e2e_tests/codec_fuzz_tests/constraint_tests/fixtures/profile/mod`）、
  `rustcrypto-ffi/examples/plonky3_{bench,param_sweep}.rs`、
  `rustcrypto-ffi/Cargo.toml`、`ci/test_plonky3.sh`、
  `src/rustcrypto/algorithm/plonky3.nim`、`tests/algorithm/test_plonky3.nim`、
  `tests/fixtures/plonky3_v1.hex`、`docs/plonky3.md`、本 docs 2 件。
  s4-token / Synoria 関連ファイルは含まない（本リポジトリに s4-token 実装は
  存在しない）。
- Plonky3 の proof/public は既存方式と互換でなく、同じ鍵・同じ statement を
  共有しない。

## 10. 未確認・監査上の留保

- 独立した第三者監査、暗号専門家によるレビューは未実施。
- full-ZK の証明（simulator による議論）は未実施。hiding PCS が異なる
  proof を生成することの確認に留まる（`ADR-0091:87`–`107`）。
- `p3_air::check_constraints` の直接テストは 7 件あるが、改変は限定的で、
  単離されていない制約が多い（coverage 文書 §9.2–§9.3）。全制約の
  soundness をテストで確認したわけではない。
- upstream advisory（GHSA-vj64-rjf3-w3v7、#2590/#2591）の 0.8.0 での
  修正確認は独立完了していない。batch-stark/lookup/recursion/aggregation を
  使わないことで回避している範囲の主張である。
- ICP ingress を含む total cycles、実ブラウザ Worker、PocketIC 実行は未測定。
- 本メモは「experimental として試験利用する」ための判断材料であり、
  本番採用の承認ではない。
