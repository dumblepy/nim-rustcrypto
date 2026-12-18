# PRF independent KAT / 独立参照実装の整備（R06）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental**。本ドキュメントは P1（Goldilocks / Plonky3）、
P2（Pasta / Zakura）、P3（BLS12-381 / Groth16）の PRF について、既存の
独立参照実装・固定ベクトル・再現手順を整理し、**正解値の生成に本体
gadget/helper を使っていないこと**を確認した記録である。

- 日付: 2026-12-12
- 対象ブランチ: `124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後`
- 関連: [goldilocks-prf](goldilocks-prf.md) / [pasta-prf](pasta-prf.md) /
  [h3-poseidon-prf](h3-poseidon-prf.md) / [h0d-independent-kat](h0d-independent-kat.md) /
  [h6-t01-t14-evidence](h6-t01-t14-evidence.md)
- ADR: [0116](../adr/ADR-0116-experimental-hash-profile-selection.md) /
  [0117](../adr/ADR-0117-h3-hmac-constraint-cap.md) /
  [0119](../adr/ADR-0119-h3-poseidon-keyed-sponge-prf.md) /
  [0122](../adr/ADR-0122-goldilocks-prf-key-space-v2.md)

数値・固定値は既存ドキュメントおよび既存テストの値を引用し、本作業で
新たに捏造した値はない。追加テストの実行結果のみ本作業の実測である。

## 1. 分類

| 分類 | 意味 | 本リポジトリの例 | 第三者 KAT か |
|---|---|---|---|
| self-generated regression | 本体実装（native helper）が生成した値を固定し、将来の drift を検出する | P1 の 8 vector、P2 の 7 vector、BLS PRF の 7 vector | **No** |
| independent implementation KAT | 本体 gadget/helper を呼ばない別コードパスで同じ profile を再計算し、両者の一致を確認する | P1 の `reference_prf`、P2 の `reference_permute` + `reference_prf`、P3 の `examples/bls12381-hash-poc/src/reference.rs` | **No**（同一リポジトリ内の別実装） |
| third-party KAT | 第三者機関・第三者実装が公開した既知答ベクトル | **未取得（NONE）** | — |

独立実装 KAT は「2 つのコードパスが一致する」ことの evidence であり、
profile 解釈・安全性・監査を第三者に保証するものではない。第三者 KAT、
独立 cryptanalysis、外部監査は Gate D の残課題である。

## 2. P1: Goldilocks / Plonky3 keyed sponge

### 2.1 参照実装の所在と独立性

| 項目 | 内容 |
|---|---|
| 既存参照 | `rustcrypto-ffi/tests/plonky3_prf.rs::reference_prf` |
| 追加参照 | `rustcrypto-ffi/tests/plonky3_prf_independent_kat.rs::reference_prf` |
| 使用する upstream | `p3_goldilocks::default_goldilocks_poseidon2_12()` の `permute_mut` |
| 使用する profile 定数 | `PRF_CAPACITY_TAGS`、`PRF_DOMAIN`、`RATE`、`STATE_WIDTH`（framing の仕様値） |
| 呼ばない helper | `SpongeBlock`、`write_prf_row`、`eval_prf`（追加ファイルでは import 自体がない） |
| 正解値生成 | 上記 permutation + 手書き Pad10 framing のみ。`prf_native` は一致確認専用 |

framing は `docs/engineering/goldilocks-prf.md` の exact construction の
とおりで、`state[8..11] = key[i] + tag[i]`、rate lane `[domain, context,
PRF_DOMAIN + 1, 0, ...]`、1 回の permutation、digest は `state[0..4]`。
`SpongeBlock` の Pad10 実装は参照側では使わない。

### 2.2 固定ベクトル（引用）

`goldilocks-prf.md` §Regression KATs の 8 本をそのまま使用する。key は
3 個の `u64`、digest は 32 byte（4 limb の little-endian 連結）hex。

| # | key | domain | context | digest hex |
|---|---|---|---|---|
| 0 | `[0, 0, 0]` | `0x1` | `0x2` | `18cb65959895427f7b3fde60689f68513f1fbbc614cbd859db90f26c336877ba` |
| 1 | `[1, 0, 0]` | `0x1` | `0x2` | `f1493e6d49be13391d2755b39245688344f1d50f16ed860794dbc72cedc12d76` |
| 2 | `[p-1, 0, 0]` | `0x1` | `0x2` | `127746f81af59e14e2fbc2cd39dd3983acad82c3d0434c0765746ba7361ec8e5` |
| 3 | `[0x0123456789abcdef, 0xfedcba9876543210, 0x0f1e2d3c4b5a6978]` | `0x0fedcba987654321` | `0x1111222233334444` | `f2235ffd0d322c354609b6786b8cbd281395f1fab8a74294517bc644182422a9` |
| 4 | 同 key の limb 1 を `0xfedcba9876543211` | 同 | 同 | `841930a742423dc3ec2c9313b2f3bbd49e95ed5f1b888dd3ae4b01347ce8b4ca` |
| 5 | 同 key の limb 2 を `0x0f1e2d3c4b5a6979` | 同 | 同 | `bf7d5758e730a6a346dbbe6da662dc8237d85347a07ee5c0c0e1ac547a0fd247` |
| 6 | 同 key | `0x0fedcba987654322` | 同 | `07e8e904b69e468d8ee5ccfc5ddb23baa626468d74cbca0833447fbeaa2b9bbd` |
| 7 | 同 key | 同 | `0x1111222233334445` | `92fdef05ddbde53187fdfd559f3e6de3b89bd08ddecbb56e905a6025acea7cfa` |

### 2.3 edge case / mutation / 異常 encoding

- key limb 0/1/2 の各々を `0`、`1`、`p-1` にした場合を、独立参照と
  `prf_native` の一致で確認（追加テスト）。
- domain/context の各々を `0`、`1`、`p-1` にした 9 通りを同様に確認（追加テスト）。
- key limb 0/1/2、domain、context の mutation が digest を変えることを確認
  （既存 KAT の case 4–7 と追加テスト）。
- 出力 4 limb の public mutation 拒否は既存
  `air_accepts_honest_trace_and_rejects_all_key_lanes_domain_context_and_output_mutations`
  が AIR 制約として固定している（本追加テストでは重複しない）。
- 非canonical 24-byte key（いずれかの limb が `>= p`）と、非canonical な
  domain/context を `PrfKey::from_canonical_bytes` / `prf_bytes` が拒否する
  ことを既存テストと追加テストで確認。

追加ファイルのテストは 6 本:
`independent_reference_reproduces_the_documented_vectors`、
`independent_reference_matches_native_on_every_key_limb_edge`、
`independent_reference_matches_native_on_domain_and_context_edges`、
`key_domain_and_context_mutations_change_the_independent_output`、
`noncanonical_24_byte_keys_and_noncanonical_domain_context_are_rejected`、
`profile_shape_is_fixed`。

### 2.4 S01/S09b 追補: revision 3 multi-context

S01 で追加した revision 3（`PRF_MULTI_DOMAIN` / 4 limb context）は
revision 2 とは別 profile である。固定 vector は
[goldilocks-prf](goldilocks-prf.md) §Multi-context regression vectors の
10 本（self-generated、第三者 KAT ではない）。独立参照は pinned
`default_goldilocks_poseidon2_12` と手書き Pad10 framing のみを使い、
`SpongeBlock` / `eval_prf_multi` を期待値生成に使わない。

S09b は AIR 9 の direct native-helper KAT 9 本（`prf_multi_digest`）を
Node と実 Chromium Worker で比較し、expected public に束縛した real proof
検証とは別に記録した。詳細は
[s09b-p1-p2-kat](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s09b-p1-p2-kat.md) §2。P1 の KAT も第三者 KAT ではない。

## 3. P2: Pasta / Zakura keyed sponge

### 3.1 参照実装の所在と独立性

| 項目 | 内容 |
|---|---|
| 既存参照 | `examples/zakura-external-circuit/src/prf.rs::permute_native`（公開 native reference） |
| 追加参照 | `examples/zakura-external-circuit/tests/prf_independent_kat.rs::reference_permute`（`permute_native` のコピー）＋ `reference_prf` |
| 使用する upstream | `<P128Pow5T3 as Spec<Fp, 3, 2>>::constants()` の round constants / MDS |
| 呼ばない gadget/chip | `Pow5Chip`、`PoseidonInstructions`、`PoseidonSpongeInstructions` |
| 正解値生成 | 手書き full/partial round と、ASCII からローカル導出した容量 tag。`prf_native` は一致確認専用 |
| ローカル導出 | `b"RCG-PASTA-PRF-CAP/v1"` を 32 byte に zero-pad し `Fp::from_repr`。`CAPACITY_TAG` 定数は使わない（ASCII 定数との一致のみ確認） |

exact construction は `pasta-prf.md` のとおり。`state = [0, 0, key +
tag]`、rate lane 0/1 に `domain`/`context` を加算、1 回の
`P128Pow5T3` permutation、出力は `state[0]` の単一 `Fp`。

### 3.2 固定ベクトル（引用）

`pasta-prf.md` §4 / `tests/prf.rs::KAT_EXPECTED` の 7 本。出力は canonical
big-endian 32 byte hex。

| # | 入力 `(key, domain, context)` | 出力 |
|---|---|---|
| 1 | `(0, 0, 0)` | `07bcdd4fe3336c6475454413bc89ffc9fdd4151d07bb35ed204b15196d41a678` |
| 2 | `(1, 0, 0)` | `1c2451e564244a6cc1f8af8a1c590ca6fbc91dc2095552dac3e537d6c4c6ec52` |
| 3 | `(p-1, 7, 9)` | `0857f34bf5467b3b2b14b5a5143d38709e9f377f3b8a11d60704fa262c13af82` |
| 4 | `(KEY_A, DOMAIN_A, CONTEXT_A)` | `19b72220ca6742c2e30534d7b23d198f8b1d8e4e68ed7bec574b59ee96d4bbf5` |
| 5 | `(KEY_A, DOMAIN_B, CONTEXT_A)` | `2bc8eb7afe1d0f157e1ded8c0f66db4d4472ffb1b28c02e779377c9ef9602cd6` |
| 6 | `(KEY_A, DOMAIN_A, CONTEXT_B)` | `06966f4d90e71001023bc9ce5977e0c95a59ee75f6e9c637e614532dee85110f` |
| 7 | `(p-2, DOMAIN_B, CONTEXT_B)` | `04fc9790605f57372821fe8348b44ec97abeeaf080436f1a5d4e898efd1dec79` |

`KEY_A` / `DOMAIN_A` / `CONTEXT_A` / `DOMAIN_B` / `CONTEXT_B` は
`tests/prf.rs` の `Fp::from_raw` 定数と同じ値。case 5/6 は domain のみ /
context のみを変え、出力が変化することを固定している。

### 3.3 edge case / 異常 encoding / 出力限界

- key/domain/context の各々を `0`、`1`、`p-1` にした 27 通りを、独立参照と
  `prf_native` の一致で確認（追加テスト）。
- key/domain/context の mutation が出力を変えることを確認。
- 非canonical 32-byte key: consumer の canonical codec `decode_field` が
  `p`（Pasta `Fp` modulus）と `0xff..ff` を拒否し、`p-1` を受理することを
  確認。31-byte は長さエラー。Pasta PRF の API は `Fp` を直接受け取るため、
  非canonical な値は field 型に存在し得ず、byte 境界で拒否される。
- 出力は単一 `Fp`（32 byte の canonical encoding 1 個）。generic bound は
  約 `2^-127.5` であり、**strict 128-bit ではない**。本テストは strict
  128-bit を主張しない（`pasta-prf.md` の non-claim を参照）。

追加ファイルのテストは 6 本:
`independent_reference_reproduces_the_documented_vectors`、
`independent_reference_matches_native_on_key_domain_and_context_edges`、
`key_domain_and_context_mutations_change_the_independent_output`、
`noncanonical_32_byte_key_encoding_is_rejected`、
`output_is_exactly_one_field_element`、
`profile_constants_match_the_published_p128pow5t3_profile`。

### 3.4 S09a/S09b 追補: PRF 単体 `0x2_0004`

S09a は composite `0x2_0003` とは別に、Pasta PRF 単体の
`ApprovedCircuit` `0x2_0004`（k=8、witness 96 B、public 1 値、proof 2,848 B）
を追加した。fixture expected は independent native reference `prf_native` の
出力であり、circuit 出力のコピーではない。real keygen/setup/prove/verify と
key/domain/context/output mutation、wrong descriptor/VK/proof、非canonical
input を拒否する。S09b はこの `0x2_0004` を C ABI / Nim / Node / 実 Worker /
ICP（k=8）で実行し、WASI は NOT MEASURED と記録した。詳細は
[prf-unit-real-proof](prf-unit-real-proof.md) /
[s09b-p1-p2-kat](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s09b-p1-p2-kat.md) §3。第三者 KAT ではない。

## 4. P3: BLS12-381 / Groth16 Poseidon keyed sponge

### 4.1 既存 evidence の再確認

| evidence | 内容 | 状態 |
|---|---|---|
| 独立参照実装 | `examples/bls12381-hash-poc/src/reference.rs`。Grain LFSR / MDS / round 関数を Neptune を呼ばずに実装。`tests/reference_kat.rs` が 3 tests PASS | **AVAILABLE**（同一リポジトリ内の独立実装 KAT） |
| 4-way 比較 | `rustcrypto-ffi/tests/groth16_bls12381_hash.rs` が H0d の固定期待値に対し、Neptune native helper と R1CS gadget の一致を検証。独立参照側は `h0d-independent-kat.md` が同じ期待値を再現 | **MEASURED** |
| Nim direct KAT | `tests/algorithm/test_groth16_bls12381_prover.nim` の `Poseidon12Hex`、`PrfKatHex`、`PrfZeroKatHex` | **AVAILABLE**（proof roundtrip とは別に固定値を使用） |
| WASM direct KAT | `prf_digest_hex` diagnostic export。Node と実 Chromium Worker で BLS PRF 7 vector、Poseidon 3 vector、Merkle32 参照 root が Rust KAT と一致（S09b。R07 の 2 case を拡張） | **MEASURED**（direct KAT） |
| 第三者 KAT | なし | **NONE** |

`h0d-independent-kat.md` は「独立実装 KAT であって第三者 KAT ではない」と
明記している。round constant の期待値の provenance は Neptune 13.0.0 であり、
この点も独立実装 KAT の限界として維持する。

### 4.2 Nim direct KAT の対応

Nim の 3 定数は canonical big-endian 32 byte で、Rust 側の canonical
little-endian 32 byte を byte-reverse したものと一致する。

| Nim 定数 | 対応する Rust 側 | 値（BE） |
|---|---|---|
| `Poseidon12Hex` | `native_poseidon([1, 2])`（H0d `one_two` の LE を反転） | `6d6f8106657f1f4d7babcbaf436a9d7669c04e726e5896d89317d9833e5fa9be` |
| `PrfKatHex` | `prf_kat_cases` の `small_key_domain_context`（key=1, domain=2, context=3） | `5085d7ca2c1e620672c2da442fd6c6b2181d660231c7ac75eebac0dd305a9048` |
| `PrfZeroKatHex` | `prf_kat_cases` の `zero_key_and_inputs` | `2d760560a0179f6afb6c050cd4b7dfcf01e56eb7a388835356c2b6a62bf1c2b8` |

Nim テストはこれらの固定値を使った setup/prove/verify に加え、wrong
key/domain/context/output の拒否も確認している。ただし固定値の生成元は
Rust の self-generated regression vector であり、第三者 KAT ではない。

### 4.3 `h6-t01-t14-evidence.md` T01 の訂正

T01 行の旧記述は「Nim/WASM runtime equality is NOT MEASURED」であった。
R06 で Nim direct KAT を、R07 で WASM direct KAT を追加したため、T01 行は
4 runtime（Rust native / R1CS gadget / Nim / WASM）の直接比較を反映する。

- Rust: native / 独立参照 / R1CS gadget の 4-way（7 vector）を維持。
- Nim: direct KAT（`Poseidon12Hex` / `PrfKatHex` / `PrfZeroKatHex`）が
  存在し、proof roundtrip と併用されている。
- WASM: `prf_digest_hex` diagnostic export を Node と実 Chromium Worker で
  実行し、Rust KAT 2 case（`5085…` / `2d76…`）と完全一致（R07）。
- 第三者 KAT は引き続き **NOT FOUND**。cross-runtime verify（proof の
  Node/Worker × native/WASI/PocketIC）だけでは T01 を満たさない。

runtime ごとの詳細 matrix と再現コマンドは
[t01-cross-runtime-kat.md](t01-cross-runtime-kat.md) を参照する。T01 以外の行、
および T13 の cross-runtime 記述は変更していない。

### 4.4 S09b 追補: 7 PRF + Poseidon 3 + Merkle32 の cross-runtime

S09b は BLS の KAT を次の runtime に拡張した（[s09b-bls-kat](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s09b-bls-kat.md)）。

| runtime | PRF 7 vector | Poseidon 3 vector | Merkle32 root | 比較方法 |
|---|---|---|---|---|
| Rust native / R1CS gadget | 一致 | 一致 | 一致 | literal 比較 + `cs.is_satisfied()` |
| Rust 独立参照 | 一致 | 下位 Poseidon 層で一致 | 同左 | plain `Fr` 実装 |
| Nim（canonical C ABI） | 一致（7、real prove/verify） | 一致（3、real prove/verify） | 一致（real prove/verify） | expected を public input に束縛 |
| Node WASM / Chromium Worker | 一致（7） | 一致（3） | 一致 | diagnostic direct export |

- Nim は **expected public に束縛した real prove/verify**、Node/Worker は
  **direct native-helper KAT** であり、両者を混同しない。WASI / PocketIC の
  direct digest KAT は **NOT MEASURED**（proof verify のみ）。
- 7 PRF vector の値は s09b-bls-kat §2、Poseidon 3 は §3、Merkle32 参照 root は
  §3 に固定されている。Rust 側 literal は LE、Nim/WASM は BE 表現である。
- **第三者 KAT は NOT FOUND** のまま。本追補は同一 repo の複数 runtime と
  複数コードパスが同じ canonical 値に到達することの evidence であり、
  profile の外部妥当性・安全性の第三者保証ではない。

## 5. 再現コマンド（本作業で実行）

```sh
# P1: 追加した独立 KAT（6 tests）
cd /application/rustcrypto-ffi
CARGO_TARGET_DIR=/tmp/opencode/target-r06 \
  cargo test --locked --no-default-features --features plonky3 \
  --test plonky3_prf_independent_kat

# P1: 既存 regression / AIR（7 tests）
CARGO_TARGET_DIR=/tmp/opencode/target-r06 \
  cargo test --locked --no-default-features --features plonky3 --test plonky3_prf

# P2: 追加した独立 KAT（6 tests）
cd /application/examples/zakura-external-circuit
cargo test --locked --test prf_independent_kat

# P2: 既存 regression / MockProver（8 passed, 1 ignored）
cargo test --locked --test prf

# P3: BLS Poseidon / PRF / Merkle KAT（9 tests）
cd /application/rustcrypto-ffi
CARGO_TARGET_DIR=/tmp/opencode/target-r06 \
  cargo test --locked --no-default-features --features groth16-bls12381-prover \
  --test groth16_bls12381_hash

# diff 検査
cd /application && git diff --check
```

本作業の実行結果:

| コマンド | 結果 |
|---|---|
| `plonky3_prf_independent_kat` | **6 passed / 0 failed** |
| `plonky3_prf`（既存） | **7 passed / 0 failed** |
| `prf_independent_kat` | **6 passed / 0 failed** |
| `prf`（既存） | **8 passed / 0 failed / 1 ignored**（`dump_native_kat`） |
| `groth16_bls12381_hash` | **9 passed / 0 failed** |

Nim テストは本作業では再実行していない。既存ファイルの定数と Rust 側
vector の byte-reversal 対応を静的に確認した。Nim の実行 evidence は
`h3-poseidon-prf.md` / T13 の既存記録を参照する。

## 6. 残リスク

- **Goldilocks**: Poseidon2 permutation は upstream `p3-goldilocks 0.8.0`
  に依存する。独立参照も同じ upstream permutation を呼ぶため、permutation
  実装自体の独立性はない。profile 定数（domain/tags）は仕様値として共有する。
- **Pasta**: `P128Pow5T3` の round constants / MDS は upstream
  `halo2_gadgets` に依存する。追加参照は round 構造をコピーしたものであり、
  constants 生成の独立実装ではない。
- **BLS**: Neptune 13.0.0 の permutation / 定数に依存する。独立参照
  （`reference.rs`）は Neptune を呼ばないが、round constant の期待値の
  provenance は Neptune である。
- **第三者 KAT なし**: すべて self-generated regression または同一
  リポジトリ内の独立実装 KAT であり、第三者機関・第三者実装の KAT ではない。
- **外部監査なし**: 各 profile は experimental であり、独立 cryptanalysis・
  audit mapping・ceremony/key provenance・release 承認は Gate D の残課題。
- **WASM direct KAT の範囲**: BLS は `prf_digest_hex` を Node / Chromium
  Worker で直接実行した 7 PRF + 3 Poseidon + Merkle の evidence がある
  （S09b）。WASI / PocketIC の direct digest KAT は **NOT MEASURED**。
  P1 は AIR 9 `prf_multi_digest` の 9 vector を Node / 実 Worker で直接比較
  した（S09b）。P2 `0x2_0004` は real proof/verify（C ABI/Nim/Node/Worker/
  ICP）だが、WASM direct digest KAT と WASI は **NOT MEASURED**。matrix と
  限界は [t01-cross-runtime-kat.md](t01-cross-runtime-kat.md) /
  [s09b-p1-p2-kat.md](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/s09b-p1-p2-kat.md) を参照する。
- **単一 field 出力**: BLS / Pasta は単一 `Fr` / `Fp` 出力で、generic bound
  は約 `2^-127.5`。strict 128-bit ではない。Goldilocks は 4 limb = 256 bit
  を保持するが、keyed mode の安全性は ideal-permutation model と pinned
  Poseidon2 の仮定に依存する。
