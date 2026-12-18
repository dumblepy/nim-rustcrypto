# H3: Poseidon keyed sponge PRF（BLS12-381 Fr、experimental）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **実装済み（experimental）。** exact construction、R1CS gadget、`RCCIRB2`
opcode 9、native KAT、T07/T08、T10（単一 proof）、C ABI、fixture を実装・測定した。
production / 独立監査 / 実資産利用は未承認（Gate D）。

- 日付: 2026-12-11
- 対象ブランチ: `124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後`
- 正本: [ADR-0119](../adr/ADR-0119-h3-poseidon-keyed-sponge-prf.md)
- 関連: [ADR-0116](../adr/ADR-0116-experimental-hash-profile-selection.md) /
  [ADR-0117](../adr/ADR-0117-h3-hmac-constraint-cap.md) /
  [ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md) /
  [H3 PRF 評価](h3-prf-construction-evaluation.md) /
  [H3 HMAC PoC](h3-hmac-sha256-poc.md) /
  [H1 Poseidon gadget](h1-bls-poseidon-gadget.md) /
  [H2 Merkle32](h1-h2-rccirb2-experimental.md)

数値はすべて本リポジトリで実行した測定値、または core 担当の実測報告値を
出典付きで引用したものである。未測定は **NOT MEASURED** と明記する。

## 1. スコープと実装状態

実装済み:

- BLS12-381 `Fr` 上の **Poseidon keyed sponge PRF**（secret capacity）。
- native reference `native_prf`、R1CS gadget `prf_keyed_sponge_var`。
- `RCCIRB2` opcode tag 9（`prf`）の builder/parser/synthesis 統合。
- T07 / T08（gadget と C ABI）、T10（単一 proof、core 実測）、C ABI PRF fixture。
- KAT 7 本（native regression、下記 §6）。

未測定（本担当外または他担当待ち）:

- 第三者 KAT、外部 cryptanalysis、独立監査（Gate D）。
- Nim PRF の runtime test 結果（test 自体は他担当が追加済み。実行結果は本 evidence
  に引用しない）。
- PRF の p50/p95 分布（web 実測は単発〜2 サンプル）、mobile/desktop 実機、
  mainnet ICP。
- production / 実資産利用。

cross-runtime（Node WASM / Chromium Worker / WASI / PocketIC）は web/ICP 担当が
PRF T10 fixture で実測済み（§9）。

主張しないこと:

- 未監査・第三者 KAT なし・Gate D 未了。production 不可。
- 単一 `Fr` 出力を strict 128-bit と表示しない（generic bound 約 `2^-127.5`）。
- Merkle-hash の collision / preimage 仮定を PRF 証明として流用しない。
- Poseidon keyed mode の exact parameter に対する第三者 cryptanalysis はない。
- HMAC は比較 evidence のみで、自動 fallback しない。

## 2. Exact construction

keyed sponge with **secret capacity** を Neptune / Filecoin Poseidon permutation に
instantiate する。field は BLS12-381 `Fr`、state width `t=3`、rate `r=2`、
capacity `c=1`。

```text
              capacity      rate          rate
             +---------+   +--------+   +---------+
  input      | key +   |   |        |   |         |
             | CAP_TAG |   | domain |   | context |
             +----+----+   +---+----+   +----+----+
                  |            |             |
                  v            v             v
             +-----------------------------------+
             |   P  (Poseidon t=3, R_F=8,        |
             |        R_P=55, alpha=5)            |
             +----------------+------------------+
                              |
                              v
             state = [ c , y , * ]   ->  output = state[1] = y
```

- `P` は H1/H2 の Merkle node hash と同一の pinned permutation。ただし本構成は
  Merkle compression ではなく、key が capacity lane を占める。
- lane 0 = capacity（`key + CAP_TAG`）、lane 1 = output を取る rate lane、
  lane 2 = もう 1 つの rate lane。
- builder は `prf(domain, key, context)` の順で受け取り、内部状態は
  `[key + CAP_TAG, domain, context]` の順に並べる。native reference は
  `native_prf(key, domain, context)` の順で受ける。

Exact function（[ADR-0119](../adr/ADR-0119-h3-poseidon-keyed-sponge-prf.md) 正本）:

```text
CAP_TAG = Fr::from_be_bytes_mod_order(
    b"RCG16B2/H3/Poseidon-keyed-sponge/PRF/capacity-tag/v1")

prf(key, domain, context):
  state  = [ key + CAP_TAG, domain, context ]
  state  = P(state)
  return state[1]
```

実装箇所:

| 要素 | 実装 |
|---|---|
| `CAP_TAG` / policy | `rustcrypto-ffi/src/groth16_bls12381_hash.rs`（`cap_tag`, `validate_prf_key`） |
| native reference | 同 `native_prf` |
| R1CS gadget | 同 `prf_keyed_sponge_var`（`PRF_CONSTRAINTS = 237`） |
| opcode / builder | `rustcrypto-ffi/src/groth16_circuit.rs`（tag 9、`Circuit::prf`） |
| synthesis | `rustcrypto-ffi/src/groth16_bls12381_prover.rs`（tag 9 arm） |
| Nim builder | `src/rustcrypto/algorithm/groth16_bls12381_prover.nim`（`prf`） |

## 3. Framing / profile

| 項目 | 値 |
|---|---|
| field | BLS12-381 `Fr` |
| permutation | Neptune / Filecoin Poseidon, `t=3`, `R_F=8`, `R_P=55`, `alpha=5` |
| dependency pin | `neptune 13.0.0`（`PoseidonConstants::<blstrs::Scalar, U2>::new()`） |
| mode | keyed sponge, secret capacity |
| rate / capacity | `r=2` / `c=1` |
| 入力順（builder） | `domain`, `key`, `context`（`prf(domain, key, context)`） |
| 状態配置 | `[key + CAP_TAG, domain, context]` |
| 出力 | `state[1]` の単一 `Fr`（typed `PrfDigest`） |
| `PROFILE` | `"RCCIRB2/H3/Poseidon-keyed-sponge/v1"` |
| `CAP_TAG` | `Fr::from_be_bytes_mod_order(b"RCG16B2/H3/Poseidon-keyed-sponge/PRF/capacity-tag/v1")` |
| opcode | tag `9`、`argc = 3`、`aux = HASH_PROFILE_AUX (1)` |

`PROFILE` は docs / domain registry 用で、permutation には吸収しない。`CAP_TAG` は
capacity lane に加算する公開定数であり、key の capacity を固定する。

## 4. Key / domain / context policy

### Key

- canonical 32-byte big-endian `Fr`（`value < p`）。非 canonical / wrong endian を拒否。
- CSPRNG、entropy >= 128-bit。
- 高レベル API は `key == 0` と `key == -CAP_TAG` を拒否する
  （`validate_prf_key` / `prf_key_is_acceptable`）。前者は capacity が公開 tag のみ、
  後者は capacity が 0 になり、いずれも秘密 capacity が破綻する。
- secret buffer を zeroization する。利用 primitive 内部の残留は残リスク。
- 回路は任意の canonical key を受け入れる。key 検証は caller/API policy
  （`prf_key_policy_is_caller_side` で、回路が zero key を受理することも固定）。

### Domain

- 用途別に登録した public `Fr`。node hash / commitment / nullifier / key derivation で
  再利用しない。
- 回路に constant または public input として束縛。host-only で選ばせない。
- 未登録 domain、再利用 domain を受理しないよう API / registry で検査する方針。

### Context

- 用途・対象・version を束縛する caller `Fr`。
- 公開/秘密は用途に応じるが、必ず拘束された wire。未拘束 witness を拒否。

### Output

- 単一 `Fr` の typed `PrfDigest`。multi-element digest を切り詰めない。
- 単一 Fr の generic PRF advantage は約 `2^-127.5`。strict 128-bit を主張しない。
- caller が `enforceEqual` で public input に結び付けるか、次の constrained gadget に渡す。

## 5. IR / cost / 実測 constraint

`RCCIRB2` opcode:

| tag | 名前 | 引数 | aux | 意味 | builder cost | 実測 |
|---:|---|---|---|---|---:|---:|
| 9 | `prf` | 3（`domain`, `key`, `context`） | `1` | `P([key+CAP_TAG, domain, context])[1]` | 237 | **237** |

- `argc = 3`、`aux = HASH_PROFILE_AUX (1)`、1 result wire（typed `PrfDigest`）。
- `PRF_CONSTRAINTS = 237 = (R_F * t + R_P) * 3 = (8*3+55)*3`。lane 0 が key 依存の
  ため leading round constant の folding が起きず、tag 7 の 234 より 3 多い。
- **実測 `cs.num_constraints() == 237`**（`prf_gadget_matches_native_kat_and_constraints`
  と src unit test `groth16_bls12381_prf_native_kat_and_r1cs_equality` が 7 KAT すべてで
  一致を assert）。builder estimate と実測が一致する。
- `MAX_CONSTRAINTS = 32768` は不変。PRF op は `floor(32768/237) = 138` 個まで。
  139 個目は builder で `INVALID_CIRCUIT_DATA`。C ABI テスト
  `prf_constraint_cap_unknown_tag_wrong_aux_and_malformed_fail_closed` で実測。
- 未知 tag 10+、tag 9 の wrong arity は `INVALID_CIRCUIT_DATA`、wrong `aux` は
  `UNSUPPORTED_PROFILE`（C ABI テストで実測）。
- 既存 tag 0–8 の意味を変えない。tag 9 は以前 invalid のため、旧 circuit の
  digest / 意味 / proof は不変。
- PK / VK / proof の binding は circuit bytes の digest で維持する。
- 新 C ABI シンボルは追加しない。既存 canonical `setup` / `prove` / `verify` が
  circuit bytes を運ぶ（`_v2_*` は存在しない）。

## 6. KAT（7 本、native regression）

自己生成の regression vector であり、**第三者 KAT ではない**。pinned native
reference（`native_prf`）と R1CS gadget の両方で一致を検証し、exact construction
（状態順、`CAP_TAG`、permutation）を凍結する。hex は canonical
`Fr` bigint の **little-endian** 表現。

| label | key | domain | context | output (LE hex) |
|---|---|---|---|---|
| `zero_key_and_inputs` | 0 | 0 | 0 | `b8c2f12ba6b6c256538388a3b76ee501cfdfb7d40c056cfb6a9f17a06005762d` |
| `one_key` | 1 | 0 | 0 | `6616ff270d9c22704e5fca3af967b3f225dc57571d6c5b6681030a980e2fc85d` |
| `p_minus_one_key` | -1 | 0 | 0 | `efa66050077c75535ef109a85a662e2c31c8b49df7c0ca508db5c71cadc21c67` |
| `small_key_domain_context` | 1 | 2 | 3 | `48905a30ddc0baee75acc73102661d18b2c6d62f44dac27206621e2ccad78550` |
| `negative_key_domain_context` | -1 | 1 | -2 | `0ea8593ee16e209bf18d43bd9b93e26fe4c5a8e5ddde46e5692e5c4f1faf3300` |
| `fixed_random_looking` | `8f1a3c5e7294b6d80f21436587a9cbed112233445566778899aabbccddee0102` | `00112233445566778899aabbccddeefffedcba98765432100f1e2d3c4b5a6902` | `00112233445566778899aabbccddeefffedcba98765432100f1e2d3c4b5a6903` | `21b38cf0dd48a69dca7f343707f602476ae25b93355d0dd07aacc87270000a68` |
| `negative_capacity_tag_key` | `-CAP_TAG` | 1 | 2 | `9b8e8ddbe7d89a4017f40702af53d243f8463a4c833582c6477d688af5f50601` |

`fixed_random_looking` の 3 入力は LE hex をそのまま `Fr` として解釈した値。
`negative_capacity_tag_key` は回路が受理するが、高レベル key policy は拒否する
（capacity が 0 になるため。§4）。

## 7. T07 / T08 / T10（実測）

| ID | 内容 | テスト | 結果 |
|---|---|---|---|
| T07 | 同一 domain/key/context の決定性、7 KAT、native/R1CS equality、237 constraints | `prf_gadget_matches_native_kat_and_constraints` (`tests/groth16_bls12381_hash.rs`) / src unit `groth16_bls12381_prf_native_kat_and_r1cs_equality` | PASS（7 KAT すべて） |
| T08 | key/domain/context/output mutation を R1CS で拒否、key policy | `prf_gadget_rejects_key_domain_context_and_output_mutation` / `prf_key_policy_is_caller_side` | PASS |
| T10 | 2 real Merkle32 + 2 PRF + u128 range / 2-in/2-out conservation を単一 proof | `t10_two_merkle_two_prf_u128_conservation_single_proof` (`tests/groth16_bls12381_prover.rs`) | **PASS（core 実測）** |
| C ABI | canonical setup/prove/verify で PRF 単体、wrong public/tampered proof/wrong key/entropy failure | `canonical_prf_setup_prove_verify_through_c_abi` / `canonical_prf_wrong_key_domain_and_context_witnesses_are_rejected` / `t12_prf_entropy_callback_failure_fails_closed` | PASS |
| resource | PRF cap 超過、unknown tag、wrong aux/arity、malformed/truncated | `prf_constraint_cap_unknown_tag_wrong_aux_and_malformed_fail_closed` | PASS |

T10 の実測（core 報告値。本担当では 30 分級のため再実行せず、test の frozen assert
と core 報告を引用）:

- builder estimated constraints: **21,808**
- actual `cs.num_constraints()`: **21,212**
- 内訳: 2 × Merkle32（2 × 7,584）+ 2 × PRF（2 × 237）+ 2 × `bounded_sum`
  （u128）+ 6 `equal`。actual は range gadget が conservative estimate より安い。
- 単一 proof で honest verify PASS。root public/witness、PRF output、key、domain、
  context、amount、u128 overflow、root swap、domain/key swap をすべて拒否。
- `estimated <= 32768` と `actual <= 32768` の両方を assert。
- core 報告の実行時間: T10 debug test は約 1,900 s（本担当では再実行せず）。

C ABI 実行結果（本担当、2026-12-11）:

```text
cargo test --locked --no-default-features --features groth16-bls12381-prover \
  --test groth16_bls12381_ffi
13 passed; 0 failed; 1 ignored (Merkle32 slow test); finished in 29.47 s
```

## 8. Fixture（T10 composite）

`examples/groth16_bls12381_prf_fixture.rs` が固定 seed で再生成する
test-only fixture（`/tmp/opencode/h3_prf_fixture.hex`、本担当で再生成して同一内容を
確認）:

| 項目 | 実測 bytes | 内訳 |
|---|---:|---|
| `CIRCUIT` | **836** | 5 public / 140 private / 24 ops |
| `VK` | **676** | `RCG16B2V` |
| `PROOF` | **276** | `RCG16B2P` |
| `PK` | **6,203,284** | `RCG16B2K` |
| `INPUTS` | **160** | 5 public × 32 B |
| `WITNESS` | **4,480** | 140 private × 32 B |

- `ESTIMATED_CONSTRAINTS=21808`、`SETUP=development-fixed-seed-NOT-PRODUCTION`。
- fixture 実行時間（release、setup + prove + verify + file write）:
  **本担当再測 27 s**。core 報告値は約 41 s。同一 fixture を出力し、proof を含む
  公開 field は一致した。
- WITNESS は test-only secret を含む。fixture / provenance に本番鍵を書かない。

## 9. Cross-runtime 状態（実測）

web/ICP 担当の実測結果を引用する。数値はすべて同担当の実行結果であり、本担当で
再計測したものではない。

### 9.1 対象 fixture

T10 / PRF composite（§8 と同一）: CIRCUIT **836 B** / VK **676 B** / PROOF
**276 B** / PK **6,203,284 B** / INPUTS **160 B**（5 public）/ WITNESS
**4,480 B**（140 private）、estimated constraints **21,808**。actual **21,212** は
native Rust の core 実測（§7）。

### 9.2 PRF T10 cross-runtime（`ci/test_groth16_bls12381_prf_web.sh` PASS）

| runtime | 実測 |
|---|---|
| Node WASM prove | **72,404 ms**、RSS **157,180 KiB**、linear memory **89,325,568 B** |
| Node WASI verify | **49.3 ms**、linear memory **1,310,720 B** |
| Chromium 158 Worker prove | **71,135 / 69,432 ms**、memory **89,325,568 B**、bad witness 拒否・entropy failure 拒否・witness zeroize 確認 |
| PocketIC verify | **326,844,556 instructions**、cycles **334,659,612**、memory **1,310,720 B**、malformed / tampered 拒否 |
| WASM bytes | browser prover **1,501,198 B** / WASI verifier **500,454 B** / canister **428,456 B** |

最終再実行の evidence JSON: `/tmp/opencode/h3-prf-web.zAurns/h3-prf-web-evidence.json`。
初回 run は Node 74,494 ms / PocketIC 326,864,118 instructions であり、run 間で数 % の
変動がある。単一環境の参考値として扱い、p50/p95 の代用にしない。

cross-runtime **verification matrix**（fixture/Node/Worker × native/WASI/PocketIC）は
9/9 PASS、tampered/wrong public input は全 verifier で拒否。詳細は
[h3-cross-runtime-matrix](h3-cross-runtime-matrix.md)。Node/Worker は同じ Rust
prover core、native/WASI は同じ verifier binary を使うため、生成元・verifier 実装の
暗号学的独立性は主張しない。

### 9.3 square 回帰（非 PRF、`ci/test_groth16_bls12381_web.sh` PASS）

| runtime | 実測 |
|---|---|
| Node WASM prove / WASI verify | **117.9 ms** / **63.1 ms** |
| Chromium 158 Worker prove | **132.2 / 77.6 ms** |
| WASI verify | **47.9 ms** |
| PocketIC | **261,289,555 instructions**、memory **1,310,720 B** |

### 9.4 runtime 別状態

| runtime | 状態 |
|---|---|
| native Rust（`setup`/`prove`/`verify`） | **MEASURED**（本担当） |
| C ABI（canonical `setup`/`prove`/`verify`） | **MEASURED**（本担当、13 tests） |
| Node WASM / WASI verify（PRF T10） | **MEASURED**（web 担当） |
| Chromium 158 Worker（PRF T10） | **MEASURED**（web 担当） |
| PocketIC verify（PRF T10） | **MEASURED**（web 担当） |
| Nim builder / PRF test | **MEASURED**（Nim `prf` builder、prover 15 tests / verifier 15 tests PASS。unknown tag/wrong aux/cap を含む） |
| PRF/T10 native p50/p95 | **MEASURED**（PRF prove p95 323.194 ms、T10 prove p95 21,421.492 ms、T10 RSS 110,304 KiB。[h3-prf-benchmarks](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h3-prf-benchmarks.md)） |
| PRF/T10 WASM/Worker p50/p95 | **NOT MEASURED**（単発〜2 サンプル） |
| mobile/desktop 実機、mainnet ICP | **NOT MEASURED**（対象外） |

Chromium/Playwright と `@dfinity/pic` は利用可能で、上記スクリプトの NOT MEASURED
は 0 件。native PRF/T10 の p50/p95 は
[h3-prf-benchmarks](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h3-prf-benchmarks.md) で計測済み。WASM/Worker の p50/p95 は
未計測であり、性能の統計的代表値としては扱わない。RCCIRB2/PRF の deterministic
fuzz は [h3-fuzz-robustness](h3-fuzz-robustness.md)（10,000 corpus、panic 0）。

## 10. 再現コマンド

```sh
cd /application/rustcrypto-ffi

# PRF KAT / T07 / T08（gadget）
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_hash

# C ABI PRF 単体 + resource/DoS
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_ffi

# T10 単一 proof（約 30 分。core 実測を引用する場合は省略可）
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_prover \
  t10_two_merkle_two_prf_u128_conservation_single_proof

# verify-only が prover/hash をリンクしないこと
cargo check --locked --no-default-features --features groth16-bls12381

# cross-runtime（Node WASM / Chromium Worker / WASI / PocketIC、PRF T10）
cd /application
bash ci/test_groth16_bls12381_prf_web.sh

# fixture 再生成（release、約 27 s）
cd /application/rustcrypto-ffi
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover --example groth16_bls12381_prf_fixture -- \
  /tmp/opencode/h3_prf_fixture.hex
```

```sh
# Nim（archive bundle を用意した後。PRF test は他担当が追加済み）
cd /application
nim c -r tests/algorithm/test_groth16_bls12381_prover.nim
```

## 11. Evidence checklist（C1–C5）

| ID | evidence | 状態 |
|---|---|---|
| C1 | exact spec / PRF 仮定 / key・domain policy / provenance / dependency pin / 残リスク（ADR-0119） | **DONE** |
| C2 | native + 独立参照実装 KAT 7（reference permutation / Neptune / R1CS / 固定期待値の 4 者一致）、T07/T08、237 constraints、canonical codec、zeroization | **DONE（第三者 KAT は NONE）** |
| C3 | builder/parser/synthesis/opcode 9/cost/typed digest/binding、Rust/Nim/C ABI/archives、unknown profile/wrong aux/旧 v1 拒否 | **DONE（Rust/Nim/C ABI/archives）** |
| C4 | T10 単一 proof、estimated 21,808 / actual 21,212、cap、全 mutation 拒否 | **DONE（core 実測）** |
| C5 | native/C ABI、Node WASM/Chromium/WASI/PocketIC の PRF T10、bytes、RSS/linear memory、ICP instructions、native p50/p95、9/9 verification matrix | **DONE（native p50/p95 測定済み。WASM/Worker p50/p95・mobile・mainnet は NOT MEASURED）** |

## 12. 残リスク

- 未監査（ADR-0116 の L2 分類）。L1 ではない。
- 第三者 KAT なし。自己生成 7 vector は construction の regression であって第三者
  vector ではない。
- Poseidon keyed mode exact parameter の第三者 cryptanalysis なし。ADBK 2020 audit
  は hash 対象で keyed mode を対象外とする。
- `R_P=55` margin 再評価、audit mapping、ceremony / key provenance、release 承認は
  Gate D。
- 単一 Fr 出力は約 `2^-127.5` で strict 128-bit ではない。
- zero key / `-CAP_TAG` 拒否は高レベル API 依存。回路単体では保証しない。
- zeroization は利用 primitive の内部状態まで保証しない。
- native PRF/T10 の p50/p95 は測定済み（[h3-prf-benchmarks](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h3-prf-benchmarks.md)）。
  WASM/Worker の p50/p95、mobile/desktop 実機、mainnet ICP は未測定。web 実測は
  単発〜2 サンプルであり、統計的代表値ではない。
- deterministic fuzz は coverage-guided ではない（[h3-fuzz-robustness](h3-fuzz-robustness.md)）。
- production / 実資産利用は不可。
