# ADR 0119 — H3 field-native PRF: Poseidon keyed sponge（secret capacity, rate 2 / capacity 1）

状態: **Accepted / implemented (experimental)。** exact construction は確定し、
native reference / R1CS gadget / `RCCIRB2` opcode 9 / T07/T08 / T10 / C ABI / fixture
を実装・測定した。第三者 KAT・外部監査・production 承認は **NONE / NOT MEASURED**
（Gate D）。production / 実資産利用は未承認。

日付: 2026-12-11

関連:

- Branch 124 ルール（2026-12-11 H3 は ADR-0117 C 案を採用）
- [ADR 0116](ADR-0116-experimental-hash-profile-selection.md)（Neptune / Filecoin Poseidon の experimental profile、L2）
- [ADR 0117](ADR-0117-h3-hmac-constraint-cap.md)（HMAC の constraint cap と C 案選択。本 ADR が C の exact construction を定める）
- [ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md)（`RCCIRB2` / `RCG16B2K` の v2-only 契約）
- [H3 PRF 評価](../engineering/h3-prf-construction-evaluation.md)
- [H3 Poseidon PRF engineering](../engineering/h3-poseidon-prf.md)
- [H3 HMAC-SHA-256 PoC](../engineering/h3-hmac-sha256-poc.md)（比較 evidence のみ）
- [docs/groth16-bls12381-prover.md](../groth16-bls12381-prover.md)
- `/tmp/opencode/h3_field_native_prf_spec.md`（exact construction の正本）

## Context

H3 は [ADR-0117](ADR-0117-h3-hmac-constraint-cap.md) で C（field-native PRF）を
experimental 開発経路として選択済みだが、exact keyed construction・IR opcode・
key/domain policy・evidence は未確定だった。HMAC-SHA-256 は 200,368 constraints で
`MAX_CONSTRAINTS = 32,768` を約 6 倍超過し、比較 evidence にとどまる。

本 ADR は、BLS12-381 `Fr` 上で公表された **keyed sponge mode** を、H1/H2 と同一の
pinned Neptune / Filecoin Poseidon permutation に instantiate した exact
construction を確定する。これは独自 PRF の設計ではなく、公表 mode の
パラメータ固定と framing の確定である。

## Decision

### 1. Exact construction（正本）

- Field: BLS12-381 `Fr`。
- Permutation `P`: Neptune / Filecoin Poseidon（`neptune 13.0.0`、
  `PoseidonConstants::<blstrs::Scalar, U2>::new()`、`t=3`、`R_F=8`、`R_P=55`、
  `alpha=5`、Grain LFSR 由来の round constants / MDS）。H1/H2 の Merkle node hash と
  **同一 permutation** を使うが、本構成は Merkle compression ではない。
- Mode: **keyed sponge with secret capacity**。rate `r=2`（state lane 1,2）、
  capacity `c=1`（state lane 0）。key が capacity lane を占有し、message が rate lane を占める。
- 固定 capacity tag（公開定数）:

  ```text
  CAP_TAG = Fr::from_be_bytes_mod_order(
      b"RCG16B2/H3/Poseidon-keyed-sponge/PRF/capacity-tag/v1")
  ```

- 固定 mode tag（docs / domain registry 用。吸収はしない）:

  ```text
  PROFILE = "RCCIRB2/H3/Poseidon-keyed-sponge/v1"
  ```

- Exact function:

  ```text
  prf(key, domain, context):
    state  = [ key + CAP_TAG, domain, context ]   // each Fr
    state  = P(state)                             // Neptune/Filecoin Poseidon, t=3
    return state[1]                               // single Fr, typed PrfDigest
  ```

- 以降 `state` の lane 0 が capacity、lane 1/2 が rate である。`key + CAP_TAG` を
  capacity に置くことで、key が公開されない限り capacity は秘密のまま保たれる。
  `domain`（公開 Fr）と `context`（拘束 wire）は最初の permutation で rate に
  吸収され、出力は rate lane 1 から取り出す。

### 2. Provenance（独自設計ではないこと）

本構成は次の公表物に基づく **汎用 keyed sponge mode の Poseidon instantiation** で
あり、新しい PRF mode を設計したものではない。

- Bertoni–Daemen–Peeters–Van Assche, sponge construction（PRF としての keyed sponge の基礎）。
- Andreeva–Daemen–Mennink–Van Assche 2015（keyed sponge の PRF 解析）。
- Mennink 2018（suffix / keyed sponge の security bound）。
- Grassi, Khovratovich, Rechberger, Roy, Schofnegger. Poseidon（USENIX Security 2021）。
- Filecoin Poseidon specification（permutation / 定数 / arity framing）。
- `neptune 13.0.0`（native + bellpepper R1CS 実装の pin。ADR-0116 で L2 分類）。

**非流用の明示:** Merkle-hash の collision / preimage 仮定を PRF の識別不能性の
証明として流用しない。ADBK 2020 audit は Poseidon の **hash** を対象とし、本 ADR の
**keyed mode** を対象外とする。したがって audit の存在を keyed PRF の承認根拠にしない。

### 3. Security assumption（適用範囲）

- 仮定: **secret-capacity keyed sponge PRF in the ideal permutation model**、
  加えて pinned Poseidon permutation の仮定（round 数・定数・MDS の固定）。
- 出力は単一 `Fr`（約 255-bit の field element）だが、generic PRF advantage は
  1 field element あたり約 `2^-127.5` であり、**strict 128-bit を主張しない**。
- MAC 偽造不能性・KDF・nullifier 等の用途別安全性は、本 ADR の generic PRF bound
  とは別に評価する。単一 Fr を 128-bit security の保証として表示しない。
- Poseidon keyed mode の exact parameter（`R_P=55` 等）に対する第三者 cryptanalysis
  は未了（残リスク、後述）。`R_P=55` margin の再評価は Gate D。

### 4. Key / domain / context / output policy

**Key policy:**

- canonical 32-byte big-endian `Fr`（`value < p`）。非 canonical・wrong endian を拒否。
- CSPRNG で生成し、**128-bit 以上の entropy** を要求する。
- 高レベル API は `key == 0` と `key == -CAP_TAG` を拒否する。前者は capacity が
  既知 tag のみ、後者は capacity が 0 になり、いずれも秘密性が破綻するため。
- secret buffer は zeroization する（共有 primitive の残留は残リスクとして明記）。
- 回路は任意の canonical key を受け入れる。key の生成・検査は caller/API の
  policy であり、回路内の制約と混同しない。

**Domain policy:**

- 用途別に登録した public `Fr`。node hash / commitment / nullifier / key derivation で
  再利用しない。
- 回路に **constant または public input** として束縛し、host-only で選ばせない。
- `context` は用途・対象・version を束縛する caller `Fr`。公開/秘密は用途に応じるが、
  必ず **拘束された wire** とし、未拘束 witness を拒否する。

**Output:**

- 単一 `Fr` を typed `PrfDigest` として返す。
- multi-element digest を**切り詰めない**。単一 Fr を strict 128-bit と表示しない。
- caller が `enforceEqual` で public input に結び付けるか、次の constrained gadget に渡す。

### 5. IR / wire（`RCCIRB2`）

- 新 opcode: tag `9`（`prf`）。
- `argc = 3`（`domain`, `key`, `context` の順）。
- `aux = HASH_PROFILE_AUX (1)`（本 hash profile）。
- 1 result wire（typed `PrfDigest`、単一 Fr）。
- 保守的 builder cost: `PRF_CONSTRAINTS = 237`（1 permutation、lane 0 が key 依存の
  ため constant folding しない）。**実測 `cs.num_constraints() == 237`** で builder
  estimate と一致（T07 の 7 KAT で assert）。実測が builder estimate を超える場合は
  fail closed とする方針を維持する。
- `MAX_CONSTRAINTS = 32768` は**不変**。未知 tag 10+、wrong arity/aux は fail closed。
- **既存 tag 0–8 の意味を変えない。** tag 9 は以前 invalid だったため、旧 circuit の
  digest・意味・proof は不変。
- PK/VK/proof の binding は **circuit bytes の digest** で維持する（`RCG16B2-CIRC-v1-...`
  の domain と canonical `RCCIRB2` bytes に tag 9 が含まれる）。
- 新 C ABI シンボルは追加しない。既存 canonical `setup` / `prove` / `verify` が
  circuit bytes を運ぶ。Nim builder に `prf(domain, key, context)` を追加する。

### 6. T10 composite

単一 `RCCIRB2` circuit・単一 proof で次を同時に満たす:

- 2 real Merkle32 memberships（各 65 private wires）を 2 つの public root に対して。
- 2 PRF outputs（各 3 wires）を 2 つの public digest に対して。
- u128 range と 2-in/2-out conservation（`bounded_sum` 等で `a0+a1 == b0+b1`）。

estimated cost と実際の synthesis の**両方**が `<= 32768` であること。root / PRF
output / key / domain / context / amount / overflow / swap の mutation を拒否すること。

### 7. 代替案と却下理由

| 案 | 判断 | 理由 |
|---|---|---|
| HMAC-SHA-256 | 比較 evidence のみ | 200,368 constraints で 32,768 cap を約 6 倍超過。統合しない |
| cap 引き上げ | 不採用（現方針） | DoS / heap / ingress / WASM memory / PK size の負担増。別 ADR / maintainer 判断が必要 |
| 別 proof system | 不採用（現方針） | 複数 proof と statement binding の複雑性。単一 proof の T10 を維持 |
| non-adoption（PRF 非対応） | 不採用（現方針） | H3 / T10 を実装目標に残す |
| 通常の Poseidon hash を PRF と呼ぶ | 却下 | 鍵なし hash は PRF ではない。secret capacity の keyed mode が必須 |
| 独自定数 / round 削減 | 禁止 | 根拠のない parameter 変更・安全性弱体化。pinned profile のみ |

### 8. 残リスク / 非主張

- **未監査**。ADR-0116 の L2 分類を維持し、L1 ではない。
- **第三者 KAT なし（NONE）**。C2 の 7 vector は独立参照実装（reference permutation）、Neptune native、
  R1CS gadget、固定期待値の 4 者一致でクロスチェックするが、第三者 KAT ではない。
  「第三者 KAT 済み」とは主張しない。
- Poseidon keyed mode の exact parameter に対する**第三者 cryptanalysis なし**。
- **Gate D 未了**: 外部監査、audit mapping、`R_P=55` margin 再評価、
  ceremony / key provenance、release 承認。
- **production / 実資産利用は不可。** experimental の完了を production 承認とみなさない。
- `key == 0` / `key == -CAP_TAG` の拒否は **高レベル API 依存**。回路は任意の
  canonical key を受けるため、API を迂回した呼び出しは caller 責任。
- zeroization は利用 primitive の内部状態まで保証しない。
- 本 ADR は単一 Fr 出力について strict 128-bit を主張しない。

### 9. Evidence status（実測）

数値は本リポジトリの実測、または core 担当の実測報告値を出典付きで引用する。
未測定は **NOT MEASURED**、存在しない evidence は **NONE** と明記する。

| evidence | status | 値 / 出典 |
|---|---|---|
| exact construction / provenance / policy | **DONE** | 本 ADR §1–§4 |
| R1CS gadget constraint count | **MEASURED** | **237**（`PRF_CONSTRAINTS` と一致）。`prf_gadget_matches_native_kat_and_constraints`、src unit `groth16_bls12381_prf_native_kat_and_r1cs_equality` |
| native + independent reference KAT | **MEASURED** | 7 vector（reference permutation / Neptune / R1CS / 固定期待値の 4 者一致、`tests/groth16_bls12381_hash.rs`）。第三者 KAT は **NONE** |
| T07 determinism / KAT / native=R1CS | **MEASURED** | `prf_gadget_matches_native_kat_and_constraints` PASS |
| T08 key/domain/context/output mutation | **MEASURED** | `prf_gadget_rejects_key_domain_context_and_output_mutation`、`prf_key_policy_is_caller_side` PASS |
| T10 single proof / cap / mutations | **MEASURED（core）** | estimated **21,808** / actual **21,212**（<= 32,768）。`t10_two_merkle_two_prf_u128_conservation_single_proof`。本担当では 30 分級のため再実行せず |
| C ABI PRF setup/prove/verify | **MEASURED** | `canonical_prf_setup_prove_verify_through_c_abi` ほか。`groth16_bls12381_ffi`: 13 passed / 1 ignored / 29.47 s |
| PRF resource / malformed | **MEASURED** | 138 op で cap、139 で reject。unknown tag / wrong aux / arity / truncated / trailing を拒否 |
| fixture bytes | **MEASURED** | CIRCUIT 836 / VK 676 / PROOF 276 / PK 6,203,284 / INPUTS 160 / WITNESS 4,480 |
| fixture runtime | **MEASURED** | release 27 s（本担当再測、core 報告は約 41 s）。同一 fixture 出力 |
| native Rust / C ABI | **MEASURED** | 上記 |
| Nim PRF runtime test | **MEASURED** | Nim `prf` builder、prover 15 tests / verifier 15 tests PASS（unknown tag/wrong aux/cap 含む） |
| Node WASM / Chromium Worker / WASI / PocketIC | **MEASURED** | `ci/test_groth16_bls12381_prf_web.sh` PASS。Node prove 72,404 ms / RSS 157,180 KiB / linear 89,325,568 B、WASI verify 49.3 ms、Chromium prove 71,135 / 69,432 ms、PocketIC 326,844,556 instructions / cycles 334,659,612 / memory 1,310,720 B。WASM bytes: 1,501,198 / 500,454 / 428,456 B |
| RSS / linear memory / ICP instructions | **MEASURED** | 上記（Node RSS 157,180 KiB、browser linear 89,325,568 B、PocketIC 326,844,556 instructions / 1,310,720 B） |
| p50/p95 分布 | **NOT MEASURED** | 単発〜2 サンプル。mobile/desktop 実機・mainnet ICP は対象外 |
| 第三者 KAT | **NONE** | 自己生成 regression vector で代替しない |
| 外部 cryptanalysis / 独立監査 | **NONE** | ADBK 2020 は hash 対象で keyed mode 対象外 |
| ceremony / key provenance / release 承認 | **NONE** | Gate D |
| production / 実資産利用 | **NONE** | 不可 |

**H3-C2（native reference + KAT + R1CS gadget equality）:** 実装済み。7 KAT、
key/domain/context/output mutation、canonical codec、constraint count 237。

**H3-C3（builder / parser / synthesis / opcode / cost / binding）:** Rust/C ABI で
実装・検証済み。tag 9 の builder/parser/synthesis、cost、circuit digest/PK/VK
binding、unknown profile / wrong aux / 旧 v1 拒否。

**H3-C4（T10 単一 proof）:** core 実測で完了。2 real Merkle32 + 2 PRF + u128
range / 2-in/2-out conservation を単一 proof で setup/prove/verify し、
estimated / actual の両方が `<= 32768`。

**H3-C5（cross-runtime）:** native / C ABI に加え、Node WASM / Chromium 158
Worker / WASI / PocketIC を PRF T10 fixture で実測済み（§9 の値）。p50/p95 分布、
mobile/desktop 実機、mainnet ICP は **NOT MEASURED**。第三者 KAT・外部監査・
production は **NONE**（Gate D）。

**再現コマンド:**

```sh
cd /application/rustcrypto-ffi
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_hash
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_ffi
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_prover \
  t10_two_merkle_two_prf_u128_conservation_single_proof
```

## Consequences

### 正の影響

- H3 の exact keyed construction・framing・IR opcode・key/domain policy が確定し、
  Rust gadget / builder / synthesis / C ABI が同一仕様で実装・測定された。
- 単一 proof・既存 32,768 cap・既存 permutation の再利用で T10 を満たした
  （estimated 21,808 / actual 21,212）。
- tag 9 は以前 invalid のため、旧 circuit の意味と digest を変えない。

### 負の影響・制約

- Rust / C ABI / Node WASM / Chromium Worker / WASI / PocketIC は実装・測定済み
  だが、PRF p50/p95 分布、mobile/desktop 実機、mainnet ICP、第三者 KAT、外部監査は
  **NOT MEASURED / NONE**。統計的性能値や cross-runtime の本番保証としては主張しない。
- 単一 Fr 出力は strict 128-bit ではなく、用途によっては multi-element digest が
  必要になる可能性がある（本 ADR の範囲外）。
- key の zero key 拒否は API 依存で、回路単体では保証しない。

## Non-goals

- HMAC の統合、cap 引き上げ、別 proof system、独自 Poseidon 定数 / round 変更、
  v1 復活、production 承認。
- 本 ADR は experimental 実装の exact construction を確定するものであり、
  Gate D の監査・ceremony・release 承認を代替しない。

## References

- Bertoni, Daemen, Peeters, Van Assche. *Sponge functions* / *Cryptographic sponge functions*.
- Andreeva, Daemen, Mennink, Van Assche. *Security of Keyed Sponge Constructions Using a Modular Proof Approach*, FSE 2015.
- Mennink. *Keyed Sponges and Suffix-Free Pseudo-Random Functions*, 2018. <https://eprint.iacr.org/2018/449>
- Grassi et al. *Poseidon: A New Hash Function for Zero-Knowledge Proof Systems*, USENIX Security 2021. <https://eprint.iacr.org/2019/458>
- Filecoin Poseidon specification. <https://spec.filecoin.io/algorithms/crypto/poseidon>
- Neptune 13.0.0. <https://github.com/lurk-lab/neptune>
- [ADR 0116](ADR-0116-experimental-hash-profile-selection.md) / [ADR 0117](ADR-0117-h3-hmac-constraint-cap.md) / [ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md)
- [H3 Poseidon PRF engineering](../engineering/h3-poseidon-prf.md) / [H3 PRF evaluation](../engineering/h3-prf-construction-evaluation.md)
