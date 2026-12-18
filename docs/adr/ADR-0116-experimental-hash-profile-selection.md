# ADR 0116 — Experimental hash profile selection: Neptune / Filecoin Poseidon（BLS12-381 Fr）と H-FRI composites

状態: **Experimental / provisional。実装・統合・試験を許可する。production / 実資産利用は未承認。**
（2026-12-11 V2-CUTOVER により H1/H2 の実装先は v2 正規面へ移行。下記追記参照）

> **2026-12-11 V2-CUTOVER 追記:** [ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md)
> により `groth16_bls12381` は `RCCIRB2` / `RCG16B2K` / `RCG16B2P` / `RCG16B2V` を
> 唯一の正規契約とし、`RCCIRB1` / `RCG16B1K` / `RCG16B1P` / `RCG16B1V` と
> v1 API / C ABI / feature / Nim define は廃止する（後方互換なし）。
> 本 ADR の profile 選定（Neptune / Filecoin Poseidon、L2、experimental）と
> Gate D の非主張は維持する。H1/H2 の実装・evidence は v2 envelope で再生成が必要であり、
> 本 ADR の status table にある未測定・未監査の項目を完了扱いにしない。
> 実装・再生成・未完了の記録は
> [v2-cutover](../engineering/v2-cutover.md) を参照する。

日付: 2026-12-11

関連:

- Branch 124 ルール（2026-12-11 maintainer 規範方針）
- [ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md)（v2-only cutover。v1 廃止）
- [v2 cutover 実装・再生成記録](../engineering/v2-cutover.md)
- [ADR 0114](ADR-0114-migration-priority.md)（BN254 廃止 → Goldilocks / Pasta → BLS fallback）
- [ADR 0115](ADR-0115-bls12381-hash-profile-review.md)（BLS hash profile の条件付き採用方針）
- [H0b: BLS12-381 hash 候補比較](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0b-bls-hash-candidates.md)
- [H0d PoC](../engineering/h0d-neptune-poc.md)
- [H0d 独立参照 KAT](../engineering/h0d-independent-kat.md)
- [H0d KAT / audit mapping](../engineering/h0d-neptune-kat-audit.md)
- [H3 PRF 評価](../engineering/h3-prf-construction-evaluation.md)
- [docs/hash-profiles.md](../hash-profiles.md)
- [docs/engineering/groth16-to-plonky3-migration.md](../engineering/groth16-to-plonky3-migration.md)
- `examples/bls12381-hash-poc/`
- `examples/plonky3-external-air/src/spend_u128.rs`
- `examples/zakura-external-circuit/src/two_path_u128.rs`

## Context

2026-12-11 の maintainer 方針は、外部監査待ち・第三者 KAT 待ち・個別承認待ちを
experimental 実装の停止理由から外し、実装者が方式・exact profile・API/ABI/wire を
選定して ADR/evidence に記録することを許可した。ライブラリ選定は
**L1（使用 version を第三者監査がカバー）> L2（未監査だが広く利用・継続保守）
> L3（その他の技術的に採用可能な上流実装・公表標準）** の順で行う。

H0b の比較では、BLS12-381 `Fr` 上で native と R1CS gadget の両方を持ち、
Filecoin 仕様に基づく exact profile を提供する候補は Neptune / Filecoin Poseidon
だけであった。HorizenLabs Poseidon2 は R1CS gadget がなく、Dusk Poseidon252 は
PLONK-only、ark-crypto-primitives は BLS Fr の承認済み production parameter set を
同梱しない。SHA-256 は別 profile / wire / API が必要である。

## Decision

1. **Experimental profile として Neptune / Filecoin Poseidon を選定する。**
   - field: BLS12-381 scalar `Fr`
   - width `t = 3`、arity 2、capacity 1
   - `R_F = 8`、`R_P = 55`、alpha 5（`x^5`）
   - domain tag `3`（`HashType::MerkleTree`、padding なし）
   - output: 単一 `Fr`
   - native / R1CS: `neptune 13.0.0`（bellpepper R1CS）を upstream とする。
2. **ライブラリ分類は L2 とする。** `neptune 13.0.0` は Filecoin で広く利用され、
   継続保守されているが、ADBK 2020 監査は `f08cc42`（v0.5.4）と修正 commit を
   対象とし、`13.0.0` / HEAD への audit mapping は **NOT VERIFIED** である。
   この未監査差分は Gate D の残リスクとして保持し、experimental 実装を止めない。
3. **独立実装 KAT を採用する。** Neptune を呼ばない参照実装（permutation、Cauchy MDS、
   Grain LFSR）を `examples/bls12381-hash-poc/src/reference.rs` に実装し、
   189 round constants・MDS・7 入力の出力を Neptune native / bellpepper / arkworks
   bridge と一致させた。これは **independent implementation KAT** であり、
   第三者機関・第三者実装の KAT ではない。第三者 KAT は Gate D の残課題とする。
4. **R1CS bridge を experimental の基盤とする。** bellpepper の
   `ConstraintSystem` を arkworks `ConstraintSystemRef<Fr>` に live mirror する
   `ArkBridge` を PoC で実装した。238 constraints、wrong-output rejection、
   canonical 境界、lifecycle / reentrancy / thread isolation を確認した。
   `bellpepper` の `Send` 要件と arkworks `Rc` の不一致、および別 thread drop 時の
   stale registry は production adapter の設計制約として記録する。
5. **H-FRI の P1 / P2 を experimental で実装する。**
   - P1: Goldilocks の単一 AIR `SpendU128`（AIR id 6）で、2-path Merkle32、
     shared root、secret witness、u128 range、2-in/2-out value conservation を拘束。
   - P2: Pasta/Zakura の compile-time external circuit `TwoPathU128Circuit`
     （external id `0x2_0002`）で同等 statement を実装。
   どちらも example/consumer であり、library の公開 API 追加ではない。
6. **H1 / H2 は experimental 実装を進める。** 新 IR revision / capability、
   typed builder、Poseidon gadget、Merkle32 depth 32、independent KAT、
   negative constraint tests を実装する。~~既存 `RCCIRB1` revision 1 の意味は
   変更しない。~~ V2-CUTOVER（[ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md)）
   により `RCCIRB1` は廃止し、H1/H2 は `RCCIRB2` の正規面で実装する。
7. **H3 は [ADR-0117](ADR-0117-h3-hmac-constraint-cap.md) の C（field-native PRF）を選択済み。** 公表仕様付き keyed construction を選定し、32,768 cap 内で experimental 実装・検証する。HMAC PoC は比較 evidence のみ、自動 fallback は禁止。hash / commitment を PRF と呼ばない。H3 の完了を H1/H2/H-FRI の前提にしない。
8. **Gate D は分離する。** 第三者監査、audit mapping、独立暗号レビュー、
   `R_P=55` の 128-bit margin 再評価、ceremony / key provenance / release 承認は
   production gate の残課題であり、experimental 実装の完了と混同しない。

## Evidence status

| evidence | status | note |
|---|---|---|
| exact profile / parameter provenance | **AVAILABLE** | H0d PoC / independent KAT |
| native / bellpepper / arkworks equality | **PASS** | 7 fixed vectors、238 constraints |
| independent implementation KAT | **AVAILABLE** | 189 constants / MDS / 7 inputs 一致 |
| third-party published KAT | **NOT FOUND** | Gate D residual |
| ADBK 2020 → 13.0.0 / HEAD audit mapping | **NOT VERIFIED** | Gate D residual |
| `R_P=55` 128-bit margin 再評価 | **NOT VERIFIED** | Gate D residual |
| bridge lifecycle / reentrancy / threads | **PASS** | 7 tests。cross-thread drop の stale registry は finding |
| runtime WASM / FFI | **NOT MEASURED** | native / wasm32 type check のみ |
| performance | **INDICATIVE ONLY** | release native hash p50 19.20 µs、bridge synthesis p50 3.63 ms |
| P1 Goldilocks u128 AIR | **PASS** | 7 tests + 3 lib tests。性能/ICP は NOT MEASURED |
| P2 Pasta two-path/u128 circuit | **PASS** | 10 tests。性能/監査は NOT MEASURED |
| P1/P2 native benchmark | **MEASURED（indicative）** | P1 prove p50 3,620.6 ms / verify 30.2 ms / proof 518,955 B。P2 prove p50 2,063.6 ms / verify 45.3 ms / proof 7,232 B。詳細は [benchmark](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/p1-p2-composite-benchmark.md) |
| H1/H2 BLS Poseidon/Merkle gadget | **PASS（gadget core）** | 4 lib + 6 integration tests。Poseidon 234 constraints、Merkle32 7584 constraints（237/level）。IR/builder/C ABI/Nim/FFI/WASM は未統合 |
| H1/H2 RCCIRB2 IR / setup-prove | **PASS（Rust experimental）** | `RCCIRB2` tags 7/8、typed builder、v2 setup/prove/verify。6 integration + 7 + 5 lib tests。proof 276B。C ABI/Nim/FFI/WASM は未統合 |
| H1/H2 RCCIRB2 C ABI | **PASS（Rust C ABI）** | v2 setup/prove roots、archive ownership、5 passed / 1 ignored FFI tests。`--check-only` archive invariants PASS。Nim/WASM/ICP は未統合 |
| H1/H2 RCCIRB2 Nim wrapper | **PASS（Nim）** | v2 builder/setup/prove、10 tests（Poseidon + Merkle32 含む）。WASM/ICP は未統合 |
| H1/H2 WASM | **PARTIAL** | wasm32-unknown-unknown / wasm32-wasip1 の `cargo check` 成功。runtime / Browser Worker / PocketIC は NOT MEASURED |
| H3 HMAC-SHA-256 PoC | **PASS（standalone PoC）** | native 14 + R1CS 7 tests。200,368 constraints（profile）。product API/IR/Nim/FFI/WASM は未統合 |

## Non-goals / non-claims

- 本 ADR は production / 実資産利用を承認しない。
- 単一 `Fr` digest を strict 128-bit と表示しない。
- 第三者監査済み、ADBK 監査が 13.0.0 をカバーすると主張しない。
- PRF を承認しない。H3 は別 gate。
- Goldilocks / Pasta の production 採用を主張しない。
- BN254 の削除、Stage C/D、資産移行を本 ADR で完了させない。

## Consequences

### 正の影響

- BLS12-381 fallback の hash profile と R1CS bridge が experimental で固定され、
  H1/H2 を進められる。
- P1/P2 の u128 2-in/2-out composite が example で実装され、H-FRI の gap を縮小。
- 監査・第三者 KAT を Gate D に分離し、experimental 開発を止めずに残リスクを管理できる。

### 負の影響・制約

- `neptune` / `blstrs` / `bellpepper` の依存追加により、BLS hash capability の
  archive closure と wasm/FFI 検証が必要になる。
- bridge の thread-local lifecycle は production adapter では再設計が必要。
- audit mapping と第三者 KAT がないため、production 承認には追加作業が必要。

## References

- Branch 124 ルール（2026-12-11）
- [ADR 0115](ADR-0115-bls12381-hash-profile-review.md)
- [ADR 0114](ADR-0114-migration-priority.md)
- [H0d PoC](../engineering/h0d-neptune-poc.md)
- [H0d independent KAT](../engineering/h0d-independent-kat.md)
- [H0d KAT / audit](../engineering/h0d-neptune-kat-audit.md)
- [H1/H2 BLS Poseidon / Merkle32 gadget core](../engineering/h1-bls-poseidon-gadget.md)
- [H1/H2 RCCIRB2 experimental IR / setup-prove](../engineering/h1-h2-rccirb2-experimental.md)
- [H1/H2 RCCIRB2 C ABI](../engineering/h1-h2-rccirb2-c-abi.md)
- [H1/H2 RCCIRB2 Nim wrapper](../engineering/h1-h2-rccirb2-nim.md)
- [H3 HMAC-SHA-256 PoC](../engineering/h3-hmac-sha256-poc.md)
- [H3 PRF evaluation](../engineering/h3-prf-construction-evaluation.md)
- [ADR 0117: H3 HMAC constraint cap / integration](ADR-0117-h3-hmac-constraint-cap.md)
- [ADR 0118: Groth16/BLS12-381 v2 cutover](ADR-0118-groth16-bls12381-v2-cutover.md)
- [v2 cutover 実装・再生成記録](../engineering/v2-cutover.md)
- Neptune: <https://github.com/lurk-lab/neptune>
- Filecoin Poseidon spec: <https://spec.filecoin.io/algorithms/crypto/poseidon>
