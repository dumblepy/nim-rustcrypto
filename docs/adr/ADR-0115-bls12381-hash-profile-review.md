# ADR 0115 — BLS12-381 hash profile review（H0c）: 現時点で承認なし / maintainer 承認待ち

状態: **Proposed / BLOCKED。BLS12-381 `Fr` hash profile は未承認。HP-5 は unsupported のまま。H1–H3 は maintainer の profile 承認まで着手しない。**

日付: 2026-12-10

関連:

- Branch 124 ルール（2026-12-10 追補、H0a–H0c / H-FRI / P0–P3）
- 親 Issue #115（BN254 廃止・移行）
- #119（Groth16/BLS12-381 の hash-free profile）、#123（field / hash 契約）
- [ADR 0110](ADR-0110-groth16-bls12381.md)（Groth16/BLS12-381 experimental）
- [ADR 0111](ADR-0111-bn254-field-only-and-hash-profiles.md)（field / hash profile registry）
- [ADR 0113](ADR-0113-bls12381-hash-gadget-blocked.md)（BLS hash gadget の条件付き不採用）
- [ADR 0114](ADR-0114-migration-priority.md)（BN254 廃止 → Goldilocks / Pasta → BLS fallback）
- [H0a: Goldilocks / Pasta 評価](../engineering/h0a-goldilocks-pasta-evaluation.md)
- [H0b: BLS12-381 hash 候補比較](../engineering/h0b-bls-hash-candidates.md)
- [docs/hash-profiles.md](../hash-profiles.md)（HP-5 は unsupported）
- [docs/engineering/groth16-to-plonky3-migration.md](../engineering/groth16-to-plonky3-migration.md)（H-FRI）

## Context

Branch 124 の 2026-12-10 追補は、P0 = BN254 廃止、P1 = Goldilocks / Plonky3、
P2 = Pasta / Zakura、P3 = BLS12-381 fallback の順序を定めた。H0a は P1 / P2 の
表現力を評価し、H0b は BLS12-381 `Fr` hash の候補を比較した。本 ADR は H0c として、
その結果から **exact な hash profile を承認できるか**を判定する。

H0a の結論:

- Goldilocks は 2-path Merkle32 + shared root + boolean direction + secret witness +
  2-in/2-out value conservation + WASM の実装を持つ。u128 range はあるが、
  **u128 の 2-in/2-out を同一 AIR で束縛する composite は未提供**。
- Pasta/Zakura は Merkle32 single path、u128 range、u64 value conservation を
  個別 circuit として持つ。2-path shared-root と u128 conservation は未提供。
- **PRF は両者とも未承認・未実装**。hash / nullifier を PRF と表示しない。
- どちらも Groth16 proof/VK/pairing interop を提供しない。Groth16 interop が
  要件なら BLS12-381 fallback を別要件として評価する。

H0b の結論:

| 候補 | 状態 | 主な blocker |
|---|---|---|
| Neptune / Filecoin Poseidon（BLS12-381 Fr、t=3、R_F=8、R_P=55、alpha=5、domain tag 3） | native + bellpepper R1CS、ADBK 2020 監査、上流回帰 vector | `blstrs::Scalar` と arkworks の型橋渡し、独立 KAT 未確認、2020 年監査の pinned HEAD への mapping、WASM/FFI 未検証 |
| ark-crypto-primitives Poseidon（0.5.1 / 0.6.1、0.5.0 は yank） | arkworks 型の native + `PoseidonSpongeVar` | BLS Fr の承認済み production parameter set がない（test-only default は alpha=17 / R_P=31）、domain/padding 未定義、監査なし、0.5.1 の Poseidon 差分未確認、0.6.1 は arkworks 0.6 系への移行 |
| HorizenLabs Poseidon2（zkhash 0.2.0） | native permutation/compression | R1CS gadget なし、監査 NONE FOUND、profile/API が Filecoin と別 |
| Dusk Poseidon252 | PLONK gadget | R1CS gadget ではない。R1CS には新規 gadget が必要 |
| SHA-256（ark-crypto-primitives） | primitive の独立 KAT、R1CS `Sha256Gadget` | 32-byte digest で単一 `Fr` API と非互換。別 profile / wire / API が必要。制約コスト大、gadget 監査なし |

全候補の詳細、URL、version/commit、license/MSRV、parameter provenance、audit、
constraint 数、未確認事項は
[H0b](../engineering/h0b-bls-hash-candidates.md) を single source of truth とする。

## Decision

1. **現時点で BLS12-381 `Fr` hash profile を承認しない。** HP-5 は
   [docs/hash-profiles.md](../hash-profiles.md) の **unsupported** を維持する。
   H1–H3 は blocked のままとし、未承認 profile の gadget / builder / IR / ABI /
   archive / KAT を実装しない。
2. **BLS12-381 は fallback であり、P1/P2 の未実装を BLS 選択の理由にしない。**
   Groth16 proof/VK/pairing interop など、Goldilocks / Pasta では満たせない
   明示要件がある場合だけ P3 を評価する。BLS を選んでも HP-5 の hash が自動的に
   承認されるわけではない。
3. **maintainer レビューに進める最有力候補は Neptune / Filecoin Poseidon の
   exact profile** とする。承認には次をすべて要求する。
   - Filecoin spec の exact parameter（BLS12-381 Fr、M=128、t=3、R_F=8、R_P=55、
     alpha=5、arity 2 の domain tag 3、padding/encoding）を固定する。
   - `blstrs::Scalar` と `ark_bls12_381::Fr` の型橋渡し、canonical encoding、
     constraint system の互換性を検証する。
   - Neptune の constants 生成（Grain LFSR）の provenance と再現性を固定する。
   - 独立 KAT（上流回帰 vector 以外の第三者 vector または独立実装）を用意する。
   - ADBK 2020 監査の対象 commit/profile を pinned HEAD に mapping し、未監査差分を
     記録する。
   - native / R1CS equality、WASM/FFI、constraint count を実測する。
   - maintainer が profile ID/revision と production/staging 区分を承認する。
4. **ark-crypto-primitives を採用する場合は 0.5.1 または 0.6.1 以降**とし、exact BLS Fr
   parameter set、domain/padding、独立 KAT、監査、arkworks 0.6 系への移行（0.6.1 の
   場合）を別 ADR で承認する。0.5.0 は yank のため新規 pin しない。0.5.1 は非 yank
   だが Poseidon 差分が未確認である。test-only default を production profile と
   読み替えない。
5. **SHA-256 は Poseidon の代替として同一 wire/API に混ぜない。** 採用する場合は
   別 profile ID / revision / wire / API とし、32-byte digest の framing、
   制約コスト、監査を独立に承認する。単一 `Fr` digest への切り詰めを行わない。
6. **BN254 の延命を行わない。** BLS hash の未承認は BN254 廃止（P0）の延期理由に
   しない。BN254 legacy は履歴検証のみとし、新規資産・新規 root・新規 proof の
   認可に使わない。
7. **PRF は H3 の独立 gate** とする。hash profile の承認は PRF の承認ではない。
   keyed construction、key entropy/encoding、domain separation、用途分離の独立評価が
   ない限り `prf` を提供しない。

## H0c approval checklist（すべて AND）

- [ ] exact profile: hash 名、profile ID/revision、field、arity/padding/domain、
      S-box/rounds/MDS/constants または byte framing、出力長。
- [ ] parameter provenance: spec / generator / commit / 再現手順。
- [ ] native implementation と R1CS gadget が同一 profile/domain/arity/padding/output。
- [ ] 独立 KAT（第三者の canonical hex、native/circuit equality）。
- [ ] collision/preimage/PRF の区別、generic output bound、最新解析、audit scope、
      未監査部分、残リスク。
- [ ] type bridge / encoding / WASM / FFI / constraint count の実測。
- [ ] maintainer による profile 承認と production/staging 区分。
- [ ] 新 circuit IR revision / capability bit、circuit/PK/VK digest binding、
      新 setup 鍵の再生成手順（H1 以降）。

## Status

| Phase | 内容 | 状態 |
|---|---|---|
| H0a | Goldilocks / Pasta の hash-bearing statement 評価 | **完了**（[evidence](../engineering/h0a-goldilocks-pasta-evaluation.md)） |
| H0b | BLS12-381 hash 候補比較 | **完了**（[evidence](../engineering/h0b-bls-hash-candidates.md)） |
| H0c | exact profile の承認 | **レビュー完了 / 承認なし**。本 ADR は判断材料であり、maintainer 承認待ち |
| H1 | 承認済み hash の native / R1CS gadget / builder / IR / KAT | **BLOCKED** |
| H2 | Merkle32 gadget | **BLOCKED**（H1 の node hash に依存） |
| H3 | PRF | **BLOCKED**（独立 gate） |
| H-FRI | Plonky3 external AIR の hash-bearing example | **一部完了**（2-path Merkle32 + value conservation、u128 range、PRF 非公開。u128 2-in/2-out composite は未提供） |
| H4–H6 | cross-runtime / 性能 / T01–T14 の hash-dependent 部分 | **BLOCKED / PARTIAL**（H1–H3 未承認） |

## Non-goals / non-claims

- 本 ADR は BLS12-381 hash profile の採用・production 承認・監査完了を主張しない。
- 単一 `Fr` digest を strict 128-bit と表示しない。BLS12-381 の pairing security も
  別評価である。
- BN254 の完全削除、Stage C/D、資産移行を本 ADR で完了させない。
- Goldilocks / Pasta の production 採用、PRF、Groth16 interop を主張しない。
- 候補の存在、generic gadget、上流 test vector の存在を採用根拠にしない。

## Consequences

### 正の影響

- 未承認 profile の実装を避けつつ、BLS fallback の候補と blocker を一箇所に固定できる。
- P1/P2 を先に評価する方針と、BN254 廃止を遅らせない方針が両立する。
- H1 着手前に必要な KAT・監査・型橋渡し・maintainer 承認が明確になる。

### 負の影響・制約

- BLS12-381 上で hash-dependent statement を必要とする consumer は、承認まで
  利用できない。Goldilocks / Pasta へ移行するか、Groth16 interop を再検討する必要が
  ある。
- Neptune/Filecoin を採用する場合も、blstrs/arkworks の型橋渡しと再監査が必要で、
  リードタイムが長い。
- HP-5 の未承認が続く限り、H1–H3 / H4–H6 の hash-dependent 部分は BLOCKED である。

## References

- [H0a: Goldilocks / Pasta 評価](../engineering/h0a-goldilocks-pasta-evaluation.md)
- [H0b: BLS12-381 hash 候補比較](../engineering/h0b-bls-hash-candidates.md)
- [ADR-0113](ADR-0113-bls12381-hash-gadget-blocked.md)
- [ADR-0114](ADR-0114-migration-priority.md)
- [docs/hash-profiles.md](../hash-profiles.md)
- [docs/field-profiles.md](../field-profiles.md)
- [docs/groth16-bls12381-prover.md](../groth16-bls12381-prover.md)
- [docs/engineering/groth16-to-plonky3-migration.md](../engineering/groth16-to-plonky3-migration.md)
- Filecoin Poseidon spec: <https://spec.filecoin.io/algorithms/crypto/poseidon>
- Neptune: <https://github.com/lurk-lab/neptune>
- ark-crypto-primitives: <https://github.com/arkworks-rs/crypto-primitives>
- HorizenLabs Poseidon2: <https://github.com/HorizenLabs/poseidon2>
- Dusk Poseidon252: <https://github.com/dusk-network/Poseidon252>
- FIPS 180-4: <https://csrc.nist.gov/pubs/fips/180-4/upd1/final>
