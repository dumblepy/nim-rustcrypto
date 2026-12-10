# ADR 0115 — BLS12-381 hash profile の条件付き採用方針と技術検証（H0c / H0d）

状態: **Accepted direction / PoC AUTHORIZED（条件付き採用方針・技術検証の承認）**。
具体的な BLS12-381 `Fr` hash profile は **Proposed / 未承認**。HP-5 は
unsupported のまま。H0d は着手可能、H1/H2 は exact hash profile の承認待ち、
H3 は独立した PRF 承認待ち。production 利用は未承認。

日付: 2026-12-10（初版）、2026-12-11（方針改訂）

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
- [H0d: Neptune / Filecoin Poseidon 隔離 PoC](../engineering/h0d-neptune-poc.md)
- [H0d: Neptune 独立 KAT・監査 mapping・残リスク](../engineering/h0d-neptune-kat-audit.md)
- [H3: PRF / keyed construction 評価](../engineering/h3-prf-construction-evaluation.md)
- [docs/hash-profiles.md](../hash-profiles.md)（HP-5 は unsupported）
- [docs/engineering/groth16-to-plonky3-migration.md](../engineering/groth16-to-plonky3-migration.md)（H-FRI）

## Context

Branch 124 の 2026-12-10 追補は、P0 = BN254 廃止、P1 = Goldilocks / Plonky3、
P2 = Pasta / Zakura、P3 = BLS12-381 fallback の順序を定めた。H0a は P1 / P2 の
表現力を評価し、H0b は BLS12-381 `Fr` hash の候補を比較した。本 ADR は H0c として、
その結果から **exact な hash profile を承認できるか**を判定する。
2026-12-11 の改訂では、ADR-0114 に従い、代替方式が要件を満たせない場合に
BLS12-381 を条件付きで採用可能とする方針を明示し、承認に必要な evidence を
得るための独立した技術検証 H0d を許可する。これは個別 profile の採用承認ではない。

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

1. **ADR-0114 の P3 fallback として BLS12-381 / Groth16 の条件付き採用を認める。**
   Goldilocks / Plonky3（P1）、Pasta / Zakura（P2）を優先し、両者では必要な
   statement・相互運用性・target・security・性能要件を満たせない場合に P3 を選択できる。
   Groth16 proof/VK/pairing interop が必須の場合も該当する。単なる未実装を採用理由に
   せず、要件と代替方式の不足を evidence に記録する。P1/P2 の全実装完了は P3 の
   調査・PoC の開始条件ではなく、各候補の評価を並行して進めてよい。
2. **条件付き採用方針、技術検証、exact profile 承認、本番承認を分離する。**
   H0d として隔離された候補検証用 PoC を許可する。現時点ではどの hash profile も
   承認していないため、[docs/hash-profiles.md](../hash-profiles.md) の HP-5 は
   **unsupported** を維持する。H1/H2 の製品向け gadget / builder / IR / ABI /
   archive は exact profile の maintainer 承認まで実装しない。H3 は独立 gate とする。
   既存 revision 1 の fail-closed、default/full 非含有、verify-only の隔離を維持する。
3. **H0d の第一検証対象は Neptune / Filecoin Poseidon の exact profile** とする。
   以下をすべて検証し、H0c の採否判断に必要な evidence を提出する。
   - Filecoin spec の exact parameter（BLS12-381 Fr、M=128、t=3、R_F=8、R_P=55、
     alpha=5、arity 2 の domain tag 3、padding/encoding）を固定する。
   - `blstrs::Scalar` と `ark_bls12_381::Fr` の型橋渡し、canonical encoding、
     constraint system の互換性を検証する。
   - Neptune の constants 生成（Grain LFSR）の provenance と再現性を固定する。
   - 独立 KAT（上流回帰 vector 以外の第三者 vector または独立実装）を用意する。
   - ADBK 2020 監査の対象 commit/profile を pinned HEAD に mapping し、未監査差分を
     記録する。
   - native / R1CS equality、WASM/FFI、constraint count を実測する。
   - maintainer が exact profile ID/revision と許可される capability / staging 区分を
     明示承認する。production は別 gate とし、PoC の成功だけでは承認しない。
4. **ark-crypto-primitives を採用する場合は 0.5.1 または 0.6.1 以降**とし、exact BLS Fr
   parameter set、domain/padding、独立 KAT、監査、arkworks 0.6 系への移行（0.6.1 の
   場合）を別 ADR で承認する。0.5.0 は yank のため新規 pin しない。0.5.1 は非 yank
   だが Poseidon 差分が未確認である。test-only default を production profile と
   読み替えない。Neptune が条件を満たさない場合は arkworks Poseidon、
   HorizenLabs Poseidon2、Dusk Poseidon、SHA-256 等を別 profile として再評価できる。
   いずれも条件未達なら非対応・不採用とし、理由と再開条件を記録する。
5. **SHA-256 は Poseidon の代替として同一 wire/API に混ぜない。** 採用する場合は
   別 profile ID / revision / wire / API とし、32-byte digest の framing、
   制約コスト、監査を独立に承認する。単一 `Fr` digest への切り詰めを行わない。
6. **BN254 の延命を行わない。** BLS hash の未承認は BN254 廃止（P0）の延期理由に
   しない。BN254 legacy は履歴検証のみとし、新規資産・新規 root・新規 proof の
   認可に使わない。
7. **PRF は H3 の独立 gate** とする。hash profile の承認は PRF の承認ではない。
   keyed construction、key entropy/encoding、domain separation、用途分離の独立評価が
   ない限り `prf` を提供しない。H3 の調査・評価は並行可能であり、
   H3 未完了は承認済み H1/H2 の experimental 実装を妨げない。
8. **採用後も experimental / opt-in に限定する。** 独立監査、残リスク評価、
   production ceremony / key provenance、cross-runtime / resource caps / negative tests、
   release 承認を別途完了するまで本番利用を認めない。H-FRI と P0 は独立して継続する。

## H0d — 技術検証・PoC（着手許可、未完了）

H0d は H0c の exact profile 承認に必要な evidence を作る作業であり、H1 以降の
採用実装とは区別する。ADR-0113 の製品実装停止条件を解除するものではない。
候補調査・テスト用検証として、以下を実施する。

- [x] P1/P2 では満たせない要件と P3 の採用理由を記録する（PoC と並行可）。
      H0a の gap（u128 2-in/2-out composite、PRF、Groth16/pairing interop）を
      P3 評価の条件として記録した。現時点で specific consumer の Groth16 interop
      要件は未提示であり、P3 はその要件がある場合に限る。
- [x] Neptune/Filecoin の version/commit、仕様、license/MSRV、parameter provenance、
      exact arity/domain/padding/encoding、出力長を固定する。
      → [H0d PoC evidence](../engineering/h0d-neptune-poc.md)
- [x] 隔離した test/example で native と bellpepper R1CS の挙動を確認し、
      arkworks R1CS への安全な接続・制約の完全性を検証する。型変換だけで制約系が
      共有できるとは仮定せず、host-only witness/hash check を採用しない。
      → `examples/bls12381-hash-poc/`（238 constraints、wrong output rejection）
- [ ] 独立 KAT、canonical field 境界、native/circuit equality、wrong output /
      adversarial witness の rejection を検証する。
      canonical 境界・native/circuit equality・wrong output rejection は PoC で確認済み。
      **独立第三者 KAT は NOT FOUND**（[KAT/audit evidence](../engineering/h0d-neptune-kat-audit.md)）。
- [ ] ADBK 2020 監査の対象 commit/profile と pinned version の差分、最新解析、
      collision/preimage security bound、未監査箇所と残リスクを記録する。
      → 調査は [KAT/audit evidence](../engineering/h0d-neptune-kat-audit.md) に記録。
      ADBK は 2020 の `f08cc42` と fix commit のみで、13.0.0/HEAD への mapping は
      **NOT VERIFIED**。
- [ ] WASM/FFI の隔離した互換性検証、constraint count、性能・資源上限を実測し、
      再現コマンド、toolchain、commit、結果、未測定項目を engineering evidence に残す。
      constraint count は PoC で実測（238 / 237）。WASM は
      `cargo check --target wasm32-unknown-unknown` 成功。FFI、runtime WASM、
      性能・資源上限は **NOT MEASURED**。
- [ ] H0c checklist に基づき capability ごとの採用候補・不採用理由を提示し、
      maintainer による exact profile の承認を記録する。条件未達なら別候補を評価する。
      **未承認**。独立 KAT・audit mapping・WASM/FFI・性能が残 blocker。

PoC では synthetic/test fixture のみを使用し、製品 API・配布 archive・既定 feature・
公開 profile registry・正式 IR/wire・本番鍵・資産認可へ組み込まない。
BN254 定数の移植、独自 parameter/round 削減、未承認 PRF、他 field emulation による
抜け道、旧 proof/root/PK/VK の cast/reduce/再解釈、silent fallback を禁止する。
PoC 用の KAT は採用前の evidence であり、正式 HP-5 KAT や production 承認とは区別する。

## H0c approval checklist（すべて AND）

- [ ] exact profile: hash 名、profile ID/revision、field、arity/padding/domain、
      S-box/rounds/MDS/constants または byte framing、出力長。
- [ ] parameter provenance: spec / generator / commit / 再現手順。
- [ ] native implementation と R1CS gadget が同一 profile/domain/arity/padding/output。
- [ ] 独立 KAT（第三者または独立実装の canonical hex、native/circuit equality）。
- [ ] collision/preimage/PRF の区別、generic output bound、最新解析、audit scope、
      未監査部分、残リスク。
- [ ] type bridge / encoding / WASM / FFI / constraint count の実測。
- [ ] P1/P2 で要件を満たせない根拠、および maintainer による exact profile・capability の experimental/staging 承認。production は別 gate。
H1 以降の実装 gate（H0c 承認前には設計・検証のみ。正式実装は承認後）:

- [ ] 新 circuit IR revision / capability bit、circuit/PK/VK digest binding、
      新 setup 鍵の再生成手順。

## Status

| Phase | 内容 | 状態 |
|---|---|---|
| H0a | Goldilocks / Pasta の hash-bearing statement 評価 | **完了**（[evidence](../engineering/h0a-goldilocks-pasta-evaluation.md)） |
| H0b | BLS12-381 hash 候補比較 | **完了**（[evidence](../engineering/h0b-bls-hash-candidates.md)） |
| 方針 | ADR-0114 の P3 条件付き採用・PoC 許可 | **ACCEPTED / AUTHORIZED** |
| H0c | exact profile の承認 | **レビュー完了 / 未承認**。H0d の evidence と maintainer 承認待ち |
| H0d | Neptune/Filecoin を第一対象とする隔離 PoC・技術検証 | **PoC 完了 / evidence 一部**。native / bellpepper / arkworks bridge・境界・wrong-output rejection は確認済み。独立 KAT、ADBK audit mapping、WASM/FFI、性能は未完了 |
| H1 | 承認済み hash の native / R1CS gadget / builder / IR / KAT | **BLOCKED** |
| H2 | Merkle32 gadget | **BLOCKED**（H1 の node hash に依存） |
| H3 | PRF | **評価完了 / 実装 BLOCKED**（独立 gate。`prf` は unsupported のまま） |
| H-FRI | Plonky3 external AIR の hash-bearing example | **一部完了**（2-path Merkle32 + value conservation、u128 range、PRF 非公開。u128 2-in/2-out composite は未提供） |
| H4–H6 | cross-runtime / 性能 / T01–T14 の hash-dependent 部分 | **BLOCKED / PARTIAL**（H1–H3 未承認） |

## Non-goals / non-claims

- 本 ADR が承認するのは条件付き採用方針と技術検証のみ。具体的な hash profile の採用・production 承認・監査完了を主張しない。
- 単一 `Fr` digest を strict 128-bit と表示しない。BLS12-381 の pairing security も
  別評価である。
- BN254 の完全削除、Stage C/D、資産移行を本 ADR で完了させない。
- Goldilocks / Pasta の production 採用、PRF、Groth16 interop を主張しない。
- 候補の存在、generic gadget、上流 test vector の存在を採用根拠にしない。

## Consequences

### 正の影響

- 未承認 profile の製品実装を避けつつ、隔離 PoC で BLS fallback の blocker を解消するための evidence を取得できる。
- P1/P2 を先に評価する方針と、BN254 廃止を遅らせない方針が両立する。
- H1 着手前に必要な KAT・監査・型橋渡し・maintainer 承認が明確になる。

### 負の影響・制約

- BLS12-381 上で hash-dependent statement を必要とする consumer は、承認まで
  利用できない。Goldilocks / Pasta へ移行するか、Groth16 interop を再検討する必要が
  ある。
- Neptune/Filecoin を採用する場合も、blstrs/arkworks の型橋渡しと再監査が必要で、
  リードタイムが長い。
- HP-5 の未承認が続く限り、H1/H2 とそれに依存する H4–H6 の製品実装は BLOCKED。
  H3 は独立承認が必要。H0d・H-FRI・P0 はこの blocker に依存しない。
- 本 ADR の改訂により許可されるのは既存 #124 の候補調査・テスト用検証の明確化であり、
  branch rule / Issue #124 の進捗は H0d の作業開始時に同期する。

## References

- [H0a: Goldilocks / Pasta 評価](../engineering/h0a-goldilocks-pasta-evaluation.md)
- [H0b: BLS12-381 hash 候補比較](../engineering/h0b-bls-hash-candidates.md)
- [H0d: Neptune / Filecoin Poseidon 隔離 PoC](../engineering/h0d-neptune-poc.md)
- [H0d: Neptune 独立 KAT・監査 mapping・残リスク](../engineering/h0d-neptune-kat-audit.md)
- [H3: PRF / keyed construction 評価](../engineering/h3-prf-construction-evaluation.md)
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
