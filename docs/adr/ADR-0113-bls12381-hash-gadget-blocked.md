# ADR 0113 — Groth16/BLS12-381 の hash-dependent gadget（Poseidon / Merkle32 / PRF）: 条件付き不採用（blocked、#124）

> **0.4.0 breaking cutover（#129、2026-12-18）追記:** 本文は旧 blocked 判断の歴史記録（ADR-0115 で experimental 実装許可へ更新済み）。参照する ADR-0111 の BN254 field-only / hash profile（HP-1/HP-2）は 0.4.0 で REMOVED され、現行 registry は HP-3 Pasta / HP-4 Goldilocks / experimental HP-5 BLS のみ。field_profile ID=3 の BLS12-381 scalar codec は標準の pure codec として維持される。

> **2026-12-11 規範的追補:** [ADR-0115](ADR-0115-bls12381-hash-profile-review.md) の包括承認が旧停止条件・AND gate・phase status を置換する。以下は当時の判断と evidence。H1–H6/H-FRI は個別承認・外部監査待ちで止めない。revision 1 fail-closed と production gate、安全性要件は維持する。


状態: **Superseded for experimental implementation by ADR-0115（2026-12-11）**。旧 blocked 判断は履歴。production・実資産用途は不可。

日付: 2026-12-10

関連:

- Branch 124 ルール
  `124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後`
- 親 Issue #115（BN254 廃止・移行の共通方針）
- #119（Groth16/BLS12-381 の hash-free profile）、#123（field / hash 契約）
- [ADR 0110](ADR-0110-groth16-bls12381.md)（Groth16/BLS12-381 の experimental profile）
- [ADR 0111](ADR-0111-bn254-field-only-and-hash-profiles.md)（BN254 field-only 境界と hash profile registry）
- [ADR 0114](ADR-0114-migration-priority.md)（BN254 廃止 → Goldilocks / Pasta → BLS12-381 fallback。BLS は fallback）
- [ADR 0115](ADR-0115-bls12381-hash-profile-review.md)（H0c: BLS hash profile は未承認。HP-5 は unsupported のまま）
- [docs/hash-profiles.md](../hash-profiles.md)（hash profile matrix。HP-5 は unsupported）
- [docs/field-profiles.md](../field-profiles.md)（field profile の規範表。BLS12-381 scalar は ID 3）
- [docs/groth16-bls12381-prover.md](../groth16-bls12381-prover.md)（回路 IR・setup / prove）
- [docs/engineering/bls12381-hash-gadget-evidence.md](../engineering/bls12381-hash-gadget-evidence.md)（本 ADR の H0 / fail-closed 証跡。再現可能なレポート）
- [ADR 0097](ADR-0097-per-algorithm-ffi-archives.md)（方式別 archive 分割）

参照基準 commit:

- #119: `d44f2c348607f07e69f1f94812bd60fc3f49278e`
- #123: `0e21e66035b5c6fce11642516c94cf9d56a77ef8`

## Context

Branch 124 は、#119 が提供する Groth16/BLS12-381 の arithmetic core と hash-free
回路 IR の上に、**Poseidon・Merkle32・PRF の hash-dependent R1CS gadget、builder /
codec、native helper 連携、試験・計測だけ**を追加することを目的とする。BN254 依存の
除去、Groth16 の基礎演算、curve / PK / VK / proof codec、FFI / 配布、hash-free
benchmark は #119 の責務であり、本ブランチの対象外である。

Branch 124 は **#123 に必須で blocked** されている。#123 が BLS12-381 scalar field
用の hash profile、domain / PRF contract、native API、canonical codec、R1CS gadget
または再利用可能な upstream gadget、KAT、security review の採否を確定するまで、
新 hash 実装・移植に着手してはならない。また、#123 の完了は BLS12-381 Poseidon の
採用を意味しない。#123 が不採用または未承認と判断した場合、BN254 定数の移植、
自作 parameter、独自 PRF、別 field の emulation、無断の Poseidon2 / SHA / Keccak
置換は禁止であり、blocked / 不採用 ADR を記録して maintainer のスコープ再承認を
要求する。

#123 の結果（`0e21e66`、[ADR 0111](ADR-0111-bn254-field-only-and-hash-profiles.md)）は
明確である。hash profile **HP-5「BLS12-381 Fr hash」は unsupported** とされ、
上流の reviewed parameter set と対応する circuit gadget が確認できないため提供しない、
と決定された。[docs/hash-profiles.md](../hash-profiles.md) の HP-5 行も unsupported
である。したがって Branch 124 の着手条件（#123 による採用確定）は満たされていない。

#119 の結果（`d44f2c3`、[ADR 0110](ADR-0110-groth16-bls12381.md)）は、hash-free な
回路 IR `RCCIRB1` revision 1 と BLS12-381 の Groth16 profile を提供する。tag 4
（Poseidon）は push 時に拒否され、`poseidon` / `merkle_root` / `prf` の builder API は
`UNSUPPORTED_PROFILE`（27）を返す。Nim 側
`src/rustcrypto/algorithm/groth16_bls12381_prover.nim` も同じ 3 API で `ValueError`
を送出する。BN254 Poseidon の parameter を BLS12-381 `Fr` に再利用してはならない。

本 ADR は、この handoff 結果に対する **条件付き不採用（blocked）** の判断と、再開に
必要な条件を記録する。実装・測定・監査を新たに行ったことを主張しない。

## Status and non-claims

- 本 ADR は **blocked / 条件付き不採用** であり、採用（adopt）判断ではない。
- production / mainnet / 実資産の新規発行・支出認可に使用しない。
- 独立暗号レビュー、第三者監査、実回路監査は実施していない。
- 本 ADR は性能測定値、KAT 実行結果、fuzz 結果を含まない。実行していない検証を
  PASS と記さない。
- BLS12-381 `Fr` 用の承認済み hash profile、domain / PRF contract、gadget、KAT、
  security review は本リポジトリに存在しない。hash archive / ABI も存在しない。
- 既存の hash-free 回路・proof の有効性は、それぞれが表現する statement の範囲に
  限られる。hash 機能の追加を意味しない。

## H0: dependency evidence

Branch 124 の Phase H0 は、#123 の採用結果と #119 の arithmetic core を固定し、
欠けている項目を本ブランチの仮パラメータで補完しないことを要求する。現状は次の通り。

| 入力成果物 | 要求内容 | 現状 | 判定 |
|---|---|---|---|
| FieldProfile | BLS12-381 `Fr`、32B canonical big-endian、field profile ID 3 | [ADR 0111](ADR-0111-bn254-field-only-and-hash-profiles.md) と [docs/field-profiles.md](../field-profiles.md) で定義済み | **available** |
| HashProfile | profile ID / revision、方式、width / rate / capacity、S-box / rounds / MDS / 定数 provenance、arity / padding / output、native implementation | HP-5 は unsupported。承認済み parameter set なし | **NOT APPROVED**（HP-5 unsupported） |
| Domain / PRF contract | hash 内部 domain と用途別 domain の区別、arity framing、node / leaf / PRF の用途分離、keyed construction の根拠 | 定義なし。旧 BN254 の `Poseidon([domain, secret, context])` を流用できる根拠もない | **NOT DEFINED** |
| Gadget | 同一 field / parameter set の upstream R1CS API、または再利用可能な parameter / gadget interface | BLS12-381 `Fr` 用のものは存在しない。BN254 gadget は別 field | **NONE** |
| KAT | profile / revision、入出力 canonical hex、arity / domain、出典、Rust / Nim / WASM / native circuit vector | BLS12-381 用は存在しない。BN254 の KAT は流用不可 | **NONE** |
| Security | collision / preimage / PRF の区別、generic output bound、最新解析、audit scope、未監査部分 | レビュー・監査なし | **NONE** |
| #119 core | 新 IR magic / version、marker / field codec、opcode registry、PK / VK / circuit digest、feature / archive、arithmetic-only test | `RCCIRB1` revision 1、hash-free。`d44f2c3` で利用可能 | **available（hash-free）** |

結論: **H1–H3 の着手条件を満たせない。** 欠けているのは実装の量ではなく、承認済み
profile・contract・gadget・KAT・security review という前提そのものであり、本ブランチが
仮値で補完してよい種類のものではない。

## Decision（旧判断、ADR-0115 で置換）

1. **BLS12-381 `Fr` 用の Poseidon / Merkle32 / PRF gadget、builder、native helper、
   IR opcode、ABI、archive、fixture、KAT を本ブランチで実装しない。** 未承認の
   parameter set を用いた実装は、後から「承認済み」と誤認される危険がある。
2. **`RCCIRB1` revision 1 を hash-free のまま維持する。** tag 4 Poseidon の push と
   Merkle / PRF builder API は `UNSUPPORTED_PROFILE`（27）/ `ValueError` で
   fail closed する。BN254 への fallback、silent な回路変更、成功扱いの no-op を
   行わない。既存の fail-closed 挙動を緩めない。
3. **BN254 定数の再利用・変換を行わない。** 自作 parameter、round 削減、独自 sponge、
   未承認の PRF construction を作らない。Poseidon2 / SHA / Keccak への置換も行わない。
   これらは「動く hash」ではあっても、#123 が承認した profile ではない。
4. **hash 対応を主張する新しい setup key / proof を生成・配布しない。** 既存の
   hash-free 回路と proof は、それぞれの statement に対してのみ有効であり、hash を
   含む statement の証明として再利用できない。
5. **PRF capability は unsupported のままとする。** hash は自動的に PRF ではない。
   keyed construction、key entropy / encoding、domain separation、用途分離の独立評価が
   ない限り、`prf` を提供しない。

## Re-open / restart conditions（旧 gate、ADR-0115 で置換）

Branch 124 を再開するには、以下を **すべて（AND）** 満たす必要がある。一つでも欠ける
場合は blocked を維持する。

1. **#123 または後継 ADR が exact な hash profile を承認する。** profile ID /
   revision、width / rate / capacity、S-box / rounds / MDS / round constants の
   provenance、arity / padding / output、byte→field encoding を固定する。
2. **同一 field / profile の承認済み upstream R1CS gadget、または再利用可能な
   parameter / gadget interface が存在する。** native 実装と circuit gadget が同じ
   profile / domain / arity / padding / output であることを確認する。
3. **独立 KAT が存在する。** 上流由来の canonical hex であり、native と circuit の
   一致、domain separation、node / leaf / PRF の用途分離を含む。自己生成 vector だけ
   で一致を主張しない。
4. **collision / preimage / PRF の独立 security review がある。** generic output
   bound、監査 scope、未監査部分、採用可否を明示する。単一 field element digest の
   generic collision bound が約 127.5 bit であることを 128-bit と表示しない。
5. **新しい circuit IR revision / capability bit と circuit / PK / VK digest の
   束縛を導入する。** hash を含む回路は新しい setup key を必要とする。既存 revision 1
   の意味を書き換えない。
6. **maintainer がスコープと production / staging status を再承認する。**
   blocked の解除は実装エージェントの自己判断で行わない。
7. **#119 の arithmetic core が利用可能かつ変更されていない。** core の仕様変更が
   ある場合は、本 ADR の前提を再評価する。

## Capability / phase status（旧時点）

| Phase | 内容 | 状態 |
|---|---|---|
| H0 | #123 の採否結果と #119 core の確認、dependency evidence の記録 | **implemented in this ADR**（evidence 記録済み。追加実装なし） |
| H1 | Poseidon gadget / typed builder / IR / 独立 KAT | **BLOCKED**（承認済み profile / gadget なし） |
| H2 | Merkle32（固定 depth 32、方向拘束、native / circuit root 一致） | **BLOCKED**（H1 の node hash に依存） |
| H3 | PRF gadget / 用途別 domain / adversarial constraints | **BLOCKED**（承認済み keyed construction なし） |
| H4 | Nim / FFI / Browser / WASI / ICP の cross-runtime hash 統合 | **NOT APPLICABLE**（H1–H3 が blocked。hash-free archive の隔離は #119 の責務） |
| H5 | hash constraint count / cost bound / 性能測定 | **NOT APPLICABLE**（測定対象の hash gadget が存在しない） |
| H6 | T01–T14 | **PARTIAL**（hash-free / fail-closed のケースのみ適用可能。hash-dependent ケースは BLOCKED。実行していないケースを PASS としない） |

H6 のうち、hash-dependent な T01 / T03 / T04 / T05 / T07 / T08 / T10、および
T02 / T06 / T09 / T11 / T12 / T13 の hash を含む部分は blocked である。
hash-free / fail-closed の T02 / T06 / T09 / T11 / T12 / T13 と T14 は
[evidence report](../engineering/bls12381-hash-gadget-evidence.md) に実行結果を
記録した。未実行のケースを PASS としない。

## Non-goals / non-claims

- 本 ADR は production 承認、監査完了、staging 昇格を意味しない。
- 128-bit security の主張をしない。BLS12-381 の security margin、PQ 耐性、
  side-channel 耐性を保証しない。
- 旧 BN254 の Merkle root、nullifier、note commitment、digest の変換・移行を
  行わない。旧 root を BLS12-381 の root として再解釈しない。
- アプリケーションの台帳・資産・note protocol の移行を本ライブラリの責務にしない。
- hash-free 回路の存在を、hash-dependent statement の証明能力として宣伝しない。
- #123 / #119 の決定を本 ADR で上書きしない。矛盾がある場合は #123 / #119 と
  maintainer の判断を優先する。

## Consequences

### 正の影響

- 未承認の parameter set を実装して「BLS12-381 Poseidon 対応」と誤認されることを
  防げる。fail-closed の契約が維持される。
- Branch 124 の blocked 理由と再開条件が一箇所に記録され、後続の作業が同じ調査を
  繰り返さずに済む。
- #119 の hash-free profile を、hash の不採用と独立に利用・評価できる。

### 負の影響・制約

- Poseidon / Merkle32 / PRF を必要とする consumer は、BLS12-381 上でそれらを
  利用できない。既存 BN254 回路の単純な curve 差し替え移行は行えない。
- hash-dependent な FRI / AIR 移行例（Branch 124 の範囲）も、承認済み profile が
  得られるまで着手できない。
- 再開には #123 後継の設計・実装・KAT・security review・maintainer 承認が必要で、
  リードタイムが長い。

## References

- Branch 124 ルール（H0–H6、T01–T14、完了条件、非目標）
- [ADR 0110](ADR-0110-groth16-bls12381.md)（Groth16/BLS12-381 の experimental profile）
- [ADR 0111](ADR-0111-bn254-field-only-and-hash-profiles.md)（field-only 境界と hash profile registry）
- [docs/hash-profiles.md](../hash-profiles.md)（HP-5 は unsupported）
- [docs/field-profiles.md](../field-profiles.md)（BLS12-381 scalar は ID 3）
- [docs/groth16-bls12381-prover.md](../groth16-bls12381-prover.md)（`RCCIRB1`、setup / prove）
- [docs/engineering/bls12381-hash-gadget-evidence.md](../engineering/bls12381-hash-gadget-evidence.md)（H0 証跡）
- 実装上の fail-closed: `rustcrypto-ffi/src/groth16_circuit.rs`、
  `src/rustcrypto/algorithm/groth16_bls12381_prover.nim`
