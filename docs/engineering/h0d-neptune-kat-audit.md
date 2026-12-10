# H0d: Neptune / Filecoin Poseidon の独立 KAT・監査 mapping・残リスク

> **2026-12-11 方針更新:** 以下は調査時点の evidence。NOT FOUND / NOT VERIFIED / NOT MEASURED は変更しない。[ADR-0115](../adr/ADR-0115-bls12381-hash-profile-review.md) により外部 KAT・現版監査 mapping 未了は experimental 実装の停止条件ではない。公表仕様から独立参照 KAT を作り監査差分・安全性評価・runtime 試験を並行継続する。Gate D まで実資産利用禁止。


対象: Branch 124 / ADR-0115 H0d（隔離した技術検証）。日付: 2026-12-10。
状態: **調査・evidence のみ。profile の承認、実装採用、production 利用可否の判断ではない。**

## 1. Scope and non-claims

- Neptune / Filecoin Poseidon（BLS12-381 `Fr`、`t=3`、arity 2、`R_F=8`、`R_P=55`、
  `alpha=5`、`HashType::MerkleTree` の domain tag 3）の独立 KAT、ADBK 2020 監査の
  pinned version への mapping、最新解析、残リスクを整理する。
- code、Cargo、`rustcrypto-ffi`、既存文書は変更しない。`h0d-neptune-poc.md` は
  PoC 担当が所有するため作成・編集しない。
- 未発見は **NOT FOUND**、未確認は **NOT VERIFIED**、未測定は **NOT MEASURED**。
  vector の捏造は行わない。**本ファイルは profile を承認せず、production readiness も
  主張しない。**

## 2. Exact profile と provenance

| item | value | status |
|---|---|---|
| field | BLS12-381 scalar field `Fr`、`0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001` | 仕様で確認 |
| width / arity | `t=3`、preimage 2 field elements、digest 1 field element | 仕様で確認 |
| rounds | `R_F=8`、`R_P=55`（`t=3`、`M=128`、`alpha=5`） | generator と仕様の式を確認。独立再生成は **NOT MEASURED** |
| S-box / domain | `x^5`、`HashType::MerkleTree`、`DomainTag = 2^arity-1 = 3`、padding なし | 仕様と `hash_type.rs` で確認 |
| output | permutation 後の `state[1]`、単一 `Fr` | 仕様で確認 |
| constants | Grain LFSR により `PoseidonConstants::new()` で実行時生成 | generator を確認。生成物の独立再現は **NOT MEASURED** |
| pin | crates.io `neptune 13.0.0` = tag `bba4dc99e53e8a36b808afa8c2a80ffd4f7520b6`（2023-11-08）。HEAD `b06f03c5abcb6ff72625349572b21241956d55df`（Cargo 14.0.0、2025-03-10。publish 状況は H0b 記載） | 確認 |
| license / MSRV | MIT OR Apache-2.0 / 1.66.1（13.0.0）、1.83.0（HEAD、H0b 記載） | 13.0.0 の Cargo と H0b で確認 |

Filecoin の Rust library 名は `neptune` だが、実体は **Poseidon**。GOPS22 の
"Neptune"（Lai-Massey external rounds、`rF=6`）とは別 primitive であり、2025/2026
論文の "Neptune" 固有の結論を本 profile に流用してはならない。また spec の Poseidon
ページは front matter で `dashboardState: incorrect`、`dashboardAudit: missing`、
`dashboardTests: 0` を掲げ、式 (2) は `R_f >= 6` と表示するが本 profile は `R_F=8`
（`R_f=4`）。表記の解釈・正誤は **NOT VERIFIED**。

## 3. Independent KAT

### 3.1 探索結果

- Filecoin spec（`spec.filecoin.io` / `filecoin-project/specs`）: parameters と domain separation はあるが canonical KAT は **NOT FOUND**。
- `lurk-lab/neptune` `src/poseidon.rs` `hash_values_aux`: arity 2/4/8/11/... の固定出力は **Neptune 自身の regression vector**。独立 KAT ではない。
- `filecoin-hashers 7.0.0`: arity 2 Merkle root の固定値は `neptune::poseidon::Poseidon` と `POSEIDON_CONSTANTS_2` で生成。Neptune 依存で独立ではない。
- `argumentcomputer/Poseidon.lean`: Lean 4 の独立実装。Filecoin 用 expected 値は「Filecoin implementation から Rust script で生成」と明記され、vector の由来は Neptune。独立実装による **conformance 確認** には使えるが独立生成 KAT ではない。
- `ingonyama-zk/poseidon-hash`: 独立 Python 実装だが Filecoin 用 test は Neptune の constants を使用し、arity 2 / MerkleTree の canonical KAT を公開していない。
- 結論: **独立 KAT は NOT FOUND。**

### 3.2 参考: Neptune 自身の arity 2 vector（独立 KAT ではない）

`neptune v13.0.0` の `src/poseidon.rs` `hash_values_aux::<U2>` は、
`Strength::Standard`、`HashType::MerkleTree`、preimage `[0, 1]` に対して次を固定する。

- state: `[0x03, 0x00, 0x01]`（各 32-byte canonical big-endian）
- domain tag: `0000000000000000000000000000000000000000000000000000000000000003`
- preimage[0]: `0000000000000000000000000000000000000000000000000000000000000000`
- preimage[1]: `0000000000000000000000000000000000000000000000000000000000000001`
- output: `396508d75e76a56b739e0fd902efe161a6fba9339d05a69d2e203c369a02e7ff`

同じ定数は `Poseidon.lean` の `Tests/Hash.lean` にも「Filecoin implementation から
生成」と注記されて存在する。**これは Neptune の self-regression vector であり、
独立 KAT ではない。**

### 3.3 独立 KAT に必要なもの

第三者が spec から独立実装し、(1) profile と constants 生成手順（Grain LFSR の入力・
bit order・commit）、(2) 入力と出力の canonical hex、(3) 独立実装の source と再現
script の tag/commit、(4) Neptune native / bellpepper R1CS / Nim / WASM での同一出力、
をすべて公開する必要がある。現時点で 1–4 を満たす公開 KAT は **NOT FOUND**。

## 4. Audit mapping

### 4.1 ADBK "Poseidon in Filecoin"（2020-06-03）

- 文書: `lurk-lab/neptune` の `poseidon-in-filecoin-final-report.pdf`（ADBK Consulting、Mikhail Vladimirov / Dmitry Khovratovich、2020-06-03）。
- 監査対象: Neptune commit `f08cc42b8f3894f25cef920d9732d63a1c8cbd22`（2020-04-06、`(cargo-release) version 0.5.4`）と `rust-fil-proofs` branch `tnet2`（**commit は pin されていない**）。
- 内容: permutation parameter、optimized/unoptimized の一致、circuit と native の一致を確認。hash 設計（length extension・collision）、padding の冗長性、round constants の bit order、未使用実装を指摘。
- 修正: constant generation `c8b12c55101c46e05482291912face12300962c3`（2020-05-28）、未使用 code の分離 `08b5164a718d97f94faf1fb3ae694d370c9d28f1`（2020-05-29）。両 commit は `v13.0.0` の ancestor であることを確認。
- 限界: 監査対象は pre-fix の 2020 年 commit。report は「latest commits available」で fix を確認したと述べるが **post-fix commit を pin していない**。`f08cc42..v13.0.0` は 306 commits / 27 files / +7489/−1670、`f08cc42..HEAD` は 321 commits / 27 files / +7562/−1690（`src/`）。よって ADBK を `neptune 13.0.0` / HEAD の監査として扱うことは **NOT VERIFIED**。差分監査もない。
- ADBK は partial rounds を 25% 増やすことを推奨する。Neptune の `Strength::Strengthened` は 1.25 倍だが、**標準 profile は `Strength::Standard`（`R_P=55`）**であり、この追加 margin は採用されていない（parameter-level の残リスク）。

### 4.2 より新しい監査・解析

| 文書 | scope | 本 profile への適用 |
|---|---|---|
| Inference AG "Security assessment"（2023-04-11、Lurk） | `lurk-rs` と依存 `neptune`。`circuit2.rs` の `poseidon_hash_allocated()` を確認 | **S-LRK-06: Zero padding not enforced**（`ConstantLength` の padding が 0 に拘束されない）。neptune PR #169 / commit `5abfd12` で修正され `v13.0.0` に含まれる。ただし **MerkleTree tag 3 は対象外**で Neptune 全体の監査ではない |
| `neptune-triton` audit（Troels Henriksen） | Futhark/OpenCL GPU kernel | CPU native / bellpepper R1CS には適用できない |
| Filecoin Proving Subsystem audits（Sigma Prime 2020 等） | `rust-fil-proofs` / filecoin-ffi | Poseidon 実装単体の監査ではない。代替にならない |

`neptune 13.0.0` / HEAD の exact implementation に対する完全な第三者監査は
**NONE FOUND**。2020 ADBK と 2023 Inference の部分監査を合算して「13.0.0 は監査済み」
と主張してはならない。

## 5. Security analysis

### 5.1 Digest の一般的 bound

| property | 近似 | 注意 |
|---|---|---|
| collision | 約 127.5 bit（birthday、255-bit output） | **厳格 128-bit ではない** |
| preimage / second preimage | 約 255 bit | 単一 `Fr` digest の generic bound |
| PRF / commitment | **N/A** | unkeyed hash。単体では PRF でも commitment でもない |

「128-bit security」は Filecoin の **設計目標** であり、単一 `Fr` digest の collision
bound が自動的に 128 bit になる意味ではない。

### 5.2 Parameter-level の解析

- `M=128`、`t=3`、`R_F=8`、`R_P=55`、`alpha=5`。Neptune の `calc_round_numbers` を独立に移植して確認した範囲では `t=3` で `(8, 55)` を返す（本ファイルでの再計算であり公式 KAT ではない）。
- Poseidon 論文 updated version（2019/458、USENIX 2021）は既知の use case では round numbers を変更しないと述べる。一方 x5-255-3 の表は `R_F=8`、`R_P=57` を示す。Filecoin の 55 との 2 round 差は prime bit-length・security margin の差と推測されるが、**同一条件での equivalence は NOT VERIFIED**。
- Ashur–Buschman–Mahzoun（eprint 2023/537）は HADES の Gröbner basis 解析で、高い security level（384 bit 以上）の一部 instance で推奨 round が不足すると指摘する。128-bit の本 profile に対する実用的 break は示していないが、固有の再評価は **NOT VERIFIED**。
- Grassi–Koschatko–Rechberger（ToSC 2025(2):34–86）は Poseidon/Poseidon2 と **GOPS22 の Neptune** を解析。Poseidon は「提示した代数攻撃で break された instance はない」とし、`p≈2^256`、`c=d=1` では basic attack（univariate solving）が dominant と述べる。**Filecoin の `t=3`、`R_P=55` を個別評価した結果ではない**。GOPS22 Neptune の compression-mode の結論も本 library には適用できない。
- 2026 の preprint（Li–Wang 2026/967、Li–Liu–Wang 2026/1792）は線形・非線形 subspace trail を改善し、複数 instance で推奨 round に到達・超過し得ると報告する。peer review 前であり、**本 profile の 128-bit break や round 不足は NOT FOUND / NOT VERIFIED**。

### 5.3 Parameter claim と implementation claim の区別

- parameter-level: `(p, t, R_F, R_P, alpha, domain)` の設計・解析。本ファイルでは
  「設計目標は 128-bit、generic collision は約 127.5-bit」まで。Filecoin 固有の
  128-bit 保証は主張しない。
- implementation/audit-level: Neptune の native / R1CS / constants 生成 /
  serialization の正しさ。ADBK 2020 と Inference 2023 は部分 evidence にすぎず、
  13.0.0 全体を保証しない。README の「fully compliant」は 2020 scope の監査結果と
  してのみ引用する。

## 6. Profile compatibility risks

- **同じ field、別の型・別の constraint system**: Neptune は `blstrs::Scalar` + bellpepper R1CS、arkworks は `ark_bls12_381::Fr` + `ark-relations`。modulus は同じでも Rust 型、serialization、trait、R1CS の variable/constraint は共有できない。canonical encoding を介した再割当てが必要で、「型変換だけで制約系が共有できる」と仮定してはならない。PoC (`h0d-neptune-poc.md`) では bridge と canonical 境界を実施済みだが、本ファイルでは再実行していない（独立再検証は **NOT VERIFIED**）。
- **MerkleTree tag 3 は固定 arity 2 の compression**: `state = [3, left, right]` を一度 permutation するだけ。padding なし、variable-length sponge ではない。任意長入力や可変 arity に再利用しない。
- **PRF ではない**: unkeyed の Merkle node hash を `prf(domain, secret, context)` として再利用しない。keyed construction、key encoding、domain separation は H3 の独立 gate。
- **commitment ではない**: Merkle root は tree 構造と外部の domain/root pin があって初めて membership を意味する。単体の `Fr` output を commitment の hiding/binding と表現しない。
- **Poseidon2 / GOPS22 Neptune と混同しない**: round 数、linear layer、domain/padding が異なる。相互流用・round 削減・BN254 変換は禁止。
- **endianness**: `blstrs::Scalar::to_repr()` は 32-byte little-endian、Filecoin の Merkle node は LE u64 を連結する実装がある。canonical big-endian hex との変換を profile の一部として固定する必要がある。**NOT VERIFIED**。

## 7. H0d conclusion

### 7.1 Evidence status

| evidence | status | note |
|---|---|---|
| independent KAT | **NOT FOUND** | Neptune 自身の regression vector のみ。第三者実装の一致は vector 由来が Neptune |
| published non-independent vector | FOUND | `neptune v13.0.0` U2、`filecoin-hashers 7.0.0` Merkle root、`Poseidon.lean` |
| audit mapping to 13.0.0 / HEAD | **NOT VERIFIED** | ADBK は 2020 の `f08cc42` と fix commit のみ。306–321 commits の差分未監査 |
| newer audit | PARTIAL | Inference 2023 の S-LRK-06 は `v13.0.0` に修正済み。MerkleTree は対象外 |
| latest cryptanalysis | **NO FILECOIN-SPECIFIC RESULT** | Poseidon 一般の解析はあるが `t=3`、`R_P=55` の再評価は NOT VERIFIED |
| native / circuit equality | **AVAILABLE (PoC)** | [h0d-neptune-poc.md](h0d-neptune-poc.md) で native と bellpepper/arkworks R1CS の一致を確認。本ファイルでは再実行していない |
| type bridge (`blstrs` ↔ arkworks) | **AVAILABLE (PoC)** | 同 PoC で bridge・canonical 境界を確認。独立再検証は **NOT VERIFIED** |
| WASM / FFI | **NOT VERIFIED** | 未検証 |
| constraint count | **PoC 実測 238** | `poseidon_hash_allocated` 238、`poseidon_hash_num` 237。上流 test 値（237 + 1 output）と一致 |
| performance / resource caps | **NOT MEASURED** | 未測定 |
| constants 独立再生成 | **NOT MEASURED** | generator と入力は確認、第三者再生成は未実施 |

### 7.2 H0c approval 前の blocker（top 3）

1. **独立 KAT が存在しない。** exact profile の canonical hex を Neptune に依存しない
   第三者実装または独立生成 script で固定し、native / R1CS / Nim / WASM で一致確認
   する必要がある。Neptune の regression vector を独立 KAT と呼ばない。
2. **Audit mapping が未完了。** ADBK 2020 は `f08cc42`（v0.5.4）と 2 つの fix commit
   を見ただけで、`v13.0.0` / HEAD の 306–321 commits を監査していない。13.0.0 の
   exact tree に対する差分レビューまたは新規監査が必要。
3. **`R_P=55` の 128-bit margin が独立に再評価されていない。** Poseidon 論文の
   x5-255-3 は `R_P=57`、ADBK は 25% 追加 round を推奨する。Filecoin の 55 が
   2023–2026 の解析モデルでも 128-bit を満たすかは **NOT VERIFIED**。

追加 blocker: PoC の native/circuit equality は **AVAILABLE** だが独立再検証は未了。
WASM/FFI、性能・資源上限、Nim 統合、Merkle32/PRF は **NOT MEASURED / NOT VERIFIED**。

**結論: 本 evidence は H0c の profile 承認を支持しない。Neptune / Filecoin Poseidon
profile は未承認のままとし、production readiness を主張しない。**

## 8. References

Access date: 2026-12-10（特に断らない限り）。

- ADR-0115 `docs/adr/ADR-0115-bls12381-hash-profile-review.md` / H0b `docs/engineering/h0b-bls-hash-candidates.md`
- Filecoin spec: https://spec.filecoin.io/algorithms/crypto/poseidon/ ; source: https://github.com/filecoin-project/specs/blob/3a17120231de091b37520051ee9d462834f3ace0/content/algorithms/crypto/poseidon.md
- Neptune: https://github.com/lurk-lab/neptune ; v13.0.0 https://github.com/lurk-lab/neptune/tree/bba4dc99e53e8a36b808afa8c2a80ffd4f7520b6 ; HEAD https://github.com/lurk-lab/neptune/tree/b06f03c5abcb6ff72625349572b21241956d55df
- Neptune sources: `poseidon.rs` https://github.com/lurk-lab/neptune/blob/bba4dc99e53e8a36b808afa8c2a80ffd4f7520b6/src/poseidon.rs ; `round_numbers.rs` https://github.com/lurk-lab/neptune/blob/b06f03c5abcb6ff72625349572b21241956d55df/src/round_numbers.rs ; `circuit2.rs` https://github.com/lurk-lab/neptune/blob/bba4dc99e53e8a36b808afa8c2a80ffd4f7520b6/src/circuit2.rs ; `hash_type.rs` https://github.com/lurk-lab/neptune/blob/b06f03c5abcb6ff72625349572b21241956d55df/src/hash_type.rs
- ADBK report: https://github.com/lurk-lab/neptune/blob/b06f03c5abcb6ff72625349572b21241956d55df/poseidon-in-filecoin-final-report.pdf ; docs.rs https://docs.rs/crate/neptune/latest/source/poseidon-in-filecoin-final-report.pdf ; HackMD https://hackmd.io/41SV4vsfQseM1EN8rgdCmQ
- ADBK fixes: https://github.com/lurk-lab/neptune/commit/c8b12c55101c46e05482291912face12300962c3 , https://github.com/lurk-lab/neptune/commit/08b5164a718d97f94faf1fb3ae694d370c9d28f1
- Inference AG 2023: https://blog.lurk-lab.com/posts/alpha-audit/inference-security-assessment-3-2023.pdf ; fix PR https://github.com/lurk-lab/neptune/pull/169 , commit https://github.com/lurk-lab/neptune/commit/5abfd12ae72f19d7a2a491307e51b3bef2c95214
- Filecoin audits: https://spec.filecoin.io/appendix/audit_reports/ ; `filecoin-hashers 7.0.0` https://docs.rs/crate/filecoin-hashers/7.0.0/source/src/poseidon.rs
- Poseidon.lean https://github.com/argumentcomputer/Poseidon.lean ; Filecoin tests https://github.com/argumentcomputer/Poseidon.lean/blob/main/Tests/Hash.lean ; ingonyama https://github.com/ingonyama-zk/poseidon-hash
- Poseidon paper https://eprint.iacr.org/2019/458 ; USENIX https://www.usenix.org/system/files/sec21-grassi.pdf ; Ashur et al. https://eprint.iacr.org/2023/537
- Grassi et al. ToSC 2025 https://doi.org/10.46586/tosc.v2025.i2.34-86 ; Li–Wang 2026/967 https://eprint.iacr.org/2026/967 ; Li–Liu–Wang 2026/1792 https://eprint.iacr.org/2026/1792
