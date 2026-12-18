# H3: PRF / keyed construction evaluation（Branch 124）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


> **2026-12-11 現行方針:** [ADR-0117](../adr/ADR-0117-h3-hmac-constraint-cap.md) の C（field-native PRF）を選択済み。以下の比較は過去の評価 evidence として保存する。H1/H2 と H3 の field-native PRF（Poseidon keyed sponge, secret capacity）は v2 で実装済み。PRF 単体は 237 constraints、T07/T08 は PASS、T10 は estimated 21,808 / actual 21,212 で単一 proof PASS（core 実測）。HMAC PoC は比較 evidence のみで自動 fallback しない。32,768 cap は維持する。第三者 KAT・外部監査・Nim/WASM/Chromium/WASI/ICP の PRF cross-runtime は未了（Gate D / C5）。実資産利用不可。


- 日付: 2026-12-10 / 状態: **評価 + 実装 evidence（experimental）。** PRF の production 利用・外部監査承認ではない。
- 対象: BLS12-381 `Fr` を第一候補とする H3（PRF）の独立 gate。Goldilocks / Pasta も比較するが profile 間の digest は相互運用しない。
- 関連: [ADR-0115](../adr/ADR-0115-bls12381-hash-profile-review.md) /
  [H0a](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0a-goldilocks-pasta-evaluation.md) / [H0b](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0b-bls-hash-candidates.md) /
  [hash-profiles.md](../hash-profiles.md)

## 1. Scope and non-claims

- 本ファイルは keyed construction の候補評価と H3 gate の整理のみを行う。
- どの hash profile も承認しない。HP-5（BLS12-381 `Fr` hash）は **unsupported** のままで H1/H2 も未承認である。どの PRF
  も承認・監査完了・production-ready と主張せず、候補や generic gadget の存在を採用根拠にしない。
- 既存 API の事実: BLS revision 1 の `Circuit::prf(domain, secret, context)` は `RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE`
  を返す。legacy BN254 builder には `Poseidon([domain, secret, context])` へ展開する実装があるが承認済み PRF ではない。本評価はどちらも変更しない。
- hash の preimage / collision 困難性と PRF 安全性は別の仮定である。前者から後者を導出しない。

## 2. PRF として何を要求するか

`prf` と呼ぶには、少なくとも次を固定し独立評価する。

1. **Keyed function**: 秘密鍵 `k` と入力 `x` から決定的に `y = F(k, x)` を計算する。鍵が公開入力にすぎない unkeyed hash は PRF ではない。
2. **Key entropy / encoding**: 鍵空間、CSPRNG、エントロピー下限（少なくとも 128-bit、可能なら 256-bit）、canonical encoding、`0`・`p`
   以上・縮小鍵の扱いを固定する。BLS `Fr` の 1 要素は約 255-bit だが生成バイアスと用途を別に評価する。
3. **Input order / arity / padding**: domain、key、context の順序、固定 arity、sponge の
   rate/capacity、padding、長さ束縛を固定する。可変長なら length-prefix と最終ブロック規則を定義する。
4. **Domain / context separation**: 用途ごとの公開 domain を回路 ID / profile / revision に束縛し、内部 permutation の domain
   tag とアプリ domain を混同しない。context を鍵・入力・公開値のどれとして扱うかを定義し、未拘束の context を拒否する。
5. **Output length**: 単一 `Fr`（32B）か typed digest かを固定する。出力長だけで 128-bit security を主張せず、PRF advantage
   と用途（MAC、KDF、nullifier）を分ける。
6. **PRF security assumption**: 秘密鍵で random function と識別不能であることを定義し、MAC 用途なら偽造不能性も別に定義する。仮定は exact mode
   に対して明示する（例: ideal permutation 上の keyed sponge）。collision/preimage 仮定を流用しない。

## 3. Candidate constructions

### 3.1 Poseidon keyed sponge（`H(domain || key || context)` 型）

- plain sponge / hash は自動的に PRF ではない。`H(domain || key || context)` は
  key を秘密に保ち、keyed mode の framing・arity・domain separation・PRF 仮定が
  揃って初めて候補になる。入力の一部を key と呼ぶだけでは PRF にならない。
- **Field/profile**: BLS12-381 `Fr`。Neptune / Filecoin Poseidon は `t=3`（rate 2 / capacity
  1）、`R_F=8`、`R_P=55`、`alpha=5`。HP-5 は未承認。
- **Key encoding**: key を 1 `Fr` とし canonical 32B BE（`value < p`）で符号化する案。鍵生成・エントロピー・zeroization は未定義。
- **Input order / arity / padding**: `domain`（公開定数）、`key`、`context` の順。3 入力は rate 2 の sponge
  で複数ブロック吸収になり、Filecoin の arity 2 framing をそのまま適用できない。**exact 3-input framing / padding は NOT DEFINED**。
- **Domain separation**: 用途 domain を第一要素に置く案は妥当だが、内部 `HashType` tag とアプリ domain の二重管理、domain 0、空 context
  を固定する必要がある。
- **Output / assumption**: 単一 `Fr`（32B）。keyed sponge の PRF 証明（ideal permutation 仮定）を Poseidon に適用するが exact
  parameter の解析は別。
- **Implementation/gadget**: Neptune native + bellpepper R1CS（`blstrs::Scalar`）がある。arkworks `Fr` への型橋渡し、3 入力
  framing の gadget は未確認。
- **Audit**: ADBK 2020 は Filecoin Poseidon の permutation / hash を対象とし、keyed PRF mode を承認していない。pinned HEAD への
  mapping も未了。
- **Blockers**: HP-5 未承認、keyed mode の仕様・独立 review がない、独立 KAT がない、型橋渡し・WASM/FFI・constraint count が未検証。
- **Status**: **SELECTED / IMPLEMENTED（experimental）**。ADR-0117 C の exact
  construction として選定し、R1CS gadget / `RCCIRB2` tag 9 / C ABI まで実装・測定した。
  T07/T08 は PASS、T10 は estimated 21,808 / actual 21,212 で単一 proof PASS
  （core 実測）。PRF 単体は 237 constraints。第三者 KAT・外部監査・cross-runtime の
  一部は未了（Gate D / C5）。

> **2026-12-11 選択・実装 variant（ADR-0119）:** 上記 3.1 のうち、
> **keyed sponge with secret capacity（rate 2 / capacity 1, `t=3`）** を
> H3 の exact construction として選定し実装した。
> `CAP_TAG = Fr::from_be_bytes_mod_order(b"RCG16B2/H3/Poseidon-keyed-sponge/PRF/capacity-tag/v1")`、
> `state = [key + CAP_TAG, domain, context]`、`state = P(state)`、output `state[1]`。
> builder は `prf(domain, key, context)`、opcode tag 9、`argc=3`、`aux=1`、
> 保守的 cost と実測はいずれも **237 constraints**（`(R_F*t + R_P)*t = 237`）。
> 単一 Fr 出力は約 `2^-127.5` で strict 128-bit ではない。これは公表された
> keyed sponge mode の Poseidon instantiation であり、独自 PRF 設計ではない。
> 第三者 KAT は **NONE**、Nim/WASM/Chromium/WASI/ICP の PRF cross-runtime は
> **NOT MEASURED**。詳細・key/domain policy・T10・残リスクは
> [ADR-0119](../adr/ADR-0119-h3-poseidon-keyed-sponge-prf.md) と
> [h3-poseidon-prf.md](h3-poseidon-prf.md) を参照する。

### 3.2 Poseidon2-based keyed construction / compression

- **Field/profile**: BLS12-381 `Fr` では HorizenLabs `zkhash 0.2.0` の `t=3`、`d=5`、`R_F=8`、`R_P=56`。Goldilocks
  では HP-4 の Poseidon2 width 12 が native + constraints を持つが BLS とは別 profile。
- **Framing**: key を 1 `Fr` とする案。compression mode（2-to-1）と sponge mode は別 API で、どちらを keyed PRF
  に使うか未定義。compression 自体は PRF ではない。domain/key/context の順序・arity・padding、
  用途 domain の配置と内部 domain の分離も未定義。
- **Output / assumption**: 単一 `Fr` または compression 出力。Poseidon2 permutation の PRP / ideal permutation 仮定。exact
  keyed mode の PRF 証明は未確認。
- **Implementation/gadget**: BLS 版は native permutation/compression のみで R1CS gadget がない。Goldilocks 版の native +
  constraint core は BLS へ流用できない。
- **Audit**: BLS 版は **NONE FOUND**。Poseidon2 論文は設計・解析であり repo 実装の監査ではない。独立 KAT もない。
- **Blockers / status**: R1CS gadget 不在、keyed mode 未定義、監査なし、profile/API が Filecoin Poseidon と非互換。**NOT
  VERIFIED / 非推奨（現状）**。

### 3.3 Pedersen / commitment-based construction

- **Field/profile**: BLS12-381 `G1`/`G2` または埋め込み曲線。hash profile ではなく群演算に依存する。`C = mG + rH` の `m`、`r`、基底
  `G`、`H` を固定する。
- **Why not PRF**: key を blinding scalar とみなす案はあるが、commitment の hiding は鍵付き関数の PRF 安全性ではない。固定 `r` の決定的利用は
  linkability を生み PRF の代用にならない。出力は群要素（圧縮 encoding）で単一 `Fr` ではない。
- **Assumption / domain**: hiding は DDH/DL 系、binding は DL 系で PRF の識別不能性とは別。commitment と nullifier / key
  derivation を同じ commitment で兼用せず、基底の生成 provenance を固定する。
- **Implementation/audit**: Pedersen gadget は存在し得るが PRF gadget ではない。本用途の PRF 承認は **NOT FOUND**。
- **Status**: **NOT A PRF**（keyed PRF には別構成・証明が必要）。

### 3.4 HMAC / SHA-256-based PRF（byte-oriented 別 profile）

- **Field/profile**: BLS12-381 `Fr` は constraint field であり SHA-256 の field ではない。byte-oriented の別 profile /
  wire / API が必要。
- **Framing**: 任意長 byte key。ipad/opad と block size（512-bit）を RFC 2104 / FIPS 198-1 に従って固定する。HMAC 自体に用途 domain
  はないため、別 key または明示的 context prefix を用途ごとに定義する。
- **Output / assumption**: 32-byte digest。HMAC の PRF 証明（Bellare 2006 等）を SHA-256 の圧縮関数仮定の下で使う。collision
  resistance とは別。単一 `Fr` へ切り詰めない。
- **Implementation/gadget**: `ark-crypto-primitives` の `Sha256Gadget`（32-byte `DigestVar`）がある。制約コストは大きい。
- **Audit**: SHA-256 primitive は標準化・長期解析済み。arkworks gadget の監査は **NONE FOUND**。本リポジトリの HMAC 実装監査もない。
- **Blockers / status**: Poseidon の `Fr` API と非互換、32-byte digest の wire/API、gadget の制約コストと監査、`Fr`
  への切り詰め禁止。**PRF として最も標準的だが別 profile/API の独立承認が必要**。

### 3.5 上流の reviewed keyed Poseidon / PRF construction

- **C2SP Poseidon sponge**: duplex sponge、domain IV、fixed/variable-length の domain separation を規定する draft。PRF
  承認ではなく framing の参考で、BLS12-381 `Fr` の exact parameter / KAT は別。
- **Keyed sponge の PRF / key-prediction 解析**: ideal permutation 仮定の keyed
  sponge 解析（Andreeva ら 2015、Mennink 2018 等）は generic mode の結果であり、
  Poseidon の exact parameter・key encoding・domain を承認しない。
- **Vendor documentation**: Poseidon を PRF として説明する実装者文書はあるが、独立 review ではなく BLS12-381 `Fr` の exact mode
  を承認しない。**NOT VERIFIED** とし承認根拠にしない。
- **結論**: BLS12-381 `Fr` 上の「上流で review 済みの keyed Poseidon/PRF」で、exact profile・独立 KAT・実装 gadget を同時に満たすものは
  **NOT FOUND**。

### 3.6 候補サマリ

| candidate | field/profile | keyed framing | PRF basis | gadget | audit | status |
|---|---|---|---|---|---|---|
| Poseidon keyed sponge | BLS `Fr` / HP-5 未承認 | secret capacity（`[key+CAP_TAG, domain, context]`） | keyed sponge 仮定 | Neptune native + arkworks R1CS（237 constraints） | ADBK 2020（hash のみ、keyed mode 対象外）| **SELECTED / IMPLEMENTED（experimental）** |
| Poseidon2 keyed/compression | BLS `Fr` / 別 profile | 未定義 | Poseidon2 PRP 仮定 | BLS 版なし | NONE FOUND | NOT VERIFIED |
| Pedersen commitment | 曲線群 | commitment | DDH/DL（PRF ではない）| 一般 gadget のみ | 用途別 | NOT A PRF |
| HMAC / SHA-256 | byte-oriented 別 profile | HMAC 標準 | HMAC PRF 証明 | `Sha256Gadget` | primitive は標準、gadget なし | 別承認が必要 |
| 上流 keyed Poseidon | BLS `Fr` | 未確認 | generic keyed sponge | 未確認 | 独立 review 未確認 | NOT FOUND |

## 4. Purpose separation（用途分離）

node hash、commitment、nullifier、key derivation は **別の用途**であり、同じ domain を共有せず digest を相互に読み替えない。

- **node hash**: Merkle の leaf / internal node / empty を別 domain にし、direction と level 順を固定する。node digest を
  commitment / nullifier に再利用しない。
- **commitment**: amount / owner / randomness 等の framing を固定し Merkle node domain と分ける。commitment 出力を PRF
  出力とみなさない。
- **nullifier**:「承認済み PRF 出力」か「別途承認された domain-separated hash」のどちらかを明示する。現状の Pasta `nullifier` は Poseidon hash
  で PRF 承認ではない。nullifier 用 domain と key derivation 用 domain を共有しない。
- **key derivation**: master key から note key / nullifier key / encryption key を導出する domain を分け、導出 key をそのまま
  node hash や commitment に使わない。
- **context / cross-profile**: context は用途・対象・version を束縛し、未拘束の context を受理しない。domain 0・空 context
  の可否は承認仕様で決める。HP-1..HP-5 間で digest / root / key を変換・reduce・truncate しない。

## 5. Recommendation / minimum H3 gate（旧評価時点、現行 gate は ADR-0117 C）

**`prf` は unsupported のまま維持する。** 次の evidence が揃い maintainer が exact construction を承認するまで BLS revision 1 の
`prf` を有効化しない。

1. **Exact construction の ADR 承認**: profile ID / revision、field、keyed mode、key space、domain/key/context
   の順序、arity、padding、出力長、用途 domain registry を固定する。hash profile の承認と PRF の承認を分離する。
2. **独立 review / cryptanalysis**: exact keyed mode と parameter の第三者レビュー。PRF 仮定を明示し preimage/collision
   から流用しない。keyed sponge なら ideal permutation 仮定と bound を記録する。
3. **独立 KAT / native-circuit equality**: 上流回帰 vector 以外の第三者 vector、canonical hex、native / R1CS / Nim / WASM
   の一致。異なる key/domain/context で出力が異なること、wrong output の reject を含む。
4. **Key policy**: CSPRNG、エントロピー下限、canonical encoding、`0`・`p` 以上・縮小鍵の拒否、zeroization、error contract。鍵を native
   helper だけで使わず回路内で拘束する。
5. **Implementation / gadget / audit**: exact profile の native + R1CS gadget、constraint count、audit 対象 commit
   の mapping、未監査差分・残リスク。host-only hash check や silent fallback を認めない。
6. **Negative tests**: domain / key / context の未拘束・差し替え、cross-purpose、cross-profile、non-canonical、arity
   0/過大、空 context、zero key、forgery、witness mutation を reject する（T07/T08/T10 相当を R1CS で実施）。
7. **API / ABI / wire の承認**: typed output、domain の回路束縛、capability bit、既存 revision 1 の fail-closed
   維持を決める。HMAC/SHA-256 を選ぶ場合は 32-byte digest の別 profile / wire / API として独立承認する。

## 6. References

Access date: 2026-12-10（外部 URL）。

- [ADR-0115](../adr/ADR-0115-bls12381-hash-profile-review.md) / [H0a](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0a-goldilocks-pasta-evaluation.md) /
  [H0b](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0b-bls-hash-candidates.md) / [hash-profiles.md](../hash-profiles.md)
- Poseidon: <https://eprint.iacr.org/2019/458> / Poseidon2: <https://eprint.iacr.org/2023/323>
- Filecoin Poseidon: <https://spec.filecoin.io/algorithms/crypto/poseidon> / Neptune:
  <https://github.com/lurk-lab/neptune> / HorizenLabs: <https://github.com/HorizenLabs/poseidon2>
- ark-crypto-primitives: <https://github.com/arkworks-rs/crypto-primitives> / Dusk Poseidon252:
  <https://github.com/dusk-network/Poseidon252>
- C2SP Poseidon sponge PR: <https://github.com/C2SP/C2SP/pull/3>
- Keyed sponge (Andreeva et al. 2015): <https://link.springer.com/chapter/10.1007/978-3-662-48116-5_18> /
  Mennink 2018: <https://eprint.iacr.org/2018/449>
- HMAC: <https://www.rfc-editor.org/rfc/rfc2104> / FIPS 198-1: <https://csrc.nist.gov/pubs/fips/198-1/final> /
  Bellare 2006: <https://eprint.iacr.org/2006/043>
- Pedersen 1991: <https://link.springer.com/chapter/10.1007/3-540-46766-1_9> / SHA-256:
  <https://csrc.nist.gov/pubs/fips/180-4/upd1/final>
- Poseidon PRF vendor claim（独立 evidence ではない）:
  <https://docs.umbraprivacy.com/docs/security-cryptography/poseidon-prf-security>
