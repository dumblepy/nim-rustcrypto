# Halo2 KZG/BN254 SHPLONK 外部 producer / consumer 移行ガイド（#121）

> **0.4.0 breaking cutover（#129、2026-12-18）追補:** Halo2 KZG/BN254 SHPLONK、
> `halo2_kzg` archive、C ABI `rustcrypto_halo2_kzg_bn254_*`、旧 feature
> `bn254-legacy` / define `rustcryptoBn254Legacy` / 旧 fetch task / asset / fixtures、
> `snark-verifier` / `halo2-axiom` 依存は **完全削除（REMOVED）** された。§10 の
> `test_bn254_legacy_optin.sh`、`full,bn254-legacy`、`bn254_legacy_suite.nim` 等の
> 旧 legacy 回帰手順は **Historical / superseded** であり現行手順ではない。現行の
> 検証対象は Pasta / Zakura IPA と Goldilocks / Plonky3 FRI の移行例、および退役 API/
> feature/define/archive/ID の拒否である。実行結果は
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) と本ガイドの移行例 evidence を
> 参照する。旧 proof / VK / params / instances / SRS の再利用・変換・cast は禁止する。

> **experimental / 未監査 / production-blocked。** 本書が案内する Pasta / Zakura IPA と
> Goldilocks / Plonky3 Hiding FRI は未監査の experimental profile であり、独立監査・
> 本番承認・第三者 KAT は完了していない。実資産・mainnet 用途に使用しない。
> 本書は回路と proof の**再設計・再証明**を支援する設計ガイドであり、資産・note・
> root・nullifier・台帳の移行処理や認可判断を実装しない。

- 対象: Halo2 KZG/BN254 SHPLONK（`snark-verifier` 0.2.7 / vendored
  `halo2-axiom` 0.5.3、`KzgAs<Bn254, Bdfg21>`、Blake2b transcript）を利用している
  external producer / verifier consumer。
- 関連: [ADR-0130](../adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md) /
  [ADR-0114](../adr/ADR-0114-migration-priority.md) /
  [ADR-0126](../adr/ADR-0126-nim-centered-test-platform.md) /
  [evidence](halo2-kzg-migration-evidence.md) /
  [docs/halo2-kzg.md](../halo2-kzg.md) /
  [docs/zakura.md](../zakura.md) /
  [docs/plonky3.md](../plonky3.md) /
  [zakura migration guide](zakura-migration-guide.md) /
  [Groth16 → Plonky3 migration guide](groth16-to-plonky3-migration.md) /
  [Plonky3 application AIR spec](plonky3-application-spec.md)。

## 1. 原則（最初に読む）

1. **旧 KZG proof を新 profile の proof として受理してはならない（MUST NOT）。**
   逆方向（新 proof を旧 legacy verifier に渡すこと）も同様に拒否される。
   scheme / curve / field / PCS / transcript / wire / circuit identity がすべて異なる。
2. **旧 proof / VK / params / instances / SRS の cast・reduce・truncate・endian 反転・
   再解釈は禁止する。** 同じ 32 bytes でも BN254 `Fr` は Pasta `Fp` でも
   Goldilocks `Val` でもない。旧 proof の検証成功は履歴互換のみであり、新規発行・
   支出認可・残高の根拠にしない。旧 proof の再帰ラップで安全性は回復しない。
3. **移行は statement の再設計と再証明である。** 元の回路 source / 関係を新 profile の
   回路として記述し直し、新しい値・鍵・params・proof・fixture を生成する。
4. **trusted config と expected public inputs は verifier caller が proof 外部から供給する。**
   proof に同梱された VK / digest / profile / public 値を承認根拠にしない。
5. **BN254 へ rollback しない。** 新 profile に問題があっても新規用途・新規認可のために
   deprecated legacy BN254 へ戻さない。詳細は §9。
6. **本番承認・監査・性能保証はまだない。** 未監査・experimental の境界を consumer の
   ドキュメントと UI でも維持する。

## 2. 旧 wire と新 wire の非互換

旧 legacy v1（詳細は [docs/halo2-kzg.md](../halo2-kzg.md)）:

| 種別 | 旧 v1 |
|---|---|
| params | magic `RCH2P1\0\0`、328 bytes（`[1]_1`、`[1]_2`、`[tau]_2`） |
| VK | magic `RCH2V1\0\0` + protocol_len + `bincode(PlonkProtocol<G1Affine>)` |
| instances | magic `RCH2I1\0\0` + column_count + 各列 value_count + canonical BE `Fr` |
| proof | halo2 `Blake2bWrite` transcript の raw SHPLONK bytes |
| field / PCS | BN254 `Fr` / KZG + SHPLONK (`Bdfg21`) |
| setup | universal KZG SRS（caller 供給、fixture は test-only） |

新 profile（相互互換なし）:

| 経路 | wire / identity |
|---|---|
| Pasta / Zakura IPA | proof `RCZKURPF`、instances `RCZKURIN`、params artifact `RCZKURPS`、`rustcrypto_zakura_*`、profile 1（Vesta / Pasta `Fp`）。example 固有 C ABI は `zakura_halo2_kzg_{single,multi}_*` |
| Goldilocks / Plonky3 AIR | application profile `0x5033_0003` / revision 1、AIR `(10, 2)` revision 2（trace 256 rows、committed_degree_bits 9、width 21）、proof `RCP3PRF2`、public `RCP3PUB2`、descriptor manifest `RCP3AIR2`（334 B、独立 pin `35ef1898...`）、Goldilocks / Hiding FRI。historical `(10, 1)` rev1 は未登録 |

旧 `RCH2*` と新 `RCZKUR*` / `RCP3*` の間に変換関数・互換 alias・fallback・
自動切替は存在しない。未知 magic / profile / circuit / revision / `k` は fail closed
で拒否される。**旧 KZG blob を新 profile が再解釈して受理しないこと、逆に新 proof を
旧 legacy verifier が受理しないこと**を negative test で確認する（§10）。

## 3. data-only 外部 VK 受理 vs approved-circuit

旧 KZG verifier は data-only の外部 VK（任意の bincode `PlonkProtocol` bytes）を
caller から受け取る capability を持っていた。これは**新 profile で再現しない**。

| 項目 | 旧 KZG（legacy） | Pasta / Zakura IPA | Goldilocks / Plonky3 AIR |
|---|---|---|---|
| 回路/VK の登録 | 実行時に VK bytes を渡す（data-only） | consumer crate の compile-time `ApprovedCircuit` + `ExternalCircuitProfile` | consumer 所有の AIR 実装 + trusted `AirDescriptor` |
| 任意の旧 VK bytes | 旧 profile のみ | **受理しない / 非対応** | **受理しない / 非対応** |
| 回路コードの動的ロード | なし | なし（compile-time のみ） | なし（compile-time のみ） |
| circuit identity | caller が VK/SRS を信頼し binding する責任 | circuit id/version/digest/shape を descriptor に固定 | `AirDescriptor` の source/layout/dependency digest を固定 |
| 鍵/params | caller 供給 SRS + VK | 決定的 `Params::new(k)` + `params_digest` / `vk_digest` pin、公開 params は `RCZKURPS` strict load | 鍵/params 不要、descriptor digest を transcript に束縛 |
| 旧 VK の流用 | — | 不可 | 不可 |

**任意の旧 VK bytes を安全に受理する機能は提供しない。** data-only 外部 VK が必須の
consumer は、新規の capability gate（別 ADR、独立レビュー、checked serialization と
provenance の安全設計）が必要であり、本 Issue の範囲外である。元の回路 source を
提供できない consumer は「新 profile へ変換不可、legacy での履歴検証のみ」と明記し、
新規認可に使わない。

旧 KZG が外部 VK を受理できたことは、旧 VK を新 profile で受け付ける根拠にならない。
FRI 移行例は `AirDescriptor` の canonical descriptor manifest（334 B、magic `RCP3AIR2`）
の SHA-256 を独立した build-time/caller pin
`35ef189838515e8df3e99c7116bec10ebcd82ed6fe2cd579d1c6bb9c15ad003d` で照合し、
profile `0x5033_0003` / revision 1、AIR `(10, 2)` / revision 2、schema 順序・limits を
verify 前に検査する。proof や public envelope 内の自己申告値は承認根拠にしない。
Zakura の VK digest は upstream 4.0.0 の `Debug(vk.pinned())` に依存する framed binding
であり、canonical wire format ではない。同一 pinned upstream / build / target の
fresh process 間でのみ照合し、永続 VK artifact やバージョン跨ぎ比較に使わない。
VK/PK の永続 artifact は upstream 4.0.0 に公開 serialization がないため blocked である。
FRI の descriptor manifest は公開 pin 対象であり、witness / PK / secret は fixture・
manifest・log・provenance に含めない。

## 4. 回路 rewrite 手順（single / multi / range / composite）

1. **旧 statement を意味として抽出する。** 旧 Halo2 の `configure` / `synthesize`、
   advice/instance 列、copy/equality、selector、rotation、lookup、blinding rows、
   public instance の列数と値を読み、何を整数として、何を field 要素として扱うかを
   分類する。旧 fixture の instance shape は
   `tests/fixtures/halo2_kzg_bn254_{v1,multi_v1}.hex` と
   `rustcrypto-ffi/examples/halo2_fixture{,_multi}.rs` を参照する。
2. **target profile を選ぶ。** Plonkish の構造（advice/instance/selector/rotation 等）を
   保つなら Pasta / Zakura IPA（P2）、full-ZK / hash-native / AIR に向くなら
   Goldilocks / Plonky3 FRI（P1）を第一候補として評価する（ADR-0114）。
3. **field / hash を置き換える（§5）。** BN254 `Fr` の定数・hash・point encoding を
   新 field の値として再利用しない。
4. **witness / public schema を固定する（§6）。** public は列ごとの正確な長さ・順序を
   descriptor に固定し、verifier caller が独立に構築した expected public と照合する。
5. **制約を再記述する。**
   - **single:** advice cell を witness `x` に割り当て、equality で instance 0 に拘束。
     移行例 `0x2_1001` は `x = 42`、public `[42]`。
   - **multi（現行 v2）:** advice 2 列、`advice1 = 2 * advice0`、算術進行
     `advice0[r+1] = advice0[r] + 1`（`r=0..254`、最終行→先頭 wrap なし）、先頭 2 行を
     各 instance 列へ equality 拘束。移行例 `0x2_1002` **version 2** は 256 rows、
     instance columns `[2, 2]`、列 0 `[1, 2]`、列 1 `[2, 4]`。`a` は全行で 16-bit
     unsigned と明示し、16 個の boolean advice bit と再構成 gate で拘束する（`b=2a`
     により `b` は整数 `0..=131070`、`Fp` modulus より十分小さい）。historical multi
     v1 は `history/multi_v1.*` に退避し、version 2 として受理しない。
     旧 fixture の列順・列数をそのまま public の意味として検証する。
   - **range:** witness decoder が oversized 値を拒否するだけでは健全性の証明にならない。
     bit/limb の boolean 制約、再構成、carry/overflow 制約を回路内に明示する
     （Plonky3 では AIR の range decomposition constraint、Pasta では bit/limb gate）。
   - **composite:** 合成した各 gadget の入力・出力と domain separation を新 field で
     再設計する。旧 hash の digest を新 hash の digest として流用しない。
     Merkle path の direction/boolean、lookup の enable、未使用行の canonical zero、
     blinding rows の扱いを明記する。
6. **新しい鍵・params・proof・fixture を生成する。** 旧 proof / VK / PK / params /
   SRS を流用しない。
7. **正負テストと独立 public input を追加する。** 正例、tamper、wrong public / VK /
   params / `k` / circuit / revision / schema、malformed / non-canonical / trailing /
   oversize、旧 profile blob の拒否、target ごとの検証を実施する。

## 5. field / hash migration

| 旧 | 新（Pasta / Zakura） | 新（Goldilocks / Plonky3） |
|---|---|---|
| BN254 `Fr`（約 254-bit、32B canonical BE） | Pasta `Fp`（32B canonical BE、modulus 以上拒否） | Goldilocks `2^64 - 2^32 + 1`（public は 8B LE、`>= p` 拒否） |
| BN254 Poseidon1/2 | Pasta Poseidon `P128Pow5T3`（width 3 / rate 2、arity 固定に注意） | Poseidon2 Goldilocks width 12 / rate 8（compression / sponge 仕様は profile 定義に従う） |
| KZG SRS + Blake2b SHPLONK | IPA + upstream Blake2b transcript / `SingleVerifier`、trusted setup 不要 | Hiding FRI + Poseidon2 / transcript prefix、trusted setup 不要 |
| 旧 Fr 定数・digest・点符号化 | 新 field で意味を再定義し、新 digest / key / fixture を生成 | 同左 |

**禁止:** 32-byte バイト列を同じ長さだからとそのまま別 field 要素として読むこと、
modulus を法とする reduction を整数 range/conservation 検査の代わりにすること、
旧 hash digest / Merkle root / note commitment / nullifier を新 profile へ流用すること。
単一 field digest の collision bound は約 127.5-bit であり、strict 128-bit を要求する
場合は別評価・別 profile revision が必要である。

## 6. witness / public schema と trusted config

- **witness schema:** 正確なバイト長、field 要素の canonical encoding、列・行の並び、
  unused/padding の canonical zero、boolean/enable の条件を `ApprovedCircuit::from_witness`
  または AIR witness decoder で厳格に検証する。decoder の reject だけを constraint の
  健全性根拠にしない。
- **public schema:** instance 列数と各列の値数・順序を固定する（Pasta は
  `ExternalCircuitProfile::new` の `instance_columns`、Plonky3 は `AirDescriptor` の
  `public_schema`）。例: multi は旧 2 列 × 2 値の意味を保ち、Plonky3 では
  `[col0_0, col0_1, col1_0, col1_1] = [1, 2, 2, 4]` に平坦化する。
- **expected public inputs:** verifier caller が設定ファイル・DB・台帳など proof 外部から
  独立に構築し、検証時に渡す。proof 内の public 値のコピーを信頼しない。
- **trusted config / manifest:** scheme, curve/field, PCS, transcript, hash profile,
  circuit id/revision, public schema, params/key provenance, size limits を記録し、
  build-time pin または caller の trusted config とする。proof に同梱された
  VK/digest/profile を承認根拠にしない。

## 7. Pasta / Zakura IPA 移行例（external ApprovedCircuit）

移行例 crate: [`examples/halo2-kzg-migration`](../../examples/halo2-kzg-migration)
（consumer-owned。標準 bundle の一部ではない）。

| circuit id | version | 名前 | k 範囲 | witness | public instance | 備考 |
|---:|---:|---|---|---|---|---|
| `0x2_1001` | 1 | `halo2-kzg-single-ipa-migration` | 8..=10 | canonical 32B BE `Fp` `x` | 1 列 `[x]`（既定 `[42]`） | 1 advice cell + equality（v1 不変） |
| `0x2_1002` | 2 | `halo2-kzg-multi-ipa-migration-v2` | 10..=12 | canonical 32B BE `Fp` `start`（既定 `s=1`） | 2 列 `[1, 2]` / `[2, 4]` | 256 rows、advice 2 列、`advice1=2*advice0`、`a[r+1]=a[r]+1`、16-bit boolean+recomposition range、copy/public binding |

実装・検証済みの内容（2026-12-17 再監査、fixture revision
`halo2-kzg-migration-pasta-ipa-fixtures-v2`）:

- `src/single.rs` / `src/multi.rs` が `ApprovedCircuit` と `ExternalCircuitProfile` を
  compile-time 登録する。`CIRCUIT_DIGEST` は example 所有の framing 値（single
  `a1…`、multi v2 `9972b56b2a9939f1b8847483a682450a03b50badd63c8d4f10fe2b01dbca8eb2`）
  であり、独立の VK/params pin と混同しない。
- `src/ffi.rs` が `external_circuit_ffi!` で独立 C ABI roots
  `zakura_halo2_kzg_single_{prepare,prove,verify,verify_pinned,instances}` と
  `zakura_halo2_kzg_multi_*` を生成する。archive は example 所有で、core
  `rustcrypto-ffi` の標準 archive には含まれない。
- 鍵生成は決定的な upstream `Params::new(k)` / `prepare_external` 経路を使い、
  handle は process-local（永続化・転送しない）。独立 pinned fixture manifest の値:
  - single v1: proof 1,280 B、instances 68 B、`vk_digest
    aed476d7fd21ed9053d6851f55f1e37d26bfe190fae29b29c624ea1c2b1bdf7d`、`params_digest
    d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64`（不変）。
  - multi v2: proof 3,008 B、instances 168 B、`vk_digest
    1f55b797f9fcfcd7ec07c28aae18f1c3801f896ed9f3e7bd3f16171e85c9f3d7`、`params_digest
    a7615f171200a78c26b00f33b7a0a1e44ae9261d83dcaeb50c7d24749daaf64d`。
  - fixture は `single_v1.*` / `multi_v2.*`（現行 8 files）と
    `history/multi_v1.*`（履歴 4 files、受理しない）。witness / PK / secret / 旧
    `RCH2*` bytes は保存しない。
- 正負検証: example Rust tests **20 passed**（verify-only **14 passed**、constraint-level
  `MockProver` 負例を含む）。Native/WASI prover archive 各 10 roots、Nim consumer は
  Native/WASI `--emit` 各 **356 checks** / cross-target 各 **354 checks**（failed 0）、
  Native↔WASI 両方向の fresh proof 交換 PASS。verify-only は Native/WASI pinned
  **360 checks** / fresh prover proofs **372 checks**（failed 0、prove roots は status 27
  stub）。Bare は verify-only Nim consumer final link（link-only、実行しない）
  **1,301,833 B / SHA-256
  `61abc6be668ac34346947c10ffd5064328450a34d2223e87816f6adda1c6e287`**、imports 0 /
  exports 2、required roots 9、final prove stubs 0（archive 17,451,644 B
  `c1a2bc66...` は 10 roots / 2 stubs）。詳細は
  [evidence](halo2-kzg-migration-evidence.md) §7–§9 と branch rule を参照する（§6 は旧 v1 履歴）。
  T12 候補 snapshot 検証（2026-12-17、base `f842131` + reviewed 36 paths、**候補・履歴**）
  では `nimble testHalo2KzgMigration` が PASS、S3 verify-only 再検証は
  `verify_report: OK symbols=9`、archive `17,450,208 B` / manifest sha256 `2788e937...` /
  final Bare wasm **1,301,945 B / SHA-256
  `3501fd770749f52ffd213fa0bd8163b7f2853da90b90d9f7524379f228b99f9e`**（imports 0 /
  exports 2 / required roots 9 / final prove stubs 0 / forbidden absent、**link-only、
  未実行**）、`audit_summary.json` は `all_checks_pass=true`、manifest negatives 20 だった。
  **正式 committed clean checkout PASS（2026-12-17、commit
  `c98b6cbe95fb03f001ca570d99e1407b01b89d22`、evidence §10）** では
  `nimble testHalo2KzgMigration` exit 0（1086s）、Rust prover 20 / verify-only 14、
  legacy 117/1/12/3、Native/WASI consumer checks emit 356 / cross 354、verify-only archives
  roots 10 / prove_stubs 2、pinned 360 / fresh prover proofs 372 Native/WASI、Bare Nim final
  **1,301,875 B / SHA-256
  `4c98dc1c828e11f538ab39a44b571ca2f8edc20ca8f43785edaae3a8688ab8d1`**（imports 0 /
  exports 2 / required roots 9 / final prove stubs 0 / forbidden absent、**link-only、未実行**）、
  manifest negatives 20、supplemental Rust Bare probe `1,276,918 B` sha256 `5f508deb...`。
  S3 verify-only 再検証は `verify_report: OK symbols=9`、archive `17,450,842 B` sha256
  `47de5a10eb7b9070c81fe3ba25fe16ea38465446e44f3629476830b0160800dd`、manifest `2,977 B`
  sha256 `38728d3f...`、final Bare wasm `1,301,875 B` sha256 `4c98dc1c...`、report `6,489 B`
  sha256 `57cd883e...`、`audit_summary.json` all_checks_pass=true（defined_symbols_full 602 /
  nm lines 924 / undefined 0）、policy sha256
  `158e59f5b1997775e3995021ff89a05e3d4e7f2153ebfad81c4b3ccf68ccf69d`。source/fixture 不変
  （baseline 1,288 tracked files・FRI 9 paths）、lock 正常。上記 1,301,833 B (`61abc6be...`) は
  T08 時点の履歴、1,301,945 B (`3501fd77...`) は T12 候補 snapshot の履歴値であり、正式値は
  **1,301,875 B**。候補 snapshot 検証 PASS は正式 clean checkout PASS と区別し、正式検証で
  解消済み（#121 最終ローカル受入完了、Gate A–D 最終ローカル完了）。
- 旧 2026-12-16 v1 実測（multi proof 1,920 B、Rust 11 tests、333/331 checks、Bare
  1,265,863 B）は履歴であり現行値ではない。

Nim から既存の Zakura API を使う場合の一般形:

```nim
import rustcrypto/algorithm/zakura

# ApprovedVkDigest は設定ファイル / build-time pin などで独立に固定する。
const ApprovedVkDigest: array[32, byte] = [...]

let keys = Zakura.prepare(zcCubic, 8)
try:
  Zakura.validateVkPinned(keys, ZakuraDigest(ApprovedVkDigest))
  let witness = Zakura.fieldWitness(x32be)
  let instances = Zakura.encodeInstances(zcCubic, 8, [Zakura.cubicOutput(witness)])
  let proof = Zakura.prove(keys, witness, instances)
  doAssert Zakura.verifyPinned(keys, ZakuraDigest(ApprovedVkDigest), proof, instances)
finally:
  keys.release()
```

（上記は既存 built-in cubic の API 例である。`0x2_1001` / `0x2_1002` は example の
external roots / adapter を使い、raw built-in `Zakura.prepare` は external ID を
`UNSUPPORTED_PROFILE` (27) で拒否する。）

## 8. Goldilocks / Plonky3 AIR 移行例（AIR `(10, 2)` rev2）

実装・検証済みの対象: `examples/plonky3-external-air/src/halo2_kzg_migration.rs`、
tests `examples/plonky3-external-air/tests/halo2_kzg_migration.rs`（2026-12-17:
**14 passed** / verify-only **6 passed**）、raw FFI
`tests/halo2_kzg_migration_ffi.rs`（通常 **8** / verify-only **5**）、consumer-owned
Nim API `examples/plonky3-external-air/nim/halo2_kzg_migration_fri.nim`。

- profile / identity: Plonky3 application `0x5033_0003` / revision 1 上の AIR
  **id 10 / revision 2**。Goldilocks base field、Hiding FRI
  （`HidingFriPcs`、既存 application AIR 仕様のパラメータを変更しない）。
  historical `(10, 1)` 128-row source/fixture は履歴として退避し、未登録・dispatch 拒否。
- shape / limits: 256 logical rows、`committed_degree_bits = 9`、width 21、
  public 4 fields（`62 + 4*8 = 94` bytes）、witness 16 bytes、
  `next_row_columns = [0, 3, 4]`、max constraint degree 2、constraint count bound 64、
  quotient chunks 4、max proof bytes 262,144、descriptor manifest 334 B。
- public schema: 4 値を固定順序
  `[instance0_value0, instance0_value1, instance1_value0, instance1_value1] =
  [1, 2, 2, 4]` に平坦化する。
- witness: 16 bytes = 2 個の canonical little-endian Goldilocks
  `advice0_start = s` と冗長な `advice1_start = b_start = 2s`。`s in 0..=65280` が
  consumer/FFI 境界で検証され、`s=0/1/65280` は正例、`s=65281` や不正
  `b_start`/malformed length は拒否される。witness はファイル・ログに保存しない。
- 制約:
  - 先頭 2 行の copy/equality binding: `advice0[0/1]` と `advice1[0/1]` を
    public 4 field に equality で束縛する。
  - 全行の gate `advice1 = 2 * advice0`、`advice0[r+1] = advice0[r] + 1`
    （`r=0..254`、最終行 wrap なし）。
  - 明示的な 16-bit range decomposition constraint: `advice0` と copy された public を
    16 個の boolean bit と再構成・不一致検査で AIR 制約として拘束する（witness decoder /
    trace generator だけに依存しない）。constraint-level の負例
    （copy/gate/public、進行/range/最終行、非 boolean、再構成不一致、中間行改変）を
    `halo2_kzg_migration.rs` で確認する。
- trusted descriptor / pin: canonical descriptor manifest（magic `RCP3AIR2`、334 B）を
  `AirDescriptor` の source/layout/dependency/context digest とともに固定し、
  SHA-256 pin
  `35ef189838515e8df3e99c7116bec10ebcd82ed6fe2cd579d1c6bb9c15ad003d` を独立に保持する。
  verify 前に linked descriptor manifest を再ハッシュし、profile/AIR identity、
  schema 名・順序、shape/limits を検査する。proof や public に自己申告された
  descriptor/digest を承認根拠にしない。
- fixture: `tests/fixtures/halo2_kzg_migration/fri/manifest.json`（revision
  `halo2-kzg-migration-fri-fixtures-v1`、`current_air_revision = 2`）と
  `fri/v2/{fixture.proof,fixture.public,fixture.descriptor,fixture.descriptor.sha256}`（現行 public-only。
  proof 168,755 B、public 94 B、descriptor 334 B、descriptor digest hex
  `35ef1898...`、witness/PK/legacy BN254 bytes なし）、historical `fri/v1/*`
  （rev1 proof 147,179 B、descriptor 330 B、digest `26fa3058...`、現行 profile は
  再受理しない）。Nim では `nim/halo2_kzg_migration_fri_fixture.nim` が `staticRead` で
  同じ bytes を Native/WASI に埋め込む。
- consumer Nim API（`Halo2KzgMigrationFri`）:

```nim
import rustcrypto/algorithm/plonky3_app
import ./halo2_kzg_migration_fri
import ./halo2_kzg_migration_fri_fixture

let publicBytes = Halo2KzgMigrationFri.expectedPublicValues([1'u64, 2, 2, 4])
let proof = Halo2KzgMigrationFri.prove(witness16, publicBytes)   # prover profile のみ
doAssert Halo2KzgMigrationFri.validateProof(proof)
doAssert Halo2KzgMigrationFri.verifyPinned(
  proof.asBytes, publicBytes, Halo2KzgMigrationFriDescriptorDigest)
```

  型付き API は `inspect`、`validatePublicValues`（構造検査のみ）、`validateProof`
  （構造検査のみ）、`prove`（prover profile のみ）、`verify` / `verifyPinned`
  （caller 独立 pin または build-time pin）、`expectedPublicValues` を提供する。
  `verify` は descriptor/schema/limit/pin 検査後に独立 expected public と照合し、
  検証失敗は `false`、malformed/unapproved 入力は `ValueError` を返す。
- verify-only: profile label `plonky3-app-verify-only` は prover API/symbol を持たず、
  `prove` 呼び出しは compile-negative（`attempting to call undeclared routine: 'prove'`）、
  Native/WASI 共通 verify-only suite は各 **9 cases**（pinned fixture 正負、historical/
  cross-profile 拒否、capability 不在、反復検証の決定性）を実行し、Native 2 回反復で
  structured events が一致する。verify-only archive/final artifact に
  `rustcrypto_plonky3_app_prove` / `create_proof` / `keygen_pk` / `SecretWitness` /
  `new_prover_rng` / `prover_rng` / `random_cb` / `getrandom` 不在を closure audit で
  確認する。verify-only final artifact は Native 8,154,352 B（`355e6ef2...`）/ WASI
  5,191,552 B（`526ecadf...`、`random_get` import なし）。
- S1/S2/S3: prover suite Native/WASI 各 **11 cases**（WASI wasm 6,482,034 B）、
  Native↔WASI fresh proof interop は **3 cases × 両方向**、Bare は verify-only Nim
  final link（**link-only、実行しない**）**1,921,876 B / SHA-256
  `7b54fcaf81c411bac454891d459bcb08d66cc611117bb26516e536efe6741061`**、imports 0 /
  exports 2、required verifier roots 10、defined 531 / undefined 0 / sections 13。
  Bare local manifest negative 39 cases / report negative 15 cases PASS。prover-enabled
  Bare final link は主張しない。
- T12 候補 snapshot 検証（2026-12-17、**候補・履歴**）: FRI gate preflight
  が build 前に `mode=snapshot tracking=inventory` で PASS、prover Native/WASI 各 11、
  interop 3×両方向、verify-only Native/WASI 各 9（determinism runs=2 identical）、
  compile-negative PASS、closure verify-only roots=12 / prover roots=13、manifest
  negatives 39 / report negatives 15 PASS。S3 verify-only 再検証は `verify_report: OK
  symbols=10`、app archive `3,898,664 B` (`5aa407ef...`) / common `11,724,688 B`
  (`a68923e9...`) / manifest sha256 `ea4ba419...` / final Bare wasm **1,922,114 B /
  SHA-256 `335b1e1668a07068ec82fc68cf2a755002a7e9dd318a6a78c0e87e5d6ae51bd3`**（imports 0 /
  exports 2 / required roots 10 / forbidden・getrandom absent、**link-only、未実行**）、
  `audit_summary.json` は `all_checks_pass=true`。
  **正式 committed clean checkout PASS（2026-12-17、commit
  `c98b6cbe95fb03f001ca570d99e1407b01b89d22`、evidence §10）** では、preflight PASS
  （`mode=snapshot tracking=inventory`、files=8+manifest、v1 historical / V2 current air10
  rev1/2、unittest 44 tests OK）、`nimble testHalo2KzgMigrationFri` exit 0（506s、preflight
  PASS before build）、prover Native/WASI 各 **11**、interop **3×両方向**、verify-only
  Native/WASI 各 **9**（determinism runs=2 identical、structured_events=9）、compile-negative
  PASS、closure feature PASS / archive closure 3 targets（verify roots 12 / prover roots 13）/
  closure audit PASS、manifest negatives **39** / report negatives **15**、Bare final
  **1,921,975 B / SHA-256
  `c4a3bec24a1936df190f5c8bd68ed5241410ce9a6fb56fb41dbd00d9cbcda3ff`**（imports 0 /
  exports 2 / required roots 10 / forbidden・getrandom・random_cb absent、**link-only、
  未実行**）。S3 verify-only 再検証は `verify_report: OK symbols=10`、app archive
  `3,901,316 B` sha256 `7b5ade4024d2a3151962ce8c1da0e77e018e3df0fbf4545be6afa67745f9d130`、
  common `11,724,928 B` sha256 `9bf322b7c2ca3c3ccd26f57854130ca322e0d19f205f9a2fb25d8bedad60d651`、
  manifest `4,156 B` sha256 `6c39dd82dac4bc575627f7b33470e663513fcca6a5a3827a90d2f305d0b42a4a`、
  final Bare wasm `1,921,975 B` sha256 `c4a3bec2...`、report `6,869 B` sha256 `cd5bc88e...`、
  `audit_summary.json` 3,921 B sha256 `1cc14208...` all true、policy sha256
  `e3aaea5ff60c947f3750039ce5b78070bd10ba735b377b572403cb2bea331c36`、FRI bare audit PASS
  （defined_symbols_full 531 / nm lines 847 / undefined 0）、feature/archive/closure audit PASS。
  source/fixture 不変（baseline 1,288 tracked files・FRI 9 paths）、lock 正常。上記
  1,921,876 B (`7b54fcaf...`) は T08/T10 時点の履歴、1,922,114 B (`335b1e16...`) は T12
  候補 snapshot の履歴値（T10 dirty 記録とは 238 B 差）。正式値は **1,921,975 B**。
  prover-enabled Bare final link は主張しない。正式 clean checkout PASS により候補 snapshot
  との区別は解消済み（#121 最終ローカル受入完了、Gate A–D 最終ローカル完了）。
- 注意: この AIR 例も experimental / 未監査 / production-blocked であり、full-ZK や
  128-bit union bound の証明ではない。既存
  [Groth16 → Plonky3 migration guide](groth16-to-plonky3-migration.md) の方針
  （field を直接読み替えない、limb/carry/boolean で整数意味を再拘束する、public を
  外部供給する、descriptor を trusted 定数にする）を踏襲する。

## 9. key / params provenance と failure / rollback policy

- **provenance / pinning:** VK digest は独立配布された承認済み値と同一 pinned upstream /
  build / target で照合する。params は `Params::new(k)` を正本とし、公開 artifact は
  `RCZKURPS` の strict validate + pinned `params_digest` でロードする。digest の実値を
  永続 artifact の代わりにした誤用（TOFU）を禁止する。Plonky3 FRI は descriptor manifest
  （334 B、`RCP3AIR2`）の SHA-256
  `35ef189838515e8df3e99c7116bec10ebcd82ed6fe2cd579d1c6bb9c15ad003d` を独立 pin し、
  `AirDescriptor` の source/layout/dependency/context digest と schema/limits を
  verify 前に照合する。fixture・manifest・log・provenance に witness/PK/secret を
  含めない（`tests/fixtures/halo2_kzg_migration/` は public-only）。
- **fail closed:** 未知 profile / circuit / revision / `k`、malformed / non-canonical /
  trailing / oversize、digest 不一致、旧 profile blob はすべて拒否する。silent fallback、
  alternate envelope、旧集約 archive fallback を設けない。
- **rollback policy:** 新 profile（Pasta IPA / Goldilocks FRI）に障害・性能・互換性の
  問題が見つかっても、**新規資産・新規 circuit・新規 proof の認可を BN254 legacy へ
  rollback してはならない（MUST NOT）。** BN254 は 0.4.x migration window の明示
  opt-in における履歴 proof 検証互換専用である。rollback が必要な場合は、新 profile の
  circuit revision / descriptor を分離して再評価するか、当該機能の提供を停止する。
- **障害時の対応:** 旧 proof の履歴検証は可能でも、それを新規発行・支出認可に使わない。
  旧 proof の再帰ラップで安全性は回復しない。旧 proof / VK / params / SRS を新 profile へ
  変換・cast しない。

## 10. ローカル再現コマンド

以下はコンテナ内 Ubuntu x86_64 での再現手順である。実行結果は
[evidence](halo2-kzg-migration-evidence.md) §7–§10（§7 は T01–T08、§8 は T10 追補、
§9 は T09–T12 候補 snapshot 検証の履歴、§10 は正式 committed clean checkout の最終判定。
§6 は旧 v1/rev1 の履歴）と branch rule に記録済みであり、未実行項目を PASS としない。固定 toolchain は Nim 2.2.12 / Rust・Cargo 1.99.1 /
WASI SDK 35（`/tmp/opencode/wasi-sdk`）/ Wasmer 7.6.0
（`/tmp/opencode/wasmer-extract/bin/wasmer`）。

```sh
cd /application

# 既存 legacy 回帰（明示 opt-in。標準 bundle には BN254 archive を含めない）
bash ci/test_bn254_legacy_optin.sh
bash ci/test_migration_priority.sh

# legacy Nim single/multi/umbrella（legacy opt-in 構成）
RUSTCRYPTO_TEST_PROFILE=legacy bash ci/test_native.sh
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/test_wasi.sh --source tests/wasi/bn254_legacy_suite.nim \
    --features full,bn254-legacy --profile-label legacy --policy legacy \
    --nim-define rustcryptoBn254Legacy

# 新 Pasta IPA 移行例（現行 single v1 / multi v2）
cd /application/examples/halo2-kzg-migration
cargo test --locked --release -- --test-threads=1

# 新 IPA gate（Native/WASI prover+verify-only + Bare link-only）と legacy gate
cd /application
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/test_halo2_kzg_migration.sh
# 既に core Zakura bundle が準備済みなら --reuse-prepared を明示指定
bash ci/test_halo2_kzg_migration.sh --reuse-prepared
bash ci/test_halo2_kzg_migration_legacy.sh

# 新 FRI AIR (10,2) rev2 gate と fresh proof interop
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/test_halo2_kzg_migration_fri.sh
# T12 fixture preflight 単体（Git checkout は既定 auto / 明示 git も可）
python3 ci/halo2_kzg_migration_fri_fixture_preflight.py --repo-root "$PWD" --mode git
# 非 Git snapshot（git archive 等）では tracked inventory を渡す
# git ls-files tests/fixtures/halo2_kzg_migration/fri > /tmp/fri-tracked-inventory.txt
HALO2_KZG_MIGRATION_FRI_PREFLIGHT_MODE=snapshot \
HALO2_KZG_MIGRATION_FRI_TRACKED_INVENTORY=/tmp/fri-tracked-inventory.txt \
  bash ci/test_halo2_kzg_migration_fri.sh
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/test_proof_interop.sh --profile halo2-kzg-migration-fri

# 手動 benchmark（16 records = 履歴 v1 4 + T07 v2 6 + T10 追補 v2 6、runs>=20 / warmup>=2）
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
HALO2_KZG_BENCH_RUNS=20 \
HALO2_KZG_BENCH_WARMUP=2 \
  bash ci/bench_halo2_kzg_migration.sh

# 正規 Nimble task（上記専用 helper を呼ぶ opt-in、標準 test は変更しない）
nimble testHalo2KzgMigration
nimble testHalo2KzgMigrationFri
HALO2_KZG_BENCH_RUNS=20 HALO2_KZG_BENCH_WARMUP=2 \
  nimble benchHalo2KzgMigration

# 参考: 標準の正規 test 入口（#128 / ADR-0126。移行例の opt-in archive は含めない）
nimble test -y
nimble testWasi
nimble buildWasm
```

`RUSTCRYPTO_TEST_PROFILE` は `release` / `default` / `field-only` / `legacy` のみ、
`BUILD_WASM_PROFILE` は標準 `ci/build_wasm.sh` 用であり、IPA/FRI 移行例の profile
切替には使わない。移行例は専用 script の example-local manifest/profile 経路で実行する。
`nimble testHalo2KzgMigration` / `testHalo2KzgMigrationFri` / `benchHalo2KzgMigration`
の詳細な件数・環境変数・負例・計測注意は
[`test-platform-runbook.md`](test-platform-runbook.md) §4.5 を参照する。

**T11 共有 archive lock（逐次実行契約）:** `ci/lib/shared_archive_lock.sh` が共有出力
`rustcrypto-ffi/dist/.shared-archive.lock` を key として再入可能・refcounted flock
（mkdir fallback、timeout、stale PID recovery）と staging → validate → atomic publish /
rollback / recovery を提供し、#121 の IPA/FRI/Plonky3/interop/WASI/Bare 各 gate は
prepare から consumer compile/link/closure/audit 完了まで排他する。同一 workspace の
#121 gate は**逐次実行**すること。未更新の一部 script（archive_split / migration_priority
等）は同じ lock を取らず、これらとの無制御並列は unsafe である。完全な immutable gate
snapshot 隔離は resolver/provider/example/dist path の再設計が必要なため **DEFERRED**
（別の共通基盤 Issue 向け）であり、完全並列安全性は主張しない。0-byte の
`.shared-archive.lock` は flock placeholder で active/stale lock ではない。

新 gate / example が確認済みの checklist（2026-12-17 再監査）:

- [x] Pasta IPA single `0x2_1001` v1 / multi `0x2_1002` v2 の正例、改ざん proof、wrong
  expected public / VK / params / `k`、instance 列数違い・列交換・長さ違い、historical
  multi v1 の拒否。
- [x] Plonky3 FRI AIR `(10, 2)` rev2 の正例、copy/equality・arithmetic gate・16-bit
  range decomposition の constraint-level negative、wrong public / descriptor digest /
  revision の拒否、historical `(10,1)` rev1 の拒否。
- [x] malformed bincode、非 canonical scalar、wrong subgroup / identity、trailing
  bytes / oversize の拒否（IPA/FRI codec と FFI tests）。
- [x] 旧 KZG proof / VK / params / instances が新 IPA / FRI で拒否されること。
- [x] 新 IPA / FRI proof が旧 legacy verifier で拒否されること（`legacy` gate 維持）。
- [x] Native（Ubuntu x86_64）と Wasmer/WASI の相互検証（IPA 両方向、FRI 3 cases ×
  両方向）、verify-only Native/WASI 実行、Bare Wasm は final link / static validation
  のみ（実行しない）。
- [x] 独立 pinned `vk_digest` / `params_digest` / FRI descriptor manifest SHA-256 の実値を
  fixture manifest・consumer pin・evidence に記録（witness/PK は保存しない）。
- [x] opt-in Nimble task と既存 standard task の既定動作・inventory 非変更を確認。

現行の T09–T12 状態（2026-12-17）:

- **T09**: FRI fixture の拡張子付き命名・Git 追跡修正は commit `a0975c4` で静的完了
  （旧拡張子なし path 禁止、v1 hash 不変、GitHub 8 blobs 照合済み）。
- **T10**: generic `Plonky3Backend.prove` は検証済み `maxProofLen`（<= 1,048,576 B）を
  1 回確保して `providerProve` を 1 回だけ呼ぶ。provider suite は 9→17 cases
  （`.010`–`.017`）、inventory は **69 modules / 545 cases**、
  `ci/test_validate_test_cases.py` 10 tests OK、`ci/audit_test_entrypoints.py` は
  `PASS modules=69 cases=545 entries=28`。T10 再測定は FRI warm prove p50/p95 Native
  1,501.219/1,835.291 ms、WASI 2,079.302/3,001.274 ms（参考値、初期 capacity 1 MiB、
  1 call/invocation、一時 allocation 増最大 +786,432 B を開示）。benchmark は
  `f842131` + dirty 30-path worktree 実測で clean commit の性能証明ではない。
- **T11**: shared archive lock の逐次実行契約 + atomic publish を採用。完全 immutable
  snapshot 隔離は DEFERRED。残リスクと制限は上記のとおり。
- **T12**: preflight（`ci/halo2_kzg_migration_fri_fixture_preflight.py`、44 tests OK、
  `HALO2_KZG_MIGRATION_FRI_PREFLIGHT_MODE` /
  `HALO2_KZG_MIGRATION_FRI_TRACKED_INVENTORY`）を FRI gate に統合。T12 候補 snapshot 検証
  （base `f842131` + reviewed 36 paths、**候補・履歴**）の T12b/T12c 必須 gate・S3
  closure・helper/local distribution 回帰は全 exit 0 だった（候補値: IPA Bare 1,301,945 B
  `3501fd77...` / FRI Bare 1,922,114 B `335b1e16...`、S3 は §7/§8 参照）。
  **正式 committed clean checkout 検証（2026-12-17、commit
  `c98b6cbe95fb03f001ca570d99e1407b01b89d22`）は PASS**（evidence §10）。clone
  `/tmp/opencode/t12-formal/repo` は実 `.git` を持つ full local clone（`--no-hardlinks
  --no-checkout`、remote 削除、detached HEAD）、初期・最終 clean status、FRI tracked
  inventory 9 paths、baseline 1,288 tracked files 不変、固定 toolchain（Rust/Cargo 1.99.1、
  Nim 2.2.12、Wasmer 7.6.0、WASI SDK 35.0+m/LLVM 23.1.6、Python 3.14.4）、T11 契約 sequential
  実行、全必須 gate exit 0。T12a preflight PASS / unittest 44 tests OK、fixture 9 paths・
  `.gitignore` 不変。T12b: IPA `nimble testHalo2KzgMigration`（1086s）Rust prover 20 /
  verify-only 14、legacy 117/1/12/3、emit 356 / cross 354、Bare final **1,301,875 B**
  sha256 `4c98dc1c...`（imports 0 / exports 2 / roots 9 / prove stubs 0 / forbidden absent、
  link-only）、manifest negatives 20、supplemental probe 1,276,918 B `5f508deb...`; FRI
  `nimble testHalo2KzgMigrationFri`（506s）preflight PASS before build、prover 11 各、
  interop 3×両方向、verify-only 9 各（determinism runs=2 identical、structured_events=9）、
  manifest negatives 39 / report 15、Bare final **1,921,975 B** sha256 `c4a3bec2...`
  （imports 0 / exports 2 / roots 10 / forbidden・getrandom・random_cb absent、link-only）;
  proof interop `--profile all` 1326s `implemented=6/6 directions=9`（groth16-bn254 WASI
  producer は明示 unsupported）+ FRI supplement 57s 3×両方向; Plonky3 application 896s PASS 20 /
  SKIP 1（`external-git-consumer` は `PLONKY3_EXTERNAL_GIT_SHA` unset の既存明示 SKIP、local
  fresh consumer 実行）・provider Native 17、WASI 200s suites 26/13/17/3/2/3・prepared identity
  strict PASS。T12c S3 永続成果物: IPA archive 17,450,842 B sha256 `47de5a10...` / manifest
  2,977 B `38728d3f...` / final wasm 1,301,875 B `4c98dc1c...` / report 6,489 B `57cd883e...` /
  audit_summary 3,461 B `d5dab89a...` all_checks_pass=true / `verify_report: OK symbols=9` /
  policy `158e59f5...`（defined_symbols_full 602 / nm lines 924 / undefined 0）; FRI app archive
  3,901,316 B `7b5ade40...` / common 11,724,928 B `9bf322b7...` / manifest 4,156 B `6c39dd82...` /
  final wasm 1,921,975 B `c4a3bec2...` / report 6,869 B `cd5bc88e...` / audit_summary 3,921 B
  `1cc14208...` all true / `verify_report: OK symbols=10` / policy `e3aaea5f...` / FRI bare
  audit PASS（defined_symbols_full 531 / nm lines 847 / undefined 0） / closure PASS。helper /
  local distribution 13 gates 全 exit 0（test_validate 10、audit 69/545/28、
  consolidation+cleanup 22、prepared bundle 30、shared concurrency 10、ci/wasm 78、
  fail-closed ALL PASS、archive split 25/129 no BN254、release consumer 3 targets 25/129
  isolated install verification true legacy BN254 rejected、release staging 20 + real 3 targets、
  migration priority PASS（任意 KAT 明示 SKIP）、halo2 IPA codec 14+11、zakura entropy
  3+3+3+3 + 6 targets nm ok）。source integrity / lock: HEAD 不変、clean status、baseline 1,288
  files・FRI 9 paths 不変、ignored generated 31,020 は許可領域のみ、logs に `/application/`
  参照 0、lock は 0-byte placeholder のみで stale なし `flock_free=yes`。正式 PASS により
  T12a–T12d / T12 はすべて完了、T09–T12 全完了、**#121 最終ローカル受入は完了**、**Gate A–D
  最終ローカル完了**を最新正式 source commit `c98b6cb` で確認した（ローカル受入のみ。
  experimental / 未監査 / production-blocked を維持し、外部監査・本番承認・公開 release・
  GitHub Actions/macOS/JS/ICP は対象外で PASS ではない）。詳細は
  [evidence §10](halo2-kzg-migration-evidence.md) / branch rule。

## 11. 実験境界・非主張

- Pasta / Zakura IPA と Goldilocks / Plonky3 AIR は **experimental / 未監査 /
  production-blocked** である。独立監査、full-ZK、総合 128-bit security、第三者 KAT、
  本番資産移行の承認を主張しない。
- 本移行ガイドと example は **Browser / JS / Node / Web Crypto / ICP / mobile runtime の
  実行を保証しない**。Native / Wasmer/WASI（対応 profile）は共通 Nim suite で検証し、
  `wasm32-unknown-unknown` は Bare final link / import-export / symbol closure の
  build/link validation のみで実行 PASS としない。旧 `ci/test_halo2_wasm.sh` の
  Node/JS smoke は ADR-0126 により historical / superseded である。
- 旧 KZG verifier は 0.4.x の明示 opt-in でのみ履歴検証互換を維持する。新規用途では
  廃止（abolished for new use）であり、Stage D（完全削除）は #115 の別ゲートである。
- FRI AIR `(10, 2)` rev2 の warm prove p95 は T07 baseline 時点のコンテナ実測で Native
  11,713.828 ms / WASI 18,959.847 ms と 5 s 設計参考値を超過していた（履歴。原因は既存
  typed API の prove 出力 buffer grow により約 165 KiB proof で proving が複数回走った
  ため）。T10 で generic `Plonky3Backend.prove` を検証済み `maxProofLen`
  （<= 1,048,576 B）の bounded 1 回確保 + `providerProve` 1 回呼出しに変更し、T10
  dirty-worktree 再測定では Native p50/p95 **1,501.219/1,835.291 ms**、WASI
  **2,079.302/3,001.274 ms** と 5 s 参考値未満（`warm_p95_over_5s_count=0`）。性能比は
  同条件実測の参考値で保証値ではない。初期 buffer 1 MiB への増加と一時 allocation 増
  （最大 +786,432 B）・実測 RSS / sampled linear memory 増は benchmark 文書と evidence
  §8/§9 に開示する。T10 benchmark は `f842131` + dirty 30-path worktree の実測であり
  clean commit の性能証明ではない。SLO ではなく、この値を理由に制約・blinding・
  security parameter を弱めない。IPA multi v2 の warm prove p95 は T07 baseline
  参考比較で Native 265.494 ms / WASI 1,460.031 ms（異方式間の SLO ではない）。
- 性能値・テスト件数・pinned digest の実測は evidence §7–§9（§7 は T01–T08、§8 は T10、
  §9 は T09–T12 追補。§6 は旧 v1/rev1 の履歴。性能詳細は
  [`halo2-kzg-migration-benchmark.md`](halo2-kzg-migration-benchmark.md)）に記録する。
  未測定の値を保証値として提示しない。
- T12 は 2026-12-17 に候補 snapshot 検証（履歴、evidence §9）に続き、commit `c98b6cb` の
  正式 committed clean checkout 検証が **PASS** した（evidence §10）。T12a–T12d / T12 は
  すべて完了し、T09–T12 全完了、**#121 最終ローカル受入は完了**、Gate A–D 最終ローカル完了を
  確認済みである。ただしローカル受入のみであり、experimental / 未監査 / production-blocked を
  維持し、外部監査・本番承認・公開 release・GitHub Actions/macOS/JS/ICP は対象外で
  未実施・PASS ではない（evidence §10 / branch rule）。
