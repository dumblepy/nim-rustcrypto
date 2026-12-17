# Halo2 KZG/BN254 SHPLONK 外部 producer / consumer 移行ガイド（#121）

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
| Goldilocks / Plonky3 AIR | application profile `0x5033_0003` / revision 1、proof `RCP3PRF2`、public `RCP3PUB2`、descriptor manifest `RCP3AIR2`、Goldilocks / Hiding FRI |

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
Zakura の VK digest は upstream 4.0.0 の `Debug(vk.pinned())` に依存する framed binding
であり、canonical wire format ではない。同一 pinned upstream / build / target の
fresh process 間でのみ照合し、永続 VK artifact やバージョン跨ぎ比較に使わない。
VK/PK の永続 artifact は upstream 4.0.0 に公開 serialization がないため blocked である。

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
   - **multi:** advice 2 列、`advice1 = 2 * advice0`、算術進行
     `advice0[r+1] = advice0[r] + 1`、先頭 2 行を各 instance 列へ equality 拘束。
     移行例 `0x2_1002` は instance columns `[2, 2]`、列 0 `[1, 2]`、列 1 `[2, 4]`。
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
| `0x2_1001` | 1 | `halo2-kzg-single-ipa-migration` | 8..=10 | canonical 32B BE `Fp` `x` | 1 列 `[x]`（既定 `[42]`） | 1 advice cell + equality |
| `0x2_1002` | 1 | `halo2-kzg-multi-ipa-migration` | 10..=12 | canonical 32B BE `Fp` `start`（既定 1） | 2 列 `[1, 2]` / `[2, 4]` | 256 rows、advice 2 列、`advice1=2*advice0`、next-row step |

実装・検証済みの内容:

- `src/single.rs` / `src/multi.rs` が `ApprovedCircuit` と `ExternalCircuitProfile` を
  compile-time 登録する。`CIRCUIT_DIGEST` は example 所有の固定値（single `0xA1…`、
  multi `0xB2…`）だが、これは app-owned circuit digest であり、承認済み VK digest
  そのものではない。
- `src/ffi.rs` が `external_circuit_ffi!` で独立 C ABI roots
  `zakura_halo2_kzg_single_{prepare,prove,verify,verify_pinned,instances}` と
  `zakura_halo2_kzg_multi_*` を生成する。archive は example 所有で、core
  `rustcrypto-ffi` の標準 archive には含まれない。
- 鍵生成は決定的な upstream `Params::new(k)` / `prepare_external` 経路を使い、
  handle は process-local（永続化・転送しない）。`verify_pinned` に渡す承認済み
  `vk_digest` と、params artifact `RCZKURPS` の pinned load に使う
  `params_digest` は、consumer が独立に固定した値を使う。実測 pinned digest・
  fixture SHA-256・Rust 11 tests、Native/WASI Nim consumer 各 333/331 checks、
  両方向 proof 交換、Bare link-only（1,265,863 bytes / imports 0）と gate 結果は
  [evidence](halo2-kzg-migration-evidence.md) §6.2 を参照する。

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

## 8. Goldilocks / Plonky3 AIR 移行例

実装・検証済みの対象: `examples/plonky3-external-air/src/halo2_kzg_migration.rs` と
test `examples/plonky3-external-air/tests/halo2_kzg_migration.rs`（Native 11 tests /
verify-only 4 tests PASS、実測は evidence §6.3）。

- profile: Plonky3 application `0x5033_0003` / revision 1、Goldilocks base field、
  Hiding FRI（`HidingFriPcs`、既定パラメータは
  [Plonky3 application AIR 仕様](plonky3-application-spec.md) に従い変更しない）。
- public schema: multi の 4 値を `[col0_0, col0_1, col1_0, col1_1] = [1, 2, 2, 4]` に
  平坦化して固定する。
- 制約:
  - 先頭行の copy/equality binding: advice 列の先頭行を対応する public 値へ equality で
    束縛する（`advice0[0] = col0_0`, `advice0[1] = col0_1`,
    `advice1[0] = col1_0`, `advice1[1] = col1_1`）。
  - `advice1 = 2 * advice0` の制約を AIR の gate として実装する。
  - 明示的な range decomposition constraint を実装する。witness decoder / trace
    generator だけが range を検査するのではなく、limb/bit の boolean 制約と再構成・
    carry 制約を AIR に置く。旧 fixture の値は小さいが、constraint-level の negative
    test（out-of-range witness が gate で reject されること）を用意する。
- trusted descriptor: `AirDescriptor` の `source_digest` / `layout_digest` /
  `dependency_digest` を固定値として pin し、descriptor manifest `RCP3AIR2` の
  digest を transcript に束縛する。proof / public に自己申告された descriptor を
  信頼しない。
- 既存の [Groth16 → Plonky3 migration guide](groth16-to-plonky3-migration.md) の
  方針（field を直接読み替えない、limb/carry/boolean で整数意味を再拘束する、
  public を外部供給する、descriptor を trusted 定数にする）を踏襲する。
- 注意: この AIR 例も experimental / 未監査 / production-blocked であり、
  full-ZK や 128-bit union bound の証明ではない。

## 9. key / params provenance と failure / rollback policy

- **provenance / pinning:** VK digest は独立配布された承認済み値と同一 pinned upstream /
  build / target で照合する。params は `Params::new(k)` を正本とし、公開 artifact は
  `RCZKURPS` の strict validate + pinned `params_digest` でロードする。digest の実値を
  永続 artifact の代わりにした誤用（TOFU）を禁止する。Plonky3 は descriptor の
  source/dependency digest を pin する。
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
[evidence](halo2-kzg-migration-evidence.md) §6 に記録済みであり、未実行項目を
PASS としない。

```sh
# 既存 legacy 回帰（明示 opt-in。標準 bundle には BN254 archive を含めない）
cd /application
bash ci/test_bn254_legacy_optin.sh
bash ci/test_migration_priority.sh

# legacy Nim single/multi/umbrella（legacy opt-in 構成）
RUSTCRYPTO_TEST_PROFILE=legacy bash ci/test_native.sh
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/test_wasi.sh --source tests/wasi/bn254_legacy_suite.nim \
    --features full,bn254-legacy --profile-label legacy --policy legacy \
    --nim-define rustcryptoBn254Legacy

# 新 Pasta IPA 移行例
cd /application/examples/halo2-kzg-migration
cargo test --locked --release -- --test-threads=1

# 新 gate（Native/WASI/Bare link-only + legacy 回帰）
cd /application
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/test_halo2_kzg_migration.sh
bash ci/test_halo2_kzg_migration_legacy.sh

# 参考: 正規 test 入口（#128 / ADR-0126）
nimble test -y
nimble testWasi
nimble buildWasm
```

新 gate / example が確認済みの checklist:

- [x] Pasta IPA single `0x2_1001` / multi `0x2_1002` の正例、改ざん proof、wrong
  expected public / VK / params / `k`、instance 列数違い・列交換・長さ違いの拒否。
- [x] Plonky3 AIR 例の正例、copy/equality・arithmetic gate・range decomposition の
  constraint-level negative、wrong public / descriptor digest / revision の拒否。
- [x] malformed bincode、非 canonical scalar、wrong subgroup / identity、trailing
  bytes / oversize の拒否。
- [x] 旧 KZG proof / VK / params / instances が新 IPA / FRI で拒否されること。
- [x] 新 IPA / FRI proof が旧 legacy verifier で拒否されること。
- [x] Native（Ubuntu x86_64）と Wasmer/WASI の相互検証（対応 profile）、Bare Wasm は
  final link / static validation のみ（実行しない）。
- [x] pinned `vk_digest` / `params_digest` / descriptor digest の実値を evidence に記録。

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
- 性能値・テスト件数・pinned digest の実測は evidence §6（性能詳細は
  [`halo2-kzg-migration-benchmark.md`](halo2-kzg-migration-benchmark.md)）に記録する。
  未測定の値を保証値として提示しない。
