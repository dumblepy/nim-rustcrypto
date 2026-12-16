# Zakura / Pasta IPA consumer migration guide（#122）

> **experimental / 未監査。** 本ガイドの移行先 Zakura/Pasta IPA は experimental であり、
> 独立監査・第三者 KAT・cross-implementation 検証は完了していない。実資産・mainnet
> 用途に使用しない。本ガイドは consumer の移行設計を支援するものであり、資産・
> note・root・nullifier の移行処理そのものは実装しない。

- 対象: 旧 Halo2 IPA/BN254（deprecated legacy opt-in）を利用している consumer の
  Zakura/Pasta IPA への移行。
- 関連: [ADR-0127](../adr/ADR-0127-zakura-pasta-migration.md) /
  [ADR-0105](../adr/ADR-0105-zakura.md) /
  [ADR-0114](../adr/ADR-0114-migration-priority.md) /
  [capability audit](zakura-capability-audit.md) /
  [security review](zakura-security-review.md) /
  [evidence](zakura-evidence-122.md) /
  [docs/zakura.md](../zakura.md) /
  [docs/migration-bn254-field-profiles.md](../migration-bn254-field-profiles.md)。

## 1. 移行の原則（最初に読む）

1. BN254 Halo2 IPA は deprecated legacy opt-in であり、**新しい資産・circuit・
   proof の移行先ではない**。新規用途は Goldilocks / Plonky3 FRI（P1）を優先評価し、
   Pasta / Zakura IPA（P2）は条件付き候補として評価する。
2. **旧 proof / root / nullifier / commitment / VK / PK / params の cast・reduce・
   truncate・endian 反転・再解釈は禁止**する。32 byte が同じ長さでも別の値である。
3. **自動変換・自動対応付けはない。** 旧 profile の値が新 profile で検証成功しても、
   新規発行・支出認可・残高の根拠にしてはならない。旧 proof の再帰ラップで安全性は
   回復しない。
4. **silent fallback はない。** 未知 profile / circuit / version / `k` / 旧 wire は
   fail closed する。BN254 legacy の define・asset が無い状態で import すると
   compile / link で失敗する。
5. **rollback policy:** 新 profile に問題があっても、新規資産・新規認可のために
   BN254 legacy へ rollback しない。BN254 は履歴 proof の検証互換専用である。
   詳細は §7。
6. 新しい note / tree / domain / KAT / VK / params は consumer が独立に設計・固定・
   承認する。Zakura namespace は汎用部品と codec を提供するだけである。

## 2. API marker・Nim import・ビルド define

### 2.1 Rust / C ABI / Nim

- Rust: `rust_crypto_ffi::zakura`
  - marker type は `Zakura`、profile id 1 / codec 1、Vesta / Pasta `Fp`。
- C ABI: prefix `rustcrypto_zakura_*`、C ヘッダは
  [`docs/zakura.h`](../zakura.h)。
- Nim: marker type `Zakura`、type-first API
  （`Zakura.prepare` / `Zakura.prove` / `Zakura.verify` / `Zakura.verifyPinned` など）。
- Nim module: `rustcrypto/algorithm/zakura`（raw: `rustcrypto/algorithm/ffi/zakura`）。
- Umbrella export define: **`-d:rustcryptoZakura`**。
- profile / codec id: **1 / 1**。旧 BN254 wire magic `RCH2IP*` とは非互換で、
  Zakura は `RCZKURPF` / `RCZKURIN` / `RCZKURPA` / `RCZKURVK` / `RCZKURPK` /
  params artifact `RCZKURPS` を使う。

```nim
import rustcrypto/algorithm/zakura

let keys = Zakura.prepare(zcCubic, 8)
try:
  let witness = Zakura.fieldWitness(x32be)
  let out = Zakura.cubicOutput(witness)
  let instances = Zakura.encodeInstances(zcCubic, 8, [out])
  let proof = Zakura.prove(keys, witness, instances)
  doAssert Zakura.verifyPinned(keys, approvedVkDigest, proof, instances)
finally:
  keys.release()
```

### 2.2 bundle / archive の準備

Zakura は標準 bundle に含まれない。標準 bundle を Zakura 導入済みと誤認しない。

```bash
# 公開 zakura bundle を vendor/cache へ導入（公開 release asset がある場合）
cd /application
nimble fetchRustFfiZakura

# Nim consumer のコンパイル
nim c -d:rustcryptoZakura your_app.nim

# ソースから native archive を build / split / 検証（CI と同一 helper）
bash ci/build_test_archives.sh --target linux-x86_64 --profile release \
  --features full,zakura --profile-label zakura --policy any

# 旧来の smoke / 統合 gate
bash ci/test_zakura.sh
bash ci/test_zakura_consumer.sh
bash ci/test_zakura_c_header.sh
bash ci/test_zakura_isolation.sh
bash ci/test_zakura_verifyonly.sh
bash ci/test_zakura_release_tarball.sh
```

- external consumer の規約と Native/WASI 検証は
  [`zakura-external-consumer-evidence.md`](zakura-external-consumer-evidence.md)、
  全 12 回路 interop は [`proof-interop-coverage.md`](proof-interop-coverage.md) を参照。
- 配布 archive は `librust_crypto_ffi_zakura.a` + `librust_crypto_ffi_common.a`。
  集約 `.a` を consumer にリンクしない。手動 `--passL` を書かず、manifest resolver
  （`linkRustCryptoArchive("zakura")`）経由で解決する。
- 標準 bundle へ戻す場合は `nimble fetchRustFfi` を再実行する。
- 異なる feature 集合（`zakura` / `zakura-verify-only` / 別 profile）の archive を
  同一リンクに混ぜない。

## 3. 組み込み回路の対応表（意味の同等性と非対応）

Zakura の組み込み回路は 12 個（id 1–12、`zakura/profile.rs` が正本）。T05 で ID12 `u128-conservation-2x2-domain` を追加し、既存 ID1–11 の意味・wire は変更しない。
旧 Halo2 IPA/BN254 の組み込み回路は cubic（id 1）と Poseidon2 hash（arity 0..=12、
id `0x100 + arity`）であり、それ以外は外部回路 example / gadget の組み合わせで
構成されていた。**wire・field・hash が異なるため、どの行も旧 proof / VK / PK /
witness / instance をそのまま持ち込む「自動マッピング」ではない。**

| 旧 Halo2 IPA/BN254 | Zakura / Pasta IPA | 意味の同等性 | 移行時の注意 |
|---|---|---|---|
| cubic（id 1、`y = x^3 + x + 5`、BN254 `Fr`） | `cubic`（id 1、`out = x^3 + x + 5`、Pasta `Fp`） | 多項式の形は同じ | field が異なるため旧 witness / public input / proof / VK は再利用不可。新規に値・鍵・proof を作る |
| Poseidon2 hash arity `0..=12`（id `0x100+n`、BN254 `Fr`、width 4 / rate 3） | `poseidon-preimage`（id 2、Pasta `P128Pow5T3`、width 3 / rate 2、固定 arity 2、`ConstantLength<2>`） | **同一 hash ではない** | arity・permutation・round constants・domain/padding が異なる。digest の変換不可。3 入力以上や別 arity が必要なら外部回路で新規構成 |
| Poseidon2 を秘密入力 gadget として利用（`Poseidon2Chip`） | 組み込み `note-commitment`（id 9、`ConstantLength<4>`）、`nullifier`（id 10、`ConstantLength<3>`）、外部回路で upstream `Pow5Chip` を利用 | 部品の考え方は近いが **hash は別物** | old commitment / nullifier を流用しない。domain / arity / 入力順を新規に固定 |
| 外部 composite example の range u128 / checked add | 組み込み `range-u64`（id 3）、`range-u128`（id 6）、`value-conservation-2x2`（id 4、u64）、外部例 `two_path_u128` の 16-bit limb + carry | 論理的な statement は類似 | 旧 lookup / u128 gadget の witness / public schema と一致しない。新規 circuit / instance schema を定義 |
| 外部 example の Merkle32（`Poseidon2`、depth 32、1/2 path） | 組み込み `merkle-membership-32`（id 5、単一 path）、`arbitrary-depth-merkle`（id 11、depth 1..=32）、外部例の 2-path Merkle | 単一 depth-32 の概念は対応 | ハッシュが別なので旧 root / sibling / path を再利用不可。2-path 共有 root 等は外部回路で新規構成 |
| 外部 example の conditional select / equality | 組み込み `conditional-select`（id 7）、`equality-nonzero`（id 8） | boolean select / equality の概念は対応 | witness schema と field が異なる。旧 instance の再利用不可 |
| 外部 example の note / nullifier demo | 組み込み `note-commitment`（id 9）、`nullifier`（id 10） | デモ部品として対応 | wallet ownership / nullifier uniqueness / replay 防止 / ledger を保証しない。consumer の新 protocol で設計 |
| 旧 external composite（u128 / Merkle / hash chain） | 外部例 `0x2_0002`（2-path Merkle32 + u128 + fee）、`0x2_0003`（+ PRF×2、k=14）、`0x2_0004`（PRF 単体、k=8） | consumer 例として参考にできる | library の組み込み API ではない。consumer が自 crate で `ApprovedCircuit` を compile-time 登録する。PRF は single `Fp` で generic bound 約 `2^-127.5`（strict 128-bit ではない） |
| Halo2 IPA params artifact `RCH2PAR1` | 公開 params artifact `RCZKURPS` | 決定的公開 params を strict load / pin する概念 | wire schema・magic・version・`k` 範囲・digest が異なる。旧 artifact を読み替えない。`k=8..=15` canonical digest を pin し非生成 artifact を拒否、cache は full identity key |
| 旧 u64 value conservation / 自由 domain tag | 組み込み `u128-conservation-2x2-domain`（id 12、k=11..=15、public `[total_in,total_out,domain,statement_commitment]`） | u128 2-in/2-out conservation + 承認済み arity-2 Pasta Poseidon chain で domain/全値を束縛 | 既存 ID4 は u64 専用で `domain_tag` 非拘束警告を維持。ID12 の witness 96B / public 4 値と旧 circuit の wire は非互換 |

**禁止:** 旧 proof / root / nullifier / commitment / VK / PK / params を新 profile の
型・field・wire に cast / reduce / truncate / 再解釈すること。旧 proof の検証成功を
新規発行・支出認可に使うこと。未知 profile を既定 profile へ fallback すること。

## 4. 新規回路の追加（外部 `ApprovedCircuit`）

Zakura core にアプリ固有 circuit を追加しない。consumer crate が
`rust_crypto_ffi::zakura::external::ApprovedCircuit` を実装し、compile-time に登録する。
実行時 descriptor / byte 列からの回路コードロードは存在しない。

```rust
use rust_crypto_ffi::zakura::{ZakuraError, codec::decode_field, profile::DIGEST_LEN};
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, ExternalCircuitProfile, prepare_external, prove_external,
};

#[derive(Default)]
struct MyCircuit { /* ... */ }

impl ApprovedCircuit for MyCircuit {
    const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
        0x2_1000,              // >= 0x1_0000, built-in を shadow しない
        1,                     // external adapter が受理する version
        "my-circuit",
        8, 15,                 // k 範囲（global 8..=15 内）
        &[1],                  // public instance 列ごとの値数
        32,                    // witness 長（1 MiB 以下）
        [0xA5; DIGEST_LEN],    // app-owned circuit digest（wire に含めない）
    );

    fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError> {
        // 長さと canonical Fp を厳格に検査し、panic せず Err を返す。
        // 例: let x = decode_field(witness)?; ...
        let _ = witness;
        Ok(Self::default())
    }
}
```

実装上の必須契約:

- `without_witnesses()` が全 witnessed instance と同じ layout（advice / region /
  row / selector）を返し、layout が witness 値で変わらないこと。
- 公開すると約束した instance セルを `synthesize` 内で witness に
  `constrain_instance` すること。wrapper が検査するのは instance の **形状** だけ
  であり、意味的健全性は回路実装と独立レビューの責務。
- `from_witness` は `PROFILE.witness_len` バイトだけを decode し、長さ不正・
  noncanonical `Fp` で panic せずエラーを返すこと。
- circuit id / version / circuit digest の一意性と source provenance を consumer が
  固定すること。独立 crate 間の ID 衝突は runtime では検出できない。
  `circuit_digest` は wire に含まれないため、承認済み descriptor / source revision を
  out-of-band で pin する。
- C ABI が必要な場合は consumer crate で macro を呼び、consumer-owned staticlib を
  生成する。core archive と consumer staticlib を二重リンクしない（core root の
  重複定義になる）。prepared key の handle は core の
  `rustcrypto_zakura_release` / `registry::release` で解放する。

```rust
rust_crypto_ffi::external_circuit_ffi!(
    MyCircuit,
    prepare = my_circuit_prepare,
    prove = my_circuit_prove,
    verify = my_circuit_verify,
    verify_pinned = my_circuit_verify_pinned,
    instances = my_circuit_instances,
);
```

参考例: `examples/zakura-external-circuit/`（`SquareCircuit`、`two_path_u128`、
`two_path_u128_prf`、`PrfCircuit`）。すべて実験的・未監査の consumer example。

## 5. 公開 params artifact の利用

Zakura の公開 params は trusted SRS ではなく、`k` から決定的に再生成できる公開値
である。独立に承認・pin した artifact を strict load して cold 費用を下げられる。

wire schema（big-endian）:

```text
magic "RCZKURPS" (8) | format_version u32 = 1 | profile u32 = 1
| derivation_revision u32 = 1 | upstream_encoding_version u32 = 1
| k u32 | body_len u32 | sha256(body) [32] | body
```

- `body` は upstream `Params::write`。`body_len` は
  `4 + (((1 << k) * 2) + 2) * 32` と一致しなければならない。
- strict load は magic / version / profile / `k` / `body_len` / body の不一致、
  truncation、trailing bytes、noncanonical encoding、digest 不一致をすべて拒否する。
  不正 artifact の load 失敗は fail closed とし、部分 params を返さない。
- pinned load は既存の `params_digest =
  SHA256("RCZKURPA" || k_be(4) || Params::write(k))` と照合する。承認済み digest は
  独立した manifest / 配布経路で consumer が固定する。
- C ABI:
  - `rustcrypto_zakura_params_artifact`
  - `rustcrypto_zakura_params_artifact_validate`
  - `rustcrypto_zakura_params_artifact_load`
  - 関数の正確な引数・バッファ規約は `docs/zakura.h` と実装を正本とする。
- capability: `ZAKURA_CAP_PARAMS_ARTIFACT`（`1 << 5`）。永続 VK/PK artifact 用の
  `ZAKURA_CAP_KEY_ARTIFACTS`（`1 << 4`、常に 0）とは別物。
- cache は count 4 + 16 MiB の bounded LRU。命中しても認可判断は変わらない。
- params artifact を使わない経路は deterministic `Params::new(k)` が基盤。
  **不正 artifact を黙って再生成値で置き換えて承認済みと扱う fallback はない。**
- **VK/PK の永続 artifact は存在しない（blocked）。** `vk_digest` は
  `Debug(vk.pinned())` に依存するプロセス内 pin であり、永続化・cross-process 比較に
  使わない。

## 6. verify-only build と target 境界

### 6.1 Native

```bash
cd /application/rustcrypto-ffi
cargo test --locked --release --no-default-features --features zakura --lib
cargo test --locked --release --no-default-features --features zakura-verify-only --lib zakura::
cargo build --locked --release --lib --features full,zakura

cd /application
bash ci/test_zakura.sh
```

### 6.2 verify-only

```bash
cd /application/rustcrypto-ffi
cargo build --locked --release --lib --features full,zakura-verify-only

cd /application
bash ci/test_zakura_verifyonly.sh
```

- verify-only は PK を作らず、`prove` を `UNSUPPORTED_PROFILE` (27) で拒否し、
  capability から `ZAKURA_CAP_PROVE` を落とす。
- ローカル CI は manifest roots と prover/keygen symbol 不在を `nm` / policy で
  検査する。これはローカル policy 検査であり外部監査ではない。
- verifier も canonical VK artifact が無いため `prepare`（VK keygen）を実行する
  必要がある。`verify` / `verifyPinned` は RNG を要求しない。

### 6.3 WASI（S2）と Bare Wasm（S3）

```bash
# WASI: 同一 Nim suite を wasm32-wasip1 で compile/link し Wasmer で実行
cd /application
bash ci/test_wasi.sh --source tests/wasi/zakura_suite.nim \
  --features full,zakura --profile-label zakura \
  --policy any --nim-define rustcryptoZakura

# Native <-> WASI fresh proof 交換
bash ci/test_proof_interop.sh --profile zakura

# Bare Wasm: final link / import-export / symbol closure の build-only（実行しない）
bash ci/build_test_archives.sh --target wasm32-unknown-unknown \
  --features full,zakura --profile-label zakura --policy any
bash ci/build_wasm.sh --profile zakura \
  --out-dir build/wasm/wasm32-unknown-unknown/zakura \
  --probe ci/wasm/zakura_probe.nim --export nim_probe_zakura \
  --require-archive-id zakura --require-archive-id common \
  --require-symbol rustcrypto_zakura_profile_info \
  --require-symbol rustcrypto_zakura_circuit_info \
  --require-symbol rustcrypto_zakura_digest_len \
  --require-symbol rustcrypto_zakura_cubic_output \
  --require-symbol rustcrypto_zakura_poseidon_preimage_digest \
  --require-symbol rustcrypto_zakura_u64_to_field \
  --require-symbol rustcrypto_zakura_field_to_u64
```

- WASI の成功は Browser / Web Crypto / ICP host API / PocketIC の実行保証ではない。
- Bare Wasm は **Build-only** であり、実行 PASS ではない。CSPRNG 不在のため
  Bare 上の prover 実行を保証しない。
- Browser / JS / ICP / mobile 固有 adapter は本 Issue の対象外であり、別 consumer
  責務。旧 JS/ICP テスト経路と実行記録は ADR-0126 で historical / superseded。
- 外部回路 example の wasm / verify-only は consumer-owned example のスコープ。

## 7. 推奨移行手順と検証

1. **棚卸し**: 旧 BN254 Halo2 IPA の circuit id / `k` / witness / instance /
   domain / VK pin / params / fixture を列挙し、どれが履歴検証専用かを分類する。
2. **候補評価**: 新規 statement について Plonky3 FRI（P1）と Pasta / Zakura（P2）を
   比較する。Pasta を選ぶ場合も profile id 1 / codec 1、Vesta / `Fp`、HP-3
   `P128Pow5T3` を固定する。
3. **新規設計**: 新しい domain separation、arity、hash、circuit id/version、
   witness/instance schema、`k`、VK/params pin を独立に設計・文書化する。旧値を
   cast/reduce しない。資産移行が必要なら consumer の明示的 migration statement と
   承認を用意する。
4. **実装**: 組み込み回路で足りるか確認し、不足は consumer crate の
   `ApprovedCircuit` で compile-time 登録する。外部回路の source/descriptor digest を
   pin する。
5. **鍵・params**: deterministic params を基本とし、必要なら承認済み
   `RCZKURPS` artifact を strict load + `params_digest` pin する。永続 VK/PK
   artifact はまだ使えないため、handle はプロセス内で準備・解放する。
6. **検証**: Native Nim / Rust、Wasmer WASI、Native↔WASI fresh proof 交換、
   verify-only closure、隔離 bundle、fresh consumer を実行する。negative
   （tamper proof/instance, wrong VK/circuit/version/k, malformed, noncanonical,
   stale handle）を必須にする。
7. **cutover / 監視**: 新規発行のみを新 profile へ切り替え、旧 proof の検証成功を
   新規認可に使わない。cross-profile 混入を fail closed で拒否する。
8. **rollback**: §8 に従う。BN254 legacy へ戻さない。

主要な検証コマンド:

```bash
cd /application
bash ci/test_zakura.sh
bash ci/test_zakura_isolation.sh
bash ci/test_zakura_verifyonly.sh
bash ci/test_zakura_c_header.sh
bash ci/test_zakura_consumer.sh
bash ci/test_zakura_release_tarball.sh
bash ci/test_wasi_profiles.sh
bash ci/build_bare_wasm_profiles.sh
bash ci/test_proof_interop.sh --profile zakura

cd examples/zakura-external-circuit
cargo test --locked
```

実行結果・未測定項目・既知 blocker は [zakura-evidence-122.md](zakura-evidence-122.md)
を参照する。未実行の gate を PASS として扱わない。

## 8. FRI 代替経路（drop-in ではない）

Pasta IPA は EC-DLP 依存の古典暗号候補であり、長期の新規資産用途では EC-DLP に
依存しない full-ZK FRI を優先評価する。本リポジトリの代替は **Plonky3** である。

- 一般: [docs/plonky3.md](../plonky3.md)（固定 v1 と application profile、
  Goldilocks / Poseidon2 / hiding FRI、experimental / 未監査）。
- Application AIR profile: [ADR-0101](../adr/ADR-0101-plonky3-application.md)、
  [ADR-0107](../adr/ADR-0107-plonky3-application-profile-r1-cutover.md)、
  [plonky3-application-spec.md](plonky3-application-spec.md)、
  [plonky3-application-coverage.md](plonky3-application-coverage.md)。
- Plonky3 は Zakura と proof / field / hash / wire / VK / security assumptions が
  すべて異なる。**drop-in 置換でも自動移行でもない。** FRI の soundness / full-ZK /
  hash / transcript の仮定は別途評価が必要で、Plonky3 も experimental / 未監査 /
  本番 blocked である。

## 9. Rollback policy

- **新規資産・新規 circuit・新規 proof の認可のために BN254 legacy へ rollback
  してはならない。** BN254 legacy は履歴 proof の検証互換専用であり、新規発行・
  支出認可・note/root/nullifier 生成に使わない。
- 0.4.x migration window で legacy を読む必要がある場合も、default bundle を戻さず、
  明示 opt-in（`full,bn254-legacy` / `-d:rustcryptoBn254Legacy` +
  `nimble fetchRustFfiBn254Legacy` / 専用 asset）または前回 release への pin に
  限定する。rollback 後も legacy は履歴検証のみ。
- 新 profile に問題が生じた場合は新規発行を停止し、監査・修正・consumer の独立承認
  後に再開する。旧 proof / root / PK / VK / params を新 field へ cast/reduce した
  データを rollback で再利用しない。
- 資産・台帳の rollback 手順と承認は consumer の独立責務であり、ライブラリは関与
  しない。

## 10. 追加実装（T01–T12）の利用者向け注意

- external descriptor は compile-time `C::PROFILE` の id/version/`circuit_digest`/shape で束縛され、
  同一 process 内の同一 id/version で別 digest/shape を登録すると `VersionMismatch` (32) で拒否されます。
  承認済み identity は descriptor pin + params pin + VK digest の組で管理し、proof の自己申告を信頼しません。
- handle は keygen 前に予約され live+pending <= 64、同時 keygen は bounded admission (default 1) です。
  witness は Rust 側 RAII で zeroize されますが caller/Nim/OS/abort のコピーは呼び出し側責任です。
- Native/WASI の性能・memory/lifecycle は
  [`zakura-benchmark-122-expanded.md`](zakura-benchmark-122-expanded.md) /
  [`zakura-memory-lifecycle-measurement.md`](zakura-memory-lifecycle-measurement.md) を参照。external k=14 は 5s 参考目標を超過し、
  性能保証ではありません。lookup prototype は既定不採用、orbits 既定不採用、Udon/Bento は PoC 隔離のままです。
- Pasta Poseidon arity2 は独立ローカル参照 KAT（[`zakura-poseidon-verification.md`](zakura-poseidon-verification.md)）を追加しましたが
  第三者 KAT / 監査ではありません。

## 11. 関連リンク

- [ADR-0127](../adr/ADR-0127-zakura-pasta-migration.md)
- [ADR-0105](../adr/ADR-0105-zakura.md) / [ADR-0114](../adr/ADR-0114-migration-priority.md)
- [capability audit](zakura-capability-audit.md) / [security review](zakura-security-review.md)
- [evidence 122](zakura-evidence-122.md)
- [ADR-0128](../adr/ADR-0128-zakura-hardening-and-u128-conservation.md)
- [docs/zakura.md](../zakura.md) / [docs/zakura.h](../zakura.h)
- [docs/halo2-ipa.md](../halo2-ipa.md)（deprecated legacy opt-in）
- [docs/migration-bn254-field-profiles.md](../migration-bn254-field-profiles.md)
- [docs/plonky3.md](../plonky3.md)
- [pasta-prf.md](pasta-prf.md) / [pasta-prf-composite.md](pasta-prf-composite.md) /
  [pasta-prf-target-runtime.md](pasta-prf-target-runtime.md)
