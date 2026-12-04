# ADR 0103 — Plonky3 Upstream First リファクタリング

状態: **Accepted for experimental profile; production blocked（実験プロファイルとして承認。本番採用は保留）**

日付: 2026-12-02

関連:

- Branch 103 ルール `103-設計実装-plonky3-upstream-first-リファクタリング独自暗号演算の削減air再設計thin-ffinim-api刷新`
- [ADR 0091](ADR-0091-plonky3.md)（透明 STARK の初期プロファイル）
- [ADR 0101](ADR-0101-plonky3-application.md)（外部 AIR プロファイル）
- [docs/plonky3.md](../plonky3.md)
- [docs/engineering/plonky3-upstream-refactor.md](../engineering/plonky3-upstream-refactor.md)
- [docs/engineering/plonky3-upstream-measurements-103.md](../engineering/plonky3-upstream-measurements-103.md)

## Context

既存の Plonky3 実装は、STARK の prove/verify、FRI/PCS、有限体、MMCS、
challenger、soundness 分析を上流 `p3-*` に委譲している。一方で、
Poseidon2 AIR の線形層・ラウンド・S-box、アプリケーション用 sponge、
Merkle membership AIR、整数 gadget、複数 codec、Nim/Rust 間の定数重複に
独自実装が残っていた。

Branch 103 は、次の三原則を明示的な設計判断として採用する。

1. **Upstream First**: 暗号演算は上流の公開 API に委譲する。同等機能がある
   場合に独自実装を残さない。残す場合は理由、上流 SHA、テスト、監査範囲を
   記録する。
2. **Thin C ABI**: C ABI は pointer/length/status だけを扱い、Rust の型・
   所有権・例外を露出させない。入力上限、panic 境界、fail-closed を維持する。
3. **Nim-first**: Nim は marker type + type-first の型安全な API に集中し、
   有限体・Poseidon2・FRI・証明検証を再実装しない。Rust を profile、
   AIR、wire、上限の正本とする。

また Branch 103 は**後方互換性を設計制約にしない**。旧 Nim API、C ABI、
証明フォーマット、AIR 列構成、ハッシュ値、profile ID、fixture、bundle 形式を
維持するために旧実装を併存させない。ただし、旧形式の誤受理、暗号学的
statement の取り違え、安全性の後退は許容しない。

本 ADR は、作業ツリー（branch 103、rule commit `566fdbc` 以降の未コミット
差分を含む）の静的調査と、本 ADR 作成時に実行した限定検証に基づく。
Phase A/D/G の文書成果物であり、独立監査・本番承認ではない。

## Decision

### D1. Upstream First

- 全 `p3-*` を crates.io の `=0.8.0` に固定する。main 浮動依存、フォーク、
  vendoring は行わない。`Cargo.lock` と `.cargo_vcs_info.json` の
  upstream SHA `a21e3ed42905040ad49c519e402f018381c12d0c` を記録する。
- `p3-poseidon2 = "=0.8.0"` を optional 依存として追加し、`plonky3` feature
  に明示的に組み込む。transitive 依存への暗黙依存をやめる。
- Poseidon2 AIR の `mat4`、`external_linear`、`internal_linear` は削除し、
  `p3_poseidon2::GenericPoseidon2LinearLayers` と
  `p3_goldilocks::GenericPoseidon2LinearLayersGoldilocks` に委譲する。
  ラウンド定数は上流の `GOLDILOCKS_POSEIDON2_RC_12_*` を使う。
- ネイティブ permutation は
  `p3_goldilocks::default_goldilocks_poseidon2_12()` と
  `p3_symmetric::Permutation` に一本化する。
- FRI/PCS、hiding MMCS、challenger、DFT、STARK prove/verify、soundness 分析は
  既存どおり上流型を直接用いる。
- 上流に同等機能がない、または上流 API が AIR 制約構築に適合しない場合だけ
  最小限のローカル実装を残す。残存箇所は
  [engineering/plonky3-upstream-refactor.md](../engineering/plonky3-upstream-refactor.md)
  の「残存独自実装と根拠」に列挙する。

### D2. AIR は B2（primitive 委譲、制約はローカル）

`p3-poseidon2-air` v0.8.0 の採用（B1）は行わない。

- 上流 README（2026-12-02 取得）は、v0.9.0 以降
  `p3-poseidon2-air` を deprecated とし、将来削除予定と明記している。
  恒久依存は保守リスクが高い。
- 本環境の固定 offline registry（cache/src、および測定記録の index 照会）に
  `p3-poseidon2-air` が存在せず、B1 スパイクをビルドできない。ネットワーク
  取得も失敗している
  （[measurements §2](../engineering/plonky3-upstream-measurements-103.md)）。
- 上流 AIR の `pub(crate)` eval や列 offset、複合 AIR への埋め込み、
  public digest binding の扱いを、公開 API だけで安全に一般化できることを
  確認できていない。

したがって **B2** を採用する。すなわち、線形層・ラウンド定数・
ネイティブ permutation は上流に委譲し、AIR の制約構築と 372 列の
トレースレイアウトはローカルに維持する。S-box `x^7` は上流
`p3_field::PrimeCharacteristicRing::exp_u64` の公開べき乗 API に委譲し、
`Goldilocks` と `SymbolicExpression` の双方で同じ式を生成する。
`add_rc_and_sbox_generic` は generic な `AirBuilder::Expr` に対する
`InjectiveMonomial<7>` bound を要求するため AIR の generic 文脈では使わないが、
べき乗式そのものは独自実装せず、ネイティブ経路との一致をテストで拘束する。

将来、上流が保守された公開 AIR API を提供し、列 offset・複合・public
binding を安全に扱えるなら、B2 のローカル制約を置換する再評価を行う。

### D3. Thin C ABI

- 公開型は C ABI 互換の整数、pointer、length、固定長バッファだけとする。
  `Vec`、`String`、`Result`、Rust 参照、trait object を境界に出さない。
- 入力は caller-owned。Rust は借用して読み、caller の出力バッファへ書く。
  NULL + zero length の意味、上限、容量不足、overlap、panic 境界を明文化する。
- status は「不正 witness」「未対応 profile/AIR」「resource limit」
  「proof format 不正」「検証失敗」「entropy failure」「panic」を区別する
  **目標設計**とする。現行 `P3Error` は `InvalidWitness` を
  `INVALID_PROOF_FORMAT` に写像しており、この分離は未完了である。
- `plonky3-verify-only` では prove symbol と witness decoder を export しない。
- entropy は OS/Web Crypto を使い、失敗は fail closed とする。固定 seed は
  fixture/test に限定する。

### D4. Nim-first API

- Nim の正規 API は marker type + type-first とする。
  `Plonky3Proof`、`Plonky3PublicInputs`、`Plonky3Digest`、field  element を
  型で区別し、canonical constructor を提供する。
- 承認済み AIR は型または明示的な trusted descriptor で選ぶ。proof 内の
  AIR id や public 値を信頼して AIR を切り替えない。
- profile ID、AIR ID、digest 長、modulus、上限、schema、wire は Rust を
  正本とし、Nim 側の定数・型定義は生成または ABI introspection で同期する。
  Rust/Nim の定数重複を手作業で維持しない。
- `Plonky3Stark`（固定 v1）と `AppPlonky3Stark`（application profile）の
  二系統は、別 profile・別 wire として維持する。旧 API の互換 wrapper は
  新設しない。

### D5. 単一 bounded codec（実装済み）

- 旧 `codec.rs`（bincode body を decode 後に shape 検査）と
  `codec_v2.rs`（decode 前に長さ・要素数・確保量を検査）の二系統は解消した。
- `codec_v2.rs` の checked reader、`try_reserve`、shape 前置検査を
  `codec.rs` に統合し、magic、wire version、profile、AIR ID/revision、
  body 長、固定 endianness、canonical field、exact length、trailing bytes
  禁止、上限、expected shape を一つの envelope 仕様で扱う。
  descriptor digest は application envelope 側で別途拘束する。
- bincode は encode 専用とし、read path から削除した。上流型の内部構造への
  依存は codec 一箇所に閉じ、上流更新時の回帰試験を必須にする。
- `validateEncoding` と `verify` を別 API とし、形式が正しいだけで
  暗号検証成功を返さない。

### D6. 互換性の扱い

- 旧 proof、旧 hash、旧 Merkle root、旧 commitment、旧 profile ID、
  旧 fixture、旧 bundle、旧 Nim API を新形式として受理しない。
- 今回の B2 は AIR 列数（372）と v1 wire を変えないが、Phase C/E の
  sponge、整数 gadget、codec、ABI の変更は新 profile/revision/wire を
  付与する。旧形式は明示的に拒否し、自動 fallback しない。
- 永続データの再生成・移行・失効が必要な場合は、利用側に明示する。

## Alternatives

| 代替案 | 判定 | 理由 |
|---|---|---|
| `p3-poseidon2-air` v0.8.0 を採用 | 不採用（B1 不成立） | v0.9.0 以降 deprecated、固定 offline registry に存在しない、公開 API だけで複合 AIR・offset・public binding を安全に扱えることを確認できない。 |
| Plonky3 を fork / vendor して AIR API を修正 | 不採用 | Branch 103 が fork/vendoring を原則禁止。供給網・監査・更新コストが増える。未リリース修正が不可欠になった場合のみ、全 p3 の source を整合し commit 固定と ADR 承認を条件に再検討する。 |
| Poseidon2 AIR を完全独自実装のまま維持 | 不採用 | 線形層・ラウンド・定数の重複が監査負担と不整合リスクを生む。今回の B2 で primitive を上流へ委譲する。 |
| ネイティブ hash だけ上流、AIR は別実装 | 不採用 | 二経路の意味がずれる。AIR とネイティブで同じ上流 permutation・定数・線形層を共有し、テストで一致を拘束する。 |
| 旧 C ABI / wire / Nim API の互換 layer を残す | 不採用 | Branch 103 が後方互換性を要求しない。旧互換のための adapter/fallback は新規実装しない。 |
| codec 二系統を併存 | 不採用（目標） | 監査対象と bypass 経路が増える。単一 bounded codec に統合する。 |
| `PaddingFreeSponge` / `Pad10Sponge` をそのままアプリ hash に採用 | 採用（`Pad10Sponge`） | 独自の加算吸収・終端マーカーを撤去し、上流 `Pad10Sponge` をネイティブ経路に採用した。domain 分離は IV 容量タグではなく、domain ごとに異なる `Increment` derangement で行う。AIR は overwrite 吸収・Pad10 sentinel・容量パディング・全ラウンド・digest を同一 statement として拘束する。`APPLICATION_PROFILE_REVISION` を 2 へ更新した。 |

## Profile

本 ADR は既存二 profile を維持し、変更時に新 profile/revision を付与する。
application profile は id `0x5033_0002` / revision 2（Pad10Sponge と AIR 変更）、
固定 v1 profile は id `0x5033_0001` / revision 1 のままである。旧 revision 1 の
application proof/public/fixture は受理しない。

| 項目 | 固定 v1（`0x50330001`） | Application（`0x50330002`） |
|---|---|---|
| proof system | `p3-uni-stark` | `p3-uni-stark` |
| PCS | `HidingFriPcs` | `HidingFriPcs` |
| base field | Goldilocks `2^64 - 2^32 + 1` | 同左 |
| challenge field | degree-5 binomial extension（320-bit） | 同左 |
| hash | Poseidon2 Goldilocks width 12、rate 8、capacity 4 | 同左 |
| digest | 4 elements = 32 bytes | AIR ごとの public schema |
| AIR 列数（preimage） | 372（31 states × 12） | 外部 AIR の宣言 width |
| trace | 固定 128 rows、committed degree 8 | descriptor の shape、128–2^14 rows |
| FRI | log_blowup 5、48 queries、max arity 2 | 同左 |
| grinding | query 16、batch 16、OOD 16 bits | 同左 |
| hiding | random codewords 5、Merkle salt 4 | 同左 |
| envelope | `RCP3PRF1` / `RCP3PUB1`、26-byte header | `RCP3PRF2` / `RCP3PUB2`、62-byte header |
| descriptor | なし（compile-time registry） | `RCP3AIR2`、SHA-256 を transcript に束縛 |
| 状態 | experimental / production blocked | experimental / production blocked |

Poseidon2 パラメータは width 12、8 external rounds（4 + 4）、22 internal
rounds、S-box `x^7`、Goldilocks の上流定数である。AIR の symbolic
constraint 数は preimage で `30 × 12 + 4 + 4 = 368`、最大 degree 7、
main width 372 である（`air.rs` のテストで強制）。

## Security claims and non-claims

### 主張する

- 上流 `p3-security` の **proven** 分析を実際の width、quotient chunks、
  batched openings、grinding、trace height で実行する。固定 v1 の登録
  9 AIR は commitment collision cap として 128-bit を返す（`security.rs`
  のテスト条件）。application profile は登録時に `ProvenSecurity` の
  127-bit floor を強制する（`application.rs`）。
- hiding PCS と hiding MMCS を上流実装で使用し、非 hiding fallback を
  公開しない。
- prover の PCS/MMCS RNG は OS/Web Crypto から独立に seed し、entropy
  取得失敗は fail closed とする。verifier は entropy を要求しない。
- 承認済み AIR・descriptor・独立構築した expected public values を照合し、
  未知 AIR、shape mismatch、非 canonical field、旧 wire を decode 前に拒否する。
- Poseidon2 の AIR 経路とネイティブ経路が、上流 permutation と一致することを
  境界値および決定的乱数 10,000 状態で比較する（本作業で実行済み）。

### 主張しない

- **独立監査済み**であること。第三者監査は未実施である。
- **full-ZK** であること。hiding PCS/MMCS の利用は full-ZK の証明ではない。
- **総合 128-bit security**。Goldilocks の `p^4` は厳密には 128-bit 未満で
  あり、hash/commitment/opening/Fiat–Shamir/hiding/multi-target を含む
  union bound を提示していない。固定 v1 の 128-bit は collision cap ちょうどで
  余裕がない。
- **application profile の 127-bit が本番安全性の証明**であること。
  127-bit は experimental gate であり、目標 128-bit に対する不足を隠さない。
- **mainnet / 資産 custody での利用**。本 ADR は mainnet を承認しない。
- **旧 proof/hash/root/fixture の互換性**。旧形式は新形式として受理しない。
- **全中間バッファの zeroize**。Rust の drop や FFI 境界だけでは保証しない。
- **p3-poseidon2-air の恒久採用**。上流で deprecated と明記されている。

## Consequences

### 正の影響

- Poseidon2 の線形層・ラウンド定数・ネイティブ permutation が上流一箇所に
  集約され、AIR とネイティブの不整合リスクが下がる。
- `p3-poseidon2` が直接依存になり、transitive 依存の暗黙利用がなくなる。
- p3 系 18 crate が単一 version/source に固定され、重複がないことを
  `cargo tree -d` と `cargo metadata` で確認できる。
- AIR の symbolic constraint 数・degree・width をテストで拘束でき、
  B2 のローカル制約が「上流と無関係な再実装」ではないことを説明できる。
- C ABI と Nim API の目標が明確になり、status 分離・単一 codec・
  Rust 正本の定数同期へ移行できる。

### 負の影響・リスク

- 上流 0.8.0 の API 変更・非推奨化に追随する必要がある。特に
  `p3-poseidon2-air` は採用できないため、AIR 制約は当面ローカルに残る。
- S-box `x^7`（上流べき乗APIへ委譲）、整数 gadget、Merkle membership、
  descriptor、codec envelope、C ABI は引き続き独自実装である。
- 旧 proof/hash/root/fixture は再生成が必要になる。旧形式を受理しないため、
  利用側の移行コストが発生する。
- `cargo test` の全 target は minimal feature で既存 integration test
  （`ark_ff` 等を要求）がコンパイルできず、Plonky3 の lib test は
  `--lib` で実行する必要がある。CI 側の target 整理は別タスクである。
- Browser/PocketIC/WASM の再測定、独立監査、Wallet E2E は未完了である。

## Migration

1. **旧 proof / public envelope を拒否する**。magic、version、profile、
   AIR id/revision、descriptor digest、body 長、trailing bytes、
   canonical field を検査し、旧形式は decode 前にエラーにする。
2. **旧 hash / Merkle root / commitment を再生成する**。sponge の
   domain/length/padding または codec を変更した場合、旧 KAT、fixture、
   Merkle root、commitment は新 profile の値に置き換える。旧 root を
   新 root として受理しない。
3. **profile/revision を更新する**。Phase C/E で wire または AIR 列構成を
   変える場合、新 profile ID または revision を付与する。旧 ID/revision を
   再利用しない。
4. **Nim API を移行する**。旧 `Plonky3Stark` の互換 wrapper を新設せず、
   marker type + type-first の新 API へ移行する。raw FFI は低水準用途に限定する。
5. **C ABI の status を移行する**。不正 witness、未対応 profile/AIR、
   resource limit を proof format 不正と混同しない。呼び出し側は
   status ごとに fail closed で処理する。
6. **bundle / manifest を再生成する**。方式別 archive、checksum、
   target/profile/ABI を新 fixture で検証し、旧集約 `.a` へ fallback しない。

今回の B2 は AIR 列数と v1 wire を変えないため、既存 v1 proof の
互換性は偶然維持される。ただし本 ADR はそれを互換保証とはみなさない。
Phase C/E の変更時に旧形式を明示的に拒否する。

## Checks performed / advisories

本 ADR 作成時に実行・確認した内容:

| 項目 | 結果 |
|---|---|
| `cargo tree --locked --no-default-features --features plonky3,minimal` | `p3-poseidon2 v0.8.0` を含む p3 系 18 crate が単一 version で解決。 |
| `cargo metadata --locked --offline --format-version 1 --no-default-features --features plonky3,minimal` | p3 系 18 package がすべて `registry+https://github.com/rust-lang/crates.io-index` の 0.8.0。license は `MIT OR Apache-2.0`。`rust_version` は未宣言。 |
| `cargo tree -d --locked --no-default-features --features plonky3,minimal` | p3 系の重複なし。非 p3 の dev 依存（`block-buffer` 0.10.4/0.12.0、`digest` 0.10.7/0.11.2 等）は既存。 |
| `Cargo.lock` | `p3-poseidon2 0.8.0` の checksum を記録。`p3-poseidon2-air` は存在しない。 |
| ローカル registry の `.cargo_vcs_info.json` | `p3-poseidon2`、`p3-goldilocks`、`p3-air` の upstream SHA は `a21e3ed42905040ad49c519e402f018381c12d0c`。 |
| 上流 README（2026-12-02 取得） | v0.9.0 以降の deprecated crate 一覧に `p3-poseidon2-air` が含まれる。 |
| `cargo test --locked --release --lib --no-default-features --features plonky3,minimal plonky3::air` | 4 tests passed。境界値と 10,000 決定的乱数状態の AIR/上流一致、symbolic 368 constraints、degree 7、width 372 を確認。 |
| `cargo test --locked --release --lib --no-default-features --features plonky3,minimal` | 本作業のスナップショットで 137 tests passed（他 workstream のテスト追記と並行）。 |

既知 advisory の扱い:

- ADR 0101 に記録した FRI の final polynomial degree / shape、
  Fiat–Shamir の opening claims、grinding、challenger の異種体 packing、
  可変長 sponge、batch-stark の LogUp terminal の確認は、本 ADR では
  再実行していない。experimental 範囲では batch-stark / lookup / recursion /
  aggregation を使用しないことで回避する。
- 0.8.0 が各 advisory の修正版であることの独立確認は完了していない。
  本番 gate にはしないが、採用レビューで再確認する。

オフラインで確認できなかったこと:

- RustSec / crates.io advisory database の完全照会。
- `p3-poseidon2-air` v0.8.0 のソース（固定 offline registry に存在しない）。
- 上流 main の README 以外のコード・API・MSRV の最新状態。
- 実 Chromium Worker、PocketIC、WASM サイズ、native/WASM 性能の再測定。
- 独立監査、full-ZK、総合 union bound、Wallet 実 AIR/台帳 E2E。

## Implementation status

| 項目 | 状態 | 根拠 |
|---|---|---|
| `p3-poseidon2` 直接依存 | 実装済み | `rustcrypto-ffi/Cargo.toml`、`Cargo.lock`。 |
| AIR 線形層の上流委譲 | 実装済み・検証済み | `air.rs` が `GenericPoseidon2LinearLayersGoldilocks` を呼ぶ。4 air tests passed。 |
| `mat4` / `external_linear` / `internal_linear` 削除 | 実装済み | `git diff air.rs` で削除を確認。 |
| ネイティブ permutation の上流一本化 | 実装済み | `hash.rs` が `default_goldilocks_poseidon2_12` を使用。 |
| 単一 codec | 実装済み・検証済み | `codec_v2.rs` を削除し `codec.rs` の bounded reader に統合。bincode は encode 専用。codec 16 tests passed。 |
| 上流 `Pad10Sponge` 採用 | 実装済み・検証済み | `application_hash.rs` のネイティブ経路が `Pad10Sponge::hash_iter` を使用。AIR は sentinel/容量パディング/連結を拘束。アプリ profile revision 2。 |
| 単一 typed engine | 実装済み・検証済み | `engine.rs` が registration/shape/constraint/security/`prove_body`/`verify_body` を提供し、legacy registry と application engine の双方が利用。本番コードの `p3_uni_stark::prove/verify` は engine の1箇所。 |
| 整数helper統合 | 実装済み・検証済み | 16-bit limb/range/carry/nonzero/canonical helper を `application_uint.rs` に集約し、`limb.rs` を削除。意味の異なる borrow/subtract と u128 statement は各 AIR に残す。 |
| FFI status 分離 | 実装済み・検証済み | `INVALID_WITNESS=26` / `UNSUPPORTED_PROFILE=27` / `RESOURCE_LIMIT=28` を追加し、`InvalidWitness` の `INVALID_PROOF_FORMAT` 写像を撤去。Rust test と Nim 定数を確認。 |
| Nim typed API | 部分実装 | `Plonky3Proof` / `Plonky3PublicInputs` / `Plonky3Digest` と typed `prove` / `verify` / `validate` を追加。profile/header/digest/max-public-fields は C ABI introspection で照合（`abiMatchesRust`）。実証明パスを含む Nim E2E と定数の自動生成は未完了。 |
| p3-poseidon2-air 採用 | 不採用（B2） | 上流 deprecated、offline registry 不在。 |
| CI / Browser / ICP / 性能 A/B | 実施（A/B の一部制約あり） | `ci/test_plonky3.sh` と `ci/test_plonky3_application.sh` が PASS。実 Chromium Worker と PocketIC verify-only を実行。WASM は 2.703 MiB（4 MiB budget 内）。変更前 artifact 不在のため WASM サイズの厳密 A/B のみ未実施。 |

本 ADR の承認は **experimental profile の設計判断に限る**。production の
有効化、mainnet 利用、独立監査済み・full-ZK・総合 128-bit の主張を行わない。

## 追補（2026-12-04）— application profile identity の更新

> **本追補は履歴を書き換えない。** 本文の「Profile」節、Alternatives、
> Implementation status などに現れる application profile の値
> `0x5033_0002` / revision 1・revision 2、`0x5033_0003` / revision 3 は、
> それぞれの記述時点の**歴史的値**である。現行値ではない。

- 現行 application identity は **`0x5033_0003` / revision 1**。これは
  Pad10Sponge ベース実装に対する識別子の cutover であり、旧 r1 の復活ではない。
- 旧 application identity（`0x5033_0002` / 1、`0x5033_0002` / 2、
  `0x5033_0003` / 3）は retired。body decode 前に拒否し、互換 fallback、
  migration、multi-profile registry を新設しない。
- Pad10Sponge、RCP3AIR2 / RCP3PRF2 / RCP3PUB2、62-byte header、Goldilocks、
  Poseidon2、FRI/hiding/security floor、limits、canonical encoding は維持する。
- example AIR の revision 1/2 は profile revision と独立して維持する。
- 決定と consumer 契約は
  [ADR-0107](ADR-0107-plonky3-application-profile-r1-cutover.md) を参照する。

## 追補（2026-12-04）— AIR framework boundary

> **本追補は履歴を書き換えない。** 本文の D1 / D2 / D5 と Implementation
> status は、それぞれの記述時点の記録である。

- Upstream First、単一 typed engine、単一 bounded codec、Pad10Sponge、
  application profile `0x5033_0003` / 1 の判断は維持する。
- 本文で `plonky3` feature に含めていた固定 v1 registry / 9 AIR / fixture は、
  通常の `plonky3` から外し、opt-in の `plonky3-legacy` に移す。`plonky3` は
  汎用 engine / application / descriptor / codec / gadget の framework とする。
- 完成 AIR と sample Nim adapter は example / consumer 所有であり、library の
  標準配布物ではない。
- 境界、archive 契約、独立 consumer の要件は
  [ADR-0108](ADR-0108-plonky3-air-framework-boundary.md) を参照する。
