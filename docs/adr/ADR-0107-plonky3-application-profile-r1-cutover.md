# ADR 0107 — Plonky3 application profile r1 cutover と外部 consumer 契約

状態: **experimental profile として承認 / production blocked（実験用途のみ。本番採用は保留）**

日付: 2026-12-04

関連:

- Branch 107 ルール `107-設計実装-plonky3-application-profile-r1-cutover-と外部-consumer-の直接依存対応`
- [ADR 0091](ADR-0091-plonky3.md)（透明 STARK の初期プロファイル）
- [ADR 0101](ADR-0101-plonky3-application.md)（外部 AIR プロファイル）
- [ADR 0103](ADR-0103-plonky3-upstream-first.md)（Upstream First）
- [application spec](../engineering/plonky3-application-spec.md)
- [application coverage](../engineering/plonky3-application-coverage.md)
- [application release](../engineering/plonky3-application-release.md)
- [docs/plonky3.md](../plonky3.md)

## Context

外部 consumer が rustcrypto-ffi のコピーや `descriptor.rs` のローカル patch を
保持せず、公開 Rust crate/API を Cargo git dependency で直接利用できるように
する。ライブラリは汎用 Plonky3 engine、Goldilocks/Poseidon2/Pad10Sponge、
HidingFriPcs、bounded codec、descriptor/wire identity、C ABI と Nim API を
所有する。consumer は AIR、schema、登録、domain、アプリケーション固有の
データ形式・意味論と独自 FFI を所有する。

Branch 103 で application sponge を上流 `p3_symmetric::Pad10Sponge` に置換した
際、従来の application profile は `0x5033_0002` のまま revision を 2 へ上げ、
さらに AIR layout 最適化を AIR revision 2 として追加した。この結果、
profile id が namespace、revision が実装系列を表すという関係が曖昧になり、
旧 r1（`0x5033_0002` / 1）、旧 r2（`0x5033_0002` / 2）、旧実験版 r3
（`0x5033_0003` / 3）が併存した。`0x5033_0003` namespace には旧 r3 が残り、
新しい r1 を同じ namespace に置くには識別子の整理が必要になった。

Branch 107 は、Pad10Sponge ベースの現行実装を新しい識別子
`0x5033_0003` / revision 1 に cutover し、旧 identity を明示的に retire する。
これは暗号方式の互換維持ではなく、識別子と受理条件を整理する非互換変更である。

## Decision

### D1. 現行 application identity

| 区分 | profile id | revision | 方針 |
|---|---|---:|---|
| 固定 legacy `Plonky3Stark` | `0x5033_0001` | 1 | 既存実装、9 AIR、wire を維持。今回変更しない |
| 旧 application r1 | `0x5033_0002` | 1 | **retired**。受理しない |
| 旧 application r2 | `0x5033_0002` | 2 | **retired**。受理しない |
| 旧実験版 application r3 | `0x5033_0003` | 3 | **retired**。受理しない |
| 現行 application r1 | `0x5033_0003` | 1 | 唯一の現行 application profile |

```rust
pub const APPLICATION_PROFILE_ID: u32 = 0x5033_0003;
pub const APPLICATION_PROFILE_REVISION: u32 = 1;
```

- profile id は namespace であり revision ではない。新 `0x5033_0003` / 1 は
  旧 application r1 の復活ではない。Pad10Sponge ベース実装に対する識別子の
  cutover である。
- 固定 legacy `0x5033_0001` / revision 1 は本 cutover の対象外であり、
  application profile の廃止と混同しない。
- Rust の定数を正本とし、Nim 側の定数は生成または ABI introspection で同期
  する。手書きの数値複製を正本にしない。

wire 上の位置:

| 対象 | profile id | revision | AIR id | AIR revision |
|---|---|---|---|---|
| manifest（`RCP3AIR2`） | LE u32 offset 8 | LE u32 offset 12 | LE u32 offset 16 | LE u32 offset 20 |
| envelope header（62 bytes） | offset 10 | offset 14 | offset 18 | offset 22 |

### D2. 互換 fallback を持たない

- 旧 identity（`0x5033_0002` / 1、`0x5033_0002` / 2、`0x5033_0003` / 3）の
  proof/public は **body decode 前に fail-closed で拒否**する。
- 互換 fallback、automatic migration、multi-profile registry、
  descriptor-scoped `ApplicationProfile` を新設しない（MUST NOT）。
- 旧 id を再利用しない。旧 proof/public の変換・移行は提供しない。
- id 単独改変、revision 単独改変、AIR revision/digest mismatch、truncation、
  trailing bytes、非 canonical 値は拒否する。形式検査と暗号検証を混同しない。
- trusted descriptor registry と完全な `AirKey`/digest 照合を維持し、
  untrusted header から descriptor を登録しない。

### D3. Pad10Sponge と wire 定数を維持する

暗号方式そのものは変更しない。

- ネイティブ hash は上流 `p3_symmetric::Pad10Sponge::hash_iter`。
- base field は Goldilocks `p = 2^64 − 2^32 + 1`、challenge field は 5 次
  binomial extension、hash は Poseidon2 width 12 / rate 8 / capacity 4、
  digest は 4 elements。
- PCS は `HidingFriPcs` + hiding Merkle MMCS。FRI、hiding、grinding、
  security floor、trace/proof/witness/public の limits、canonical encoding は
  従来どおり。
- manifest magic `RCP3AIR2`、proof/public magic `RCP3PRF2` / `RCP3PUB2`、
  envelope version 2、62-byte header を維持する。
- 変更するのは profile id/revision と、それに伴う golden descriptor digest、
  fixture、proof/public の再生成である。

test descriptor（air 17/2、273-byte manifest）の golden descriptor digest:

```text
2f455a7fea89704dfc65e5e0d21d6bf733c7ac502834c9caa15e2b8b1a71d48b
```

これは library test の golden であり、外部 AIR の digest ではない。旧 golden
の期待値は置換する。旧 header/fixture は負例として必要なら保持する。

### D4. AIR revision は profile revision と独立

- example AIR の revision 1（DepositLike `3/1`、Spend `4/1`）と revision 2
  （compact layout）は、現行 profile `0x5033_0003` / revision 1 の下で
  両方とも有効である。
- AIR revision は profile revision ではない。AIR v1/v2 の proof/public は
  `air_revision` と descriptor digest で区別し、相互に relabel しない。
- AIR identity（`air_id` / `air_revision`）は consumer が所有し、ライブラリは
  固定 AIR 型を知らない。未知の `(air, revision)` は decode 前に拒否する。

### D5. Rust を正本とし、consumer が AIR を所有する

- profile id/revision、manifest/envelope offset、schema、limits、canonical
  encoding、digest 長、公開定数は Rust を正本とする。
- consumer は公開された定数を import し、独自の数値を正本にしない。
- AIR 制約、public/witness schema、domain、登録 table、アプリケーション固有
  データ形式・意味論、consumer 固有 C ABI symbol は consumer が所有する。
- ライブラリに consumer 固有の domain、AIR、schema、永続化処理、クライアント
  定数を追加しない。consumer 固有実装を upstream に移植しない。

### D6. 外部 consumer 契約

consumer は rustcrypto-ffi のコピーや `descriptor.rs` のローカル patch を
保持せず、公開 crate を Cargo git dependency として利用する。

```toml
[dependencies]
rustcrypto-ffi = { git = "https://github.com/itsumura-h/nim-rustcrypto.git", rev = "<release-commit>", default-features = false, features = ["plonky3"] }
```

- consumer の committed `Cargo.lock` が release commit を固定する。
  ライブラリ自身の `Cargo.lock` は consumer の解決を固定しない。
- native prover は `plonky3`、native verifier は `plonky3-verify-only`、
  browser/Worker adapter は `plonky3-web` を要求する。`minimal` は共有
  SHA-256/status 面との併用に使う。
- build/test は `--locked` で実行する。offline 検証は事前 fetch 済みの Cargo
  cache を使い、未取得依存を暗黙にネットワーク取得しない。
- native と WASM の各 manifest/lock（または単一 workspace lock）で、同一の
  Git source/SHA と関連する p3 依存が解決されることを検査する。
- consumer は AIR identity、schema、domain、consumer 固有 FFI を自分で生成・
  所有する。外部 AIR の descriptor digest / artifact / fixture は consumer が
  再生成し、承認値と照合する。
- 旧 proof/public の変換・移行は提供しない。cutover 前の proof/public は
  新 identity として受理せず、consumer 側で再生成する。
- `examples/plonky3-external-air` は参照例であり、consumer 固有実装の移植先
  ではない。

## Consequences

### 正の影響

- application profile の namespace と revision の関係が整理され、旧 identity
  の誤受理経路がなくなる。
- Pad10Sponge、wire、security floor、limits を変更せずに identity だけを
  cutover できるため、暗号方式の再評価と識別子整理を分離できる。
- consumer が公開 crate を直接利用でき、コピー・ローカル patch・手書き定数
  の重複を減らせる。
- AIR revision 1/2 の独立性が明示され、profile revision と AIR revision の
  混同を避けられる。

### 負の影響・リスク

- **非互換変更**である。旧 application proof/public、fixture、承認済み
  descriptor digest は再生成が必要で、旧値の migration はない。
- release **0.3.0** として扱う。0.2.x の application artifact を新 identity
  として受理しない。
- consumer は自身の AIR/schema/domain/FFI と Cargo.lock の pin を維持する
  必要がある。
- 固定 legacy `0x50330001` / 1 と example AIR revision 1/2 の非回帰確認が
  別途必要である。
- 独立監査、full-ZK、総合 128-bit、本番承認は依然として未完了である。

## Verification / release gate

以下を release gate とする。2026-12-04 の作業で実装・検証を実行し、結果を
「検証結果」に記録した。実行していない項目を成功として扱わない。

- [x] library minimal/prover/verify-only feature のテスト、legacy Plonky3Stark
      の回帰
- [x] 新 golden `2f455a7f...d48b`、旧 3 identity の拒否、AIR revision 1/2 の
      独立性、hash KAT
- [x] external AIR example native / browser wasm / Nim verifier / PocketIC smoke
- [x] bundle linux-x86_64 / wasm32-unknown-unknown verify-only、
      checksum/tamper/symbol ownership/entropy fail-closed
- [x] `cargo tree`/`cargo metadata` で p3 crate の source/version 整合、
      duplicate symbol や prove export 不在確認
- [x] docs/ADR、release note、version/lock 更新。0.3.0 release を提示
- [~] 完全 commit SHA は release 時に提示（本作業では commit 禁止のため未確定）
- [x] 他 consumer の影響調査、旧 proof/public の migration 非提供を明記
- [x] 外部 consumer が公開 crate のみで native / WASM / verify-only をビルド
      可能であることを consumer 側で確認

```sh
cd rustcrypto-ffi
cargo test --locked --release --no-default-features --features plonky3,minimal --lib
cargo test --locked --release --manifest-path ../examples/plonky3-external-air/Cargo.toml
cargo test --locked --release --manifest-path ../examples/plonky3-external-air/Cargo.toml --features verify-only
cd ..
bash ci/build_plonky3_application_bundle.sh linux-x86_64 verify-only
bash ci/build_plonky3_application_bundle.sh wasm32-unknown-unknown verify-only
bash ci/test_plonky3_bundle_tamper.sh
```

release 対象 commit の完全 SHA は release 時に記録する。本 ADR に未確定の SHA
を捏造しない。example が crates.io の旧 release を参照している間は、ローカル
upstream と同一 source を試験するよう調整し、公開後に release 依存で再検証する。
旧 profile の accept path が残らないことを確認する一方、固定 legacy の変更や
無関係な番号の一括置換を禁止する。

### 検証結果（2026-12-04）

| 検証 | 結果 |
|---|---|
| library minimal / prover | 149 passed |
| library verify-only | 115 passed |
| library full（legacy 非回帰） | 314 passed |
| descriptor golden / application identity 拒否 | 6 / 32 passed |
| external AIR prover | 36 unit + 6 integration passed |
| external AIR verify-only | 1 unit + 6 integration passed |
| Nim tester / typed tester | 全 suite OK（fixture 4 AIR 含む） |
| linux prover / linux verify-only / wasm verify-only bundle | 0.3.0 で生成、tamper PASS |
| browser Worker / PocketIC verify-only | PASS |
| p3 dependency / symbol audit | 全 p3 0.8.0、verify-only に prove symbol なし |

release commit の完全 SHA のみ release 作業で確定する。


## Security claims and non-claims

### 主張しない

- **独立監査済み**であること。第三者監査は未実施である。
- **full-ZK** であること。hiding PCS/MMCS の利用は full-ZK の証明ではない。
- **総合 128-bit security**。Goldilocks の `p^4` は厳密には 128-bit 未満で
  あり、hash/commitment/opening/Fiat–Shamir/hiding/multi-target を含む
  union bound を提示していない。
- **application profile の 127-bit が本番安全性の証明**であること。
  127-bit は experimental gate であり、目標 128-bit に対する不足を隠さない。
- **mainnet / 資産 custody での利用**。本 ADR は mainnet を承認しない。
- **旧 proof/public/hash/root/fixture の互換性**。旧形式は新形式として受理
  しない。
- **全中間バッファの zeroize**。Rust の drop や FFI 境界だけでは保証しない。

### 維持する

- experimental / production blocked を維持する。
- 既存の security floor、bounded decoder、trusted registration、hiding、
  entropy、Nim ABI 検査を弱めない。
- 固定 legacy profile を application profile 廃止と混同しない。

## 追補（2026-12-04）— AIR framework boundary

> **本追補は履歴を書き換えない。** 本 ADR の identity cutover、D1–D6、
> verification の記録はそのまま維持する。

- `0x5033_0003` / revision 1 の cutover と、旧 application identity の
  fail-closed 拒否は維持する。本追補は profile identity / wire を変更しない。
- cutover の identity 作業は完了済みの設計判断として維持する。一方、consumer
  契約のうち「ライブラリが固定 AIR registry / 完成 AIR / sample Nim adapter を
  所有しない」という境界は follow-up とし、
  [ADR-0108](ADR-0108-plonky3-air-framework-boundary.md) で具体化する。
- 通常の `plonky3` は汎用 AIR framework、固定 v1 `0x5033_0001` / 1 は opt-in の
  `plonky3-legacy` とする。example bundle は example / consumer 所有であり、
  標準配布物ではない。
- 本追補により、本 ADR の Verification / release gate のうち境界分離に関する
  項目は ADR-0108 の Phase A–E で追跡する。未実行の検証を成功扱いしない。
