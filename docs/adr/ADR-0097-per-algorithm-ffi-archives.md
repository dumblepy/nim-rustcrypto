# ADR 0097: 暗号方式別 Rust FFI 静的アーカイブ分割

状態: **Accepted（実装済み、未リリース）**

日付: 2026-11-30

関連: Branch 97 ルール、`docs/release-artifacts.md`、`docs/ffi-low-level.md`、
`docs/zkp-dependencies.md`、`rustcrypto-ffi/tools/archives.json`、
`rustcrypto-ffi/tools/build_archives.py`

## Context

従来は RustCrypto FFI の全方式を `librust_crypto_ffi.a` という単一の
staticlib としてビルドし、Nim の共通 FFI モジュールがその 1 ファイルを
リンクしていた。静的アーカイブは参照された member だけを取り込むが、Rust の
staticlib は std・panic runtime・allocator・依存 crate の object を多数含み、
object の粒度も C ABI 方式と一致していない。このため次の問題があった。

- 方式を追加するたびに配布物とリンク入力が単一 archive に集約され、consumer が
  実際に使う方式と配布物の対応が見えない。
- 1 つの object が複数方式のコードを含み得るため、未使用方式の code/data が
  native executable や WASM に混入するリスクをリンク時に排除できない。
- Plonky3 / Bulletproofs R1CS のような optional profile が、if/elif で単一
  archive 全体を差し替える構造になり、方式単位の選択になっていない。
- 集約 archive のサイズだけが配布指標になり、最終成果物のシンボル閉包を
  説明できない。

Branch 97 の MUST は、各暗号方式を個別の `.a` として生成・配布し、Nim から
必要な方式だけを通常の静的リンクで利用できるようにすることである。方式の
実行に不可欠な推移的依存（例: ECDSA の SHA-256、Halo2 の曲線演算）と共通
runtime は除外対象ではない。ファイルを分けるだけでは完了とみなさず、未使用
方式の code/data が最終成果物に含まれないことを検証する必要がある。

一方で、方式ごとに独立した Rust staticlib を素朴に複数リンクすると、各
staticlib が std・panic・allocator を同梱するため、重複シンボル・feature
不一致・runtime 衝突を起こし得る（Rust Reference: Linkage）。「1 方式 1
staticlib」ではなく、**1 回の Cargo build で得た staging staticlib を、
object provenance に従って方式別 archive に再構成する**方式が必要であった。

## Decision

1. **ビルドは 1 回、依存グラフは統一する。** `rustcrypto-ffi` facade を
   target/profile/feature ごとに `cargo build --locked --release --lib` で
   ビルドする。facade の `crate-type` は `["staticlib", "rlib"]` のまま
   維持し、Rust のテスト・example・browser cdylib は従来の facade を使う。
2. **facade の object を module 粒度にする。**
   `[profile.release.package.rustcrypto-ffi] codegen-units = 1024` を指定し、
   facade が方式モジュール単位の object を出力するようにする。依存 crate は
   release 既定の codegen units のままとする。この設定により、公開 C ABI を
   定義する object が単一方式に属しやすくなる。
3. **staging staticlib は配布しない。**
   `rustcrypto-ffi/target/<triple>/<profile>/librust_crypto_ffi.a` は分割工程の
   入力であり、リリース bundle でも Nim のリンク対象でもない。
4. **方式別 archive を生成する。**
   `rustcrypto-ffi/tools/build_archives.py --target <target> --profile <profile>`
   が staging staticlib の全 object を展開し、シンボルグラフを `nm` で解決し、
   各 object をちょうど 1 つの archive に割り当て、
   `dist/<target>/<profile>/librust_crypto_ffi_<id>.a` と
   `librust_crypto_ffi_common.a`、`manifest.json` を出力する。
5. **archive ID は `tools/archives.json` を唯一の定義とする。**
   ID は snake_case の安定名（`sha256`, `secp256k1`, `halo2_ipa` など）とし、
   各 ID は Rust の root 定義ファイル、optional 属性、禁止シンボル prefix、
   system link flag を持つ。
6. **Nim は manifest 経由でリンクする。**
   `src/rustcrypto/algorithm/ffi/<id>.nim` が raw `importc` 宣言と
   `linkRustCryptoArchive("<id>")` を持ち、`ffi/link.nim` が compile time に
   resolver を `staticExec` して manifest の link order を `passL` に変換する。
   consumer は手動 `--passL` を書かない。
7. **旧集約 archive は配布・リンク対象から外す。**
   resolver は旧 `librust_crypto_ffi.a` /
   `librust_crypto_ffi-<target>.a` を検出した場合、移行エラーとして拒否する。

## Ownership algorithm

`build_archives.py` は次の順で所有権を決める。ここでの「root」は
`archives.json` の `files` に列挙された Rust ソース中の
`#[no_mangle] pub extern "C" fn rustcrypto_*` である。

1. **root の収集。** 各アルゴリズム ID について、宣言ファイルをテキスト走査し
   公開 C ABI 名を集める。optional ID は、そのビルドに root が存在しなければ
   「このビルドには含まれない」として空のまま扱う。
2. **到達可能 object の計算。** root を定義する object から開始し、未定義
   シンボルを定義する object を辿る（strong 定義を優先し、弱い定義・common
   シンボルへフォールバックする）。root が staging に存在しない場合は、必須
   ID ならビルドを失敗させる。
3. **root 定義 object の所有。** 1 つの object が定義する root がすべて同じ
   アルゴリズムに属する場合、その object はそのアルゴリズムの archive が所有
   する。複数アルゴリズムの root が同じ object に混在する場合は、Rust モジュール
   を分割するまで**ビルド失敗**とする。SHA-256 / SHA3 はこの検査により
   `src/hash/sha256.rs` と `src/hash/sha3.rs` へ物理分割した。
4. **非 root object の所有。** 到達可能集合の中で、ただ 1 つのアルゴリズムだけが
   必要とする object はそのアルゴリズムが所有する。複数アルゴリズムが必要と
   する object は `common` が所有する。どのアルゴリズムからも到達されない
   object は配布物に含めない。
5. **一意な書き込み。** 各 object はちょうど 1 つの archive にだけ書く。
   member は object 名でソートし、`ar rcsD` で deterministic archive を作る。
   これにより、生成された archive を任意に組み合わせても、このツール由来の
   重複定義は発生しない。
6. **C ABI 所有権の検証。** manifest の `symbolOwners` は公開 C ABI root に
   ついて「どの archive が物理的に定義するか」を記録する。root の二重定義、
   未定義 root、どの archive にも属さない root はビルド失敗とする。内部 Rust
   シンボルは manifest の所有権表には載せず、object provenance と archive
   checksum で監査する。
7. **依存関係の導出。** archive 間の依存は、実際の未定義シンボルが別 archive
   の定義を参照している場合にだけ作る。共有 generic object が複数方式を参照
   するため依存グラフには循環があり得る。DAG と仮定せず、強連結成分（SCC）を
   まとめた依存順を manifest の `linkOrder` に記録する。
8. **閉包の検証。** 各 archive の未定義 `rustcrypto_*` シンボルが、自身・依存
   閉包・`common` のいずれかで解決できることを検査する。未解決があれば失敗
   する。
9. **禁止シンボルの検証。** `archives.json` の `forbiddenSymbolPrefixes` を
   使い、たとえば SHA-256 archive に `rustcrypto_rsa_` や
   `rustcrypto_halo2_` が入っていないこと、Groth16 verifier archive に
   prover の `rustcrypto_groth16_bn254_prove` / `_setup` が入っていないことを
   物理 archive 上で検査する。`--check-only` は書き込みなしで同じ不変条件を
   検査する。

## Object provenance

Rust の object 名は CGU ハッシュを含むためビルドごとに変わるが、manifest の
`archives.<id>.objects` に provenance を記録する。代表例:

- `sha256` は 1 object（`src/hash/sha256.rs`）だけを所有し、2,616 B。
- `sha3` は 1 object（`src/hash/sha3.rs`）だけを所有し、3,556 B。
  SHA-256 と SHA3/Keccak が同じ C ABI object を共有しないよう、旧 `hash.rs` を
  物理分割した。
- `argon2` は `argon2-*` の object に加え、PHC 共通処理の
  `password_hash-*` object と、Argon2 root を含む facade object を所有する。
  これらは Argon2 の実行に不可欠な推移的依存であり、未使用方式ではない。
- `bls` は `blst` の native object を含む 18 object、1,402,388 B を所有する。
- 複数方式で共有される `ark-*`・std・allocator・panic などの object は
  `common` に集約する。`common` は 476 object、48,956,680 B で、公開 C ABI
  root を 1 つも定義しない。

object 名は監査用の記録であり、安定した ABI ではない。consumer が object 名に
依存してはならない。

## Common archive

`librust_crypto_ffi_common.a` は「全方式の退避先」ではない。所有権アルゴリズム
の結果として、**2 つ以上の方式から到達される object だけ**を収録する。典型的
には次のものが common に置かれる。

- Rust std / panic / allocator / unwinding の共有 object
- 複数方式が使う依存 crate の generic monomorphisation
- 複数方式の root から参照される共通ヘルパー

common は 48,956,680 B と配布 archive 合計の大部分を占める。これは暗号方式の
コード量ではなく、共有 runtime と依存 crate の実体である。common の object が
別方式の root を参照することもあるため、`linkOrder` は common 経由の依存も
含めて過大近似になる。リンク入力に含まれる archive の数と、最終バイナリに
残るシンボルは別物であり、後者を `nm` / section size で検証する。

common を単独でリンクしても公開 API は得られない。必ず利用方式の archive と
その依存閉包の一部としてリンクする。

## Link order and section GC

manifest の `archives.<id>.linkOrder` は依存先を先、`common` を最後に置く。

- ELF / wasm: resolver は `-Wl,--gc-sections` と
  `-Wl,--start-group ... -Wl,--end-group` を出力し、循環する archive 間参照を
  1 回のグループで解決する。
- macOS (ld64): archive group がないため `-Wl,-dead_strip` を付け、依存順の
  リストと逆順リストを続けて渡して 1 パス目・2 パス目で解決する。
- Nim が生成する C 側も、wasm 以外では
  `-ffunction-sections -fdata-sections` を付けて section GC の対象にする。
- manifest の `systemLinkFlags`（現状は ZKP 系の `-lm`）を archive の後に
  追加する。

**section GC は配布契約の一部である。** common には複数方式が共有する object
が入るため、GC を無効にすると、その object が参照する未使用コードが最終成果物
に残り得る。resolver は GC flag を常に出力し、consumer に特別な linker 設定を
要求しない。`-Wl,--whole-archive` / `-force_load` / 重複定義を許す flag は
既定にしない。

## Manifest

`manifest.json` は schema v1 で、ビルド・配布・解決・CI が共有する単一の
仕様である。主なフィールド:

| フィールド | 内容 |
|---|---|
| `schemaVersion` | 現在は `1`。不一致は resolver が拒否する |
| `package` / `packageVersion` | Rust facade の package 名と `Cargo.toml` version |
| `target` / `cargoTarget` | 配布 target ID と Cargo triple（native は同一） |
| `profile` | `release` / `debug` |
| `rustToolchain` | ビルドした `rustc -Vv` の先頭行 |
| `codegenUnits` | facade の codegen units（1024） |
| `stagingStaticlib` | 分割前 staticlib の SHA-256・サイズ・object 数 |
| `commonArchive` | 共通 archive の ID（`common`） |
| `algorithms` | このビルドに含まれる方式 ID の一覧 |
| `archives` | ID ごとの `file` / `sha256` / `size` / `objectCount` / `objects` / `symbols` / `dependencies` / `linkOrder` |
| `symbolOwners` | 公開 C ABI root → 所有 archive ID |
| `systemLinkFlags` | `-lm` などの追加 link flag |

`archives.<id>.sha256` は各 `.a` の checksum、`stagingStaticlib.sha256` は
分割前 staticlib の checksum である。bundle 全体の checksum は release asset
の `.sha256` sidecar で別途固定する。manifest 自体は archive と同じ
ディレクトリに置き、`file` は manifest からの相対名として解決する。

## Alternatives considered and rejected

- **集約 archive を維持する（現状維持）。** 方式単位の配布・選択ができず、
  未使用 code/data の混入をリンク時に排除できない。MUST に反する。
- **シンボル名だけで集約 archive を機械分割する。** object が複数方式の C ABI
  を定義していたり、内部シンボルだけを提供したりするため、所有権と依存閉包を
  保証できない。root の二重定義・未定義参照・object の取りこぼしを検出できない。
- **方式ごとに独立した Rust staticlib をビルドしてリンクする。** 各 staticlib が
  std・panic runtime・allocator を同梱し、重複シンボル・feature 不一致・
  allocator 衝突を起こし得る。Rust Reference の linkage 警告に反する。
- **全 archive を whole-archive / force_load でリンクする。** 未使用方式まで
  最終成果物に入り、分割の目的を失う。重複定義も顕在化する。
- **重複定義を無条件に許す linker flag（`--allow-multiple-definition` 等）。**
  所有権違反を隠蔽する。禁止する。
- **方式ごとに Cargo feature を切り替えて 1 つの archive を作る。** 配布単位が
  依然として集約 archive であり、複数方式の同時利用で feature が混ざる。
- **section GC を前提にしない。** common の共有 object が未使用コードを引き込み、
  archive を分けた意味がなくなる。GC は resolver の必須出力とする。
- **旧 archive を別名で残し、fallback として使う。** 誤リンク・二重定義・古い
  ABI の混在を招く。resolver は旧 archive を明示エラーにする。
- **現時点で完全な Cargo workspace（方式別 crate + 共有 runtime crate）へ移行
  する。** 長期的な選択肢ではあるが、独立 staticlib の重複 runtime 問題を別途
  解決する必要があり、本ブランチでは 1 回のビルド + object 再構成を採用した。
  workspace 化は ABI と配布形式を変えずに後から検討できる。

## PoC measurements

2026-11-30、Linux x86_64、Rust 1.99.1、release profile の実測。archive サイズは
最終バイナリサイズではない。

- 全 31 標準方式 + common の archive 合計: **53,657,416 B**（約 51.2 MiB）。
  旧集約 archive は **59,214,994 B**。manifest は約 85 KB。
- 最大は common の 48,956,680 B。方式別 archive の最大は bls の 1,402,388 B、
  次いで plonky2 の 1,153,364 B、plonk_bn254 の 504,578 B。
- SHA-256 のみを import した Nim consumer は `ba7816bf...f20015ad` を出力し、
  `nm` の `T rustcrypto_*` は `rustcrypto_sha256` だけであった。
  `rustcrypto_(rsa|bls12|halo2|groth16|plonk|poseidon)` は存在しない。
- SHA-256 + HMAC + secp256k1 を同時にリンクし、重複定義・未解決シンボルなしで
  既存ベクトルが成功した。
- 全方式を re-export する umbrella import でも、最終バイナリに残る root は実際に
  呼んだ方式だけであった。
- SHA-256 のみの C consumer を `sha256.a` + `common.a` + `--gc-sections` で
  リンクすると 4,475,056 B（未 strip）。同じ linker 設定で旧集約 archive を
  リンクした場合は 4,475,064 B であり、差は 8 B であった。小規模 consumer では
  std が支配的なため、archive の粒度は最終サイズを変えない。分割の効果は
  配布物の選択性とリンク閉包の明示性にある。
- wasm32-unknown-unknown / wasm32-wasip1 / macOS arm64 の archive はそれぞれの
  ホストでビルドする必要がある。wasm のシンボル検査には `llvm-nm` が必要で、
  ツールは `NM` 環境変数で上書きできる。

## Risks

- **common への集中。** 共有 runtime が common に集約されるため、common 単体は
  大きい。section GC を無効化する consumer や whole-archive を使う consumer は
  未使用コードを再び取り込む。Nim resolver は GC flag を常に出すが、C consumer
  には docs で明示する。
- **linkOrder の過大近似。** common の object が別方式の root を参照するため、
  実際には不要な archive がリンク入力に現れることがある。通常の archive は
  参照された member しか展開しないが、監査では「リンク入力」ではなく最終
  バイナリの `nm` / section size を見る必要がある。
- **codegen units への依存。** `codegen-units = 1024` を下げると facade の
  object が粗くなり、複数 root の混在でビルドが失敗する可能性がある。設定は
  Cargo.toml で固定し、`build_archives.py` の混在検査で fail closed にする。
  コンパイル時間・生成コード品質への影響は本ブランチでは測定していない。
- **object 配置の変化。** Rust のバージョンや generic instantiation の変化で
  所有先が変わり得る。root の混在、未解決、禁止シンボル、checksum の検査で
  検出するが、ビルドごとに manifest を再生成・再監査する必要がある。
- **optional profile の混在。** Plonky3 / Bulletproofs R1CS、Halo2 IPA の
  verify-only は別 bundle/profile であり、同一リンクに full と verify-only を
  混ぜない。feature の異なる archive を混在させると ABI は同じでもシンボル
  集合が変わる。
- **旧 archive との共存。** 旧集約 archive を vendor/cache に残したまま新しい
  方式別 archive をリンクすると、同じ C ABI が二重定義され得る。resolver は
  旧 archive を検出して拒否するが、C consumer は手動で削除する必要がある。
- **ホスト依存。** wasm / macOS の archive はクロス生成できない。CI とリリース
  は各 target のホストで `build_archives.py` を実行する必要がある。
- **サイズの誤解。** archive 合計の削減は最終バイナリの削減を意味しない。
  小規模 consumer では std が支配する。採用判断は未使用 root の不在と配布・
  リンクの明示性で行う。

## Migration

- **高レベル Nim API:** `import rustcrypto/algorithm/sha256` などの import は
  変更不要。`ffi.nim` は互換 umbrella として残り、raw 宣言と link 登録を
  re-export する。新規コードは `ffi/types` と必要な `ffi/<id>` だけを import
  することが推奨される。
- **低レベル Nim API:** `librust_crypto_ffi-linux-x86_64.a` などの単一パスを
  直接 `passL` している consumer は、`import rustcrypto/algorithm/ffi/<id>` に
  移行する。単一パスを返す旧定数・旧 resolver 引数は廃止対象であり、方式 ID を
  渡す resolver に置き換える。
- **optional ZKP:** `-d:rustCryptoPlonky3Archive=<path>` と
  `-d:rustCryptoBulletproofsArchive=<path>` は移行エラーになる。Plonky3 は
  `-d:rustcryptoPlonky3` と plonky3 bundle、Bulletproofs は
  `-d:rustcryptoBulletproofsR1csPoc` と専用 bundle を使う。full と verify-only
  は同時にリンクしない。
- **C consumer:** 利用方式の `librust_crypto_ffi_<id>.a` と
  `librust_crypto_ffi_common.a` を依存順（common 最後）でリンクし、
  `--gc-sections`（ELF/wasm）または `-dead_strip`（macOS）と manifest の
  `systemLinkFlags` を付ける。旧集約 archive は削除する。
- **配布物:** 同じ version で中身だけ差し替えない。bundle の version と
  SHA-256 を更新し、vendor と `$XDG_CACHE_HOME/rustcrypto/ffi/v<version>/` の
  旧 archive を残さない。
- **リリース:** `rustcrypto-ffi-v<version>-<target>.tar.gz` の中身を
  `manifest.json` + 方式別 `.a` に変更する。optional bundle は別 asset /
  別 profile とし、既定 bundle に混ぜない。

## Release tarball staging (follow-up)

日付: 2026-12-01

本節は 2026-11-30 の Decision を変更しない追記である。release asset の
tarball と `.sha256` をどう作るかだけを対象とし、manifest schema v1、
bundle レイアウト、archive 名、target 名、checksum 形式、resolver と
link order、section GC の契約には触れない。

### 背景

v0.2.0 の release workflow で、Linux の release asset staging が失敗した。
原因は `set -euo pipefail` の下で使っていた次の形である。

```bash
tar -tzf "$tarball" | grep -qx "$target/release/manifest.json"
```

`grep -q` は最初の一致で標準入力を閉じるため、残りを書き出そうとした `tar`
が SIGPIPE / EPIPE で非ゼロ終了し得る。pipefail により pipeline 全体も非ゼロ
になり、`!` を付けた存在チェックは manifest 欠落と誤判定した。同じ形の旧
archive 不在チェックは、逆に非ゼロ終了を「不在」と解釈して混入を見逃す
fail-open 経路にもなっていた。macOS 側にも同型の処理があった。

### 決定

1. **staging を単一の共通スクリプトに集約する。**
   `ci/stage_rustcrypto_ffi_release.sh <dist-dir> <target> <version>` が
   release profile の bundle から tarball と `.sha256` を生成する。
   Linux / macOS の release workflow は target ごとにこのスクリプトを呼ぶ形に
   し、platform ごとに別実装の staging を持たない。許可する target は
   `linux-x86_64`、`wasm32-unknown-unknown`、`wasm32-wasip1`、
   `macos-arm64` の 4 つだけである。
2. **入力 bundle の契約は既存 validator に委ねる。**
   staging は最初に `ci/validate_rustcrypto_ffi_bundle.sh` を実行し、schema /
   version / target / profile / archive checksum / 旧集約 archive の不在を
   確認する。staging 側でこの検査を緩めたり再実装したりしない。
3. **tar の読み出し・一覧・判定を fail-closed にする。**
   `tar -tzf` の一覧は一度だけファイルへ書き出し、その終了状態を単独で
   確認する。一覧ファイルに対して `grep -Fqx --` を使い、exit 0 は一致、
   exit 1 は不一致、exit 2 以上は検査不能として区別する。一覧の生成に
   失敗した場合は、manifest 欠落や旧 archive 不在として扱わず、即座に
   失敗する。`tar ... | grep -q` は使わない。
4. **tarball の内容を完全一致で検査する。**
   一覧は `<target>/release/manifest.json` と、manifest が宣言する
   `<target>/release/*.a` だけを許可する。旧集約 archive
   （`librust_crypto_ffi.a`、`librust_crypto_ffi-<target>.a`）、余計な
   ファイル、重複 entry、`../` や絶対パスなどの不正パスは拒否する。
   `manifestXjson` のような近似名も完全一致ではないため拒否する。
5. **展開前後の型検査と展開後の再検証を行う。**
   tar の member metadata を展開前に検査し、通常ファイルとディレクトリ以外
   （symlink・hardlink 等）を拒否する。これは symlink ディレクトリ経由で
   後続 member が一時領域外へ書き込まれることを防ぐ。その後、安全な一時領域へ
   展開し、展開物にも通常ファイル・ディレクトリ以外がないことを確認してから、
   展開後の bundle に validator を再実行する。一覧だけに依存せず、実際に
   展開できることと archive の bytes が manifest と一致することを確認する。
6. **checksum は全検査の成功後にだけ生成する。**
   Linux は `sha256sum`、macOS は `shasum -a 256` を使い、sidecar には
   tarball の basename だけを `<sha256>  <basename>` 形式で記録する。既存の
   `.sha256` 検証コマンドと形式を変えない。生成直後に sidecar 自身を `-c` で
   照合する。検証済みの tarball と checksum は一時名から最終名へ atomic に
   移動する。途中で失敗した場合、不完全な tarball や checksum を最終名で
   残さない。
7. **一覧検査を独立したヘルパーにする。**
   `ci/check_release_archive_listing.sh <tarball> <target> <bundle-dir>
   [expected-version] [expected-profile]` が一覧・展開・validator 検査だけを
   行う。破損した tarball を直接渡せるため、回帰テストと手動再現の双方で
   同じ検査を使える。
8. **PR CI で release 固有の回帰を検出する。**
   `ci/test_release_archive_staging.sh` が fixture で正常系・異常系を高速に
   検証する。`RUSTCRYPTO_STAGE_REAL_TARGETS`（空白区切り）と
   `RUSTCRYPTO_STAGE_REQUIRE_REAL=1` により、実 bundle の smoke を必須化
   できる。`.github/workflows/test.yml` には native gate、Linux Docker
   （3 target）、macOS smoke で実 staging を検証する配線を追加しており、
   通常の PR では release を publish しない。

### Linux / macOS と Bash 3.2 の考慮

release workflow は Linux の GNU tar と macOS の BSD tar、および macOS 同梱の
Bash 3.2 で同じ結果にならなければならない。そのため共通スクリプトは
連想配列、`mapfile`、`${var,,}` などの Bash 4 以降の機能を使わず、tar の
出力順や GNU 固有オプションにも依存しない。一覧の比較は
`grep -Fqx --` による行の完全一致で行い、正規表現メタ文字や先頭 `-` を
特別扱いしない。checksum コマンドは存在するものを選び、`sha256sum` と
`shasum -a 256` のどちらでも sidecar の形式が変わらないようにする。

### 変更しないもの

- manifest schema v1 のフィールドと意味（新しい必須フィールドは追加しない）
- `<target>/<profile>/` 配下の bundle レイアウトと archive 名
- `rustcrypto-ffi-v<version>-<target>.tar.gz` という asset 名と
  `.sha256` sidecar の形式
- resolver、link order、section GC、暗号処理、Rust FFI ABI

release asset の staging 手順の詳細と再現コマンドは
`docs/release-artifacts.md` の「リリース tarball staging」を参照する。
