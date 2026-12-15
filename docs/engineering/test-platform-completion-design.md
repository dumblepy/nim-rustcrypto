# Issue #128 残タスク実装設計書 — テスト基盤の契約完成

- 対象: Issue [#128](https://github.com/dumblepy/nim-rustcrypto/issues/128)、ADR-0126、SYW-TEST-001〜009
- 監査基準 commit: `4b159c758bcc743fc506abff18b24b29c84c52e7`（2026-12-15）
- 状態: 設計・実装指示。以下の R01〜R09 は本設計を基準に実装・検証を進めている。
  最新の実測結果・完了判定・残件・外部 blocker の正規情報源は対象ブランチルール
  （`.agent/rules/branch/*.mdc` の §8.1）であり、本書は設計契約として参照する。
  初期監査時点の「未実装・未検証」記述は設計作成当時の状態を示す歴史的記録である。

## 1. 目的とスコープ

既存の S1 Native / S2 Wasmer (wasm32-wasip1) / S3 Bare Wasm build-only を変更せず、必須ケース消失、cross-runtime wire 互換性欠落、方式別 archive の link 漏れ、verify-only 混入、環境再現性、失敗証跡消失を防ぐ。Native/WASI の同一 Nim 公開 API テストと、観測不能な Rust 内部テストを維持する。新規ランタイム、Node/npm/npx、Playwright、Chromium、wasm-bindgen CLI、PocketIC、circom/snarkjs の通常テストへの再導入は禁止。暗号方式、公開 Nim API、C ABI、wire format、配布 profile を本件の都合で変更しない。Bare の Groth16 BLS prover および lean-pq の既存 Unsupported を維持する（Rust cross check と Nim API 対応を混同しない）。本番乱数の固定 seed fallback 禁止。既存必須 security gate は同等以上の検証前に削除しない。

### 1.1 現状と根拠

| 観測箇所 | 既存の成果 | 未充足契約 |
|---|---|---|
| tests/wasi/summary_formatter.nim、ci/test_wasi.sh | 非ゼロ実行数、失敗数、終了 status を検査 | testEnded の全 status を executed に加算。必須 ID 欠落・SKIP を明示的に拒否しない |
| ci/test_native.sh、tests/wasi/{root_tests,default_suites}.txt | root module と suite 名の検査 | ケース単位の完全性、profile ごとの照合なし |
| tests/test_bulletproofs_r1cs.nim | opt-in Native/WASI は実行済み | default Nimble discovery で 0 tests のモジュールを通す |
| test-migration.md の旧 BLS Web/PRF gate 行 | verifier 15、prover 21 の WASI 実測 | Native↔WASI 専用 Proof 交換が未追加。旧 matrix の環境非依存検証の置換不足 |
| ci/wasm/probe.nim、bn254_legacy_probe.nim、他 profile probe | 全対象 profile の代表 final link PASS | default は SHA256/Ed25519/BLS、legacy は G1 validation 中心。全配布 archive の代表 root 到達を保証しない |
| ci/wasm/verify_only_forbidden_symbols.txt | BLS prove/prepared_prove 等の一部禁止 | setup/prepare/管理系、現行 v2 名や alias、dependency closure の網羅保証なし |
| test.yml、release.yml、ci/lib/wasi_toolchain.sh | Wasmer 7.6.0 / SDK 35 固定 | Rust stable と Nim 2.2.x、ホスト LLVM 等の漂移 |
| ci/test_wasi.sh | 成功時 artifact | fail/timeout で末尾の保存に到達しない |
| branch rule、capability table、test-migration.md | 実測履歴あり | profile PASS と archive coverage、独立実行と相互運用を区別した完了判定が必要 |

既存の数値（algorithm 220 / roots 20、BLS verifier 15 / prover 21、BN254 legacy 312 / field-only 242、Zakura 11、Bulletproofs 12、Plonky3 26/13/9/3/2/3、Bare 4 profile 追加の final link）は監査基準の履歴であり、追加ケース後の期待件数ではない。最新ソース・manifest を実装前に再確認する。

## 2. 実装順序・ファイル境界

R01 共通 case inventory → R02 opt-in 分離 → R03 proof 相互運用（R01/R02 を利用）→ R04 全 archive probe → R05 verify-only → R06 toolchain 固定 → R07 failure artifact → R08 文書/最終監査 → R09 CI/管理者作業。R04〜R07 は依存しない範囲で並行可能。R06 が先に必要なら順序を変更して記録する。各 R は負例を先に追加し、実装後に該当実行ゲートを通す。ファイル名は以下を推奨するが、既存の仕組みを再利用できる場合はそちらを優先し、変更理由を branch rule に記録する。

## 3. R01 — 必須ケース inventory と実行結果の厳格化 (P0)

### 3.1 データ契約

- 正規 inventory（例 `tests/inventory/cases.json`、schema_version=1）を source control に置く。各 entry は suite_id、case_id、正規 source path、profile/target の適用範囲、unittest suite/test 表示名（対応付け用）、required=true を持つ。対象外は target/profile と理由、代替 gate を明記。suite_id/case_id の組を安定 ID とし、表示名を変えるだけで意図せず coverage が消えないようにする。初期 inventory は既存 test source と実測結果を突き合わせてレビューする。実行結果から CI 中に自動再生成して合格させない。
- 既存 `root_tests.txt` / `default_suites.txt` / `inventory.nim` は同一正規定義から生成又は整合を自動検査。default、legacy、field-only、各 ZKP opt-in（prover/verify-only/typed/provider/external AIR 等）、lean Native-only、root、独立 gate を網羅する。既存 Rust 内部テストの責務は移動しない。
- `summary_formatter.nim` を共有 formatter にし、Native/WASI で同一 event schema を利用する（例: prefix 付き JSON Lines、schema_version、suite_id、case_id、status=PASS/FAIL/SKIP）。Nim 2.2 の unittest の実際の hook と status を調査し、suite 開始/終了と testEnded で正確に対応させる。stdout には機密入力を出さない。表示名重複・動的名は一意に解決するか fail。従来の human-readable unittest 出力は保持可能。
- 共通 Python 3 validator（例 `ci/validate_test_results.py`）が profile/target/entrypoint の期待集合と観測集合を照合。未知 ID、重複、欠落、SKIP（必須ケース）、FAIL、malformed/duplicate/missing summary、0 PASS、count 不整合、process 非ゼロ、timeout は nonzero。対象外は inventory に定義した適用範囲により実行前に除外し理由を報告し、実行後の skip で補完しない。負例用 deliberate failure/smoke は専用契約で分離し、任意 --source が必須 gate を代替しない。
- Native の nimble 自動 discovery の各 root 実行結果を保持し、suite/case ごとの照合を必須化。opt-in の明示 runner も同じ validator を使用。WASI は既存 wrapper と C entry shim を維持。Native/WASI の共通適用集合が等しいことを CI 内で比較する（既存 Native-only prover などの差は明示）。PR と release と local task の必須対象を揃える。
- artifact は target/profile/entrypoint/run-id で衝突しない構造。実行済 PASS/FAIL/SKIP、未実行 ID、非対応理由、toolchain/manifest/source revision、exit status を記録。

### 3.2 受入条件

1. 必須ケースを一つ削除、改名、skip、重複実行、別 suite に置換、summary 件数偽装、対象外 profile を誤指定した各 fixture で validator/runner が失敗する。全件 PASS、明示的 target 非対応のみの正しい除外は成功。
2. 実 Native default/root、legacy、field-only、各 opt-in と実 Wasmer の対応 suite で全 required ID がちょうど一回 PASS。任意のテストフィルタで必須 gate を通せない。
3. ci/test_fail_closed_contract.sh に負例を追加し、0 tests と unittest failure、missing runtime、timeout の既存負例も維持。テストに必要な source/fixture 欠落は成功扱いしない。

## 4. R02 — Bulletproofs opt-in root の整理 (P1、R01 の直後)

`tests/test_bulletproofs_r1cs.nim` を例 `tests/optin/test_bulletproofs_r1cs.nim` に移す。Nimble の実際の discovery 範囲を確認し、default root から確実に除外。必要ならファイル名/entrypoint を明示する。define がない状態で誤って直接 opt-in suite をビルドした場合は compile-time error とし、空モジュールにしない。既存 12 tests の assertion/fixture/書込み semantics は保持。 `ci/test_bulletproofs_r1cs.sh`、`ci/test_bulletproofs_wasi.sh`、`tests/wasi/bulletproofs_suite.nim`、Nimble task、root inventory、docs、全参照を更新する。実 Native/WASI で同一ケースが PASS、default は空 root をコンパイルしない、意図的 missing define は失敗。Rust 内部テストと既存 Rust↔Nim fixture 検証も保つ。

## 5. R03 — Native↔WASI Proof 相互運用 (P0)

### 5.1 設計

同一 Nim テスト用ドライバ（例 `tests/interop/<scheme>.nim` と共通 I/O helper）を Native/WASI の両 target にコンパイルする。producer/consumer のモードを引数で分離し、同じ canonical library API、回路/statement、検証 assertion を使う。既存 fixture serializer、公開 API、external example の正規 adapter を再利用する。製品 wire format の変更や test-only JS adapter は不要。各 profile の既存 API を精査し、対応する方向を inventory に宣言する。

| Profile | 最低限の相互運用対象 |
|---|---|
| Groth16 BLS12-381 | canonical RCCIRB2/RCG16B2 の小回路と Poseidon/Merkle32/PRF（旧 T01/T10/H3 の環境非依存ケースを移行表に照合）。setup/prove/verify、必要な prepared API 負例 |
| Zakura | Nim prover/verifier 対応の canonical circuit と旧 external runtime P2 の PRF 等、公開 API/既存 external provider の実行可能範囲 |
| Plonky3 application | 既存 external AIR、特に PRF/複合 AIR、prover と verify-only consumer の組合せ。既存 fixtures と正規 provider を再利用 |
| Bulletproofs R1CS | 既存 Nim prove/verify と独立 evaluator fixture、生成 proof の交換 |
| その他 ZKP | 既存公開 Nim API と capability table を全件照合（Halo2 等を含む）。prover が Native-only/存在しない方式は Native producer→WASI verifier 等の可能な方向のみ。未対応は理由・既存代替 gate・旧 coverage mapping を明示。既存対応を黙って縮小しない |

具体的な runner 例: `ci/test_proof_interop.sh --profile bls-prover`。一時ディレクトリを毎回新規作成（umask 077）、生成元別に分離。Native producer は Native archive、WASI producer は wasm32-wasip1 archive を manifest resolver で使用し、ログに target/profile/manifest SHA を記録。WASI は必要なディレクトリだけ preopen し、既存 --app-arg/--env を利用。既存 runner の厳格な summary 検証を維持し、producer も実際に生成/自己検証したテストケースを報告する。

交換 artifact は必要に応じ circuit/descriptor ID、VK、proof、public inputs、codec/profile/revision と長さ・SHA-256 の sidecar（test harness の形式、製品 ABI ではない）。PK が交換テストに必要な場合のみ一時領域で保持し、witness/secret/PK は CI artifact やログに出さない。固定テスト statement は共有してよいが本番の entropy 経路を変更しない。producer ごとの fresh proof を検証し、古い fixture をコピーしただけの成功を禁止。両方向で別々に実行し、ランダム化 proof のバイト一致を要求しない。決定論 codec/KAT は同一期待値。

consumer は受信した正規 bytes を実際に decode/verify し、(a) 正常 proof (b) proof 改ざん/切詰め (c) 異なる canonical public input (d) 別鍵/descriptor/profile 等の適用可能な不一致 を検証する。負例は正常入力から独立に作成し、前段で単にファイルが欠落しただけで暗号学的拒否とみなさない。prove 生成元を manifest/実行ログで区別し、全方向の結果を集計する。乱数 failure/fail-closed は既存 test-only hook/Rust 内部試験を維持。

### 5.2 受入条件

- BLS を最初に実装し、Native→WASI と WASI→Native の fresh Proof を実機で受理し、上記負例を拒否。対応 profile 全件について同様に実装・検証し、Native-only は可能な片方向と明示理由を残す。
- fixture missing/破損、profile mismatch、片方向未実行、producer/consumer failure、0 cases、timeout は gate FAIL。手元生成物の再利用/旧 release archive fallback なし。
- test.yml / release.yml / local task（例 `nimble testProofInterop` または既存正規入口からの呼出し）に接続。既存 suite を置換せず追加。旧 3x3 matrix の browser/ICP 特有保証は対象外のまま、環境非依存の KAT/負例/相互運用の対応表を更新する。

## 6. R04 — Bare Wasm の全 archive coverage (P0)

### 6.1 設計

`rustcrypto-ffi/tools/archives.json` と実際に build/split/validate した target/profile の manifest（archive id、C ABI roots、dependency closure）を正規情報源とする。例 `ci/wasm/archive_probe_inventory.json` に profile/適用 archive ID、probe source、export、代表 FFI root、依存 archive、ICF alias の許容根拠を宣言。manifest に存在する全配布 archive を網羅し、common 等の内部依存 archive は実際にリンクされた closure と既存 ownership contract で確認する。全 profile を一つの巨大 Wasm に詰め込む必要はない。方式単位又は小グループの probe でよい。default の SHA/Ed25519/BLS 以外（AES/ChaCha、KDF、RSA、ECDSA、HPKE、Plonky2 等）、legacy の BN254/Groth16/PLONK/Halo2/Poseidon 等、実 manifest に存在する全 ID を機械的に確認する。既存 S3 で metadata しか参照していない Plonky3 app/Zakura/Bulletproofs 等は利用可能な verify/prove 等の意味ある API root も代表に選ぶ。実装 stub のある方式は build-only の旨を維持。

各 probe は公開 Nim API を import し、明示 export から代表 C ABI root に到達。DCE を防ぐため戻り値に依存させる等、既存 pattern を使う。集約 .a、手動 passL、無制限 allow-undefined、WASI SDK の libc を Bare に混入させない。未解決 host import は既存 allowlist と対象契約に従い、追加が必要なら理由・影響をレビューする（無条件許可禁止）。Bare は実行しない。既存 import-free ゲートを黙って緩和しない。ICF alias は同一 root の証明可能な同一 address/alias に限定し、missing symbol を無条件許容しない。

既存 `build_wasm.sh` / `link_probe.py` / `validate_wasm.py` / `verify_report.py` を拡張し、profile 単位の coverage summary（manifest checksum、expected/covered/missing/exempt archive IDs、各 probe の final wasm hash、exports、actual required roots、imports、closure）を生成。新規 manifest archive が増えたら coverage 不足で失敗する。Native-only 等で配布されない archive と、配布されるが probe が未実装の archive を明確に区別。後者は未完了であり exempt にしない。既存不可能性が発覚した場合は再現コマンドと根本原因を branch rule に記録し、配布契約を変更する判断はユーザー承認を要する。

### 6.2 受入条件

- 全配布対象 profile で applicable archive coverage 100%、required roots/exports/ownership/manifest checksum/allowed imports 検証 PASS。既存 section GC と不要方式除去の契約を維持。
- manifest に未登録 probe の archive を追加、probe の root 参照を消す、wrong profile、空 module、予期せぬ import、必要 export/symbol 欠落、report と wasm hash の不一致は FAIL。LOCAL 同名 symbol の正当な重複は許容し、GLOBAL duplicate は拒否する既存検査を回帰テスト。
- S3 PR/release/local が同じ coverage runner を呼び、Wasm を実行しない。出力 report に profile PASS と archive coverage を別表示。

## 7. R05 — verify-only closure (P1)

禁止対象を手書きの prove 正規表現だけでなく、`archives.json` の scheme 別 prover archive 所有 root、Cargo.toml の実 feature closure、既存 Native isolation gate（特に `ci/test_groth16_bls12381.sh`）に基づき定義。BLS は setup、prove、prove_prepared/prepared_prove、prepare、prepared_release/count/bytes/clear、現行 v2 名・実 alias/旧 root も監査する。Zakura、Plonky3 application、その他配布 verify-only profile について同様に精査する。無関係な別方式の prover が full bundle に合法的に含まれる場合は scheme-specific policy により誤検出を防ぐ。profile label の文字列に verify-only が含まれるかだけで policy を決めない。

検査は (1) cargo tree --locked の通常依存/feature graph（dev deps と区別）、(2) manifest root ownership/archive ID と実 archive の nm 定義/依存 closure、(3) WASI/Bare final wasm の実 symbol/export と必要な verifier root、の3段階。DCE で消えた prover root も (1)(2) で検出する。既存 Native verifier-only --no-default-features の分離試験を維持し、full+verifier の S2/S3 検査と混同しない。BLS verifier の forbids は実 v2 root を漏らさない exact root/prefix policy。禁止ファイルや policy が未適用の場合も fail、report に適用 policy ID/hash を記録する。verify_report.py は実 wasm/report/manifest と policy の整合を確認し、禁止 hit の自己申告だけを信用しない。

受入: scheme ごとに正当な verifier-only と prover bundle を作り、前者成功、後者を verifier-only と偽装した場合失敗。setup-only/prepare-only/管理 root/v2 alias/依存 feature/manifest 混入、final symbol 混入の負例を用意し、それぞれ独立して検出する。Native/WASI/Bare の適用可能な全 verify-only gate で同一 policy、必要な Rust 内部分離テスト維持。Unsupported の prover を S3 で実行しない。

## 8. R06 — toolchain 再現性 (P1)

監査基準の実測 Nim 2.2.12 / Rust 1.99.1 / WASI SDK 35.0 / Wasmer 7.6.0 を候補として、公式配布物・実環境の利用可能性と互換性を検証し、バージョンを正規設定（例 rust-toolchain.toml + ci/toolchain.env、重複定義は整合検査）に固定する。既存 checksum 付き SDK/Wasmer 配布手順を再利用。GitHub Actions test/release/macOS、docker/app/develop.Dockerfile、local runner、Nimble task の間で同一固定値を参照又は検査し、Rust stable / Nim 2.2.x の浮動指定を解消。host clang/LLVM/wasm-ld/nm も互換バージョンを固定又は明示的に許可された範囲を検査し、SDK LLVM と区別する。cache key に target/profile/features/toolchain/Cargo.lock を含める。Nimble 付属版、Python など build helper の実 version も報告。ローカルの実験 override は明示し、正式 gate の成功と混同しない。

受入: 固定バージョン・checksum・target 不足/mismatch が事前に nonzero、全 workflow の設定整合検査、Docker build と S1/S2/S3 の実行（環境があれば）、macOS native と release consumer の実 CI 検証。正式版を変更する必要がある場合は再現可能な理由と再検証結果を残す。配布対象 OS を削減しない。

## 9. R07 — failure artifact と診断 (P2)

`ci/test_wasi.sh` の workdir cleanup より前に artifact 保存を行う EXIT trap（元の exit status を捕捉し、cleanup/保存後に維持）。早期失敗は取得済み情報だけを保存し未生成 wasm を捏造しない。phase を toolchain/archive/resolver/compile/validate/run/summary/interop 等で管理し、target/profile/source revision/toolchain、exit/timeout、実行済/未実行ケース、build log/stdout/stderr、生成済 wasm/report を target/profile/entrypoint/run-id 別に保存する。失敗理由は stderr にも出す。artifact 保存の失敗で元の失敗を成功に変えない。成功時に必須証跡保存が失敗したら gate を失敗させる。trap の再入や古い結果の残留を避ける。Native/Bare/interop runner の該当する failure 証跡も共通化する。

workflow upload は失敗時にも行う（if: always() 又は適切な not cancelled 条件）、release upload 自体は全 required gate 成功後のみ。witness/secret/PK や環境変数の秘密を artifact/log に出さない。negative tests: compile error、missing tool、timeout、unittest failure、summary mismatch、artifact write error、success を発生させ、exit status と artifact の対応、名前衝突なしを検証する。

## 10. R08 — 文書同期・最終監査 (P2)

R01〜R07 が実装・検証されてから `docs/engineering/test-migration.md`、`test-execution-inventory.md`、`wasi-capability-table.md`、`test-platform-runbook.md`、`js-test-removal-report.md`、ADR-0126、README、方式別 docs、branch rule を同期する。旧テストの環境非依存ケース ID と新しい case ID、相互運用 direction、archive coverage、unsupported/廃止理由、検証コマンド、実測数、artifact/report を結び付ける。過去の実測値は履歴として残し、新しい結果を捏造しない。snarkjs/circom の旧外部 vector 再生成は通常テストから分離した手動手順として明記（既存ベクタの意味、v1 拒否を保持）。旧 Browser/ICP 実行保証を復活させない。JS 実行依存の直接/間接 grep、shell syntax、Python unit/compile、workflow parse、inventory/manifest/feature/consumer contract を監査。古い PASS は最新 HEAD の PASS に代用しない。

## 11. R09 — GitHub Actions と branch protection (外部検証・管理者作業)

監査基準 commit の check runs / 関連 PR は取得時点で 0 件。最新 HEAD を PR 又は安全な test workflow dispatch で実行し、S1 Linux/macOS、S2、S3、fail-closed、全 opt-in/interop、release consumer/feature/package、Docker の既存必須 gate を確認する。release workflow は必要なら publish を伴わない検証経路で確認し、無断タグ作成・公開 release・branch protection の緩和は行わない。旧 required check と実際の新 check 名を対応表にして、保護設定は権限ある管理者の承認・操作で更新。権限不足なら blocker、再開条件、実行済みの独立タスクを記録する。CI job の失敗を修正・再実行し、最新 HEAD の URL、結果、件数、非対応理由、旧基盤との比較可能な所要時間を PR に添付（比較不能な場合は理由を明記）。ブロッカーがあっても独立した R01〜R08 を先行する。

## 12. 最終受入・禁止事項

- R01〜R09 の branch checklist が根拠付きで完了し、T04/T05/T06/T08/T09 と fail-closed/最終監査の親チェックを実際の充足後に戻す。T01/T07 の既存成果は保持し、coverage mapping の未置換が見つかれば該当親も再オープンする。
- 全 required cases が適用 target で一意に PASS、Native/WASI の共通集合一致、proof 相互運用の対応方向全件 PASS、全適用 archive coverage 100%、verify-only closure 合格、固定 toolchain と失敗 artifact の負例合格。
- 既存の Rust 内部安全性、archive split、manifest、release tarball、isolated Nimble consumer、feature/ABI/section GC、実行不可の明示契約を維持。S3 は final link/静的検証のみ。
- 未検証・skip・0 tests・古い binary・manifest mismatch・timeout を成功と扱わない。新規 profile を追加しても inventory/coverage の差分で検出できる構造とする。既存テストの期待値を実測結果に合わせて無審査で更新しない。
- 各タスク完了時に branch rule へ変更ファイル、実行コマンド、実測結果（件数・終了コード・artifact）、未解決事項を追記し、AGENTS.md の自律ループに従い次の実装可能タスクへ移行する。外部権限・環境制約は未完了として明示する。

## 13. 追加実装の現在地（2026-12-15）

以下のコミットを対象ブランチへ push 済み。これは実装進捗であり R01〜R09 の受入完了ではない。旧 PASS は旧 HEAD の履歴として扱う。

| Task | 今回の実装 | 残件・検証 |
|---|---|---|
| R01 | `tests/inventory/*.json` と `ci/validate_test_cases.py`、正負契約テスト。Native root/opt-in、WASI の正式 suite、BLS interop、Plonky3 AIR smoke、lean を照合 | 静的棚卸し 60 modules / 482 cases、case ID と suite/test pair は各482件で重複なし。実行ログとの全照合、未登録 entrypoint の監査、構造化 formatter と必要な追加負例は未完了 |
| R02 | Bulletproofs を `tests/optin/test_bulletproofs_r1cs.nim` に移し、missing define を compile error、両 runner と inventory を変更 | Native default discovery から除外・既存12ケース Native/WASI PASS・missing define failure の実証待ち |
| R03 | `tests/interop/groth16_bls12381_interop.nim` と `ci/test_groth16_bls12381_interop.sh`。square/Poseidon/Merkle32/PRF の新規 proof を両方向交換、誤 public/VK/profile/破損 proof 拒否。PR/release/Nimble に接続 | BLS の compile/run と正負実証待ち。Zakura、Plonky3、Bulletproofs、legacy/Halo2 等の適用方向は未実装。証跡・片方向欠落負例の補完も必要 |
| R04 | `ci/wasm/archive_probes.nim` と inventory に37 archive ID の代表 root、`run_archive_coverage.py` と計画負例テスト。common closure も必須、未登録 archive/owner mismatch は拒否。明示実行入口追加 | 37 probe は候補の実装数であってリンク成功数ではない。実 manifest 全 profile との照合・final link・失敗修正・mandatory PR/release 配線は未完了。既存 S3 gate は維持。BN254 prover は raw ABI build-only probe で high-level WASI/Bare 対応を主張しない |
| R05 | BLS verifier / Plonky3 app verify-only の scheme 別 policy、manifest/実 archive/nm/final wasm 検査。BLS native gate、WASI、Bare validator に接続。report に policy fingerprint と実 wasm/manifest SHA256 照合 | 実 archive と final wasm の正負試験、Cargo feature/dependency graph との完全照合、Zakura 等の scheme 別仕様監査、偽装 report/alias 負例の追加待ち |
| R06 | Rust 1.99.1/Nim 2.2.12 の pin、`rust-toolchain.toml`、`ci/toolchain.env`、runner 事前検査、CI/release/Docker 設定変更 | 実際の取得・checksum/version・Docker/CI 動作、host LLVM/clang と cache key の完全整合未検証 |
| R07 | WASI EXIT trap、phase・失敗/timeout/compile log、固有 artifact dir、保存失敗検知、exit status 維持、CI/release upload 設定、Bash 契約テスト | Bash helper の模擬契約テストは PASS（保存成功・失敗経路を含む）。実 Wasmer 失敗/timeout、compile failure、upload、秘密除外の統合検証は未実施 |
| R08/R09 | 本進捗と runbook/capability の追記 | 全実測同期、移行表の残監査、GitHub Actions、PR 証跡、required check 管理者作業は未完了 |

コードコミット:
- `ffc73072abfaf1747a05427dfd2f757228468062` inventory / Bulletproofs opt-in 分離
- `be54f8c9480424a44ecb75bdca29a915317bcc43` toolchain pin / failure artifact
- `ed22d511a9c378649ddab49c2f9d990e66efd3ef` BLS interop
- `1b1cc4bb46166c16fd17a42b6120b5fa88e4f70a` verify-only policy
- `4219f331f418697a21d0479eaf4d2ded81233849` archive coverage probes
- `d435d048aef8bc7bec652a66b5649c5e0b3e5aaa` Native opt-in / AIR inventory 接続

環境制約: GitHub API 経由で編集・commit・push と静的照合は可能。ローカルに Nim/Rust/Wasmer がなく、GitHub への直接 git clone も DNS/network 制約で不可。追加 Python test ファイルは作成済みだがこの環境で実行済みとは扱わない。Bash artifact helper の模擬テストのみローカル実行 PASS。新規 Nim compile、Rust build、WASI 実行、Bare final link、CI は未実行。チェックボックスを戻さない。

再開手順: 固定 toolchain を利用できる checkout で、まず `python3 ci/test_validate_test_cases.py`、`python3 ci/wasm/test_verify_only_policy.py`、`python3 ci/wasm/test_archive_coverage.py`、`bash ci/test_wasi_artifacts.sh`、変更 shell/YAML の構文確認を実施。次に R01/R02 の Native/WASI 全 profile を修正・検証、`nimble testProofInterop`、R03 の他方式実装、既存 bundle 生成後 `python3 ci/wasm/run_archive_coverage.py --profile <profile>` を全適用 profile で実行し、失敗箇所を修正して CI に接続する。全受入を検証するまで R01〜R09 を完了にしない。公開 release/タグ/branch protection は変更していない。

