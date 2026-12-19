# 暗号方式の安全性境界

この文書は、方式別資料に分散していた現行の安全性制約と未解決事項を集約する。公開 API、wire/profile の仕様は各 `docs/*.md`、方式の設計判断は ADR、テスト実行範囲は testing/capability 資料を正とする。検証済みの過去ログは現行 HEAD の PASS を意味しない。

## 共通の制約

- 方式ごとの状態（experimental、未監査、production-blocked）は公開仕様とコードの capability に従う。ローカル CI は第三者監査や独立 KAT の代替ではない。
- KAT は固定 fixture・出典・profile/revision と照合する。自己生成 fixture を独立 KAT と呼ばない。旧 profile の proof、鍵、root、digest を新 profile に変換・再解釈しない。
- FFI では呼び出し側バッファを借用し、秘密情報を Rust/Nim 間で所有移転しない。zeroization は実装が明示する Rust 内コピーに限り、caller、GC、allocator、OS、dump のコピー消去を保証しない。
- entropy の取得失敗は fail closed とし、固定 seed・時刻・疑似乱数への本番 fallback を設けない。

## Zakura / Pasta IPA

Zakura は experimental であり、第三者監査・独立 KAT・cross-implementation differential test は未実施。pairing 固有のリスクを避ける設計だが、ECDLP や量子攻撃への耐性を主張しない。upstream field/curve/MSM/FFT に variable-time 処理があり、side-channel resistance は保証しない。

- Proof / instance envelope の version、profile、circuit id/version、`k` は prepared handle と完全一致させる。profile をまたぐ変換・旧 BN254 artifact の再利用はない。
- Fp encoding は canonical でなければならず、params artifact は長さ・version・profile・`k`・digest・完全な再 serialize を検証してから利用する。pinned digest は独立に承認された値と照合する。
- handle は process-local で最大64件。release 後の新規呼び出し、未知 handle、二重 release は失敗する。共有 Arc を保持中の呼び出しのみ完了し得る。
- prover entropy は OS/WASI CSPRNG の失敗をエラーにし、決定論 seed に fallback しない。Bare Wasm は build/link 検証のみで prover 実行保証なし。
- witness の zeroization は Rust 側一時コピーに限る。全コピー消去や panic unwind 中の消去は保証しない。
- verify-only は prover の `create_proof` / `keygen_pk` symbol を除去するローカル closure gate を持つ。これは外部バイナリ監査の証明ではない。VK/PK の永続 artifact は production-blocked。`vk_digest` は Debug 由来で永続的な canonical identity ではない。
- 組み込み circuit id 4 の `domain_tag` は回路制約に含まれず、認可・domain separation に使えない。外部 circuit の descriptor/digest、意味的健全性、instance と witness の束縛は consumer の責任。
- Poseidon `P128Pow5T3` の単一 field digest と P2 PRF 出力の generic collision bound は約127.5-bitであり、厳密な128-bit保証ではない。

## PRF / 秘密鍵

P1/P2/P3 の PRF は profile ごとに異なる鍵型・domain・wire 契約を持ち、相互互換ではない。鍵 policy（zero key や既知 domain collision の拒否）は API 境界の検査であり、回路 statement が同じ policy を証明するとは限らない。PRF は所有権、nullifier uniqueness、二重使用防止、暗号化を保証しない。

P1 key は Drop/Zeroize による best-effort 消去と Debug redaction を備えるが、composite trace の鍵列は通常解放に委ねられる。P2/P3 の field key に専用 zeroization はなく、既知の制約として扱う。すべての profile で caller/Nim/GC/OS のコピー、register spill、swap、crash dump、side-channel の消去・耐性は保証しない。

## KAT の provenance と範囲

KAT schema は profile ID / revision / field / encoding / domain / arity / input / expected output / source を固定する。値、Framing、status は [`hash-profiles.md`](../hash-profiles.md)、case inventory は `tests/` と `tests/fixtures/` を正とする。別文書に期待値や実行数を複製しない。

| Profile | 固定 source / fixture | 独立性と制限 |
|---|---|---|
| HP-3 Pasta Poseidon | `zakura-halo2-poseidon` 4.0.0、`tests/fixtures/zakura/poseidon_kat.json`、Rust `tests/zakura_poseidon_kat.rs`。fixture は upstream `src/fp.rs` の SHA-256 と constants digest を含む | 独立ローカル Python/Rust 参照実装で、第三者 KAT・監査ではない。固定 arity 2 のみ |
| HP-4 Goldilocks Poseidon2 | Plonky3 `p3 0.8.0` の pinned profile と `rustcrypto-ffi/src/plonky3/application_hash.rs` 固定 KAT | wrapper と AIR の局所一致を確認する。別実装との全面 differential test や hash audit を意味しない |
| HP-5 BLS12-381 Fr | [`hash-profiles.md`](../hash-profiles.md) の provisional profile | 独立第三者 KAT と audit mapping がなく、unsupported/provisional |
| Groth16 external vector | `tests/fixtures/groth16_bls12381_snarkjs_v1.hex`（snarkjs 0.7.6 / Circom 2.2.3） | 旧 v1 wire の拒否用 fixture。現行 v2 interop の受入 vector として使わない |

P1/P2 PRF の regression vectors は protocol/profile source と一致させるが、self-generated な期待値は独立性を示さない。過去の test runner の実行記録は、この tree の実行結果として転記しない。

## Hash profile / gadget

Hash / PRF profile は profile id、revision、field/hash selection、domain separation、codec をまとめて固定する。異なる profile の digest を同じ意味とみなしたり、field 間で暗黙変換したりしない。Negative KAT は noncanonical field、wrong profile/revision、truncated/trailing encoding、domain/context mismatch を拒否する。KAT の正式期待値は現行 fixture/inventory と公開 `docs/hash-profiles.md` を参照する。Historical PoC や自己生成値を独立 KAT と扱わない。

## Groth16 / BLS12-381

Groth16 の安全性は pinned parameter と circuit、依存 crate の前提に依存する。prepared key memory budget と入力上限を守り、境界外入力・不正 encoding を拒否する。監査 checklist の未実施項目は完了扱いにせず、独立監査または第三者 KAT がないことを維持する。旧 Groth16/BN254 は現行 backend ではなく、移行先との証明・鍵互換を主張しない。

## Plonky3

Plonky3 application AIR は experimental。profile/revision、descriptor、manifest、transcript binding を一体として照合し、retired identity を再利用しない。Goldilocks field の canonical 値は整数全域を表現せず、u64/u128 境界で range/carry/borrow 制約の不足があれば soundness を主張できない。外部 AIR の意味的健全性・source provenance は consumer が担保する。FRI 採用のみから PQ-safe または128-bit security を主張しない。

## 性能証跡

過去の性能値を再掲する場合は、測定対象 revision、toolchain/環境、profile、単位、母数を同じ表に残す。再測定していない数値を現行 HEAD の性能や gate として扱わない。詳細な生ログ・JSONL は独立した測定入力として保持する。

## 根拠

- 公開仕様: `docs/zakura.md`, `docs/plonky3.md`, `docs/groth16-bls12381.md`, `docs/hash-profiles.md`
- 実装・gate: `rustcrypto-ffi/src/zakura/`, `rustcrypto-ffi/src/groth16_bls12381*`, `rustcrypto-ffi/src/plonky3/`, `ci/test_zakura_verifyonly.sh`, `ci/wasm/verify_only_policy.py`
- 方式判断: [ADR-0091](../adr/ADR-0091-plonky3.md)、[ADR-0105](../adr/ADR-0105-zakura.md)、[ADR-0110](../adr/ADR-0110-groth16-bls12381.md)、[ADR-0119](../adr/ADR-0119-h3-poseidon-keyed-sponge-prf.md)、[ADR-0122](../adr/ADR-0122-goldilocks-prf-key-space-v2.md)、[ADR-0124](../adr/ADR-0124-goldilocks-full-digest-prf-context.md)。統合済み判断の旧本文は [基準 commit の ADR directory](https://github.com/dumblepy/nim-rustcrypto/tree/129c1ddc1e2452efe2ff759bfdbbc36b8484af47/docs/adr) に固定する。
