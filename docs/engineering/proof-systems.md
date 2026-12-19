# 証明方式の実装境界と証跡

公開 API / profile / wire の正規仕様は [`docs/groth16-bls12381.md`](../groth16-bls12381.md)、[`docs/plonky3.md`](../plonky3.md)、[`docs/zakura.md`](../zakura.md) および対応 ADR とする。本書は保守上必要な内部境界、未解決リスク、検証 provenance のみをまとめる。個別タスクの履歴や実行ログは Git 履歴を参照する。

## Groth16 / BLS12-381

- 独立 KAT の出典と fixture は `tests/fixtures/`、Rust 内部検証と Nim 公開 API の実行契約は現行 test inventory / runner を参照する。self-generated vector を第三者 KAT と呼ばない。
- prepared key は入力上限と見積もり memory budget の範囲で扱い、decode/prepare failure は fail closed とする。詳細な API 契約は公開仕様、実装は `rustcrypto-ffi/src/groth16_bls12381*`。
- Security review checklist に残る未実施項目、第三者監査・独立実装差分検証の欠落を完了とみなさない。旧 Groth16/BN254 は削除済みで、BLS12-381 への証明・鍵変換はない。
- 性能比較は基準 revision、target/toolchain、profile、操作、単位、反復数をそろえる。過去の測定は HEAD の gate ではない。

## BN254 standalone field

現行 BN254 は独立 opt-in の Fr canonical codec と G1/G2 validation のみ。Cargo feature `bn254` / 最小 profile `minimal,bn254`、Nim define `rustcryptoBn254`、archives `bn254` と `bn254_field` が対応する。標準 bundle は BN254 backend に依存しない。Groth16/PLONK/Halo2/Poseidon BN254 と関連 circuit/gadget/PRF/backend は退役済みで、legacy shim、fallback、互換 proof/artifact 変換はない。`field_profile` ID=1 は pure codec identity であり、standalone BN254 backend と同一視しない。retired ID の再利用と cross-profile decode を拒否する。移行時は新 profile で再生成し、旧 proof/root/nullifier/key/SRS を引き継がない。詳細契約は [`docs/bn254.md`](../bn254.md)、[`docs/migration-bn254-field-profiles.md`](../migration-bn254-field-profiles.md)、ADR-0111/0114/0130/0131。

## Plonky3 AIR

- Application AIR は experimental。profile/revision、manifest、descriptor、transcript binding を一体として照合し、retired identity を再利用しない。external AIR の source/revision provenance と意味的健全性は consumer の責任。
- Goldilocks canonical field element は整数全域を表現しない。u64/u128 の range、carry/borrow、canonicality が回路で拘束される範囲だけを保証する。FRI の採用のみで post-quantum safety や 128-bit security を主張しない。
- KAT と negative fixture は `tests/fixtures/` および現行 suite inventory を正とする。Browser/Web Crypto/ICP 実行の旧測定を現行保証と混同しない。
- ベンチマークの revision/profile/environment/sample provenance が揃わない値は比較せず、未測定 target は未測定のまま示す。

## Zakura / Pasta IPA

- experimental。canonical field codec、proof/instance envelope と handle の profile binding、strict params artifact validation、bounded resource admission、entropy failure の fail-closed を維持する。旧 BN254 artifact の再解釈・profile 変換はない。
- handle は process-local、最大64件。release は一度だけ有効。witness zeroization は Rust 一時コピーに限り、Nim/caller/OS/allocator/dump を含む全コピー消去は保証しない。
- verify-only profile では `create_proof` / `keygen_pk` の除去を local symbol closure policy で検証する。これは第三者バイナリ監査ではない。
- 永続 VK/PK artifact は production-blocked。`vk_digest` は Debug 表示由来で canonical 永続 identity ではない。外部回路 descriptor/digest は consumer が独立 pin する。circuit id 4 の `domain_tag` は in-circuit constraint に含まれず認可・domain separation に使えない。
- upstream field/curve/MSM/FFT の side-channel resistance、第三者監査、独立 KAT、cross-implementation differential test は保証・完了していない。Poseidon の単一 field digest / P2 PRF 出力は generic collision bound 約127.5-bit。

## 検証と測定の provenance

Native/WASI/Bare の実行範囲と Rust 内部 gate は [`testing.md`](testing.md) および [`capabilities.md`](capabilities.md) に従う。Bare Wasm は final link/static validation までで実行しない。性能 JSONL は CI benchmark runner の入力・出力として保持し、手編集・削除しない。数値を報告するときは JSONL の対象 revision、環境、profile、単位、母数を併記し、再実行していない値を現行 PASS と表現しない。

## 参照

- 設計判断: [ADR-0091](../adr/ADR-0091-plonky3.md)、[ADR-0105](../adr/ADR-0105-zakura.md)、[ADR-0110](../adr/ADR-0110-groth16-bls12381.md)、[ADR-0111](../adr/ADR-0111-bn254-field-only-and-hash-profiles.md)、[ADR-0114](../adr/ADR-0114-migration-priority.md)、[ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md)。統合済み判断の旧本文は [基準 commit の ADR directory](https://github.com/dumblepy/nim-rustcrypto/tree/129c1ddc1e2452efe2ff759bfdbbc36b8484af47/docs/adr) に固定する。
- 実装: `rustcrypto-ffi/src/groth16_bls12381*`, `rustcrypto-ffi/src/plonky3/`, `rustcrypto-ffi/src/zakura/`
- 機械検査: `ci/test_zakura_verifyonly.sh`, `ci/wasm/verify_only_policy.py`, `tests/inventory/`
