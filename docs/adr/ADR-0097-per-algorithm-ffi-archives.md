# ADR 0097: 方式別 Rust FFI 静的アーカイブ

## Status

Accepted。Ubuntu を主対象とする静的配布契約。

## Context

単一の巨大な静的 archive は、consumer が未使用の暗号方式までリンクし、方式ごとの
依存境界・公開 ABI・配布物を検証しにくい。一方、方式ごとに Rust crate を分割すると
依存 graph と Cargo build が複雑になり、同一依存の重複や feature unification を招く。

## Decision

Cargo の staging staticlib を一度 build し、object provenance に基づいて方式別 archive
へ分割する。配布・リンク対象は `librust_crypto_ffi_<id>.a` と共有
`librust_crypto_ffi_common.a` とする。staging archive は配布しない。

各 C ABI root はちょうど一つの方式 archive が所有する。共有 object は provenance
規則により common または各 root 所有 archive に分類し、root の重複所有・未分類 object・
想定外の重複定義を検出したら失敗する。`archives.json` と生成 manifest を方式 ID、target、
profile、checksum の登録元とし、Nim の `linkRustCryptoArchive(id)` がそれを解決する。
manifest 不一致、欠落、checksum mismatch、旧集約 archive は fail closed とする。

ELF/Wasm は section GC、macOS は dead strip を有効にする。`--whole-archive`、手動
`--passL`、重複定義許容、旧集約 archive への fallback を標準経路にしない。

## Rationale

物理 crate 分割より一回の Cargo dependency graph を維持するため、方式間で共通依存を
重複させずに済む。provenance による再構成は archive の分離を再現可能にし、方式ごとの
link closure を検査可能にする。section GC は common object に含まれる未参照コードの
取り込みを抑える。

## Consequences and constraints

- 新方式の C ABI root、object ownership、manifest entry、Nim registration を一組で追加する。
- 新方式だけをリンクする consumer で他方式 root が解決されず、既存方式にも新方式の
  symbol が混入しないことを build gate で確認する。
- Rust が確保したメモリを Nim に所有させず、ABI は C 互換型と呼び出し元所有 buffer に限る。
- build toolchain / archive identity / checksum が不明または古い場合は出荷を止める。

## References

- [Rust FFI / archive 正規契約](../ffi-low-level.md)
- [配布・manifest 契約](../release-artifacts.md)
- [Rust FFI / archive 検証契約](../ffi-low-level.md)
