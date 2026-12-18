# BLS12-381 hash-dependent gadget evidence（#124 / H0 の履歴）

> **0.4.0 breaking cutover（#129、2026-12-18）追記 — Historical / superseded:**
> 本書は BLS12-381 hash gadget evidence 記録 である。本文中の BN254 `bn254-legacy` / `bn254-field-only`、
> `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly`、旧 modules / C ABI / archives /
> fixtures / test counts、"BN254 legacy remains" 等の記述は、0.4.0 で退役 backend が
> 完全削除されたため現行仕様ではない。現行契約・実行結果は
> [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md) /
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) と
> [v0.4.0 release notes](../releases/v0.4.0.md) を参照する。

> 2026-12-11: 本文の BLOCKED / NOT MEASURED は H0 時点の実績であり、現行の開発停止条件ではない。[ADR-0115](../adr/ADR-0115-bls12381-hash-profile-review.md) の包括承認により H1–H6 は実装可能。未実行のテスト結果を PASS に変更しない。
>
> **0.4.0 Stage C 注記:** 本文の default `full`（327 passed 等）は当時の履歴値。
> 現行 0.4.0 の `full` は BN254 を含まず、Stage C の実装・検証は
> [migration-priority-evidence.md](migration-priority-evidence.md) §4h を参照する。

対象: Branch 124（Groth16/BLS12-381 の Poseidon / Merkle32 / PRF gadget 移植）。
本ファイルは、#123 の採否結果を受けて Branch 124 を **blocked / 条件付き不採用** と
判断した根拠と、fail-closed 挙動の再現可能な検証結果を記録する。

設計判断は [ADR-0113](../adr/ADR-0113-bls12381-hash-gadget-blocked.md) を参照する。
本ファイルは監査・性能・production 承認の記録ではない。実行していない検証を
PASS と表示しない。

## 1. 固定した基準

| 項目 | 値 |
|---|---|
| 日付 | 2026-12-10 |
| HEAD | `0e21e66035b5c6fce11642516c94cf9d56a77ef8` |
| #123 基準 | `0e21e66`（ADR-0111、HP-5 は unsupported） |
| #119 基準 | `d44f2c348607f07e69f1f94812bd60fc3f49278e`（ADR-0110、`RCCIRB1` revision 1） |
| Rust | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` |
| Nim | `Nim Compiler Version 2.2.12 [Linux: amd64]` |
| OS / arch | `Linux 7.0.0-42-generic x86_64` |
| 対象 feature | `groth16-bls12381` / `groth16-bls12381-prover` |

## 2. H0 dependency evidence

| 入力成果物 | 確認結果 | 判定 |
|---|---|---|
| FieldProfile | BLS12-381 `Fr`、32B big-endian canonical、field profile ID 3。modulus `0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001` | **available** |
| HashProfile | [docs/hash-profiles.md](../hash-profiles.md) の HP-5 は **unsupported**。reviewed upstream parameter set と対応 gadget がない | **NOT APPROVED** |
| Domain / PRF contract | BLS12-381 `Fr` 用の内部 domain、用途別 domain、keyed construction の承認仕様がない | **NOT DEFINED** |
| Gadget | 同一 field / parameter set の upstream R1CS gadget / 再利用可能 interface がない | **NONE** |
| KAT | BLS12-381 hash の profile / revision / canonical hex / 出典 / cross-target vector がない | **NONE** |
| Security | collision / preimage / PRF の区別、generic output bound、最新解析、audit scope がない | **NONE** |
| #119 core | `RCCIRB1` revision 1 の arithmetic-only IR と Groth16/BLS12-381 profile は利用可能 | **available（hash-free）** |

結論: H1–H3 の着手条件を満たさない。ブランチルール 0 章の禁止事項
（BN254 定数移植、自作 parameter、独自 PRF、別 field emulation、無断の
Poseidon2 / SHA / Keccak 置換）に該当するため、hash 実装を行わない。

## 3. fail-closed の実装箇所

| 層 | 挙動 |
|---|---|
| Rust circuit IR | `rustcrypto-ffi/src/groth16_circuit.rs` の `push` が tag 4（Poseidon）を `RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE`（27）で拒否する。`from_bytes` も同じ `push` を通るため、生の `RCCIRB1` bytes に tag 4 を入れても 27 になる |
| Rust builder | `Circuit::poseidon` / `Circuit::merkle_root` / `Circuit::prf` は 27 を返す |
| Rust C ABI | `rustcrypto_groth16_bls12381_setup` は回路 bytes を `Circuit::from_bytes` で解析してから setup する。hash opcode を含む定義は鍵生成前に 27 で停止する |
| Nim builder | `src/rustcrypto/algorithm/groth16_bls12381_prover.nim` の `poseidon` / `merkleRoot` / `prf` は `ValueError` を送出する。失敗した呼び出しは `operations` を変更しない |
| BN254 fallback | なし。旧 `RCCIR01` magic は `RCCIRB1` reader で `RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA`（25）になり、BN254 回路へ委譲しない |
| 新 hash archive / ABI | なし。`groth16-bls12381` / `groth16-bls12381-prover` に hash root を追加していない |

## 4. 実行した検証と結果

### 4.1 Rust（BLS12-381 prover）

```sh
cd /application/rustcrypto-ffi
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --lib groth16
```

結果: **20 passed / 0 failed / 25 filtered out**（119.77s）。

新規・拡張された test:

- `groth16_circuit::tests::poseidon_and_hash_gadgets_are_explicitly_unsupported`
  - `poseidon` / `merkle_root` / `prf` → 27
  - 生 `RCCIRB1` の tag 4 → 27
  - 未知 opcode tag 7 → 25
  - 旧 `RCCIR01\0` magic → 25
- `groth16_bls12381_prover::tests::hash_bearing_definition_is_rejected_before_setup`
  - hash-free な square 定義は roundtrip 可能
  - tag 4 を 1 op 追加した定義を C ABI setup に渡すと **27**。鍵長 / VK 長は `(0, 0)` のまま
  - 旧 `RCCIR01` 定義は **25**
  - null 出力バッファ / cap 0 で panic しない

### 4.2 Rust（BLS12-381 verifier-only）

```sh
cd /application/rustcrypto-ffi
cargo test --locked --no-default-features \
  --features groth16-bls12381 --lib groth16_bls12381
```

結果: **6 passed / 0 failed / 29 filtered out**。

### 4.3 Nim（BLS12-381 prover）

```sh
cd /application
nim c -r --hints:off --warnings:off --path:src \
  tests/algorithm/test_groth16_bls12381_prover.nim
```

結果: **12 tests OK**。`hash gadgets are explicitly unsupported in profile
revision 1` を含む。この test は次を確認する。

- `poseidon` / `merkleRoot` / `prf` が `ValueError`
- 各失敗呼び出しの前後で `circuit.toBytes()` が不変（部分的な op を残さない）
- 同じ circuit で square 文を構築し、setup / prove / verify が成功する

### 4.4 archive / symbol isolation gate

```sh
cd /application
bash ci/test_groth16_bls12381.sh
```

結果: **PASS**（Linux x86_64）。summary:

- PASS: verifier-only graph excludes `ark-bn254`, `ark-r1cs-std`, and legacy
  `full` / `groth16` modules
- PASS: verifier-only archive defines `verify` and no `prove` / `setup` or legacy
  BN254 roots
- PASS: default `full` produces no Groth16/BLS12-381 archives or legacy-groth16 roots
- PASS: `wasm32-unknown-unknown` verifier and `full`+prover checks
- PASS: `wasm32-wasip1` verifier check
- PASS: Rust verifier/prover tests（no-default-features + `groth16-bls12381-prover`）
- PASS: Rust `full`+prover tests（BN254/BLS12-381 cross-reject を含む）
- PASS: Nim verifier/prover tests against the synced vendor bundle

補足: この gate は仕様どおり `full,groth16-bls12381-prover` の native / wasm
bundle を `src/rustcrypto/vendor` に同期する。追跡対象の source は変更しない。

### 4.5 旧 profile 回帰

```sh
cd /application/rustcrypto-ffi
cargo test --locked --test groth16_prover
```

結果: **6 passed / 0 failed**（38.13s）。legacy BN254 の Poseidon arity、
Merkle32 constraint budget、witness / key / encoding の拒否を含む。
legacy wire / 意味は変更していない。

### 4.6 default `full` lib 非回帰

```sh
cd /application/rustcrypto-ffi
cargo test --locked --lib
```

結果: **327 passed / 0 failed**（201.90s）。既存の default `full` surface に
回帰がないことを確認した。本変更は test 追加と文書更新のみで、production logic は
変更していない。

## 5. T01–T14 の状態

hash-dependent のケースは、承認済み BLS12-381 hash profile がないため実行できない。
適用可能な hash-free / fail-closed 部分だけを PASS とし、それ以外は BLOCKED /
NOT MEASURED とする。

| ID | 状態 | 根拠 |
|---|---|---|
| T01 | **BLOCKED** | BLS12-381 hash KAT が存在しない |
| T02 | **PARTIAL PASS** | 未知 opcode / 旧 `RCCIR01` / 非 canonical `Fr` は拒否。hash profile の arity / endian / padding は profile 未承認のため N/A |
| T03 | **BLOCKED** | hash-bearing statement の witness mutation を実行できない |
| T04 | **BLOCKED** | 承認済み node hash がない |
| T05 | **BLOCKED** | Merkle gadget / direction 拘束がない |
| T06 | **PARTIAL PASS** | forward reference / trailing bytes は既存 test で拒否。depth 0/31/33 と配列不一致は Merkle API 不在のため N/A / BLOCKED |
| T07 | **BLOCKED** | 承認済み PRF construction がない |
| T08 | **BLOCKED** | PRF gadget がない |
| T09 | **PASS（hash-free 部分）** | hash-free build は tag 4 を 27 で拒否。旧 `RCCIR01` と BN254 / BLS の profile・key mismatch は 4.1 / 4.4 で拒否 |
| T10 | **BLOCKED** | 2 Merkle32 + 2 PRF + value conservation の hash-bearing composite を構成できない |
| T11 | **PARTIAL PASS** | op count / trailing bytes / malformed の fail-closed は確認。hash 固有の cap と fuzz は N/A / NOT MEASURED |
| T12 | **PARTIAL PASS（hash-free 部分）** | entropy failure / wrong VK / tampered proof は既存 test と gate で確認。hash-bearing 部分は N/A |
| T13 | **PASS（hash-free 部分）** | verify-only symbol isolation、default `full` 非含有、wasm check は 4.4 で PASS。BLS hash の cross-runtime は N/A |
| T14 | **PASS** | legacy BN254 `groth16_prover` 6 tests と `full`+prover gate が PASS。既存 wire を変更していない |

## 6. NOT MEASURED / BLOCKED

- BLS12-381 `Fr` の Poseidon / Merkle32 / PRF KAT、constraint count、cost bound、
  prove / verify 性能。gadget 自体が存在しない。
- hash-bearing composite（2 paths + 2 PRF + value conservation）の証明・検証。
- BLS hash の native / Nim / WASM / Browser / WASI / ICP cross-runtime 実行。
- fuzz、resource exhaustion、malformed 入力の長時間試験。
- collision / preimage / PRF の独立暗号レビュー、第三者監査、Gate D。
- 本番 ceremony、鍵 provenance、production / 実資産承認。

## 7. 再開条件

[ADR-0113](../adr/ADR-0113-bls12381-hash-gadget-blocked.md) の 7 条件をすべて
満たすまで blocked を維持する。要約:

1. #123 後継 ADR が exact な hash profile を承認する。
2. 同一 field / profile の upstream R1CS gadget が存在する。
3. 独立 KAT と native / circuit equality がある。
4. collision / preimage / PRF の独立 security review がある。
5. 新 circuit IR revision / digest binding と新 setup 鍵の手順が承認される。
6. maintainer がスコープと production / staging 区分を再承認する。
7. #119 の arithmetic core が利用可能かつ互換である。

## 8. 参照

- [ADR-0113](../adr/ADR-0113-bls12381-hash-gadget-blocked.md)
- [ADR-0110](../adr/ADR-0110-groth16-bls12381.md)
- [ADR-0111](../adr/ADR-0111-bn254-field-only-and-hash-profiles.md)
- [docs/hash-profiles.md](../hash-profiles.md)
- [docs/groth16-bls12381-prover.md](../groth16-bls12381-prover.md)
- `rustcrypto-ffi/src/groth16_circuit.rs`
- `rustcrypto-ffi/src/groth16_bls12381_prover.rs`
- `src/rustcrypto/algorithm/groth16_bls12381_prover.nim`
- `tests/algorithm/test_groth16_bls12381_prover.nim`
- `ci/test_groth16_bls12381.sh`
