# Zakura Pasta Poseidon `P128Pow5T3` 独立ローカル検証（T12 / HP-3）

- 対象: `rust_crypto_ffi::zakura::circuits::poseidon_preimage_digest` と
  `PoseidonPreimageCircuit`（既存 fixed arity 2 / preimage profile）
- 関連: `docs/hash-profiles.md` HP-3、`docs/engineering/hash-profile-kat.md`、
  `docs/zakura.md`、`docs/adr/ADR-0105-zakura.md`
- 基準 fixture: `tests/fixtures/zakura/poseidon_kat.json`
- 独立参照テスト: `rustcrypto-ffi/tests/zakura_poseidon_kat.rs`
- 実行日 / 環境: 2026-12-16、Ubuntu Linux x86_64 コンテナ、
  `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)`

> **位置づけ:** 本書と fixture は **独立ローカル参照実装（independent local
> reference）** による自己生成 KAT である。第三者 KAT、第三者監査、production
> ready、実資産利用の承認ではない。`experimental` / `production-blocked` を維持する。

## 1. 固定した仕様（T12a）

### 1.1 Field / permutation

| 項目 | 固定値 |
|---|---|
| field | Pasta `Fp`（Pallas base field / Vesta scalar field） |
| modulus | `0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001` |
| encoding | canonical 32-byte big-endian、`value < p` のみ受理 |
| width `T` | 3 |
| rate | 2 |
| capacity | 1（`state[2]`） |
| rounds | `R_F = 8`（4 full + 4 full）、`R_P = 56`、合計 64 round |
| S-box | `x^5 mod p`（`pow_vartime([5])`） |
| round 順序 | full 4 → partial 56 → full 4 |
| full round | 各 `i` で `state[i] = (state[i] + rc[r][i])^5`、その後 `MDS * state` |
| partial round | 全 `i` で `state[i] += rc[r][i]`、`state[0]` のみ `^5`、その後 `MDS * state` |
| MDS | 3×3 行列（`zakura-halo2-poseidon` 4.0.0 `src/fp.rs::MDS`） |
| round constants | 64×3 = 192 個（同 `src/fp.rs::ROUND_CONSTANTS`） |

round constants / MDS は独自生成せず、pin した upstream crate source の値をそのまま
使用する。source のコメントによれば、Pasta `Fp` 用定数は
`daira/pasta-hadeshash` の
`sage generate_parameters_grain.sage 1 0 255 3 8 56 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001`
で生成されたもの、MDS は Grain LFSR の `secure_mds = 0` で得られる Cauchy matrix
である。本作業では Sage を再実行せず、upstream crate の固定 source と SHA-256 を
provenance とする（§2）。

### 1.2 `ConstantLength<2>` framing（preimage / Merkle arity 2）

upstream `halo2_poseidon::ConstantLength<2>`（`src/lib.rs`）の定義:

- capacity element: `L << 64 = 2 << 64 = 2^65`。初期状態は
  `[0, 0, 2^65]`（capacity は `state[2]`）。
- 入力 `[field0, field1]` を rate 位置 `state[0]`, `state[1]` に加算。
- padding: `k = ceil(L / rate) = ceil(2 / 2) = 1`、
  `k * rate - L = 0` なので zero padding は追加されない。
- `finish_absorbing` で rate 加算後に permutation を 1 回実行し、
  squeezing で `state[0]` を 32-byte canonical BE `Fp` として出力する。
- アプリ固有 domain tag は付加しない。`domain` は `null` として fixture に明記する。
- 中間 Merkle 圧縮も同じ `ConstantLength<2>` ordered pair
  `Poseidon(left, right)` であり、preimage profile と同じを使う。

固定 arity は 2 のみである。公開 decoder `decode_preimage` は 64 byte 以外の
witness と非 canonical な 32-byte field を拒否する。arity 1 / 3 / 4 などの
sponge / PRF はこの profile では unsupported であり、承認しない。
`gadget_circuits.rs` の note commitment / nullifier（`ConstantLength<4>` / `<3>`）は
別 circuit の statement であり、HP-3 fixed arity 2 preimage と同一視しない。

**BN254 Poseidon1 / Poseidon2（HP-1 / HP-2）とは非互換**である。field、constants、
MDS、出力 framing のいずれも異なり、digest / proof / root の変換・再利用を禁止する。

## 2. Provenance

| 項目 | 値 |
|---|---|
| crate | `zakura-halo2-poseidon` 4.0.0 |
| license | MIT OR Apache-2.0 |
| Cargo.lock checksum | `dd0834743e66872b7d4fb793eec6e04792fa4bf8820247ba2a074827dd9e081b` |
| constants / MDS source | `src/fp.rs` |
| `src/fp.rs` SHA-256 | `b19d4e50867e67af232db34f88d2bf8629d6d7ee2496458a8e37ae758772acd5` |
| `src/p128pow5t3.rs` SHA-256 | `6b7ad7eb015cda045c5e93c1ddc161aa75eb59eb4f7bf1a29a4e82683c024bb0` |
| `src/lib.rs` SHA-256 | `3a01e1f5e58c1d834fd474703213d26474351866e7014d04a52580730daf3cd7` |
| constants encoding for hash | 32-byte little-endian field element を連結: `ROUND_CONSTANTS[0..64][0..3]` row-major（192 個）→ `MDS[0..3][0..3]` row-major（9 個） |
| constants SHA-256 | `a9a13cf048dcb1fdc90989307b50514fc8454fc53853f704d4a5b395b9b98812` |

source path（このコンテナ）:
`/root/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/zakura-halo2-poseidon-4.0.0/src/fp.rs`

注意: `MDS_INV` は upstream circuit layout 用に存在するが、独立参照の hash 計算は
forward の `MDS` のみを使う。実 circuit は upstream `Pow5Chip` を使うため、
MockProver / real proof の一致で circuit 側の `MDS_INV` 利用を含めて比較している。

## 3. 独立ローカル参照実装（T12b）

### 3.1 構成

- `tests/fixtures/zakura/poseidon_kat.json` は、pinned upstream `src/fp.rs` から
  `ROUND_CONSTANTS` と `MDS` を読み、Python の任意精度整数による小さな Poseidon
  参照実装で 10 vector を計算して生成した fixture である。
- `rustcrypto-ffi/tests/zakura_poseidon_kat.rs` は fixture を読み、**テスト内に別実装**
  した 4×64-bit limb の Pasta `Fp` 演算（加算、schoolbook 乗算 + 512-bit
  bit-serial long division による mod p 還元、`x^5`、MDS）で各 vector の期待値を
  再計算する。期待値生成に `halo2_poseidon::Hash`、`halo2_gadgets::poseidon::Hash`、
  `halo2_proofs` の hash API、`poseidon_preimage_digest` は呼ばない。
- テストは埋め込み定数（テスト source に upstream から転記）の canonical encoding の
  SHA-256 が fixture の `constants_sha256` と一致することを検査し、fixture の
  `output_hex` が Rust 独立参照の結果と一致することも検査する。
- その後でのみ、公開 wrapper API `poseidon_preimage_digest`、`PoseidonPreimageCircuit`
  の `MockProver`、`decode_preimage`、k=8 の real proof roundtrip と比較する。

### 3.2 Fixture 生成コマンド

fixture は次のローカルコマンドで生成した（repo root `/application` で実行）。
既存 fixture を上書きする場合は diff を確認すること。

```sh
cd /application
UPSTREAM_FP="$(ls -d /root/.cargo/registry/src/index.crates.io-*/zakura-halo2-poseidon-4.0.0/src/fp.rs | head -n1)"
test "$(sha256sum "$UPSTREAM_FP" | cut -d' ' -f1)" = \
  "b19d4e50867e67af232db34f88d2bf8629d6d7ee2496458a8e37ae758772acd5"
python3 - "$UPSTREAM_FP" <<'PY'
import hashlib
import json
import pathlib
import re
import sys

source = pathlib.Path(sys.argv[1]).read_text()
blocks = re.findall(r"pallas::Base::from_raw\(\[(.*?)\]\)", source, re.S)
vals = [
    [int(x.replace("_", ""), 16) for x in re.findall(r"0x[0-9a-fA-F_]+", b)]
    for b in blocks
]
assert len(vals) == 210  # 64*3 round constants + 3*3 MDS + 3*3 MDS_INV

def le(v):
    return sum(x << (64 * i) for i, x in enumerate(v))

rc = [[le(vals[r * 3 + i]) for i in range(3)] for r in range(64)]
mds = [[le(vals[192 + i * 3 + j]) for j in range(3)] for i in range(3)]
MOD = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001
assert all(0 <= x < MOD for row in rc for x in row)
assert all(0 <= x < MOD for row in mds for x in row)

def sbox(x):
    return pow(x, 5, MOD)

def permute(state):
    s = list(state)
    for r in range(4):
        s = [sbox(s[i] + rc[r][i]) % MOD for i in range(3)]
        s = [sum(mds[i][j] * s[j] for j in range(3)) % MOD for i in range(3)]
    for r in range(4, 60):
        s = [(s[i] + rc[r][i]) % MOD for i in range(3)]
        s[0] = sbox(s[0])
        s = [sum(mds[i][j] * s[j] for j in range(3)) % MOD for i in range(3)]
    for r in range(60, 64):
        s = [sbox(s[i] + rc[r][i]) % MOD for i in range(3)]
        s = [sum(mds[i][j] * s[j] for j in range(3)) % MOD for i in range(3)]
    return s

def hash2(a, b):
    assert 0 <= a < MOD and 0 <= b < MOD
    # ConstantLength<2>: capacity = 2 << 64, rate 2, no extra padding.
    return permute([a, b, (2 << 64) % MOD])[0]

raw = (
    b"".join(x.to_bytes(32, "little") for row in rc for x in row)
    + b"".join(x.to_bytes(32, "little") for row in mds for x in row)
)
constants_sha256 = hashlib.sha256(raw).hexdigest()
assert constants_sha256 == "a9a13cf048dcb1fdc90989307b50514fc8454fc53853f704d4a5b395b9b98812"

cases = [
    ("zero_zero", 0, 0),
    ("zero_one", 0, 1),
    ("one_zero", 1, 0),
    ("max_zero", MOD - 1, 0),
    ("zero_max", 0, MOD - 1),
    ("max_max", MOD - 1, MOD - 1),
    ("seven_eleven", 7, 11),
    ("eleven_seven", 11, 7),
    ("one_max", 1, MOD - 1),
    ("max_one", MOD - 1, 1),
]
vectors = [
    {
        "name": name,
        "input_hex": (a.to_bytes(32, "big") + b.to_bytes(32, "big")).hex(),
        "output_hex": hash2(a, b).to_bytes(32, "big").hex(),
    }
    for name, a, b in cases
]

fixture = {
    "schema": "zakura-poseidon-kat-v1",
    "status": "independent-local-reference-kat-not-third-party-kat-or-audit",
    "hash_profile": "HP-3",
    "profile_id": 3,
    "revision": 1,
    "field": "pasta_fp",
    "field_modulus_hex": "40000000000000000000000000000000224698fc094cf91b992d30ed00000001",
    "encoding": "be32",
    "domain": None,
    "arity": 2,
    "width": 3,
    "rate": 2,
    "capacity": 1,
    "full_rounds": 8,
    "partial_rounds": 56,
    "sbox": "x^5",
    "sponge_framing": "ConstantLength<2>: capacity=(2<<64), rate=2 absorbs field0||field1, k*rate-L=0 padding",
    "upstream_crate": "zakura-halo2-poseidon",
    "upstream_version": "4.0.0",
    "upstream_lock_checksum": "dd0834743e66872b7d4fb793eec6e04792fa4bf8820247ba2a074827dd9e081b",
    "constants_file": "src/fp.rs",
    "constants_file_sha256": "b19d4e50867e67af232db34f88d2bf8629d6d7ee2496458a8e37ae758772acd5",
    "constants_sha256_encoding": "SHA-256 over 32-byte little-endian field elements: 64*3 ROUND_CONSTANTS row-major then 3*3 MDS row-major",
    "constants_sha256": constants_sha256,
    "generated_by": "independent local Python reference over Pasta Fp; see docs/engineering/zakura-poseidon-verification.md",
    "vectors": vectors,
}
pathlib.Path("tests/fixtures/zakura/poseidon_kat.json").write_text(
    json.dumps(fixture, indent=2) + "\n"
)
PY
```

### 3.3 Fixture vector 一覧

`input_hex` は canonical 32-byte BE field 2 個の連結（64 byte）、`output_hex` は
canonical 32-byte BE digest（32 byte）。

| name | field0 | field1 | digest |
|---|---|---|---|
| `zero_zero` | `0` | `0` | `0394521bb77c67f4c7eb0033d30084694dc531bc4ff2c2271ec2c6ce8359517a` |
| `zero_one` | `0` | `1` | `062ff1c32bb0ef109d6a1bc9399a083eed83c2a7fb54cdbe389d32a011d75883` |
| `one_zero` | `1` | `0` | `05b9e9097a0bf33675b7b5304e2481bed23a8bdb02f64cb755b6a0090ca4d906` |
| `max_zero` | `p-1` | `0` | `25bf38ae3ee873df7e659f90f3ad8a9ae499ff5597d91e88f69682fb6ce865c5` |
| `zero_max` | `0` | `p-1` | `038b9d789d8a656f8de3ff8a0d035fbaa07830df9c90bbe0f6187c314855a56f` |
| `max_max` | `p-1` | `p-1` | `296560dc980c78c983ae9642902ae66032c128c42088d3b04f0fb16c3e4fcb68` |
| `seven_eleven` | `7` | `11` | `2ab13384fc8c02a82fcbbeed34b46d6f0adfea600cdff0ddb84fa1b4002eb79d` |
| `eleven_seven` | `11` | `7` | `219c2dc38e77dbd9dcbb2a8966a8dba239e153c2c9980452d286255eeebbd47f` |
| `one_max` | `1` | `p-1` | `3283d9f386e899a2d87403794c0ce2cbc2f2211415a411cbd1f8da95822732e4` |
| `max_one` | `p-1` | `1` | `14d434922a21f30967a9dd02da6af22ee5159af8b6402023b8a1cbd032816b57` |

補助照合: `zero_one` の digest は pinned upstream crate
`zakura-halo2-poseidon` 4.0.0 `src/test_vectors.rs::fp::hash()[0]` に埋め込まれた
little-endian vector（`8358...2f06`）の canonical BE 反転と一致する。これは
upstream crate 内の既存 fixture との照合であり、第三者監査・第三者 KAT の主張ではない。

## 4. 検証内容と結果（T12c）

実施コマンド:

```sh
cd /application/rustcrypto-ffi
cargo test --locked --release --no-default-features --features zakura \
  --test zakura_poseidon_kat
cargo test --locked --release --no-default-features --features zakura \
  --lib zakura::circuits::tests
```

結果:

- `zakura_poseidon_kat`: **6 passed / 0 failed**
  1. `fixture_metadata_and_constants_provenance`: fixture metadata、modulus、
     upstream checksum、`src/fp.rs` SHA、埋め込み定数 hash の一致。
  2. `independent_reference_matches_fixture_wrapper_and_mock_prover`: 10 vector 全件で
     独立参照 = fixture = 公開 wrapper = `MockProver` 正例。wrong digest instance、
     secret preimage を public instance にした場合を拒否。public instance は 1 列 1 値
     digest のみで secret を含まないことを確認。`decode_preimage` 経由の
     assigned witness も一致。
  3. `order_swap_and_length_domain_framing_change_digest`: `(7,11)` と `(11,7)` の
     digest 差分、正しい capacity `2<<64` と誤った capacity tag `1<<64` / capacity 0
     の差分を独立参照で確認。
  4. `noncanonical_and_wrong_arity_inputs_reject`: `p`、`p+1`、全 `0xff` を
     `decode_field` / `decode_preimage` が `InvalidFieldElement` で拒否。
     `decode_field` の 31/33 byte、`decode_preimage` の
     0/1/31/32/33/63/65/95/96/97/128 byte（arity != 2 を含む）を
     `InvalidLength` で拒否。
  5. `independent_reference_matches_pinned_upstream_embedded_vector`: `(0,1)` の
     独立参照と wrapper が pinned upstream crate 埋め込み vector と一致。
  6. `real_proof_roundtrip_binds_independent_expected_digest`: k=8 で
     prepare → prove → verify → pinned verify が独立期待 digest の instance に対して
     成功。期待 digest を変更した instance、および secret 変更 witness は検証失敗。
- `zakura::circuits::tests`: **19 passed / 0 failed**（既存回路 regression なし）。

## 5. 制限・非主張

- **第三者 KAT / 監査ではない。** fixture と Rust 参照実装は本作業内で作成した
  自己生成の独立ローカル参照 KAT である。暗号学的安全性の証明、第三者実装との
  differential test、外部監査、production 承認を主張しない。
- **定数 source は production と同一。** 定数 / MDS は pinned upstream
  `zakura-halo2-poseidon` 4.0.0 から取得し、別の Sage / Grain 実装で再生成した
  ものではない。定数値そのものの誤りや upstream との共有バグを独立に排除する
  ものではない（source / checksum / SHA / constants hash の provenance を固定する）。
- **arity は 2 のみ。** この profile の公開 API / circuit は
  `ConstantLength<2>` のみで、arity 0 / 1 / 3 以上、可変長 sponge、PRF、
  `ConstantLength<3>` / `<4>` の note/nullifier 回路は対象外かつ未承認。
- **BN254 非互換。** BN254 Poseidon1 / Poseidon2（HP-1 / HP-2）の digest とは
  一致せず、変換・再利用・fallback を行わない。
- **Nim 共通 S1/S2 suite へ反映済み。** 統合時に `tests/algorithm/test_zakura.nim` の
  Poseidon preimage 既存テストへ `poseidon_kat.json` の 10 vectors を staticRead/parseJson で
  追加し、`Zakura.poseidonPreimageDigest` の独立 KAT、非対応 arity と非canonical 入力の拒否を
  同一 Nim source で検証するようにした。Native (`-d:rustcryptoZakura`) と WASI
  (`tests/wasi/zakura_suite.nim`) の共通 suite 12 cases が PASS している。
- **実行 target。** KAT は Native Rust integration test、Native Nim 共通 suite、WASI 共通 Nim suite で実行済み。
  Bare Wasm は build/link 検証のみで実行しない。性能・側チャネル・constant-time・メモリ消去の主張はない。
- fixture の `constants_sha256` は forward hash に使う `ROUND_CONSTANTS` と `MDS`
  のみを対象とし、`MDS_INV` は含まない。

## 6. T20c / Issue #123 承認範囲の明確化（2026-12-16）

- 本ドキュメントの独立ローカル参照 KAT は **Pasta Poseidon `P128Pow5T3`
  `ConstantLength<2>`（arity 2）のみ**を対象・承認範囲とする。これは自己生成の
  independent local reference KAT であり、第三者 KAT、第三者監査、production 承認ではない。
- 既存 note commitment（ID9）と nullifier（ID10）の回路はそれぞれ
  `ConstantLength<4>` / `ConstantLength<3>` の別 circuit statement を持つ
  **別 profile / experimental** の部品であり、本 arity 2 KAT の承認範囲に含まれない。
  外部回路の PRF（`0x2_0003` / `0x2_0004` 等の keyed sponge）も**別 profile / experimental**
  であり、arity 2 preimage の検証を他 arity・他 profile・PRF の承認として扱わない。
- Issue #123 の field/hash 契約を参照し、文書整合（T20）で新しい hash API を追加したり、
  既存 circuit の意味・arity/domain/framing・wire を変更したりしない。既存の 12 built-in
  回路と external example の statement は不変である。
- 既存の注意も維持する: BN254 Poseidon1/Poseidon2 とは非互換、定数 source は production と
  同一 upstream 4.0.0、定数を Sage/Grain で独立再生成したものではない、MockProver/real proof と
  Native/WASI Nim suite の一致はローカル検証範囲にとどまる。
