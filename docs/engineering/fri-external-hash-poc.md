# FRI 外部ハッシュ分離 PoC（#123 H4）調査レポート

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


- 状態: **research BLOCKED（設計・調査のみ。コード変更なし）**
- 日付: 2026-12-10
- 対象 HEAD: `d44f2c348607f07e69f1f94812bd60fc3f49278e`
- 関連 ADR: [ADR-0112](../adr/ADR-0112-fri-external-hash-separation.md)
- 関連ブランチルール: H4「FRI のリスク分散 PoC（baseline を壊さない）」

## 0. 判定サマリ

**H4 は research BLOCKED とする。** 既存の
`HidingFriPcs + MerkleTreeHidingMmcs + DuplexChallenger(Poseidon2 Goldilocks width 12)`
baseline は変更しない。外部 PCS Merkle / Fiat–Shamir を SHA-256 / Keccak に
分離するための upstream 部品は p3 0.8.0 に存在するが、**この profile
（Goldilocks 64-bit、HidingFriPcs、byte digest MMCS、uni-STARK）で検証済みの
adapter は存在しない**。したがって、独自 hash/challenger/MMCS の実装や
baseline への差し込みは行わない。

判定理由:

1. upstream の `SerializingChallenger64`、`SerializingHasher`、
   `MerkleTreeHidingMmcs`、`p3-sha256`、`p3-keccak` は個別には存在する。
2. しかし upstream の `HidingFriPcs` と byte digest MMCS の組合せテストは
   BabyBear（32-bit）＋Keccak の `p3-uni-stark` test だけで、Goldilocks
   （64-bit）＋`SerializingChallenger64` の end-to-end 検証はない。
3. 現行 codec / envelope / descriptor は commitment digest を
   `[Goldilocks; 4]`、salt を `[Goldilocks; 4]` として型で固定しており、
   `[u8; 32]` digest への変更は proof body の非互換変更になる。
4. transcript の domain separation / framing / hash-to-field sampling は
   upstream が用途非依存の部品を提供するだけで、この profile の仕様は未定義。
5. したがって、hash を差し替えるだけでは採否判断できず、proof size・
   security・WASM/ICP 実測・独立監査も未実施である。

## 1. baseline の正確な棚卸し

以下の値はすべてコード上の実値である。**この調査で再測定した性能値ではない。**

### 1.1 PCS / ハッシュ構成

| 項目 | 実値 | 根拠 |
|---|---|---|
| PCS | `HidingFriPcs<Val, Radix2Dit, HidingValMmcs, HidingChallengeMmcs, StdRng>` | `rustcrypto-ffi/src/plonky3/config.rs:42` |
| trace/FRI commitment MMCS | `MerkleTreeHidingMmcs` | `config.rs:29-38` |
| MMCS leaf hash | `PaddingFreeSponge<Perm, STATE_WIDTH=12, RATE=8, DIGEST_ELEMS=4>` | `config.rs:27` |
| MMCS compression | `TruncatedPermutation<Perm, 2, 4, 12>` | `config.rs:28` |
| MMCS arity / digest / salt | `N=2`、`DIGEST_ELEMS=4`、`SALT_ELEMS=4` | `config.rs:35-37` |
| MMCS cap height | `0`（root 1 個） | `profile.rs:56` |
| challenge MMCS | `ExtensionMmcs<Val, Challenge, HidingValMmcs>` | `config.rs:39` |
| Fiat–Shamir | `DuplexChallenger<Val, Perm, STATE_WIDTH=12, RATE=8>` | `config.rs:40` |
| permutation | upstream `p3_goldilocks::default_goldilocks_poseidon2_12()` / `Poseidon2Goldilocks<12>` | `rustcrypto-ffi/src/plonky3/hash.rs:8-22` |
| DFT | `Radix2Dit<Val>`（scalar） | `config.rs:41` |
| base field | Goldilocks `p = 2^64 - 2^32 + 1` | `profile.rs:15-16`、`profile.rs:73-84` |
| challenge field | degree-5 binomial extension（320-bit） | `profile.rs:17-20` |
| Poseidon2 width/rate/capacity | 12 / 8 / 4 | `profile.rs:22-25` |
| rounds | external 8 + internal 22 = 30、state 31、hash columns 372 | `profile.rs:30-37` |
| application digest | 4 Goldilocks = 32 bytes（256-bit） | `profile.rs:26-28` |
| RNG | prover は `SysRng` から PCS/MMCS 用の独立 `StdRng`。失敗は `None` | `config.rs:96-112` |
| verifier RNG | 固定 seed（未使用）。entropy 不要 | `config.rs:152-166` |

注意: **PCS の leaf hash と application の in-circuit hash は別物**である。

- PCS leaf/MMCS は `PaddingFreeSponge` + `TruncatedPermutation`。
- application の note/root 等に使う hash は `Pad10Sponge` と domain increment
  （`application_hash.rs:1-58`、`application_hash.rs:451-482`）。
- 回路内 Poseidon2 制約は `poseidon2_constraints.rs:68-144` が所有する。
- H4 の「回路内 Poseidon2 は維持」は、この application hash と AIR 制約を
  維持し、PCS Merkle / FS だけを別 profile で分離する意味である。

### 1.2 FRI / hiding / limits

| 項目 | 実値 | 根拠 |
|---|---|---|
| `FRI_LOG_BLOWUP` | 5（blowup 32） | `profile.rs:43` |
| `FRI_LOG_FINAL_POLY_LEN` | 0 | `profile.rs:44` |
| `FRI_MAX_LOG_ARITY` | 1（binary folding、arity 2） | `profile.rs:45` |
| `FRI_NUM_QUERIES` | 48 | `profile.rs:46` |
| batch PoW | 16 bits | `profile.rs:47` |
| commit-phase PoW | 0 bits | `profile.rs:48` |
| query PoW | 16 bits | `profile.rs:49` |
| OOD PoW | 16 bits | `profile.rs:50` |
| hiding random codewords | 5（= challenge degree） | `profile.rs:51-52` |
| per-leaf salt | 4 Goldilocks = 256 bits | `profile.rs:53-54` |
| `MIN_TRACE_ROWS` | 128（下限） | `profile.rs:58-62` |
| `MAX_TRACE_ROWS` | `1 << 14` = 16,384 | `profile.rs:63-65` |
| global `MAX_PROOF_BYTES` | `1 << 20` = 1 MiB | `profile.rs:67-69` |
| per-AIR proof cap | `AirLimits.max_proof_bytes`。`(62..=1 MiB]` を検証 | `descriptor.rs:237-246` |
| `MAX_WITNESS_BYTES` | `1 << 16` = 64 KiB | `profile.rs:70-71` |

`MIN_TRACE_ROWS=128` は**最小値**であり、登録 AIR は 128〜16,384 rows を
取り得る。現行 example の trace は 128 rows だが、ライブラリが全 AIR を
128 rows に固定しているわけではない（`engine.rs:107-125`、
`descriptor.rs:210-229`）。

### 1.3 transcript / wire / descriptor

| 項目 | 実値 | 根拠 |
|---|---|---|
| application profile | `0x5033_0003` / revision `1` | `descriptor.rs:22-28` |
| proof magic | `RCP3PRF2` | `application.rs:29` |
| public magic | `RCP3PUB2` | `application.rs:30` |
| envelope header | 62 bytes、version 2 | `descriptor.rs:29`、`application.rs:154-165` |
| descriptor manifest magic | `RCP3AIR2` | `descriptor.rs:31` |
| descriptor digest | `SHA-256(manifest)` | `descriptor.rs:309-321` |
| transcript への descriptor 束縛 | magic 8 bytes を 1 field として observe し、digest 32 bytes を 16 個の u16 LE として observe | `config.rs:142-148` |
| application の公開 AIR 束縛 | `AirKey { profile_id, profile_revision, air_id, air_revision, descriptor_digest }` | `descriptor.rs:47-54`、`descriptor.rs:313-321` |
| proof body | p3 0.8.0 の固定 bincode body を checked reader で decode | `codec.rs:1-14`、`codec.rs:130-242` |
| commitment digest 型 | `MerkleCap<Val, [Val; DIGEST_ELEMS]>`（4 Goldilocks） | `codec.rs:95-100` |
| salt 型 | `Vec<Vec<Vec<Val>>>`（query × matrix × 4 Goldilocks） | `codec.rs:98`、`codec.rs:357-360` |
| sibling hash 型 | `[Val; DIGEST_ELEMS]` | `codec.rs:97`、`codec.rs:369-373` |
| body 末尾 | `degree_bits`、`ood_pow_witness`、trailing bytes 拒否 | `codec.rs:227-241` |

application の proof/public は descriptor の exact public count と
`max_proof_bytes` に束縛される（`descriptor.rs:195-248`、
`application.rs:145-200`）。legacy v1（`0x50330001` / 1）は独立 crate
所有であり、本調査の対象外である（`docs/plonky3.md:19-48`）。

### 1.4 security 計算の入力

| 項目 | 実値 / 扱い | 根拠 |
|---|---|---|
| proven security の challenge modulus | application は `CHALLENGE_FIELD_BITS - 1 = 319` | `application.rs:110` |
| collision cap | application は 127 bits | `application.rs:111-112` |
| proven floor | application は 127 bits | `application.rs:113-116` |
| profile security report | `CHALLENGE_FIELD_BITS=320`、collision 128 bits | `security.rs:49-58` |
| conservative constraints | 1024 | `security.rs:18-20` |
| max constraint degree | 7（x^7 S-box） | `security.rs:21-22` |
| quotient chunks | `(7-1).next_power_of_two() * 2 = 8` | `security.rs:24-28` |
| degree bits | `MIN_TRACE_ROWS.trailing_zeros() + 1 = 8` | `security.rs:72-84` |
| batched openings | `num_batched_openings(width, trace_next, 0, false, 8, 5, hiding(5))` | `security.rs:39-48` |
| grinding sites | OOD 16、batch 16、lookup 0 | `security.rs:59-63`、`engine.rs:189-193` |
| lookup | 本 engine の登録 AIR は lookup を使わない（lookup challenge 0） | `engine.rs:189-193` |

`security.rs` の report は「モデル内の proven analysis」であり、hash 関数
（Poseidon2/SHA-256/Keccak）の collision/preimage を個別に評価するものでは
ない。外部ハッシュ化では、この report の入力（collision cap、challenge
field、AIR shape）を**新しい profile として再評価**する必要がある。

### 1.5 実測と記載の区別

- 上表の数値はコード定数・コードの検査値であり、本調査で再測定した
  性能値ではない。
- `docs/plonky3.md:323-340` の proof size（native 371,295〜904,503 bytes）は
  過去の記録であり、本レポートでは再測していない。
- native/browser/IC の proof size、時間、memory、instructions、cycles は
  本調査では **NOT MEASURED**。
- 独立監査、full-ZK 評価、union bound 評価は **NOT DONE**。

## 2. 外部 PCS Merkle / Fiat–Shamir を分離する場合の論点

| 論点 | baseline の現状 | 分離時に必要なこと | 主なリスク |
|---|---|---|---|
| hash-to-field sampling | `DuplexChallenger` が Poseidon2 rate から base field サンプルを取得 | 外部 hash の bytes から field への sampling を profile として固定。rejection の有無、消費 bytes、challenge 次元を仕様化 | 分布・transcript 長・再現性の変化。実装ごとの modulo bias |
| transcript framing / domain separation | 基本は protocol 順序のみ。application は descriptor magic + 16×u16 を observe（`config.rs:142-148`） | profile/version/AIR/descriptor/PCS hash を明示的に domain-separated に absorb。長さ・型・順序を固定 | 別 profile/proof の transcript 混同、length-extension 的曖昧性 |
| challenge extension | `BinomialExtensionField<Goldilocks, 5>`。`DuplexChallenger` が 5 係数を生成 | 外部 hash から 5 係数を生成する方法を固定。`SerializingChallenger64` は各係数を rejection sampling する | FRI の challenge 分布変化。sampling のバイアス・消費量 |
| commitment digest encoding | `[Goldilocks; 4]` を bincode で格納（`codec.rs:95-100`） | SHA-256/Keccak の 32 bytes を**単純に 4 Goldilocks へ写像しない**。`[u8; 32]` のまま型付けするか、注入的な別表現を定義 | 非注入な再解釈・non-canonical 値の混入。codec の全面変更 |
| hiding random codewords | 5 codewords（challenge degree と一致） | 5 以上を維持。外部 hash 化を理由に減らさない | ZK/hiding の後退。FRI masking の不足 |
| per-leaf salt / entropy | 4 Goldilocks（256-bit）/ leaf。PCS と MMCS は独立 RNG | 同じ salt 長以上を維持。salt を外部 hash の入力に含める。entropy 失敗は fail closed | 固定 seed fallback、salt 再利用、低 entropy |
| query / grinding | 48 queries、blowup 5、batch/query/OOD 16 bits、commit 0 | 同じ security target を維持。外部 challenger の `GrindingChallenger` witness 型と codec の witness 表現を一致させる | PoW の取りこぼし、transcript 不一致、security の暗黙低下 |
| AIR dimensions | width は descriptor 依存。height は 128〜16,384。constraints/degree/quotient は registration が検査 | 同じ AIR で `p3-security` を再評価。actual width/height/degree/quotient/lookup を記録 | 過小な conservative 値、AIR ごとの差の無視 |
| multi-instance / 再利用 | `HidingFriPcs` の prover data は 1 回しか open できない（clone 含む）。config は clone で RNG を fork | proof ごとに新しい prover randomness と challenger。verifier は descriptor 束縛を再計算 | prover data の再利用、mask の再利用、cross-instance 混同 |
| hash collision cap | PCS commitment は 4 Goldilocks = 256-bit digest。generic collision は約 128-bit（`p^4` は厳密には `2^256` 未満）。application gate は保守的に 127 | SHA-256/Keccak は 256-bit output で約 128-bit collision。ただし総合 security は別評価 | 「hash を変えたので安全」という誤断。union bound/multi-target 未評価 |
| proof envelope / profile / descriptor | `0x50330003/1`、`RCP3PRF2`/`RCP3PUB2`、`RCP3AIR2`、62-byte header | 新 profile id/revision、新 envelope/descriptor digest。旧 proof/VK/state を拒否 | silent fallback、旧 proof の再解釈、VK 混同 |
| proof size / performance | 過去記録は大きい（`docs/plonky3.md:330-331`） | 同一 AIR/security target で native/browser/IC を実測 | digest 長・salt・hash コストの増加。未測定のまま採用 |
| #107/#109 境界 | library は汎用 AIR framework。example/consumer が AIR を所有 | H4 を理由に wallet-owned AIR や example AIR を library へ戻さない | ライブラリへのアプリ固有 AIR 逆流 |

### 2.1 hash-to-field / transcript の具体的な差分

`SerializingChallenger64`（upstream p3 0.8.0）は、byte hash の出力を
little-endian の `u64` として読み、`value < p` になるまで rejection sampling
して Goldilocks 要素を作る。拡大体 challenge は 5 個の base field 要素を
独立に sample して構成する。`HashChallenger` は observe された byte 列を
そのまま hash し、squeeze 時に hash 出力を chain する。**domain separator、
型タグ、可変長リストの長さは自動では入らない**。このため、以下を新 profile
の仕様として固定する必要がある。

- 初期 state に profile/version/domain を入れるか
- AIR id/revision/descriptor digest を bytes としてどう absorb するか
- commitment cap、salt、opening、query index の順序と長さ
- challenge の base field 係数の sampling 方法と rejection の扱い
- grinding witness の型と absorb 方法
- proof body の digest 型（`[u8; 32]`）と codec の framing

### 2.2 commitment digest の非互換性

現行 codec は digest を `[Goldilocks; 4]` として decode する
（`codec.rs:95-100`、`codec.rs:352-373`）。SHA-256/Keccak の 32 bytes を
4 Goldilocks に写像すると、Goldilocks の modulus が `2^64` より小さいため
一部の 8-byte 列が non-canonical になり、単純な再解釈は**注入でない**。
`[u8; 32]` をそのまま commitment digest とするか、5 Goldilocks 等の
注入表現を別途定義する必要がある。これは proof body と envelope の
非互換変更であり、既存 proof と同一 profile では扱えない。

### 2.3 hiding / entropy の非交渉条件

- `HIDING_RANDOM_CODEWORDS=5` は challenge degree 5 を下回らない。
- per-leaf salt は 4 Goldilocks（256-bit）を下回らない。
- PCS と MMCS の RNG は独立である（`config.rs:102-111`）。
- entropy 取得失敗は `RandomFailed` で fail closed とし、固定 seed に
  fallback しない（`application.rs:290`）。
- 外部 hash 化で salt を削る、salt を固定する、RNG を共有する、といった
  変更は行わない。

## 3. upstream p3 0.8.0 の adapter 調査

### 3.1 存在する部品

| crate / API | 0.8.0 での状態 | 用途 | 根拠 |
|---|---|---|---|
| `p3-sha256::Sha256` | crates.io に 0.8.0 が存在。`CryptographicHasher<u8, [u8; 32]>` | SHA-256 byte hash | crates.io API / upstream `sha256/src/lib.rs` |
| `p3-sha256::Sha256Compress` | 同 0.8.0。`PseudoCompressionFunction<[u8; 32], 2>` | 2-to-1 Merkle compression | 同上 |
| `p3-keccak::Keccak256Hash` | crates.io 0.8.0。`CryptographicHasher<u8, [u8; 32]>` | Keccak-256 byte hash | `p3-keccak-0.8.0/src/lib.rs` |
| `p3-symmetric::SerializingHasher` | field 要素を canonical bytes に serialize して byte hasher へ渡す | leaf hash の field→bytes | `p3-symmetric-0.8.0/src/serializing_hasher.rs` |
| `p3-merkle-tree::MerkleTreeHidingMmcs` | `PW=u8`、`DIGEST_ELEMS=32` の byte digest を受けられる型 | hiding Merkle commitment | `p3-merkle-tree-0.8.0/src/hiding_mmcs.rs` |
| `p3-challenger::HashChallenger` | byte hash ベースの transcript | FS | `p3-challenger-0.8.0/src/hash_challenger.rs` |
| `p3-challenger::SerializingChallenger64` | `PrimeField64` 用。`FieldChallenger` / `GrindingChallenger` を実装 | Goldilocks FS | `p3-challenger-0.8.0/src/serializing_challenger.rs` |
| `p3-uni-stark` test `make_zk_config` | BabyBear + Keccak + `SerializingChallenger32` + `HidingFriPcs` の test | 32-bit の前例 | `p3-uni-stark-0.8.0/tests/fib_air.rs:158-193` |

`SerializingHasher` は `RawDataSerializable::into_byte_stream` を使い、
Goldilocks では `to_unique_u64().to_le_bytes()`（canonical LE 8 bytes）に
なる（`p3-goldilocks-0.8.0/src/goldilocks.rs:439-441`、
`p3-field-0.8.0/src/integers.rs:557-565`）。したがって field→bytes は
少なくとも canonical 表現であり、non-canonical 値の混入は起きにくい。

### 3.2 存在しない / 未検証の部分

1. **Goldilocks 64-bit の end-to-end adapter がない。**
   upstream test は BabyBear + Keccak + `SerializingChallenger32` であり、
   Goldilocks + SHA-256/Keccak + `SerializingChallenger64` +
   `HidingFriPcs` + uni-STARK の組合せテストは見当たらない。
2. **packing 幅の制約。** `MerkleTreeHidingMmcs` は
   `P::WIDTH == PW::WIDTH` を要求する。現行 config は
   `P = PW = <Goldilocks as Field>::Packing` だが、byte digest では
   `PW = u8`（WIDTH 1）になるため、`P` を scalar Goldilocks にするか、
   packed byte 用の adapter が必要になる。後者は upstream にない。
3. **transcript framing の仕様がない。** `HashChallenger` の初期 state は
   `Vec<u8>` だが、profile/domain/AIR の framing は利用者責任である。
4. **codec/envelope が未対応。** 現行 `codec.rs` は `[Val; 4]` digest を
   前提にしており、`[u8; 32]` digest 用の decode/encode は存在しない。
5. **security report の再接続がない。** `p3-security` は challenge field と
   collision cap を入力にするが、SHA-256/Keccak 固有の解析や union bound を
   与えるものではない。
6. **上流 test の再現性。** `p3-challenger` の published Cargo.toml は
   `p3-sha256` / `p3-blake3` を dev-dependency として宣言しておらず、
   crates.io の crate 単体では upstream test の一部を再現できない。
   `p3-sha256` 自体は 0.8.0 として公開されている。

### 3.3 結論

**部品は存在するが、この profile 用の「安全な adapter」は未検証である。**
型制約上は `SerializingHasher` + `MerkleTreeHidingMmcs` +
`SerializingChallenger64` の組合せが可能に見えるが、Goldilocks 64-bit の
end-to-end test/fixture がないため、安全な adapter が存在すると扱わない。
したがって H4 は research BLOCKED とし、custom hash/challenger/MMCS は
実装しない。将来の PoC でも、まず upstream の型組合せを out-of-tree の
実験 crate で検証し、baseline の library には入れない。

## 4. 候補比較

| 候補 | upstream 部品 | この profile での検証 | 必要な変更 | proof size / 性能 | 判定 |
|---|---|---|---|---|---|
| baseline: Poseidon2 MMCS + Duplex FS | 既存 | 既存テストあり | なし | 既存記録のみ。再測は NOT MEASURED | **維持** |
| 外部 Keccak-256 MMCS + Keccak FS | `p3-keccak`、`SerializingHasher`、`MerkleTreeHidingMmcs`、`SerializingChallenger64` | Goldilocks 64-bit の end-to-end なし | codec/envelope 新設、P=scalar 化、profile 新設 | NOT MEASURED | 実験候補。BLOCKED |
| 外部 SHA-256 MMCS + SHA-256 FS | `p3-sha256` 0.8.0、`SerializingHasher`、`MerkleTreeHidingMmcs`、`SerializingChallenger64` | 同上。Goldilocks の前例なし | 同上。direct dependency 追加と archive closure 更新 | NOT MEASURED | 実験候補。BLOCKED |
| hybrid（Poseidon2 MMCS + byte FS、または byte MMCS + Poseidon2 FS） | 部品の組合せ | なし | transcript と codec の部分変更。一貫した upstream profile ではない | NOT MEASURED | 非推奨。設計未検証 |
| 独自 adapter 実装 | なし | なし | 独自 crypto | 未評価 | **禁止** |

proof size は baseline の Merkle digest が 4×8=32 bytes、salt が 4×8=32
bytes であり、SHA-256/Keccak の 32-byte digest と桁が大きく変わらない
可能性はある。しかし bincode framing、leaf hashing、salts、opening の
実装差により、**実測なしに同等とは言えない**。

## 5. 未解決 blocker と再開条件

| ID | blocker | 再開条件 |
|---|---|---|
| B1 | Goldilocks + HidingFriPcs + byte MMCS + `SerializingChallenger64` の upstream 検証済み組合せがない | upstream の pinned commit/tag に end-to-end test/fixture が追加される、または out-of-tree PoC で positive/negative/tamper を再現できる |
| B2 | transcript の domain separation / framing が未定義 | profile/version/AIR/descriptor/PCS hash の byte framing を仕様化し、KAT を固定する |
| B3 | 32-byte digest の codec 表現が未定義 | `[u8; 32]` を直接保持する codec を設計し、non-canonical/trailing/length 検査を定義する |
| B4 | envelope/profile/descriptor の非互換化 | 新 profile id/revision、新 magic/version、descriptor digest を固定し、旧 proof/VK/state の拒否テストを追加する |
| B5 | hiding/salt/entropy の再評価 | 5 codewords、4 salt、独立 RNG、fail-closed を維持した測定を行う |
| B6 | collision cap / union bound / hash-to-field の security 評価 | p3-security の再計算と、SHA-256/Keccak の collision/preimage、multi-target、union bound のレビューを行う |
| B7 | native/browser/IC の実測がない | 同一 AIR/security target で proof bytes、時間、memory、ICP instructions/cycles を測る |
| B8 | 独立監査がない | Gate D の独立暗号レビューを受ける |

必要な upstream 成果物:

- Plonky3 v0.8.0（または固定する後続 tag）の
  `HidingFriPcs` + byte-digest `MerkleTreeHidingMmcs` +
  `SerializingChallenger64` の integration test / fixture。
- `p3-sha256` 0.8.0（crates.io checksum
  `423c2cb2bb5e1f3ed365a78b78ac140d923eed5d66d23220db0337fdd0b439a5`）
  と `p3-keccak` 0.8.0（checksum
  `649a30fbdf0592023f0964563afc118a22c09eb7c214f87f7fd6ea9080930748`）
  の direct dependency 化と SBOM 固定。
- transcript framing / domain separation の upstream 仕様または
  明示的な profile 仕様。
- 必要な upstream commit: 上記 checksum の `p3-sha256` / `p3-keccak` 0.8.0
  公開物と、Plonky3 v0.8.0 tag の commit。tag の完全 SHA は本調査では
  取得していないため、固定時に release tag と commit SHA を記録する。
- 必要な upstream issue 番号は本調査では**特定できていない**。
  Plonky3 repository で「Goldilocks/64-bit + byte-hash HidingFriPcs」の
  integration test を追跡する issue を起票または特定する必要がある。
  未特定の番号を捏造しない。

## 6. 再現可能な調査コマンド

### 6.1 実行したコマンド

```sh
cd /application
git rev-parse HEAD
git status --short

cd /application/rustcrypto-ffi
grep -n -A3 'name = "p3-' Cargo.lock

ls ~/.cargo/registry/src/index.crates.io-*/ | grep -E '^p3-'
sed -n '1,220p' ~/.cargo/registry/src/index.crates.io-*/p3-merkle-tree-0.8.0/src/hiding_mmcs.rs
sed -n '1,220p' ~/.cargo/registry/src/index.crates.io-*/p3-challenger-0.8.0/src/hash_challenger.rs
sed -n '1,560p' ~/.cargo/registry/src/index.crates.io-*/p3-challenger-0.8.0/src/serializing_challenger.rs
sed -n '1,220p' ~/.cargo/registry/src/index.crates.io-*/p3-symmetric-0.8.0/src/serializing_hasher.rs
sed -n '100,200p' ~/.cargo/registry/src/index.crates.io-*/p3-uni-stark-0.8.0/tests/fib_air.rs
grep -rn "SerializingChallenger64" ~/.cargo/registry/src/index.crates.io-*/p3-*0.8.0
```

外部参照:

```text
https://raw.githubusercontent.com/Plonky3/Plonky3/v0.8.0/sha256/src/lib.rs
https://crates.io/api/v1/crates/p3-sha256
https://crates.io/api/v1/crates/p3-keccak
```

`Cargo.lock` では全 p3 crate が `0.8.0`、`source =
registry+https://github.com/rust-lang/crates.io-index` であることを確認した。
`p3-sha256` は直接依存ではないため lock に存在しない。`p3-keccak` は
`p3-challenger` の依存として lock に存在する。

### 6.2 実行していないコマンド（NOT MEASURED / NOT RUN）

以下は本調査では実行していない。成功として扱わない。

```sh
cd /application/rustcrypto-ffi
cargo test --locked --release --no-default-features --features plonky3,minimal --lib
cargo test --locked --release --no-default-features --features plonky3,minimal,plonky3-verify-only --lib
cargo tree --locked --no-default-features --features plonky3,minimal -e features
cargo metadata --locked --format-version 1

cd /application
bash ci/test_plonky3.sh
bash ci/test_plonky3_application.sh
bash ci/test_plonky3_framework_boundary.sh
bash ci/test_plonky3_minimal_deps.sh
```

native/browser/IC のベンチマーク、`nm` / `llvm-nm`、独立監査、
full-ZK 評価、union bound 評価も未実行である。

## 7. 検証計画（将来の experimental profile）

| 検証 | 方法 | 状態 |
|---|---|---|
| native Rust prove/verify | 新 profile の test と KAT | NOT MEASURED |
| Nim FFI | 新 profile の manifest/archive と cross-profile 拒否 | NOT MEASURED |
| browser real WASM | headless Chromium Worker。Node を browser 扱いしない | NOT MEASURED |
| ICP verify-only | PocketIC または local IC。instructions/heap/cycles | NOT MEASURED |
| positive / negative | 正しい proof、tamper、wrong public/AIR/revision/profile | NOT MEASURED |
| malformed / resource | truncated、trailing、oversize、non-canonical、overflow | NOT MEASURED |
| entropy failure | CSPRNG 失敗で `RandomFailed`、固定 seed fallback なし | NOT MEASURED |
| proof size | baseline と同一 AIR/security target で比較 | NOT MEASURED |
| security | hash-to-field、collision cap、multi-target、union bound、hiding のレビュー | NOT DONE |
| independent audit | 暗号・codec・実回路の第三者レビュー | NOT DONE |

## 8. Security / non-claims

- 本調査は**安全性が向上したとは主張しない**。
- SHA-256/Keccak への分離は、hash の衝突耐性や実装多様性の議論の候補で
  あり、proof size・ZK・soundness・WASM/ICP 実測・独立監査の代替ではない。
- baseline の `HidingFriPcs`、48 queries、blowup 5、5 random codewords、
  4 salts、grinding 16 bits を弱める提案は行わない。
- 既存 proof / VK / state を新 profile と同一視しない。旧 digest を新 field
  へ cast/reduce しない。
- 本調査は experimental であり、mainnet / 資産 custody の承認ではない。

## 9. Gate との関係

| Gate | 本 H4 との関係 |
|---|---|
| Gate A（design / legacy isolation） | baseline 不変、別 profile、#107/#109 境界維持を設計で満たす。実装は未着手 |
| Gate B（new profile / consumer / negative tests） | 新 profile の codec/envelope/cross-profile 拒否が必要。未実装・NOT MEASURED |
| Gate C（real target performance） | native/browser/IC 実測が必要。NOT MEASURED |
| Gate D（independent security review / release approval） | 独立監査が必要。NOT DONE |

A–C を満たしても D が未完なら experimental/staging のみであり、
production-ready とは表示しない。
