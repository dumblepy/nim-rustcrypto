# Plonky3 制約カバレッジマトリクス（Branch 91）

- 対象: profile `0x50330001` revision `1`、`af78b7f` + 未コミット差分（2026-11-29）
- 対象コード: `rustcrypto-ffi/src/plonky3/{air,merkle,merkle1,gadget,uint,chain,composite,registry,codec,security,constraint_tests,codec_fuzz_tests}.rs`
- 位置づけ: **experimental 実装の内部記録**。監査済み・本番保証の資料ではない。
- `p3_air::check_constraints` を使う直接制約テストが 7 件追加された
  （`constraint_tests.rs:42`–`204`）。honest trace の通過と改竄 trace の拒否を
  `catch_unwind` で確認する。ただし負例は「対象制約を単離」しておらず、
  評価順で先に別の制約が発火する場合がある（§9.2）。

凡例:

| 記号 | 意味 |
|---|---|
| ◎ | `check_constraints` の負例テストで改竄 trace の拒否を確認（対象制約を単離したとは限らない） |
| ○ | 制約対象の trace 値・再計算をテストが直接検査する（部分検査は備考に明記） |
| △ | honest trace の `check_constraints` 通過、prove/verify、または witness 生成・prepare 時の拒否を経由した間接確認のみ |
| × | 制約を対象にしたテストがない |

**重要な前提**: `DebugConstraintBuilder` は最初に違反した制約で panic する。
したがって ◎ は「その改変が最終的に拒否される」ことの確認であり、
改変が名指しした制約が最初に発火したことまでは保証しない。単離が必要な
制約は §9.3 に残す。

---

## 1. 実装済み AIR の形状

| id | 構造体 | width | public | periodic | next-row 列 | 有効行 | 定義 |
|---:|---|---:|---:|---:|---:|---|---|
| 1 | `Poseidon2PreimageAir` | 372 | 4 | 0 | 0 | row 0 を public digest に束縛 | `air.rs:212` |
| 2 | `Merkle1Air` | 381 | 4 | 2（周期 128） | 4 | row 0–31、row 31 が root | `merkle1.rs:35` |
| 3 | `Merkle2Air` | 762 | 4 | 2（周期 128） | 8 | row 0–31、row 31 が root | `merkle.rs:56` |
| 4 | `CompositeAir` | 1476 | 8 | 2（周期 128） | 8 | Merkle row 0–31、gadget row 0 | `composite.rs:79` |
| 5 | `U128GadgetAir` | 714 | 4 | 0 | 0 | row 0 を public に束縛 | `gadget.rs:250` |
| 6 | `U64Air` | 221 | 4 | 0 | 0 | row 0 を public に束縛 | `uint.rs:638` |
| 7 | `U80Air` | 275 | 4 | 0 | 0 | row 0 を public に束縛 | `uint.rs:687` |
| 8 | `ChainAir` | 372 | 4 | 2（周期 128） | 8 | row 0–7、row 7 が public digest | `chain.rs:46` |
| 9 | `U64SubAir` | 221 | 4 | 0 | 0 | row 0 を public に束縛 | `uint.rs:738` |

- trace は全 AIR で 128 行固定（`profile.rs:75`）、committed degree 8
  （`profile.rs:77`）。`degree_bits != 8` は decode 時に拒否（`codec.rs:172`）。
- id 2 と id 3 は**別 AIR**。id 2 は 1 lane・witness 1060 bytes、id 3 は
  2 lane・witness 2120 bytes で、envelope の AIR id も別（`profile.rs:17`–`18`、
  `registry.rs:126`–`142`）。相互に relabel できない（`e2e_tests.rs:435`）。
- 登録 spec（width/public/witness 上限）は `registry.rs:117`–`202`。
- periodic 列は `merkle_periodic()`（`merkle.rs:42`、呼び出し `merkle1.rs:55`）と
  `chain_periodic()`（`chain.rs:34`）。`active` は Merkle 系では宣言のみで
  eval から参照されない（§8.1）。chain は `active` を transition gate に使う
  （`chain.rs:111`）。
- `main_next_row_columns` は Merkle1 が current 4 列（`merkle1.rs:58`）、
  Merkle2 が両 lane の current 計 8 列（`merkle.rs:78`）、Composite が同じ
  8 列（`composite.rs:101`）、Chain が next rate 8 列（`chain.rs:68`）。

### 1.1 列レイアウト

**id 1 / id 8（372 列）**: 0..12 = 入力 state、12·k..12·k+12 = round k 後
（k = 1..30）、360..372 = 最終 state（0..4 が digest）。id 8 は同じ
`HASH_COLS` を 1 row = 1 permutation として使う（`chain.rs:29`）。

**id 2（381 列）**（`merkle1.rs:25`–`31`）

| 列 | 内容 |
|---|---|
| 0..372 | hash core |
| 372..376 | `current` |
| 376..380 | `sibling` |
| 380 | `direction` |

**id 3（762 列）**（`merkle.rs:20`–`29`）

| 列 | 内容 |
|---|---|
| 0..372 | lane 0 hash core |
| 372..744 | lane 1 hash core |
| 744..748 / 748..752 / 752 | lane 0 `current` / `sibling` / `direction` |
| 753..757 / 757..761 / 761 | lane 1 `current` / `sibling` / `direction` |

**id 5（714 列）**（`gadget.rs:31`–`52`）: 0..8 `x`、8..136 `x` bits、
136..144 `b`、144..272 `b` bits、272..280 `out`、280..408 `out` bits、
408..416 `carry`、416..424 `u`、424..432 `v`、432..560 `u` bits、
560..688 `v` bits、688 `select`、689..697 `nz`、697..705 `nz_inv`、
705 `sum_inv`、706..714 canonical aux 4 値 × 2。

**id 4（1476 列）**: 0..762 = id 3 と同じ。762..1476 = id 5 と同じ
（gadget の列番号に +762、public offset は 4）（`composite.rs:27`）。

**id 6 / id 9（221 列）**（`uint.rs:44`–`65`）

| 列 | 内容 |
|---|---|
| 0..4 | `x`（id 9 では `a`）4 limb |
| 4..68 | `x` bits 4×16 |
| 68..72 | `b` 4 limb |
| 72..136 | `b` bits |
| 136..140 | `out` 4 limb |
| 140..204 | `out` bits |
| 204..208 | `carry`（id 9 では `borrow`） |
| 208..212 / 212..216 / 216 | `nz` / `nz_inv` / `sum_inv` |
| 217..219 / 219..221 | canonical aux（x、out） |

id 9 は u64 レイアウトを再利用するが、`nz`/`nz_inv`/`sum_inv` は
sub では制約されず 0 のまま（`uint.rs:754`–`781`）。

**id 7（275 列）**（`uint.rs:71`–`84`）: 0..5 `x`、5..85 `x` bits、
85..90 `b`、90..170 `b` bits、170..175 `out`、175..255 `out` bits、
255..260 `carry`、260..265 `nz`、265..270 `nz_inv`、270 `sum_inv`、
271..273 canonical aux（`x_lo`）、273..275 canonical aux（`out_lo`）。
上位 16-bit limb は bit 分解で範囲拘束される。

---

## 2. id 1: Poseidon2 preimage

制約（`air.rs:158`–`170`、`air.rs:233`–`253`）:

| # | 制約 | 種別 | 実装 | 検証 | 備考 |
|---:|---|---|---|---|---|
| 1 | 30 round の遷移等式（12 列 × 30） | 全行 | `air.rs:162` | ◎ | `constraint_tests.rs:53`–`55` が row 0 の capacity を別 domain に変えて拒否を確認。ただし `eval_hash_core` が先に発火する |
| 2 | first row の capacity = `DOMAIN_PREIMAGE` | first | `air.rs:245` | △ | 同上の改変は domain 制約も破るが、hash core が先。domain 単離の負例はない |
| 3 | first row の capacity[1..4] = 0 | first | `air.rs:246`–`248` | × | — |
| 4 | first row の最終 digest 4 limb = public | first | `air.rs:249`–`252` | ◎ | `constraint_tests.rs:49`–`51` が public[0] を改変して拒否 |
| 5 | padding 行の domain 固定 | — | **なし** | × | `DOMAIN_PADDING` で生成するが（`air.rs:263`–`267`）、AIR は強制しない |
| 6 | padding 行の入力固定 | — | **なし** | × | zero 入力で生成するが、AIR は強制しない |

- 直接負例は「public digest」と「domain 改変（hash core 経由）」の 2 点。
  `capacity[1..4]=0`、padding domain/input、round 途中の改変は未検査。
- `air.rs:279` の round 関数比較と `air.rs:288` の digest 一致は honest trace の
  直接検査として有効（○ 相当）だが、負例ではない。

## 3. id 2: Merkle path 1

制約（`merkle1.rs:96`–`130`）:

| # | 制約 | 種別 | 実装 | 検証 | 備考 |
|---:|---|---|---|---|---|
| 1 | 30 round 遷移等式 | 全行 | `merkle1.rs:97` | △ | honest な `check_constraints` 通過（`constraint_tests.rs:83`）のみ。改竄負例なし |
| 2 | `direction` が boolean | 全行 | `merkle1.rs:100` | ◎ | `constraint_tests.rs:89`–`91` が dir=2 を拒否。hash core 通過後に発火するため単離されている |
| 3 | 入力 = dir による current/sibling の入れ替え | 全行 | `merkle1.rs:103`–`110` | ○ | `merkle1.rs:265` が dir=true 行の rate 順序を直接検査 |
| 4 | capacity = `DOMAIN_MERKLE_INTERNAL`、[1..4] = 0 | 全行 | `merkle1.rs:111`–`114` | × | — |
| 5 | 次行 `current` = 当行 digest | transition（row 0–126） | `merkle1.rs:120`–`123` | △ | root 経由の間接確認のみ。行間 link の改竄負例なし |
| 6 | `last_active`（row 31）の digest = public | last（periodic） | `merkle1.rs:127`–`130` | ◎ | `constraint_tests.rs:85`–`87` が誤 root を拒否 |
| 7 | 深さ 32 の固定 | periodic `last_active` | `merkle1.rs:46`–`56` | △ | `merkle1.rs:305` が depth 31 の root 不一致と proof 失敗を確認 |
| 8 | padding 行の sibling=0 / dir=0 | — | **なし** | × | 生成は zero/false（`merkle1.rs:149`–`153`）だが AIR は強制しない |

- padding 行も hash core と transition を満たす必要がある（`merkle1.rs:141`–`143`）。
- 最終 row 127 の次行は `when_transition` の対象外（upstream 仕様）。

## 4. id 3: Merkle path 2

制約（`merkle.rs:100`–`152`、`merkle.rs:176`–`198`）:

| # | 制約 | 種別 | 実装 | 検証 | 備考 |
|---:|---|---|---|---|---|
| 1 | 両 lane の 30 round 遷移等式 | 全行 | `merkle.rs:185`–`188` | ○ | `merkle.rs:350` は row 0 lane 0 の digest のみ `compress` と比較（部分） |
| 2 | `direction` が boolean | 全行 | `merkle.rs:120` | × | id 3 の dir 改竄負例はない（id 2 の同型テストが参考） |
| 3 | 入力 = dir による current/sibling の入れ替え | 全行 | `merkle.rs:124`–`129` | △ | composite の lane 0 current 改竄で間接的に拒否（`constraint_tests.rs:201`–`203`） |
| 4 | capacity = `DOMAIN_MERKLE_INTERNAL`、[1..4] = 0 | 全行 | `merkle.rs:130`–`136` | × | — |
| 5 | 次行 `current` = 当行 digest（4 limb） | transition（row 0–126） | `merkle.rs:139`–`143` | △ | テスト名は transition を含むが（`constraint_tests.rs:95`）、実際の改変は root のみ。途中 digest の負例なし |
| 6 | `last_active`（row 31）の digest = public | last（periodic） | `merkle.rs:147`–`151` | ◎ | `constraint_tests.rs:124`–`126` が誤 root を拒否 |
| 7 | 2 lane が同一 root を持つこと | last（public 共有） | `merkle.rs:147` | △ | 同一 public への 2 束縛。`merkle.rs:338` は off-AIR helper の検査 |
| 8 | padding 行の sibling=0 / dir=0 | — | **なし** | × | 生成は zero/false（`merkle.rs:222`–`226`）だが AIR は強制しない |

- padding 行も hash core と transition を満たす必要がある（`merkle.rs:218`）。
- 最終行 row 127 の次行は `when_transition` の対象外。

## 5. id 4: composite

制約（`composite.rs:125`–`135`）:

| # | 制約 | 種別 | 実装 | 検証 | 備考 |
|---:|---|---|---|---|---|
| 1 | Merkle2 の全制約（id 3 と同一） | 全行/transition/last | `composite.rs:125` | ◎ | `constraint_tests.rs:201`–`203` が lane 0 `current` を改変。実際に発火するのは Merkle の rate select（copy）制約 |
| 2 | gadget の全制約（offset 762、public offset 4） | 全行/first | `composite.rs:126` | △ | honest な `check_constraints` 通過（`constraint_tests.rs:199`）のみ。改竄負例は gadget 単体テストに依存 |
| 3 | lane 0 の `current` = public[4..8]（gadget の x/out） | first | `composite.rs:131`–`135` | △ | 上記改変は leaf 束縛も破るが、rate select が先に発火。leaf 束縛の単離負例はない |
| 4 | root = public[0..4] | last（periodic） | `merkle.rs:147` | △ | 誤 root の composite 負例はない |
| 5 | 2 lane が同一 root | public 共有 | 同上 | △ | lane 1 の path は lane 0 と level 1..31 を共有（§8.2） |
| 6 | padding 行の gadget statement | — | 任意の有効文（x=0,b=1,out=1） | × | `gadget.rs:430`–`433`。public 束縛は row 0 のみ |

- テスト名は Merkle と gadget をまとめるが、負例は lane 0 current の 1 点のみ。

## 6. id 5: u128 gadget

制約（`gadget.rs:217`–`246`）:

| # | 制約 | 種別 | 実装 | 検証 | 備考 |
|---:|---|---|---|---|---|
| 1 | X/B/OUT/U/V の 16-bit 分解・再構成（5 系統 × 8 limb） | 全行 | `gadget.rs:226`–`230`、`85`–`104` | ◎ | `constraint_tests.rs:145`–`147` が `GADGET_OUT` limb を +1。最初に OUT の bit 再構成が発火する |
| 2 | `select` が boolean | 全行 | `gadget.rs:110` | × | — |
| 3 | `x = u + s·(v − u)`（8 limb） | 全行 | `gadget.rs:112`–`117` | △ | `e2e_tests.rs:308` が s=0/1 の両方を prove |
| 4 | `carry` が boolean | 全行 | `gadget.rs:124`–`126` | × | — |
| 5 | `carry[0] = 0` | 全行 | `gadget.rs:128` | × | — |
| 6 | limb 加算 `x+b+carry_in = out+carry_out·2^16`、最終 carry = 0 | 全行 | `gadget.rs:129`–`142` | △ | overflow は `gadget.rs:456` が **witness 生成時**に拒否。加算/carry の単離負例なし |
| 7 | `b != 0`（limb ごとの inverse + flag、flag 和の inverse） | 全行 | `gadget.rs:147`–`165` | △ | `gadget.rs:456` が b=0 を生成時に拒否。`gadget.rs:474` は b=2^64 を受理 |
| 8 | `x_lo/x_hi/out_lo/out_hi < p`（canonical u64） | 全行 | `gadget.rs:170`–`197`、`234`–`244` | △ | `gadget.rs:486` は生成時拒否。`e2e_tests.rs:338` は public/prepare で拒否 |
| 9 | first row の x/out 4 値を public に束縛 | first | `gadget.rs:199`–`213` | △ | `gadget.rs:530` は limb 値、`e2e_tests.rs:187` と誤 public 拒否。OUT limb 改変は bit 再構成が先 |
| 10 | padding 行の statement | — | 任意の有効文（x=0,b=1,out=1） | × | `gadget.rs:430`–`433`。public 束縛は row 0 のみ |

- `x_hi`/`out_hi` は canonical 検査の対象だが、u64 上限そのものの範囲制約は
  ない（canonical 性で `< p` を強制）。u64 専用 statement は id 6/9 が担う。
- テスト名は limb/carry だが、実際に単離できるのは limb 分解のみ。

## 7. id 6 / 7 / 9: u64・u80・u64 sub

制約（`uint.rs:121`–`260`、`uint.rs:658`–`781`）:

### 7.1 id 6: u64 checked add

| # | 制約 | 種別 | 実装 | 検証 | 備考 |
|---:|---|---|---|---|---|
| 1 | X/B/OUT の 4 limb × 16-bit 分解・再構成 | 全行 | `uint.rs:664`–`666`、`121`–`141` | ◎ | `constraint_tests.rs:157`–`159` が `U64_OUT` limb を +1。OUT の bit 再構成が発火 |
| 2 | `carry` が boolean | 全行 | `uint.rs:154`–`156` | × | — |
| 3 | `carry[0] = 0` | 全行 | `uint.rs:158` | × | — |
| 4 | `x+b+carry_in = out+carry_out·2^16`、最終 carry = 0 | 全行 | `uint.rs:159`–`170` | △ | `uint.rs:815` が wrapping sum を生成時に拒否。加算の単離負例なし |
| 5 | `b != 0` | 全行 | `uint.rs:668`–`670`、`206`–`229` | △ | `uint.rs:815` が b=0 を拒否 |
| 6 | `x`/`out` が canonical u64（`< p`） | 全行 | `uint.rs:671`–`672`、`233`–`260` | △ | `uint.rs:815` が `[p, 2^64)` を拒否 |
| 7 | first row の x/out と `public[1]=public[3]=0` | first | `uint.rs:674`–`682` | △ | `e2e_tests.rs:404` は public 先頭バイトのみ改変。`public[1]`/`[3]` の改変テストなし |
| 8 | padding 行の statement | — | 有効文（x=0,b=1,out=1） | × | `uint.rs:589`–`593` |

### 7.2 id 7: u80 checked add

| # | 制約 | 種別 | 実装 | 検証 | 備考 |
|---:|---|---|---|---|---|
| 1 | X/B/OUT の 5 limb × 16-bit 分解・再構成（`< 2^80`） | 全行 | `uint.rs:713`–`715`、`121`–`141` | ◎ | `constraint_tests.rs:171`–`173` が `U80_OUT` limb を +1。bit 再構成が発火 |
| 2 | `carry` が boolean | 全行 | `uint.rs:154`–`156` | × | — |
| 3 | `carry[0] = 0` | 全行 | `uint.rs:158` | × | — |
| 4 | 加算式と最終 carry 0 | 全行 | `uint.rs:159`–`170` | △ | `uint.rs:857` が和の 80-bit overflow を拒否。単離負例なし |
| 5 | `b != 0` | 全行 | `uint.rs:717`–`719` | △ | `uint.rs:857` が b=0 を拒否 |
| 6 | `x_lo`/`out_lo` が canonical u64 | 全行 | `uint.rs:720`–`721`、`233`–`260` | △ | `uint.rs:857` が低 u64 の非 canonical を拒否 |
| 7 | first row の x/out 4 値（`x_hi`/`out_hi` 含む） | first | `uint.rs:723`–`733` | △ | `e2e_tests.rs:404`。`x_hi`/`out_hi` の改変テストなし |
| 8 | padding 行の statement | — | 有効文（x=0,b=1,out=1） | × | `uint.rs:612`–`614` |

### 7.3 id 9: u64 checked sub

| # | 制約 | 種別 | 実装 | 検証 | 備考 |
|---:|---|---|---|---|---|
| 1 | A/B/OUT の 4 limb × 16-bit 分解・再構成 | 全行 | `uint.rs:764`–`766`、`121`–`141` | ◎ | `constraint_tests.rs:179`–`181` が `U64_OUT` limb を +1。bit 再構成が発火 |
| 2 | `borrow` が boolean | 全行 | `uint.rs:184`–`186` | × | — |
| 3 | `borrow[0] = 0` | 全行 | `uint.rs:188` | × | — |
| 4 | `a + borrow_out·2^16 = b + out + borrow_in`、最終 borrow 0 | 全行 | `uint.rs:189`–`201` | △ | `uint.rs:931` が underflow を生成時に拒否。単離負例なし |
| 5 | underflow 拒否 | 全行 | 同上 | △ | `uint.rs:931`（`a=0,b=1`） |
| 6 | `a`/`out` が canonical u64 | 全行 | `uint.rs:770`–`771` | △ | `uint.rs:931` が `a=p` を拒否 |
| 7 | first row の a/out と `public[1]=public[3]=0` | first | `uint.rs:773`–`781` | △ | `e2e_tests.rs:404` |
| 8 | padding 行の statement | — | 有効文（a=0,b=0,out=0） | × | `uint.rs:626`–`628` |

- `b = 0` は減算では制約されず許容される（`uint.rs:949` が helper で確認）。
- id 9 は `nz`/`nz_inv`/`sum_inv` 列を持たない制約（レイアウト上は確保）。
- u64 の canonical は「`[p, 2^64)` を拒否」する意味であり、u64 全範囲を
  許容しない。`p-1` は受理する。

## 8. id 8: secret hash chain

制約（`chain.rs:96`–`124`）:

| # | 制約 | 種別 | 実装 | 検証 | 備考 |
|---:|---|---|---|---|---|
| 1 | 30 round 遷移等式 | 全行 | `chain.rs:97` | ◎ | `constraint_tests.rs:192`–`194` が row 0 の最終 digest を +1。row 0 の hash core が発火 |
| 2 | 全行の capacity = `CHAIN_DOMAIN`、[1..4] = 0 | 全行 | `chain.rs:101`–`104` | ○ | `chain.rs:211` が全 row（padding 含む）を直接検査。domain 改竄負例はない |
| 3 | active row の次行 rate = digest と 0^4 | transition（gate = active） | `chain.rs:109`–`118` | △ | `chain.rs:190` が最終 digest を repeated `compress` と比較。行間 rate の改竄負例はない |
| 4 | `last_active`（row 7）の digest = public | last（periodic） | `chain.rs:121`–`124` | ○ | `chain.rs:190`、誤 public は `chain.rs:234`。`check_constraints` 負例はない |
| 5 | chain 長 8 の固定 | periodic `active`/`last_active` | `chain.rs:24`、`34`–`42` | △ | `chain.rs:190` は `CHAIN_LEN` を使う。短鎖の負例なし |
| 6 | padding 行も有効な hash（domain + 連鎖） | 全行 | `chain.rs:137`–`148` | ○ | `chain.rs:211` が domain を検査。hash core は △ |

- `CHAIN_DOMAIN = 6` は `chain.rs:27` のローカル定数で、`profile.rs` の
  公開 domain 定数（`profile.rs:93`–`97`）には含まれない。
- row 0 の rate は private initial state。公開されるのは 8 permutation 後の
  digest のみで、先頭 digest や arity は公開しない。

### 8.1 Merkle 系の `active` 列

`merkle_periodic()` は `active` を返すが、`eval_lane` は `periodic[1]`
（`last_active`）しか使わない（`merkle.rs:100`–`152`）。`merkle1.rs` も
同様（`merkle1.rs:127`）。`merkle.rs:118` の「periodic `active` column
bounds the depth」というコメントは現状のコードと一致しない。深さは
「row 31 でのみ root を束縛」＋「全行の transition」で実質固定されるが、
`active` を selector として使う設計ではない。P3-2 で `active` を削除するか、
padding 行の selector 制約に使うかを決める必要がある。

### 8.2 composite の lane 1 は独立 path ではない

`CompositeWitness::merkle_witness` は level 1..31 の sibling と direction を
両 lane で共有する（`composite.rs:59`–`64`）。独立性があるのは level 0 の
leaf のみ。`merkle.rs:52` の「two independent paths」という記述は composite
には当てはまらない。soundness の問題ではないが、statement の説明として
正確ではない。

### 8.3 equality / canonical helper の位置づけ

- equality は `EqualityWitness` と `equality_witness` / `equality_public`
  （`uint.rs:462`–`494`）として helper のみ実装され、AIR・registry には
  未接続。テストは `uint.rs:953`。
- canonical byte 変換は `encode_u64_canonical` / `decode_u64_canonical` /
  `encode_u80_canonical` / `decode_u80_canonical`（`uint.rs:537`–`572`）に
  あるが、registry/codec からは未使用。registry は raw u64/u80 を読み
  （`registry.rs:225`–`246`）、witness 生成時の canonical 検査に依存する。
  u64/u80 の public 値を bytes から厳密に正規化する経路は未接続。

---

## 9. テスト被覆の実態

### 9.1 テスト一覧（71 件）

| ファイル | 件数 | 主なテスト（行） |
|---|---:|---|
| `air.rs` | 2 | round 関数一致（279）、trace digest（288） |
| `merkle.rs` | 3 | 最終 row root（321）、2 lane root 不一致（338）、hash core（350） |
| `merkle1.rs` | 5 | 最終 row root（245）、direction 順序（265）、prove/verify（281）、誤 root（291）、短縮/flip（305） |
| `gadget.rs` | 6 | limb（442）、wrapping/zero b（456）、高 limb b（474）、modulus 境界（486）、u64/u80 境界（509）、trace 再構成（530） |
| `uint.rs` | 8 | limb 境界（793）、u64 拒否（815）、u80 拒否（857）、sub 拒否（931）、equality/canonical（953）、u64/u80/sub prove/verify（986/1003/1020） |
| `chain.rs` | 4 | digest 一致（190）、全行 domain（211）、prove/verify（224）、誤 public（234） |
| `composite.rs` | 3 | root/public 一致（211）、gadget leaf 束縛（222）、limb helper（232） |
| `constraint_tests.rs` | 7 | `check_constraints` の honest 通過と改竄拒否（42–204） |
| `registry.rs` | 2 | 未知 id/revision（699）、長さ先行検査（706） |
| `security.rs` | 2 | 全 AIR 128-bit（101）、field size 非主張（129） |
| `ffi.rs` | 2 | null/short buffer（244）、最大 public envelope（314） |
| `hash.rs` | 3 | 決定性/domain（70）、permutation（80）、KAT（93） |
| `e2e_tests.rs` | 13 | 全 9 AIR の roundtrip と改竄拒否。追加 AIR は 404、Merkle1/2 分離は 435 |
| `codec_fuzz_tests.rs` | 11 | header/payload/public/truncation/length/non-canonical/cross-profile/C ABI/random/構造検証/composite envelope |

### 9.2 `check_constraints` 直接テストの範囲

`constraint_tests.rs` は `passes`（`constraint_tests.rs:24`）で honest trace を
検査し、`rejects`（`constraint_tests.rs:31`）で `catch_unwind` により panic を
確認する。実際の改変と、単離して確認できる制約は以下。

| テスト | 改変 | 直接確認できる制約 | 注意 |
|---|---|---|---|
| `preimage_domain_and_public_digest_are_constrained`（42） | public[0] +1 / row 0 capacity[0] を別 domain に | public digest 束縛（#4）、hash core（#1） | domain 改変は hash core が先に発火。domain 単離ではない |
| `merkle1_direction_and_root_are_constrained`（78） | root[0] +1 / `MERKLE1_DIR` = 2 | root 束縛（#6）、direction boolean（#2） | 2 点とも単離されている |
| `merkle2_transition_and_root_are_constrained`（94） | root[1] +1 | root 束縛（#6） | テスト名と異なり transition は改変していない |
| `u128_limb_and_carry_are_constrained`（129） | `GADGET_OUT` limb +1 | OUT の 16-bit 分解・再構成（#1） | carry/加算は単離していない |
| `u64_add_and_sub_constraints_are_enforced`（150） | `U64_OUT` limb +1 | u64 OUT の 16-bit 分解（#1） | add/carry は単離していない |
| `u80_and_sub_constraints_are_enforced`（162） | `U80_OUT` / sub `U64_OUT` limb +1 | u80/sub OUT の 16-bit 分解（#1） | 加算・borrow は単離していない |
| `chain_and_composite_constraints_are_enforced`（184） | chain row 0 最終 digest +1 / composite lane 0 current +1 | chain hash core（#1）、Merkle rate select（id 4 #1） | composite の leaf=public 束縛は単離していない |

### 9.3 追加で強化可能な悪意 trace マトリクス（非ブロッキング）

| シナリオ | 対象 AIR | 現状 | 期待する拒否 |
|---|---|---|---|
| padding 行の hash core 破壊 | 1, 2, 3, 4, 8 | × | round 等式違反 |
| padding 行の domain/sibling/dir 固定 | 1, 2, 3, 4 | × | padding 規約違反（AIR 制約がないものも含む） |
| 最終 row の trace digest を改変 | 2, 3, 4 | × | public 改変テストはあるが、trace digest 自体の改変負例はない |
| `direction` を 2 にする | 3, 4 | × | id 2 では ◎、id 3/4 は未実施 |
| `select` を 2 にする | 4, 5 | × | boolean 制約違反 |
| `carry`/`borrow` を 2 にする / `carry[0]` 非 0 | 4, 5, 6, 7, 9 | × | boolean・初期値制約違反 |
| 加算・減算の途中 limb を改変 | 4, 5, 6, 7, 9 | △ | OUT limb 改変は bit 再構成が先。演算単離の負例なし |
| 途中 digest（row k<31）改変 | 2, 3, 4 | × | transition 違反 |
| 別 root を public にする | 2, 3, 4, 8 | ◎/△ | 2/3 は ◎、4/8 は未実施 |
| `b` の全 limb を 0 にする | 4, 5, 6, 7 | △（witness 生成が拒否） | non-zero 制約違反 |
| `x_lo = p` など非 canonical | 4, 5, 6, 7, 9 | △（witness 生成が拒否） | canonical 制約違反 |
| `public[1]`/`public[3]` を非 0 にする | 6, 7, 9 | × | u64 専用 public 束縛違反 |
| lane 0 leaf を public gadget 値から変える | 4 | △ | current 改変は rate select が先。leaf 束縛単離は未実施 |
| chain を短くする / 途中 rate を改変 | 8 | × | 長さ・transition 違反 |
| chain/merkle の capacity domain を変える | 1, 2, 3, 4, 8 | △/× | 1 は hash core 経由、他は未実施 |
| `main_next_row_columns` の欠落列を読む | 2, 3, 4, 8 | × | p3 の next-row 検査 |

### 9.4 ◎/○/△/× の集計

| id | AIR | ◎ | ○ | △ | × |
|---:|---|---:|---:|---:|---:|
| 1 | preimage | 2 | 0 | 1 | 3 |
| 2 | Merkle1 | 2 | 1 | 3 | 2 |
| 3 | Merkle2 | 1 | 1 | 3 | 3 |
| 4 | composite | 1 | 0 | 4 | 1 |
| 5 | u128 gadget | 1 | 0 | 5 | 4 |
| 6 | u64 add | 1 | 0 | 4 | 3 |
| 7 | u80 add | 1 | 0 | 4 | 3 |
| 8 | hash chain | 1 | 3 | 2 | 0 |
| 9 | u64 sub | 1 | 0 | 4 | 3 |

- ◎ は 9 AIR 中 9 AIR に存在するが、単離された負例は Merkle1 の
  direction/root、Merkle2 の root、preimage の public digest 程度。
- uint 系の ◎ はすべて OUT limb の bit 再構成であり、加算・carry・borrow・
  canonical・public hi の負例ではない。

---

## 10. 追加で強化可能な項目（受け入れ条件外）

P3-2 / P3-3 の受け入れ条件は満たしている。以下は追加 hardening の候補であり、
未完了タスクではない。

### P3-2（gadget / AIR）

1. equality は helper のみ（`uint.rs:462`–`494`）。standalone AIR はなく、
   registry にも未登録。
2. canonical byte 変換 helper（`uint.rs:537`–`572`）が registry/codec に
   未接続。u64/u80 の public 値を bytes から正規化する経路がない。
3. 直接制約テストは 7 件だが、単離負例は限定的（§9.2）。padding domain/
   sibling/dir、selector boolean（select/carry/borrow）、capacity[1..4]=0、
   途中 transition、canonical、public hi、chain 長、merkle depth、lane 間
   等式、composite leaf 束縛、gadget select/nonzero が未単離。
4. Merkle 系の `active` periodic 列が未使用（§8.1）。padding 行の selector
   制約にも使われていない。
5. padding 行の規約が生成時のみの AIR がある: preimage の domain/入力、
   Merkle の sibling/dir、gadget/u64/u80/sub の dummy statement。chain は
   domain を全行制約し、Merkle 系は hash core/transition の連続性のみ。
6. `composite` の lane 1 は level 1..31 を lane 0 と共有（§8.2）。
7. Nim は P0/P1、u64/u80、u64-sub、chain、merkle1、composite を C ABI 経由で
   prove/verify する（`tests/algorithm/test_plonky3.nim`）。fixture には
   各 AIR の witness/public がある（`tests/fixtures/plonky3_v1.hex`）。
8. 負例は Rust テストで固定している。AIR ごとの独立した負例 fixture ファイルは
   追加で作成できる。
9. `MAX_PUBLIC_VALUE_BYTES`（`profile.rs:88`）は予約定数。公開 API の bound は
   envelope 単位（`MAX_PUBLIC_ENVELOPE_BYTES`、`profile.rs:90`）。

### P3-3（codec / FFI）

1. property/fuzz test は 11 件実装済み（`codec_fuzz_tests.rs:113`–`721`）。
   header 全 byte flip、payload 256 点、public 全 byte、512 byte までの
   truncation、巨大 length、非 canonical、cross-profile/AIR/revision、
   C ABI 境界、random body、構造検証、composite envelope を網羅する。
2. bounded decoder は header 検査、`with_limit(payload_len)`、decode 後の
   `validate_proof_shape` に加え、FRI input batch / commit round / sibling
   数の上限を検査する（`codec.rs`）。独自 serde visitor は追加の hardening
   候補。
3. `InvalidWitness` は `RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT` に写像される
   （`registry.rs`）。Nim の `validateProof`/`validatePublicValues` は bool
   predicate として統一されている（`plonky3.nim`）。詳細 code を返す API は
   追加 hardening 候補。
4. C ABI の null/short/容量境界は `codec_fuzz_tests.rs` で覆盖済み。
   上記 1–3 は受け入れ条件を満たした上での追加候補である。

---

## 11. 更新ルール

- AIR の width/public/periodic/next-row を変えたら §1 と §2–§8 を同時に更新する。
- 制約を追加したら、対応する悪意 trace テストを §9.2–§9.3 に追記し、
  ◎/○/△/× を実態に合わせる。単離していない負例を ◎ にしない。
- 新しい AIR を登録したら §1 に追加し、registry・Nim 定数・fixture の追加を
  確認する。fixture がない場合は §10 に残す。
