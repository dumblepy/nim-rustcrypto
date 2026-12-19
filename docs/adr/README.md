# ADR 索引

各 ADR は現行の設計判断を記録する。公開 API / wire / profile は個別の公開仕様、内部の検証・保守手順は [README.md](../engineering/README.md) を正とする。

## 現行 ADR

- [ADR-0085](ADR-0085-spartan-whir.md)
- [ADR-0091](ADR-0091-plonky3.md)
- [ADR-0095](ADR-0095-bulletproofs-r1cs.md)
- [ADR-0097](ADR-0097-per-algorithm-ffi-archives.md)
- [ADR-0105](ADR-0105-zakura.md)
- [ADR-0106: lean PQ signatures](0106-lean-pq-signatures.md)
- [ADR-0110](ADR-0110-groth16-bls12381.md)
- [ADR-0111](ADR-0111-bn254-field-only-and-hash-profiles.md)
- [ADR-0112](ADR-0112-fri-external-hash-separation.md)
- [ADR-0114](ADR-0114-migration-priority.md)
- [ADR-0118](ADR-0118-groth16-bls12381-v2-cutover.md)
- [ADR-0119](ADR-0119-h3-poseidon-keyed-sponge-prf.md)
- [ADR-0122](ADR-0122-goldilocks-prf-key-space-v2.md)
- [ADR-0124](ADR-0124-goldilocks-full-digest-prf-context.md)
- [ADR-0125](ADR-0125-p2-icp-verify-only-scope.md)
- [ADR-0126](ADR-0126-nim-centered-test-platform.md)

## 統合済み番号

番号は再利用しない。下記の旧判断は後継 ADR に有効な判断だけを統合した。置換済みの旧本文・作業履歴は [基準 commit `129c1dd`](https://github.com/dumblepy/nim-rustcrypto/tree/129c1ddc1e2452efe2ff759bfdbbc36b8484af47/docs/adr) と Git 履歴を参照する。

| 旧 ADR | 現行の参照先 |
|---|---|
| 0070 | [0118](ADR-0118-groth16-bls12381-v2-cutover.md)（Groth16 v2-only）、[0114](ADR-0114-migration-priority.md)（BN254 retired 境界） |
| 0101, 0103, 0107–0109 | [0091](ADR-0091-plonky3.md) |
| 0113, 0115, 0116 | [0110](ADR-0110-groth16-bls12381.md) |
| 0117 | [0119](ADR-0119-h3-poseidon-keyed-sponge-prf.md) |
| 0120, 0121, 0123 | [0118](ADR-0118-groth16-bls12381-v2-cutover.md) |
| 0127–0129 | [0105](ADR-0105-zakura.md) |
| 0130–0131 | [0114](ADR-0114-migration-priority.md)（退役 backend の現行拒否境界） |
