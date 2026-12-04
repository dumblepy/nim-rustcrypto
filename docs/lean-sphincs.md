# leanSPHINCS (stateless post-quantum signatures)

`rustcrypto/algorithm/lean_sphincs` wraps the `lean_sphincs` crate pinned at
leanEthereum/leanVM `bindings-v0.20.0`
(`22bd46aead59bfc675d197624bd05dc44e4f3200`). It is **experimental and
opt-in**: `full` does not enable it, and the Nim umbrella exposes it only with
`-d:rustcryptoLean`.

## Profile

| Item | Value |
|---|---|
| Hash | Keccak-256 truncated to 16 bytes |
| Few-time signature | FORS, 24 trees of height 10 |
| One-time signature | WOTS+C, `w = 2`, `v = 64`, digit sum 128 |
| Hypertree | heights 8 / 8 / 10 |
| Message | exactly 32 bytes |
| Public key | 32 bytes |
| Signature | 7740 bytes |
| Lifetime | at most `2^30` messages per key |

The message is a signing root or digest. The wrapper never hashes it: pass the
Ethereum signing root as-is. If you have an arbitrary-length message, hash or
domain-separate it in a separate, explicit API.

## Build

```sh
cd rustcrypto-ffi
cargo build --locked --release --lib --features full,lean-sphincs
cd ..
python3 rustcrypto-ffi/tools/build_archives.py --target linux-x86_64 --profile release
```

`lean_sphincs` is an optional archive in `tools/archives.json`; the archive
bundle must include it before a consumer can link.

## API

```nim
import rustcrypto/algorithm/lean_sphincs

let seed = LeanSphincsSeed.fromBytes(...) # or generate
let sk = LeanSphincs.privateKeyFromSeed(seed)
let pk = LeanSphincs.publicKey(sk)
let root = LeanSphincsMessageDigest.fromBytes(rootBytes)
let sig = LeanSphincs.sign(root, sk)
doAssert LeanSphincs.verify(root, pk, sig)
```

- `generateSecretKey` / `generatePrivateKey` use OS randomness.
- `privateKeyFromSeed` is deterministic; the 32-byte seed is the whole secret.
- `toBytes` / `fromBytes` are canonical fixed-length codecs. Decoding rejects
  wrong lengths.
- Hex helpers exist for public keys, messages, and signatures. There is no
  implicit `$` for the secret key; exporting the seed is an explicit call.
- `verify` returns `false` for an invalid signature. API misuse (wrong length,
  null output) raises `ValueError`.

## Security notes

- Stateless does not mean unlimited: rotate keys before `2^30` signatures.
  The profile lifetime is a scheme limit, not an operational guarantee.
- The wrapper keeps the seed in Nim memory. Nim copies and the GC are not a
  secure erasure mechanism.
- This profile is not a claim of PQAI production readiness.
