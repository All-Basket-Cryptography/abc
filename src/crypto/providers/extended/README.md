# Extended cryptographic profiles

[Provider index](../README.md) · [Algorithms](../../README.md) · [Qualification, standards and benchmarks](../../../../docs/plan/extended-qualification.md) · [Lean contracts](rust/spec/README.md)

This collection contains 20 fixed profiles with APIs in 11 languages. Each
profile has a stable identifier and an algorithm guide with its literature
and usage boundaries. The language APIs share provider code where the table
indicates it. Rust exports each profile as a public module.

| Language | Entry point | Provider |
| --- | --- | --- |
| [C](c/README.md) | C ABI | OpenSSL EVP |
| [C++](cpp/README.md) | C++20 typed adapter | The ABC C EVP provider |
| [C#](csharp/README.md) | .NET library | Bouncy Castle and .NET AES |
| [Go](go/README.md) | Go module | Go standard library and a first-party BLAKE2s core |
| [Java](java/README.md) | Java package | Bouncy Castle and SunJCE AES |
| [JavaScript](javascript/README.md) | Node ES module | Node/OpenSSL and RFC 5869 composition |
| [Kotlin](kotlin/README.md) | Kotlin JVM library | Bouncy Castle and SunJCE AES |
| [Python](python/README.md) | Python module | CPython hash/HMAC/KDF and a pinned cryptography wheel for AES |
| [Rust](rust/README.md) | Per-profile modules in one crate | Locked RustCrypto primitives |
| [Swift](swift/README.md) | SwiftPM library | Direct OpenSSL EVP calls |
| [TypeScript](typescript/README.md) | Typed Node ES module | Node/OpenSSL and RFC 5869 composition |

## Wire and API conventions

- Fixed digests and full HMAC tags have the algorithm's standard widths. SHAKE128 takes an explicit number of bytes. The BLAKE2s profile is sequential, unkeyed, and emits 32 bytes.
- HKDF caps output at 255 times the digest size. An empty salt maps to the RFC default and empty output is valid.
- PBKDF2 consumes raw password bytes and accepts positive rounds up to 2,147,483,647 and output from 1 to 268,435,455 bytes in the shared profiles. Set practical resource limits substantially below those representation bounds.
- AES-128 and AES-192 operate on one 16-byte block with no padding. Use an authenticated mode for general message encryption.
- The fixture encodes AES-128-GCM as ciphertext followed by the full 16-byte tag. Native APIs may use a separate tag. Use a unique 12-byte nonce under each 16-byte key. Valid ciphertext must authenticate before plaintext is returned.

## Verification

The [public vector set](vectors.txt) uses pipe-delimited ASCII rows. The first comment defines the columns. Empty fields represent absent bytes or zero counts, and `!` means an authentication failure with no plaintext. [Generator](make_vectors.py) uses CPython hash/HMAC/PBKDF2, an explicit RFC 5869 expansion, and the pinned cryptography wheel for AES. It checks published FIPS 197 block examples, NIST GCM zero-key controls, and RFC 4231 §4.2 HMAC cases before writing. Other input and output bytes are reproducible reference cases. Providers with shared backend lineage give interoperability evidence. Independent Go, RustCrypto and Bouncy Castle lanes make separate comparisons.

```sh
python -B src/crypto/providers/extended/make_vectors.py --verify
python -B -m tools.compatibility.portfolio.extended --inventory
python -B -m tools.compatibility.portfolio.extended --languages rust javascript typescript --output .abc/extended-replay
```

The pinned Lean model checks parameter, encoding, bound and composition properties. The proofs quantify over explicit primitive hypotheses where appropriate. Extracted-provider equivalence, target leakage, provider dispatch, operational nonce assignment and erasure have separate obligations.
