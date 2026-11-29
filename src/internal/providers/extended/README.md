# Extended cryptographic profiles

[Provider index](../README.md) · [Algorithms](../../../crypto/README.md) · [Qualification, standards and benchmarks](../../../../docs/plan/extended-qualification.md) · [Lean contracts](rust/spec/README.md)

This collection contains 20 fixed profiles with APIs in 11 languages. Each
algorithm entry point selects its parameters and delegates to the appropriate
shared core. The algorithm guides document the literature and usage limits.

## Profiles

| Family | Algorithm SDKs |
| --- | --- |
| Hashes and XOFs | [SHA-224](../../../crypto/hash/sha224/impl/README.md), [SHA-384](../../../crypto/hash/sha384/impl/README.md), [SHA-512/224](../../../crypto/hash/sha512-224/impl/README.md), [SHA-512/256](../../../crypto/hash/sha512-256/impl/README.md), [SHA3-224](../../../crypto/hash/sha3-224/impl/README.md), [SHA3-384](../../../crypto/hash/sha3-384/impl/README.md), [SHA3-512](../../../crypto/hash/sha3-512/impl/README.md), [SHAKE128](../../../crypto/hash/shake128/impl/README.md), [BLAKE2s](../../../crypto/hash/blake2s/impl/README.md) |
| Message authentication | [HMAC-SHA-384](../../../crypto/mac/hmac-sha384/impl/README.md), [HMAC-SHA-512](../../../crypto/mac/hmac-sha512/impl/README.md), [HMAC-SHA3-256](../../../crypto/mac/hmac-sha3-256/impl/README.md), [HMAC-SHA3-512](../../../crypto/mac/hmac-sha3-512/impl/README.md) |
| Key derivation | [HKDF-SHA-384](../../../crypto/kdf/hkdf-sha384/impl/README.md), [HKDF-SHA-512](../../../crypto/kdf/hkdf-sha512/impl/README.md), [PBKDF2-HMAC-SHA-384](../../../crypto/kdf/pbkdf2-hmac-sha384/impl/README.md), [PBKDF2-HMAC-SHA-512](../../../crypto/kdf/pbkdf2-hmac-sha512/impl/README.md) |
| Block ciphers | [AES-128](../../../crypto/cipher/aes128/impl/README.md), [AES-192](../../../crypto/cipher/aes192/impl/README.md) |
| Authenticated encryption | [AES-128-GCM](../../../crypto/aead/aes128-gcm/impl/README.md) |

## Providers by language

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
| [Rust](rust/README.md) | Per-profile crates over a shared core | Locked RustCrypto primitives |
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
python -B src/internal/providers/extended/make_vectors.py --verify
python -B -m tools.compatibility.portfolio.extended --inventory
python -B -m tools.compatibility.portfolio.extended --languages rust javascript typescript --output .abc/extended-replay
```

The pinned Lean model checks parameter, encoding, bound and composition properties. The proofs quantify over explicit primitive hypotheses where appropriate. Extracted-provider equivalence, target leakage, provider dispatch, operational nonce assignment and erasure have separate obligations.
