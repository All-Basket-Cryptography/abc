# Cryptographic interoperability profiles

[Provider index](../README.md) · [Qualification and benchmarks](../../../../docs/plan/interop-qualification.md) · [Lean checks](spec/README.md)

The public SDKs live with their algorithms. The provider holds shared
dispatch, framing and cryptographic dependencies. Every profile accepts
bytes, including binary passwords and salt. OTP returns ASCII bytes so the
leading zeros survive across languages.

| IDs | Profile and fixed output contract |
| --- | --- |
| 1–4 | [SHA-1](../../../crypto/hash/sha1/README.md) (20 bytes), [SM3](../../../crypto/hash/sm3/README.md) (32), [RIPEMD-160](../../../crypto/hash/ripemd160/README.md) (20), and [Keccak-256](../../../crypto/hash/keccak-256/README.md) (32). |
| 5–8 | [HMAC-SHA1](../../../crypto/mac/hmac-sha1/README.md) (20), [HMAC-SM3](../../../crypto/mac/hmac-sm3/README.md) (32), [HMAC-RIPEMD160](../../../crypto/mac/hmac-ripemd160/README.md) (20), and [HMAC-SHA224](../../../crypto/mac/hmac-sha224/README.md) (28). |
| 9–12 | [HMAC-SHA512/224](../../../crypto/mac/hmac-sha512-224/README.md) (28), [HMAC-SHA512/256](../../../crypto/mac/hmac-sha512-256/README.md) (32), [HMAC-SHA3-224](../../../crypto/mac/hmac-sha3-224/README.md) (28), and [HMAC-SHA3-384](../../../crypto/mac/hmac-sha3-384/README.md) (48). |
| 13–16 | [HOTP-SHA1](../../../crypto/otp/hotp-sha1/README.md), [TOTP-SHA1](../../../crypto/otp/totp-sha1/README.md), [TOTP-SHA256](../../../crypto/otp/totp-sha256/README.md), and [TOTP-SHA512](../../../crypto/otp/totp-sha512/README.md). Each returns 6, 7 or 8 digits. |
| 17–20 | [PBKDF2-HMAC-SHA1](../../../crypto/kdf/pbkdf2-hmac-sha1/README.md), [HKDF-SHA3-256](../../../crypto/kdf/hkdf-sha3-256/README.md), [HKDF-SHA3-512](../../../crypto/kdf/hkdf-sha3-512/README.md), and [HKDF-SM3](../../../crypto/kdf/hkdf-sm3/README.md). |

## Build and replay

| Language | Provider |
| --- | --- |
| C, C++, Swift | OpenSSL 3 and the first-party C Keccak permutation. C++ and Swift provide typed bindings to the shared C core. |
| C# | .NET 10 and Bouncy Castle .NET 2.7.0. |
| Go | Go 1.27, the standard digest and HMAC APIs, `x/crypto` and the gmsm SM3 digest. |
| Java, Kotlin | JDK 17, Bouncy Castle Java 1.87, and the same JVM cryptographic core. |
| JavaScript, TypeScript | Node 24.12 and the repository's Keccak permutation. |
| Python | Python 3.13 with its OpenSSL digest and HMAC provider, plus the repository's Keccak permutation. |
| Rust | Rust 1.92 and pinned RustCrypto digest and HMAC crates with byte-oriented framing. |

C requires the OpenSSL 3 headers and `libcrypto`. Swift's independent
consumer uses SwiftPM and Xcode 16.4. Java reads `ABC_BCPROV_JAR`, and
Kotlin also reads `ABC_KOTLIN_HOME`. Load the [Windows build environment](../../../../tools/build/README.md#windows-local-storage) before local builds.

```sh
python -B -m tools.compatibility.portfolio.interop --output .abc/interop-results --bench
python -B src/internal/providers/interop/spec/check.py
```

[Public vectors](vectors.txt) · [Vector generation](../../../../tools/compatibility/portfolio/interop_vectors.py) · [CI](../../../../.github/workflows/interop-profiles.yml)
