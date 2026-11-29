# Shared XChaCha providers

[Provider index](../README.md) · [XChaCha20](../../../crypto/cipher/xchacha20/README.md) · [XChaCha20-Poly1305](../../../crypto/aead/xchacha20-poly1305/README.md) · [Qualification and benchmarks](../../../../docs/plan/xchacha-qualification.md)

Each language exposes raw keystream XOR and authenticated encryption separately. Both operations take a 32-byte key and 24-byte nonce. The AEAD output combines ciphertext and the 16-byte tag and returns plaintext only after successful verification. Use key separation when an application exposes both constructions.

## Profiles

- [XChaCha20 SDKs](../../../crypto/cipher/xchacha20/impl/README.md)
- [XChaCha20-Poly1305 SDKs](../../../crypto/aead/xchacha20-poly1305/impl/README.md)

## Providers by language

| Language | Implementation lineage |
| --- | --- |
| [C](c/README.md) · [C++](cpp/README.md) | HChaCha20 in C and OpenSSL EVP ChaCha20 and Poly1305. C++ reuses the C provider. |
| [C#](csharp/README.md) | ABC's C# ChaCha20 for the raw profile and Bouncy Castle XChaCha20-Poly1305 for AEAD. |
| [Go](go/README.md) | Go HChaCha20 and existing portable Go ChaCha20 and Poly1305. |
| [Java](java/README.md) · [Kotlin](kotlin/README.md) | Bouncy Castle ChaCha rounds and native XChaCha20-Poly1305. Each language has its own entry points. |
| [JavaScript](javascript/README.md) · [TypeScript](typescript/README.md) | Language-specific HChaCha20 and Node.js/OpenSSL ChaCha20 and ChaCha20-Poly1305. |
| [Python](python/README.md) | Python HChaCha20 and OpenSSL through Python `cryptography`. |
| [Rust](rust/README.md) | Rust HChaCha20 and existing portable Rust ChaCha20 and Poly1305. [Lean construction model](rust/spec/README.md) |
| [Swift](swift/README.md) | Swift HChaCha20 and the existing Swift ChaCha20 and Poly1305 packages. |

[Common fixture](vectors.txt) contains 118 rows. Each field is hex except the profile, operation, decimal initial counter, and `!` rejection marker. The first four rows bind the archived draft's keystream and combined AEAD known answers. The remaining cases cover 16-byte and 64-byte boundaries, the last 32-bit counter, and modified tags, nonce, associated data and ciphertext.
