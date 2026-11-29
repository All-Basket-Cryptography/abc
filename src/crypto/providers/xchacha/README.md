# XChaCha language implementations

[Provider index](../README.md) · [XChaCha20](../../cipher/xchacha20/README.md) · [XChaCha20-Poly1305](../../aead/xchacha20-poly1305/README.md) · [Qualification and benchmarks](../../../../docs/plan/xchacha-qualification.md)

Each language exposes raw keystream XOR and authenticated encryption separately. Both operations take a 32-byte key and 24-byte nonce. The AEAD output combines ciphertext and the 16-byte tag and returns plaintext only after successful verification. Use key separation when an application exposes both constructions.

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

## 繁體中文

本頁以語言索引共用 XChaCha 實作。串流和認證加密各有介面，兩者皆接受 32 位元組金鑰與 24 位元組 nonce。認證加密的輸出會把 16 位元組標籤附在密文後面，標籤通過驗證才回傳明文。若同一應用同時使用兩種方案，請依用途分開金鑰。

共用向量含草案已知答案、區塊邊界及篡改拒絕案例。各語言頁列出 API、來源與執行方式，完整驗證範圍、效能與文獻見[驗證報告](../../../../docs/plan/xchacha-qualification.md)。
