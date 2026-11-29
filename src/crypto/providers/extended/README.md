# Extended cryptographic profiles

[Provider index](../README.md) · [Algorithms](../../README.md) · [Qualification, standards and benchmarks](../../../../docs/plan/extended-qualification.md) · [Lean contracts](rust/spec/README.md)

This collection adds 20 fixed profiles to the original 20-profile portfolio. Implementations in a language share a provider facade. Each profile has a stable identifier and an algorithm directory with its literature and usage boundaries. Rust additionally exports individual public modules. The Java, Kotlin, C#, Go, Rust and Swift code has separate native language entry points. The C++ adapter shares the C EVP provider, and the JavaScript and TypeScript APIs share Node/OpenSSL lineage.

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

## 繁體中文

這批新增 20 個標準方案，按演算法 ID 選用 11 種語言入口。各語言 README 指出實際 provider、套件介面和重跑方法。同一 provider 家族的跨語言結果是互通證據。Go、RustCrypto 與 Bouncy Castle 提供不同來源的交叉比對。

測試包含雜湊區塊邊界、空輸入、最大 HKDF 區塊計數及 GCM 標籤失敗。Lean 已列出各方案的參數和模型性質。要將證據延伸到特定語言或硬體，仍需核對實際 provider 原始碼、編譯後的行為和應用層的金鑰及 nonce 管理。
