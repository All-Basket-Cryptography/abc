# PBKDF2-HMAC-SHA-384 implementations

[Algorithm, parameters, and literature](../README.md) · [Language index](../../../../../docs/guides/languages.md) · [Qualification and benchmarks](../../../../../docs/plan/extended-qualification.md)

Choose the entry for your language. The setup links record toolchains,
provider dependencies, available operations, and conformance commands.

| Language | API source | Setup and tests |
| --- | --- | --- |
| C | [`pbkdf2_hmac_sha384.h`](c/pbkdf2_hmac_sha384.h) | [Build and test](../../../../internal/providers/extended/c/README.md) |
| C++ | [`pbkdf2_hmac_sha384.hpp`](cpp/pbkdf2_hmac_sha384.hpp) | [Build and test](../../../../internal/providers/extended/cpp/README.md) |
| C# | [`Pbkdf2HmacSha384.cs`](csharp/Pbkdf2HmacSha384.cs) | [Build and test](../../../../internal/providers/extended/csharp/README.md) |
| Go | [`pbkdf2hmacsha384.go`](go/pbkdf2hmacsha384.go) | [Build and test](go/README.md) |
| Java | [`Pbkdf2HmacSha384.java`](java/Pbkdf2HmacSha384.java) | [Build and test](../../../../internal/providers/extended/java/README.md) |
| JavaScript | [`index.mjs`](javascript/index.mjs) | [Build and test](../../../../internal/providers/extended/javascript/README.md) |
| Kotlin | [`Pbkdf2HmacSha384.kt`](kotlin/Pbkdf2HmacSha384.kt) | [Build and test](../../../../internal/providers/extended/kotlin/README.md) |
| Python | [`abc_pbkdf2_hmac_sha384.py`](python/abc_pbkdf2_hmac_sha384.py) | [Build and test](../../../../internal/providers/extended/python/README.md) |
| Rust | [`lib.rs`](rust/src/lib.rs) | [Build and test](rust/README.md) |
| Swift | [`AbcPbkdf2HmacSha384.swift`](swift/AbcPbkdf2HmacSha384.swift) | [Build and test](../../../../internal/providers/extended/swift/README.md) |
| TypeScript | [`index.mts`](typescript/index.mts) | [Build and test](../../../../internal/providers/extended/typescript/README.md) |

Supply password bytes, salt, an iteration count, and the output length.

The shared provider guide records the public vectors and the scope of the
formal evidence. [Provider and verification guide](../../../../internal/providers/extended/README.md)
