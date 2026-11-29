# HMAC-SHA3-256 implementations

[Algorithm, parameters, and literature](../README.md) · [Language index](../../../../../docs/guides/languages.md) · [Qualification and benchmarks](../../../../../docs/plan/extended-qualification.md)

Choose the entry for your language. The setup links record toolchains,
provider dependencies, available operations, and conformance commands.

| Language | API source | Setup and tests |
| --- | --- | --- |
| C | [`hmac_sha3_256.h`](c/hmac_sha3_256.h) | [Build and test](../../../../internal/providers/extended/c/README.md) |
| C++ | [`hmac_sha3_256.hpp`](cpp/hmac_sha3_256.hpp) | [Build and test](../../../../internal/providers/extended/cpp/README.md) |
| C# | [`HmacSha3_256.cs`](csharp/HmacSha3_256.cs) | [Build and test](../../../../internal/providers/extended/csharp/README.md) |
| Go | [`hmacsha3256.go`](go/hmacsha3256.go) | [Build and test](go/README.md) |
| Java | [`HmacSha3_256.java`](java/HmacSha3_256.java) | [Build and test](../../../../internal/providers/extended/java/README.md) |
| JavaScript | [`index.mjs`](javascript/index.mjs) | [Build and test](../../../../internal/providers/extended/javascript/README.md) |
| Kotlin | [`HmacSha3_256.kt`](kotlin/HmacSha3_256.kt) | [Build and test](../../../../internal/providers/extended/kotlin/README.md) |
| Python | [`abc_hmac_sha3_256.py`](python/abc_hmac_sha3_256.py) | [Build and test](../../../../internal/providers/extended/python/README.md) |
| Rust | [`lib.rs`](rust/src/lib.rs) | [Build and test](rust/README.md) |
| Swift | [`AbcHmacSha3256.swift`](swift/AbcHmacSha3256.swift) | [Build and test](../../../../internal/providers/extended/swift/README.md) |
| TypeScript | [`index.mts`](typescript/index.mts) | [Build and test](../../../../internal/providers/extended/typescript/README.md) |

Supply a key and message. The profile returns the full authentication tag.

The shared provider guide records the public vectors and the scope of the
formal evidence. [Provider and verification guide](../../../../internal/providers/extended/README.md)
