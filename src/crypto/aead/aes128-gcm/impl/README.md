# AES-128-GCM implementations

[Algorithm, parameters, and literature](../README.md) · [Language index](../../../../../docs/guides/languages.md) · [Qualification and benchmarks](../../../../../docs/plan/extended-qualification.md)

Choose the entry for your language. The setup links record toolchains,
provider dependencies, available operations, and conformance commands.

| Language | API source | Setup and tests |
| --- | --- | --- |
| C | [`aes128_gcm.h`](c/aes128_gcm.h) | [Build and test](../../../../internal/providers/extended/c/README.md) |
| C++ | [`aes128_gcm.hpp`](cpp/aes128_gcm.hpp) | [Build and test](../../../../internal/providers/extended/cpp/README.md) |
| C# | [`Aes128Gcm.cs`](csharp/Aes128Gcm.cs) | [Build and test](../../../../internal/providers/extended/csharp/README.md) |
| Go | [`aes128gcm.go`](go/aes128gcm.go) | [Build and test](go/README.md) |
| Java | [`Aes128Gcm.java`](java/Aes128Gcm.java) | [Build and test](../../../../internal/providers/extended/java/README.md) |
| JavaScript | [`index.mjs`](javascript/index.mjs) | [Build and test](../../../../internal/providers/extended/javascript/README.md) |
| Kotlin | [`Aes128Gcm.kt`](kotlin/Aes128Gcm.kt) | [Build and test](../../../../internal/providers/extended/kotlin/README.md) |
| Python | [`abc_aes128_gcm.py`](python/abc_aes128_gcm.py) | [Build and test](../../../../internal/providers/extended/python/README.md) |
| Rust | [`lib.rs`](rust/src/lib.rs) | [Build and test](rust/README.md) |
| Swift | [`AbcAes128Gcm.swift`](swift/AbcAes128Gcm.swift) | [Build and test](../../../../internal/providers/extended/swift/README.md) |
| TypeScript | [`index.mts`](typescript/index.mts) | [Build and test](../../../../internal/providers/extended/typescript/README.md) |

Allocate a unique nonce per encryption under one key and accept plaintext only after authentication succeeds.

The shared provider guide records the public vectors and the scope of the
formal evidence. [Provider and verification guide](../../../../internal/providers/extended/README.md)
