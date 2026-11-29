# AES-192-GCM implementations

[Algorithm, parameters, and literature](../README.md) · [Language index](../../../../../docs/guides/languages.md) · [Qualification and benchmarks](../../../../../docs/plan/aes-aead-qualification.md)

Choose the entry for your language. The setup links record toolchains,
provider dependencies, available operations, and conformance commands.

| Language | API source | Setup and tests |
| --- | --- | --- |
| C | [`aes192_gcm.h`](c/aes192_gcm.h) | [Build and test](../../../../internal/providers/aes-aead/c/README.md) |
| C++ | [`aes192_gcm.hpp`](cpp/aes192_gcm.hpp) | [Build and test](../../../../internal/providers/aes-aead/cpp/README.md) |
| C# | [`Aes192Gcm.cs`](csharp/Aes192Gcm.cs) | [Build and test](../../../../internal/providers/aes-aead/csharp/README.md) |
| Go | [`aes192gcm.go`](go/aes192gcm.go) | [Build and test](go/README.md) |
| Java | [`Aes192Gcm.java`](java/Aes192Gcm.java) | [Build and test](../../../../internal/providers/aes-aead/java/README.md) |
| JavaScript | [`index.mjs`](javascript/index.mjs) | [Build and test](../../../../internal/providers/aes-aead/javascript/README.md) |
| Kotlin | [`Aes192Gcm.kt`](kotlin/Aes192Gcm.kt) | [Build and test](../../../../internal/providers/aes-aead/kotlin/README.md) |
| Python | [`abc_aes192_gcm.py`](python/abc_aes192_gcm.py) | [Build and test](../../../../internal/providers/aes-aead/python/README.md) |
| Rust | [`lib.rs`](rust/src/lib.rs) | [Build and test](rust/README.md) |
| Swift | [`AbcAes192Gcm.swift`](swift/AbcAes192Gcm.swift) | [Build and test](../../../../internal/providers/aes-aead/swift/README.md) |
| TypeScript | [`index.mts`](typescript/index.mts) | [Build and test](../../../../internal/providers/aes-aead/typescript/README.md) |

Allocate a unique nonce per encryption under one key and accept plaintext only after authentication succeeds.

The shared provider guide records the public vectors and the scope of the
formal evidence. [Provider and verification guide](../../../../internal/providers/aes-aead/README.md)
