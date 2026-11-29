# AES-192-CCM implementations

[Algorithm, parameters, and literature](../README.md) · [Language index](../../../../../docs/guides/languages.md) · [Qualification and benchmarks](../../../../../docs/plan/aes-aead-qualification.md)

Choose the entry for your language. The setup links record toolchains,
provider dependencies, available operations, and conformance commands.

| Language | API source | Setup and tests |
| --- | --- | --- |
| C | [`aes192_ccm.h`](c/aes192_ccm.h) | [Build and test](../../../../internal/providers/aes-aead/c/README.md) |
| C++ | [`aes192_ccm.hpp`](cpp/aes192_ccm.hpp) | [Build and test](../../../../internal/providers/aes-aead/cpp/README.md) |
| C# | [`Aes192Ccm.cs`](csharp/Aes192Ccm.cs) | [Build and test](../../../../internal/providers/aes-aead/csharp/README.md) |
| Go | [`aes192ccm.go`](go/aes192ccm.go) | [Build and test](go/README.md) |
| Java | [`Aes192Ccm.java`](java/Aes192Ccm.java) | [Build and test](../../../../internal/providers/aes-aead/java/README.md) |
| JavaScript | [`index.mjs`](javascript/index.mjs) | [Build and test](../../../../internal/providers/aes-aead/javascript/README.md) |
| Kotlin | [`Aes192Ccm.kt`](kotlin/Aes192Ccm.kt) | [Build and test](../../../../internal/providers/aes-aead/kotlin/README.md) |
| Python | [`abc_aes192_ccm.py`](python/abc_aes192_ccm.py) | [Build and test](../../../../internal/providers/aes-aead/python/README.md) |
| Rust | [`lib.rs`](rust/src/lib.rs) | [Build and test](rust/README.md) |
| Swift | [`AbcAes192Ccm.swift`](swift/AbcAes192Ccm.swift) | [Build and test](../../../../internal/providers/aes-aead/swift/README.md) |
| TypeScript | [`index.mts`](typescript/index.mts) | [Build and test](../../../../internal/providers/aes-aead/typescript/README.md) |

Allocate a unique nonce per encryption under one key and accept plaintext only after authentication succeeds.

The shared provider guide records the public vectors and the scope of the
formal evidence. [Provider and verification guide](../../../../internal/providers/aes-aead/README.md)
