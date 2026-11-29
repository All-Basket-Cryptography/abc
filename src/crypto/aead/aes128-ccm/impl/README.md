# AES-128-CCM implementations

[Algorithm, parameters, and literature](../README.md) · [Language index](../../../../../docs/guides/languages.md) · [Qualification and benchmarks](../../../../../docs/plan/aes-aead-qualification.md)

Choose the entry for your language. The setup links record toolchains,
provider dependencies, available operations, and conformance commands.

| Language | API source | Setup and tests |
| --- | --- | --- |
| C | [`aes128_ccm.h`](c/aes128_ccm.h) | [Build and test](../../../../internal/providers/aes-aead/c/README.md) |
| C++ | [`aes128_ccm.hpp`](cpp/aes128_ccm.hpp) | [Build and test](../../../../internal/providers/aes-aead/cpp/README.md) |
| C# | [`Aes128Ccm.cs`](csharp/Aes128Ccm.cs) | [Build and test](../../../../internal/providers/aes-aead/csharp/README.md) |
| Go | [`aes128ccm.go`](go/aes128ccm.go) | [Build and test](go/README.md) |
| Java | [`Aes128Ccm.java`](java/Aes128Ccm.java) | [Build and test](../../../../internal/providers/aes-aead/java/README.md) |
| JavaScript | [`index.mjs`](javascript/index.mjs) | [Build and test](../../../../internal/providers/aes-aead/javascript/README.md) |
| Kotlin | [`Aes128Ccm.kt`](kotlin/Aes128Ccm.kt) | [Build and test](../../../../internal/providers/aes-aead/kotlin/README.md) |
| Python | [`abc_aes128_ccm.py`](python/abc_aes128_ccm.py) | [Build and test](../../../../internal/providers/aes-aead/python/README.md) |
| Rust | [`lib.rs`](rust/src/lib.rs) | [Build and test](rust/README.md) |
| Swift | [`AbcAes128Ccm.swift`](swift/AbcAes128Ccm.swift) | [Build and test](../../../../internal/providers/aes-aead/swift/README.md) |
| TypeScript | [`index.mts`](typescript/index.mts) | [Build and test](../../../../internal/providers/aes-aead/typescript/README.md) |

Allocate a unique nonce per encryption under one key and accept plaintext only after authentication succeeds.

The shared provider guide records the public vectors and the scope of the
formal evidence. [Provider and verification guide](../../../../internal/providers/aes-aead/README.md)
