# XChaCha20-Poly1305 implementations

[Algorithm, parameters, and literature](../README.md) · [Language index](../../../../../docs/guides/languages.md) · [Qualification and benchmarks](../../../../../docs/plan/xchacha-qualification.md)

Choose the entry for your language. The setup links record toolchains,
provider dependencies, available operations, and conformance commands.

| Language | API source | Setup and tests |
| --- | --- | --- |
| C | [`xchacha20_poly1305.h`](c/xchacha20_poly1305.h) | [Build and test](../../../../internal/providers/xchacha/c/README.md) |
| C++ | [`xchacha20_poly1305.hpp`](cpp/xchacha20_poly1305.hpp) | [Build and test](../../../../internal/providers/xchacha/cpp/README.md) |
| C# | [`XChaCha20Poly1305.cs`](csharp/XChaCha20Poly1305.cs) | [Build and test](../../../../internal/providers/xchacha/csharp/README.md) |
| Go | [`xchacha20poly1305.go`](go/xchacha20poly1305.go) | [Build and test](go/README.md) |
| Java | [`XChaCha20Poly1305.java`](java/XChaCha20Poly1305.java) | [Build and test](../../../../internal/providers/xchacha/java/README.md) |
| JavaScript | [`index.mjs`](javascript/index.mjs) | [Build and test](../../../../internal/providers/xchacha/javascript/README.md) |
| Kotlin | [`XChaCha20Poly1305.kt`](kotlin/XChaCha20Poly1305.kt) | [Build and test](../../../../internal/providers/xchacha/kotlin/README.md) |
| Python | [`abc_xchacha20_poly1305.py`](python/abc_xchacha20_poly1305.py) | [Build and test](../../../../internal/providers/xchacha/python/README.md) |
| Rust | [`lib.rs`](rust/src/lib.rs) | [Build and test](rust/README.md) |
| Swift | [`AbcXchacha20Poly1305.swift`](swift/AbcXchacha20Poly1305.swift) | [Build and test](../../../../internal/providers/xchacha/swift/README.md) |
| TypeScript | [`index.mts`](typescript/index.mts) | [Build and test](../../../../internal/providers/xchacha/typescript/README.md) |

Allocate a unique nonce per encryption under one key and accept plaintext only after authentication succeeds.

The shared provider guide records the public vectors and the scope of the
formal evidence. [Provider and verification guide](../../../../internal/providers/xchacha/README.md)
