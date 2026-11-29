# XChaCha20 implementations

[Algorithm, parameters, and literature](../README.md) · [Language index](../../../../../docs/guides/languages.md) · [Qualification and benchmarks](../../../../../docs/plan/xchacha-qualification.md)

Choose the entry for your language. The setup links record toolchains,
provider dependencies, available operations, and conformance commands.

| Language | API source | Setup and tests |
| --- | --- | --- |
| C | [`xchacha20.h`](c/xchacha20.h) | [Build and test](../../../../internal/providers/xchacha/c/README.md) |
| C++ | [`xchacha20.hpp`](cpp/xchacha20.hpp) | [Build and test](../../../../internal/providers/xchacha/cpp/README.md) |
| C# | [`XChaCha20.cs`](csharp/XChaCha20.cs) | [Build and test](../../../../internal/providers/xchacha/csharp/README.md) |
| Go | [`xchacha20.go`](go/xchacha20.go) | [Build and test](go/README.md) |
| Java | [`XChaCha20.java`](java/XChaCha20.java) | [Build and test](../../../../internal/providers/xchacha/java/README.md) |
| JavaScript | [`index.mjs`](javascript/index.mjs) | [Build and test](../../../../internal/providers/xchacha/javascript/README.md) |
| Kotlin | [`XChaCha20.kt`](kotlin/XChaCha20.kt) | [Build and test](../../../../internal/providers/xchacha/kotlin/README.md) |
| Python | [`abc_xchacha20.py`](python/abc_xchacha20.py) | [Build and test](../../../../internal/providers/xchacha/python/README.md) |
| Rust | [`lib.rs`](rust/src/lib.rs) | [Build and test](rust/README.md) |
| Swift | [`AbcXchacha20.swift`](swift/AbcXchacha20.swift) | [Build and test](../../../../internal/providers/xchacha/swift/README.md) |
| TypeScript | [`index.mts`](typescript/index.mts) | [Build and test](../../../../internal/providers/xchacha/typescript/README.md) |

Select the initial block counter and check the accepted range before using the stream in a construction with authentication.

The shared provider guide records the public vectors and the scope of the
formal evidence. [Provider and verification guide](../../../../internal/providers/xchacha/README.md)
