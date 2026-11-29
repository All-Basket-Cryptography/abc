# SHA-384 implementations

[Algorithm, parameters, and literature](../README.md) · [Language index](../../../../../docs/guides/languages.md) · [Qualification and benchmarks](../../../../../docs/plan/extended-qualification.md)

Choose the entry for your language. The setup links record toolchains,
provider dependencies, available operations, and conformance commands.

| Language | API source | Setup and tests |
| --- | --- | --- |
| C | [`sha384.h`](c/sha384.h) | [Build and test](../../../../internal/providers/extended/c/README.md) |
| C++ | [`sha384.hpp`](cpp/sha384.hpp) | [Build and test](../../../../internal/providers/extended/cpp/README.md) |
| C# | [`Sha384.cs`](csharp/Sha384.cs) | [Build and test](../../../../internal/providers/extended/csharp/README.md) |
| Go | [`sha384.go`](go/sha384.go) | [Build and test](go/README.md) |
| Java | [`Sha384.java`](java/Sha384.java) | [Build and test](../../../../internal/providers/extended/java/README.md) |
| JavaScript | [`index.mjs`](javascript/index.mjs) | [Build and test](../../../../internal/providers/extended/javascript/README.md) |
| Kotlin | [`Sha384.kt`](kotlin/Sha384.kt) | [Build and test](../../../../internal/providers/extended/kotlin/README.md) |
| Python | [`abc_sha384.py`](python/abc_sha384.py) | [Build and test](../../../../internal/providers/extended/python/README.md) |
| Rust | [`lib.rs`](rust/src/lib.rs) | [Build and test](rust/README.md) |
| Swift | [`AbcSha384.swift`](swift/AbcSha384.swift) | [Build and test](../../../../internal/providers/extended/swift/README.md) |
| TypeScript | [`index.mts`](typescript/index.mts) | [Build and test](../../../../internal/providers/extended/typescript/README.md) |

Supply message bytes. The digest width is fixed by the selected profile.

The shared provider guide records the public vectors and the scope of the
formal evidence. [Provider and verification guide](../../../../internal/providers/extended/README.md)
