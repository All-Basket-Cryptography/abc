# SHA-512/256 implementations

[Algorithm, parameters, and literature](../README.md) · [Language index](../../../../../docs/guides/languages.md) · [Qualification and benchmarks](../../../../../docs/plan/extended-qualification.md)

Choose the entry for your language. The setup links record toolchains,
provider dependencies, available operations, and conformance commands.

| Language | API source | Setup and tests |
| --- | --- | --- |
| C | [`sha512_256.h`](c/sha512_256.h) | [Build and test](../../../../internal/providers/extended/c/README.md) |
| C++ | [`sha512_256.hpp`](cpp/sha512_256.hpp) | [Build and test](../../../../internal/providers/extended/cpp/README.md) |
| C# | [`Sha512_256.cs`](csharp/Sha512_256.cs) | [Build and test](../../../../internal/providers/extended/csharp/README.md) |
| Go | [`sha512256.go`](go/sha512256.go) | [Build and test](go/README.md) |
| Java | [`Sha512_256.java`](java/Sha512_256.java) | [Build and test](../../../../internal/providers/extended/java/README.md) |
| JavaScript | [`index.mjs`](javascript/index.mjs) | [Build and test](../../../../internal/providers/extended/javascript/README.md) |
| Kotlin | [`Sha512_256.kt`](kotlin/Sha512_256.kt) | [Build and test](../../../../internal/providers/extended/kotlin/README.md) |
| Python | [`abc_sha512_256.py`](python/abc_sha512_256.py) | [Build and test](../../../../internal/providers/extended/python/README.md) |
| Rust | [`lib.rs`](rust/src/lib.rs) | [Build and test](rust/README.md) |
| Swift | [`AbcSha512256.swift`](swift/AbcSha512256.swift) | [Build and test](../../../../internal/providers/extended/swift/README.md) |
| TypeScript | [`index.mts`](typescript/index.mts) | [Build and test](../../../../internal/providers/extended/typescript/README.md) |

Supply message bytes. The digest width is fixed by the selected profile.

The shared provider guide records the public vectors and the scope of the
formal evidence. [Provider and verification guide](../../../../internal/providers/extended/README.md)
