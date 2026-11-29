# BLAKE2s implementations

[Algorithm, parameters, and literature](../README.md) · [Language index](../../../../../docs/guides/languages.md) · [Qualification and benchmarks](../../../../../docs/plan/extended-qualification.md)

Choose the entry for your language. The setup links record toolchains,
provider dependencies, available operations, and conformance commands.

| Language | API source | Setup and tests |
| --- | --- | --- |
| C | [`blake2s.h`](c/blake2s.h) | [Build and test](../../../../internal/providers/extended/c/README.md) |
| C++ | [`blake2s.hpp`](cpp/blake2s.hpp) | [Build and test](../../../../internal/providers/extended/cpp/README.md) |
| C# | [`Blake2s.cs`](csharp/Blake2s.cs) | [Build and test](../../../../internal/providers/extended/csharp/README.md) |
| Go | [`blake2s.go`](go/blake2s.go) | [Build and test](go/README.md) |
| Java | [`Blake2s.java`](java/Blake2s.java) | [Build and test](../../../../internal/providers/extended/java/README.md) |
| JavaScript | [`index.mjs`](javascript/index.mjs) | [Build and test](../../../../internal/providers/extended/javascript/README.md) |
| Kotlin | [`Blake2s.kt`](kotlin/Blake2s.kt) | [Build and test](../../../../internal/providers/extended/kotlin/README.md) |
| Python | [`abc_blake2s.py`](python/abc_blake2s.py) | [Build and test](../../../../internal/providers/extended/python/README.md) |
| Rust | [`lib.rs`](rust/src/lib.rs) | [Build and test](rust/README.md) |
| Swift | [`AbcBlake2s.swift`](swift/AbcBlake2s.swift) | [Build and test](../../../../internal/providers/extended/swift/README.md) |
| TypeScript | [`index.mts`](typescript/index.mts) | [Build and test](../../../../internal/providers/extended/typescript/README.md) |

Supply message bytes. The digest width is fixed by the selected profile.

The shared provider guide records the public vectors and the scope of the
formal evidence. [Provider and verification guide](../../../../internal/providers/extended/README.md)
