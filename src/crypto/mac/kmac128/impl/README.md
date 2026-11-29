# KMAC128 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/kmac128.h) | `abc_kmac128_authenticate` |
| C++ | [Source](cpp/kmac128.hpp) | `abc::kmac128::authenticate` |
| C# | [Source](csharp/Kmac128.cs) | `Kmac128.Authenticate` |
| Go | [Source](go/kmac128.go) | `Authenticate` |
| Java | [Source](java/Kmac128.java) | `Kmac128.authenticate` |
| JavaScript | [Source](javascript/index.mjs) | `authenticate` |
| Kotlin | [Source](kotlin/Kmac128.kt) | `Kmac128.authenticate` |
| Python | [Source](python/abc_kmac128.py) | `authenticate` |
| Rust | [Source](rust/src/lib.rs) | `authenticate` |
| Swift | [Source](swift/AbcKmac128.swift) | `AbcKmac128.authenticate` |
| TypeScript | [Source](typescript/index.mts) | `authenticate` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
