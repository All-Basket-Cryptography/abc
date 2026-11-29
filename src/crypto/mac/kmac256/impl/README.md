# KMAC256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/kmac256.h) | `abc_kmac256_authenticate` |
| C++ | [Source](cpp/kmac256.hpp) | `abc::kmac256::authenticate` |
| C# | [Source](csharp/Kmac256.cs) | `Kmac256.Authenticate` |
| Go | [Source](go/kmac256.go) | `Authenticate` |
| Java | [Source](java/Kmac256.java) | `Kmac256.authenticate` |
| JavaScript | [Source](javascript/index.mjs) | `authenticate` |
| Kotlin | [Source](kotlin/Kmac256.kt) | `Kmac256.authenticate` |
| Python | [Source](python/abc_kmac256.py) | `authenticate` |
| Rust | [Source](rust/src/lib.rs) | `authenticate` |
| Swift | [Source](swift/AbcKmac256.swift) | `AbcKmac256.authenticate` |
| TypeScript | [Source](typescript/index.mts) | `authenticate` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
