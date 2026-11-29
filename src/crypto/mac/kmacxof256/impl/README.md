# KMACXOF256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/kmacxof256.h) | `abc_kmacxof256_authenticate` |
| C++ | [Source](cpp/kmacxof256.hpp) | `abc::kmacxof256::authenticate` |
| C# | [Source](csharp/KmacXof256.cs) | `KmacXof256.Authenticate` |
| Go | [Source](go/kmacxof256.go) | `Authenticate` |
| Java | [Source](java/KmacXof256.java) | `KmacXof256.authenticate` |
| JavaScript | [Source](javascript/index.mjs) | `authenticate` |
| Kotlin | [Source](kotlin/KmacXof256.kt) | `KmacXof256.authenticate` |
| Python | [Source](python/abc_kmacxof256.py) | `authenticate` |
| Rust | [Source](rust/src/lib.rs) | `authenticate` |
| Swift | [Source](swift/AbcKmacXof256.swift) | `AbcKmacXof256.authenticate` |
| TypeScript | [Source](typescript/index.mts) | `authenticate` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
