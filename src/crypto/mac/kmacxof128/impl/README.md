# KMACXOF128 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/kmacxof128.h) | `abc_kmacxof128_authenticate` |
| C++ | [Source](cpp/kmacxof128.hpp) | `abc::kmacxof128::authenticate` |
| C# | [Source](csharp/KmacXof128.cs) | `KmacXof128.Authenticate` |
| Go | [Source](go/kmacxof128.go) | `Authenticate` |
| Java | [Source](java/KmacXof128.java) | `KmacXof128.authenticate` |
| JavaScript | [Source](javascript/index.mjs) | `authenticate` |
| Kotlin | [Source](kotlin/KmacXof128.kt) | `KmacXof128.authenticate` |
| Python | [Source](python/abc_kmacxof128.py) | `authenticate` |
| Rust | [Source](rust/src/lib.rs) | `authenticate` |
| Swift | [Source](swift/AbcKmacXof128.swift) | `AbcKmacXof128.authenticate` |
| TypeScript | [Source](typescript/index.mts) | `authenticate` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
