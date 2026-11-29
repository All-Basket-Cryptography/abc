# ParallelHashXOF128 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/parallelhashxof128.h) | `abc_parallelhashxof128_digest` |
| C++ | [Source](cpp/parallelhashxof128.hpp) | `abc::parallelhashxof128::digest` |
| C# | [Source](csharp/ParallelHashXof128.cs) | `ParallelHashXof128.Digest` |
| Go | [Source](go/parallelhashxof128.go) | `Digest` |
| Java | [Source](java/ParallelHashXof128.java) | `ParallelHashXof128.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/ParallelHashXof128.kt) | `ParallelHashXof128.digest` |
| Python | [Source](python/abc_parallelhashxof128.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcParallelHashXof128.swift) | `AbcParallelHashXof128.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
