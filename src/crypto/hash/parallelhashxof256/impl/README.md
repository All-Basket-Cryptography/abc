# ParallelHashXOF256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/parallelhashxof256.h) | `abc_parallelhashxof256_digest` |
| C++ | [Source](cpp/parallelhashxof256.hpp) | `abc::parallelhashxof256::digest` |
| C# | [Source](csharp/ParallelHashXof256.cs) | `ParallelHashXof256.Digest` |
| Go | [Source](go/parallelhashxof256.go) | `Digest` |
| Java | [Source](java/ParallelHashXof256.java) | `ParallelHashXof256.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/ParallelHashXof256.kt) | `ParallelHashXof256.digest` |
| Python | [Source](python/abc_parallelhashxof256.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcParallelHashXof256.swift) | `AbcParallelHashXof256.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
