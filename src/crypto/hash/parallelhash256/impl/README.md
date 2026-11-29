# ParallelHash256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/parallelhash256.h) | `abc_parallelhash256_digest` |
| C++ | [Source](cpp/parallelhash256.hpp) | `abc::parallelhash256::digest` |
| C# | [Source](csharp/ParallelHash256.cs) | `ParallelHash256.Digest` |
| Go | [Source](go/parallelhash256.go) | `Digest` |
| Java | [Source](java/ParallelHash256.java) | `ParallelHash256.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/ParallelHash256.kt) | `ParallelHash256.digest` |
| Python | [Source](python/abc_parallelhash256.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcParallelHash256.swift) | `AbcParallelHash256.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
