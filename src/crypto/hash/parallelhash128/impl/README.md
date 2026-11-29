# ParallelHash128 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/parallelhash128.h) | `abc_parallelhash128_digest` |
| C++ | [Source](cpp/parallelhash128.hpp) | `abc::parallelhash128::digest` |
| C# | [Source](csharp/ParallelHash128.cs) | `ParallelHash128.Digest` |
| Go | [Source](go/parallelhash128.go) | `Digest` |
| Java | [Source](java/ParallelHash128.java) | `ParallelHash128.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/ParallelHash128.kt) | `ParallelHash128.digest` |
| Python | [Source](python/abc_parallelhash128.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcParallelHash128.swift) | `AbcParallelHash128.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
