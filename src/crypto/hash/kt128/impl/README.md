# KT128 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/kt128.h) | `abc_kt128_digest` |
| C++ | [Source](cpp/kt128.hpp) | `abc::kt128::digest` |
| C# | [Source](csharp/Kt128.cs) | `Kt128.Digest` |
| Go | [Source](go/kt128.go) | `Digest` |
| Java | [Source](java/Kt128.java) | `Kt128.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/Kt128.kt) | `Kt128.digest` |
| Python | [Source](python/abc_kt128.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcKt128.swift) | `AbcKt128.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
