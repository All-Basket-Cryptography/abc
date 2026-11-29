# KT256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/kt256.h) | `abc_kt256_digest` |
| C++ | [Source](cpp/kt256.hpp) | `abc::kt256::digest` |
| C# | [Source](csharp/Kt256.cs) | `Kt256.Digest` |
| Go | [Source](go/kt256.go) | `Digest` |
| Java | [Source](java/Kt256.java) | `Kt256.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/Kt256.kt) | `Kt256.digest` |
| Python | [Source](python/abc_kt256.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcKt256.swift) | `AbcKt256.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
