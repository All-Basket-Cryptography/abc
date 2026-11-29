# TupleHash256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/tuplehash256.h) | `abc_tuplehash256_digest` |
| C++ | [Source](cpp/tuplehash256.hpp) | `abc::tuplehash256::digest` |
| C# | [Source](csharp/TupleHash256.cs) | `TupleHash256.Digest` |
| Go | [Source](go/tuplehash256.go) | `Digest` |
| Java | [Source](java/TupleHash256.java) | `TupleHash256.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/TupleHash256.kt) | `TupleHash256.digest` |
| Python | [Source](python/abc_tuplehash256.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcTupleHash256.swift) | `AbcTupleHash256.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
