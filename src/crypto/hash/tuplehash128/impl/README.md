# TupleHash128 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/tuplehash128.h) | `abc_tuplehash128_digest` |
| C++ | [Source](cpp/tuplehash128.hpp) | `abc::tuplehash128::digest` |
| C# | [Source](csharp/TupleHash128.cs) | `TupleHash128.Digest` |
| Go | [Source](go/tuplehash128.go) | `Digest` |
| Java | [Source](java/TupleHash128.java) | `TupleHash128.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/TupleHash128.kt) | `TupleHash128.digest` |
| Python | [Source](python/abc_tuplehash128.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcTupleHash128.swift) | `AbcTupleHash128.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
