# TupleHashXOF128 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/tuplehashxof128.h) | `abc_tuplehashxof128_digest` |
| C++ | [Source](cpp/tuplehashxof128.hpp) | `abc::tuplehashxof128::digest` |
| C# | [Source](csharp/TupleHashXof128.cs) | `TupleHashXof128.Digest` |
| Go | [Source](go/tuplehashxof128.go) | `Digest` |
| Java | [Source](java/TupleHashXof128.java) | `TupleHashXof128.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/TupleHashXof128.kt) | `TupleHashXof128.digest` |
| Python | [Source](python/abc_tuplehashxof128.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcTupleHashXof128.swift) | `AbcTupleHashXof128.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
