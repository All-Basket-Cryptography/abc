# TupleHashXOF256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/tuplehashxof256.h) | `abc_tuplehashxof256_digest` |
| C++ | [Source](cpp/tuplehashxof256.hpp) | `abc::tuplehashxof256::digest` |
| C# | [Source](csharp/TupleHashXof256.cs) | `TupleHashXof256.Digest` |
| Go | [Source](go/tuplehashxof256.go) | `Digest` |
| Java | [Source](java/TupleHashXof256.java) | `TupleHashXof256.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/TupleHashXof256.kt) | `TupleHashXof256.digest` |
| Python | [Source](python/abc_tuplehashxof256.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcTupleHashXof256.swift) | `AbcTupleHashXof256.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
