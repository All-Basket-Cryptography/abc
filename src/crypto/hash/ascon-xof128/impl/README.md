# Ascon-XOF128 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/ascon_xof128.h) | `abc_ascon_xof128_digest` |
| C++ | [Source](cpp/ascon_xof128.hpp) | `abc::ascon_xof128::digest` |
| C# | [Source](csharp/AsconXof128.cs) | `AsconXof128.Digest` |
| Go | [Source](go/asconxof128.go) | `Digest` |
| Java | [Source](java/AsconXof128.java) | `AsconXof128.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/AsconXof128.kt) | `AsconXof128.digest` |
| Python | [Source](python/abc_ascon_xof128.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcAsconXof128.swift) | `AbcAsconXof128.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
