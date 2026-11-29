# cSHAKE128 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/cshake128.h) | `abc_cshake128_digest` |
| C++ | [Source](cpp/cshake128.hpp) | `abc::cshake128::digest` |
| C# | [Source](csharp/CShake128.cs) | `CShake128.Digest` |
| Go | [Source](go/cshake128.go) | `Digest` |
| Java | [Source](java/CShake128.java) | `CShake128.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/CShake128.kt) | `CShake128.digest` |
| Python | [Source](python/abc_cshake128.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcCShake128.swift) | `AbcCShake128.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
