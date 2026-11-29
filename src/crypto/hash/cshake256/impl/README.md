# cSHAKE256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/cshake256.h) | `abc_cshake256_digest` |
| C++ | [Source](cpp/cshake256.hpp) | `abc::cshake256::digest` |
| C# | [Source](csharp/CShake256.cs) | `CShake256.Digest` |
| Go | [Source](go/cshake256.go) | `Digest` |
| Java | [Source](java/CShake256.java) | `CShake256.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/CShake256.kt) | `CShake256.digest` |
| Python | [Source](python/abc_cshake256.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcCShake256.swift) | `AbcCShake256.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
