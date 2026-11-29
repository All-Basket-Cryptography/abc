# Ascon-Hash256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The digest is 32 bytes. C writes to a caller-provided output array. Go and Rust return fixed-size arrays. The other APIs return a new byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/ascon_hash256.h) | `abc_ascon_hash256_digest` |
| C++ | [Source](cpp/ascon_hash256.hpp) | `abc::ascon_hash256::digest` |
| C# | [Source](csharp/AsconHash256.cs) | `AsconHash256.Digest` |
| Go | [Source](go/asconhash256.go) | `Digest` |
| Java | [Source](java/AsconHash256.java) | `AsconHash256.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/AsconHash256.kt) | `AsconHash256.digest` |
| Python | [Source](python/abc_ascon_hash256.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcAsconHash256.swift) | `AbcAsconHash256.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
