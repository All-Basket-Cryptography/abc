# TurboSHAKE256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/turboshake256.h) | `abc_turboshake256_digest` |
| C++ | [Source](cpp/turboshake256.hpp) | `abc::turboshake256::digest` |
| C# | [Source](csharp/TurboShake256.cs) | `TurboShake256.Digest` |
| Go | [Source](go/turboshake256.go) | `Digest` |
| Java | [Source](java/TurboShake256.java) | `TurboShake256.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/TurboShake256.kt) | `TurboShake256.digest` |
| Python | [Source](python/abc_turboshake256.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcTurboShake256.swift) | `AbcTurboShake256.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
