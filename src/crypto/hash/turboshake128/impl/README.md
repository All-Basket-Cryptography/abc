# TurboSHAKE128 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/sponge/README.md#build-and-consume)

The C, Go and Rust APIs derive the requested output size from a caller-provided buffer or slice. The other APIs take a byte length and return a byte sequence.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/turboshake128.h) | `abc_turboshake128_digest` |
| C++ | [Source](cpp/turboshake128.hpp) | `abc::turboshake128::digest` |
| C# | [Source](csharp/TurboShake128.cs) | `TurboShake128.Digest` |
| Go | [Source](go/turboshake128.go) | `Digest` |
| Java | [Source](java/TurboShake128.java) | `TurboShake128.digest` |
| JavaScript | [Source](javascript/index.mjs) | `digest` |
| Kotlin | [Source](kotlin/TurboShake128.kt) | `TurboShake128.digest` |
| Python | [Source](python/abc_turboshake128.py) | `digest` |
| Rust | [Source](rust/src/lib.rs) | `digest` |
| Swift | [Source](swift/AbcTurboShake128.swift) | `AbcTurboShake128.digest` |
| TypeScript | [Source](typescript/index.mts) | `digest` |

Run the public fixtures against the SDK using the shared conformance command.
[Vectors and proof](../../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark procedure](../../../../../docs/plan/sponge-qualification.md#benchmarks)
