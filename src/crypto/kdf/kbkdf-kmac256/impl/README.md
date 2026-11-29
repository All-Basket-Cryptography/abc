# KBKDF with KMAC256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/key-derivation/README.md#build-and-consume)

C, Go and Rust write the result into caller-owned storage. Set the requested
length with the C length argument or the Go and Rust destination slice.
The other APIs take a byte count and return the derived bytes. Integrate
the exact input and context encodings required by the protocol.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/kbkdf_kmac256.h) | `abc_kbkdf_kmac256_derive` |
| C++ | [Source](cpp/kbkdf_kmac256.hpp) | `abc::kbkdf_kmac256::derive` |
| C# | [Source](csharp/KbkdfKmac256.cs) | `KbkdfKmac256.Derive` |
| Go | [Source](go/kbkdfkmac256.go) | `Derive` |
| Java | [Source](java/KbkdfKmac256.java) | `KbkdfKmac256.derive` |
| JavaScript | [Source](javascript/index.mjs) | `derive` |
| Kotlin | [Source](kotlin/KbkdfKmac256.kt) | `KbkdfKmac256.derive` |
| Python | [Source](python/abc_kbkdf_kmac256.py) | `derive` |
| Rust | [Source](rust/src/lib.rs) | `derive` |
| Swift | [Source](swift/AbcKbkdfKmac256.swift) | `AbcKbkdfKmac256.derive` |
| TypeScript | [Source](typescript/index.mts) | `derive` |

Run the shared vectors through the SDK and select the language lane for
conformance or performance measurement.
[Vectors and Lean](../../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/key-derivation-qualification.md#benchmarks)
