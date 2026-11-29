# KBKDF with KMAC128 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/key-derivation/README.md#build-and-consume)

C, Go and Rust write the result into caller-owned storage. Set the requested
length with the C length argument or the Go and Rust destination slice.
The other APIs take a byte count and return the derived bytes. Integrate
the exact input and context encodings required by the protocol.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/kbkdf_kmac128.h) | `abc_kbkdf_kmac128_derive` |
| C++ | [Source](cpp/kbkdf_kmac128.hpp) | `abc::kbkdf_kmac128::derive` |
| C# | [Source](csharp/KbkdfKmac128.cs) | `KbkdfKmac128.Derive` |
| Go | [Source](go/kbkdfkmac128.go) | `Derive` |
| Java | [Source](java/KbkdfKmac128.java) | `KbkdfKmac128.derive` |
| JavaScript | [Source](javascript/index.mjs) | `derive` |
| Kotlin | [Source](kotlin/KbkdfKmac128.kt) | `KbkdfKmac128.derive` |
| Python | [Source](python/abc_kbkdf_kmac128.py) | `derive` |
| Rust | [Source](rust/src/lib.rs) | `derive` |
| Swift | [Source](swift/AbcKbkdfKmac128.swift) | `AbcKbkdfKmac128.derive` |
| TypeScript | [Source](typescript/index.mts) | `derive` |

Run the shared vectors through the SDK and select the language lane for
conformance or performance measurement.
[Vectors and Lean](../../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/key-derivation-qualification.md#benchmarks)
