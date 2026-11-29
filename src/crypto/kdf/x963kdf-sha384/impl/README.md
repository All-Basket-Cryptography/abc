# X9.63 KDF with SHA-384 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/key-derivation/README.md#build-and-consume)

C, Go and Rust write the result into caller-owned storage. Set the requested
length with the C length argument or the Go and Rust destination slice.
The other APIs take a byte count and return the derived bytes. Integrate
the exact input and context encodings required by the protocol.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/x963kdf_sha384.h) | `abc_x963kdf_sha384_derive` |
| C++ | [Source](cpp/x963kdf_sha384.hpp) | `abc::x963kdf_sha384::derive` |
| C# | [Source](csharp/X963KdfSha384.cs) | `X963KdfSha384.Derive` |
| Go | [Source](go/x963kdfsha384.go) | `Derive` |
| Java | [Source](java/X963KdfSha384.java) | `X963KdfSha384.derive` |
| JavaScript | [Source](javascript/index.mjs) | `derive` |
| Kotlin | [Source](kotlin/X963KdfSha384.kt) | `X963KdfSha384.derive` |
| Python | [Source](python/abc_x963kdf_sha384.py) | `derive` |
| Rust | [Source](rust/src/lib.rs) | `derive` |
| Swift | [Source](swift/AbcX963KdfSha384.swift) | `AbcX963KdfSha384.derive` |
| TypeScript | [Source](typescript/index.mts) | `derive` |

Run the shared vectors through the SDK and select the language lane for
conformance or performance measurement.
[Vectors and Lean](../../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/key-derivation-qualification.md#benchmarks)
