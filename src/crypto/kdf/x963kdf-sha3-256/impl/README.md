# X9.63 KDF with SHA3-256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/key-derivation/README.md#build-and-consume)

C, Go and Rust write the result into caller-owned storage. Set the requested
length with the C length argument or the Go and Rust destination slice.
The other APIs take a byte count and return the derived bytes. Integrate
the exact input and context encodings required by the protocol.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/x963kdf_sha3_256.h) | `abc_x963kdf_sha3_256_derive` |
| C++ | [Source](cpp/x963kdf_sha3_256.hpp) | `abc::x963kdf_sha3_256::derive` |
| C# | [Source](csharp/X963KdfSha3_256.cs) | `X963KdfSha3_256.Derive` |
| Go | [Source](go/x963kdfsha3256.go) | `Derive` |
| Java | [Source](java/X963KdfSha3_256.java) | `X963KdfSha3_256.derive` |
| JavaScript | [Source](javascript/index.mjs) | `derive` |
| Kotlin | [Source](kotlin/X963KdfSha3_256.kt) | `X963KdfSha3_256.derive` |
| Python | [Source](python/abc_x963kdf_sha3_256.py) | `derive` |
| Rust | [Source](rust/src/lib.rs) | `derive` |
| Swift | [Source](swift/AbcX963KdfSha3256.swift) | `AbcX963KdfSha3256.derive` |
| TypeScript | [Source](typescript/index.mts) | `derive` |

Run the shared vectors through the SDK and select the language lane for
conformance or performance measurement.
[Vectors and Lean](../../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/key-derivation-qualification.md#benchmarks)
