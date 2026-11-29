# Counter KBKDF with HMAC-SHA3-256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/key-derivation/README.md#build-and-consume)

C, Go and Rust write the result into caller-owned storage. Set the requested
length with the C length argument or the Go and Rust destination slice.
The other APIs take a byte count and return the derived bytes. Integrate
the exact input and context encodings required by the protocol.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/kbkdf_ctr_hmac_sha3_256.h) | `abc_kbkdf_ctr_hmac_sha3_256_derive` |
| C++ | [Source](cpp/kbkdf_ctr_hmac_sha3_256.hpp) | `abc::kbkdf_ctr_hmac_sha3_256::derive` |
| C# | [Source](csharp/KbkdfCtrHmacSha3_256.cs) | `KbkdfCtrHmacSha3_256.Derive` |
| Go | [Source](go/kbkdfctrhmacsha3256.go) | `Derive` |
| Java | [Source](java/KbkdfCtrHmacSha3_256.java) | `KbkdfCtrHmacSha3_256.derive` |
| JavaScript | [Source](javascript/index.mjs) | `derive` |
| Kotlin | [Source](kotlin/KbkdfCtrHmacSha3_256.kt) | `KbkdfCtrHmacSha3_256.derive` |
| Python | [Source](python/abc_kbkdf_ctr_hmac_sha3_256.py) | `derive` |
| Rust | [Source](rust/src/lib.rs) | `derive` |
| Swift | [Source](swift/AbcKbkdfCtrHmacSha3256.swift) | `AbcKbkdfCtrHmacSha3256.derive` |
| TypeScript | [Source](typescript/index.mts) | `derive` |

Run the shared vectors through the SDK and select the language lane for
conformance or performance measurement.
[Vectors and Lean](../../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/key-derivation-qualification.md#benchmarks)
