# Counter KBKDF with HMAC-SHA-256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/key-derivation/README.md#build-and-consume)

C, Go and Rust write the result into caller-owned storage. Set the requested
length with the C length argument or the Go and Rust destination slice.
The other APIs take a byte count and return the derived bytes. Integrate
the exact input and context encodings required by the protocol.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/kbkdf_ctr_hmac_sha256.h) | `abc_kbkdf_ctr_hmac_sha256_derive` |
| C++ | [Source](cpp/kbkdf_ctr_hmac_sha256.hpp) | `abc::kbkdf_ctr_hmac_sha256::derive` |
| C# | [Source](csharp/KbkdfCtrHmacSha256.cs) | `KbkdfCtrHmacSha256.Derive` |
| Go | [Source](go/kbkdfctrhmacsha256.go) | `Derive` |
| Java | [Source](java/KbkdfCtrHmacSha256.java) | `KbkdfCtrHmacSha256.derive` |
| JavaScript | [Source](javascript/index.mjs) | `derive` |
| Kotlin | [Source](kotlin/KbkdfCtrHmacSha256.kt) | `KbkdfCtrHmacSha256.derive` |
| Python | [Source](python/abc_kbkdf_ctr_hmac_sha256.py) | `derive` |
| Rust | [Source](rust/src/lib.rs) | `derive` |
| Swift | [Source](swift/AbcKbkdfCtrHmacSha256.swift) | `AbcKbkdfCtrHmacSha256.derive` |
| TypeScript | [Source](typescript/index.mts) | `derive` |

Run the shared vectors through the SDK and select the language lane for
conformance or performance measurement.
[Vectors and Lean](../../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/key-derivation-qualification.md#benchmarks)
