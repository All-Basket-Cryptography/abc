# TLS 1.3 HKDF-Expand-Label with SHA-256 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/key-derivation/README.md#build-and-consume)

C, Go and Rust write the result into caller-owned storage. Set the requested
length with the C length argument or the Go and Rust destination slice.
The other APIs take a byte count and return the derived bytes. Integrate
the exact input and context encodings required by the protocol.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/tls13_expand_label_sha256.h) | `abc_tls13_expand_label_sha256_derive` |
| C++ | [Source](cpp/tls13_expand_label_sha256.hpp) | `abc::tls13_expand_label_sha256::derive` |
| C# | [Source](csharp/Tls13ExpandLabelSha256.cs) | `Tls13ExpandLabelSha256.Derive` |
| Go | [Source](go/tls13expandlabelsha256.go) | `Derive` |
| Java | [Source](java/Tls13ExpandLabelSha256.java) | `Tls13ExpandLabelSha256.derive` |
| JavaScript | [Source](javascript/index.mjs) | `derive` |
| Kotlin | [Source](kotlin/Tls13ExpandLabelSha256.kt) | `Tls13ExpandLabelSha256.derive` |
| Python | [Source](python/abc_tls13_expand_label_sha256.py) | `derive` |
| Rust | [Source](rust/src/lib.rs) | `derive` |
| Swift | [Source](swift/AbcTls13ExpandLabelSha256.swift) | `AbcTls13ExpandLabelSha256.derive` |
| TypeScript | [Source](typescript/index.mts) | `derive` |

Run the shared vectors through the SDK and select the language lane for
conformance or performance measurement.
[Vectors and Lean](../../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/key-derivation-qualification.md#benchmarks)
