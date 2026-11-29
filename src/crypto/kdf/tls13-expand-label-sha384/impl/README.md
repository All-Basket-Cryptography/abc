# TLS 1.3 HKDF-Expand-Label with SHA-384 SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/key-derivation/README.md#build-and-consume)

C, Go and Rust write the result into caller-owned storage. Set the requested
length with the C length argument or the Go and Rust destination slice.
The other APIs take a byte count and return the derived bytes. Integrate
the exact input and context encodings required by the protocol.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/tls13_expand_label_sha384.h) | `abc_tls13_expand_label_sha384_derive` |
| C++ | [Source](cpp/tls13_expand_label_sha384.hpp) | `abc::tls13_expand_label_sha384::derive` |
| C# | [Source](csharp/Tls13ExpandLabelSha384.cs) | `Tls13ExpandLabelSha384.Derive` |
| Go | [Source](go/tls13expandlabelsha384.go) | `Derive` |
| Java | [Source](java/Tls13ExpandLabelSha384.java) | `Tls13ExpandLabelSha384.derive` |
| JavaScript | [Source](javascript/index.mjs) | `derive` |
| Kotlin | [Source](kotlin/Tls13ExpandLabelSha384.kt) | `Tls13ExpandLabelSha384.derive` |
| Python | [Source](python/abc_tls13_expand_label_sha384.py) | `derive` |
| Rust | [Source](rust/src/lib.rs) | `derive` |
| Swift | [Source](swift/AbcTls13ExpandLabelSha384.swift) | `AbcTls13ExpandLabelSha384.derive` |
| TypeScript | [Source](typescript/index.mts) | `derive` |

Run the shared vectors through the SDK and select the language lane for
conformance or performance measurement.
[Vectors and Lean](../../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/key-derivation-qualification.md#benchmarks)
