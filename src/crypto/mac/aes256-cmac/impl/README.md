# AES-256-CMAC SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/aes-modes/README.md#build-and-consume)

The public byte interface provides `authenticate(key, input)`. The returned tag is 16 bytes. C takes caller-owned output storage and reports the number of bytes written on success. The other SDKs allocate their result. Consult the build guide for each language's provider and rejection contract.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/aes256_cmac.h) | `abc_aes256_cmac_authenticate` |
| C++ | [Source](cpp/aes256_cmac.hpp) | `abc::aes256_cmac::authenticate` |
| C# | [Source](csharp/Aes256Cmac.cs) | `Aes256Cmac` Authenticate |
| Go | [Source](go/aes256cmac.go) | `Authenticate` |
| Java | [Source](java/Aes256Cmac.java) | `Aes256Cmac` `authenticate` |
| JavaScript | [Source](javascript/index.mjs) | `authenticate` |
| Kotlin | [Source](kotlin/Aes256Cmac.kt) | `Aes256Cmac` `authenticate` |
| Python | [Source](python/abc_aes256_cmac.py) | `authenticate` |
| Rust | [Source](rust/src/lib.rs) | `authenticate` |
| Swift | [Source](swift/AbcAes256Cmac.swift) | `Aes256Cmac` `authenticate` |
| TypeScript | [Source](typescript/index.mts) | `authenticate` |

Use the replay to exercise this public SDK against the shared vectors.
[Vectors and Lean](../../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/aes-modes-qualification.md#benchmarks)
