# AES-128-CMAC SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/aes-modes/README.md#build-and-consume)

The public byte interface provides `authenticate(key, input)`. The returned tag is 16 bytes. C takes caller-owned output storage and reports the number of bytes written on success. The other SDKs allocate their result. Consult the build guide for each language's provider and rejection contract.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/aes128_cmac.h) | `abc_aes128_cmac_authenticate` |
| C++ | [Source](cpp/aes128_cmac.hpp) | `abc::aes128_cmac::authenticate` |
| C# | [Source](csharp/Aes128Cmac.cs) | `Aes128Cmac` Authenticate |
| Go | [Source](go/aes128cmac.go) | `Authenticate` |
| Java | [Source](java/Aes128Cmac.java) | `Aes128Cmac` `authenticate` |
| JavaScript | [Source](javascript/index.mjs) | `authenticate` |
| Kotlin | [Source](kotlin/Aes128Cmac.kt) | `Aes128Cmac` `authenticate` |
| Python | [Source](python/abc_aes128_cmac.py) | `authenticate` |
| Rust | [Source](rust/src/lib.rs) | `authenticate` |
| Swift | [Source](swift/AbcAes128Cmac.swift) | `Aes128Cmac` `authenticate` |
| TypeScript | [Source](typescript/index.mts) | `authenticate` |

Use the replay to exercise this public SDK against the shared vectors.
[Vectors and Lean](../../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/aes-modes-qualification.md#benchmarks)
