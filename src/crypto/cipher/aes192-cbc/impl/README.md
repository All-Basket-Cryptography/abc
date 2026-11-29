# AES-192-CBC SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/aes-modes/README.md#build-and-consume)

The public byte interface provides `seal(key, context, input)` and `open(key, context, input)`. Supply the profile's exact context encoding. C takes caller-owned output storage and reports the number of bytes written on success. The other SDKs allocate their result. Consult the build guide for each language's provider and rejection contract.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/aes192_cbc.h) | `abc_aes192_cbc_seal`, `abc_aes192_cbc_open` |
| C++ | [Source](cpp/aes192_cbc.hpp) | `abc::aes192_cbc::seal`, `abc::aes192_cbc::open` |
| C# | [Source](csharp/Aes192Cbc.cs) | `Aes192Cbc` Seal and Open |
| Go | [Source](go/aes192cbc.go) | `Seal`, `Open` |
| Java | [Source](java/Aes192Cbc.java) | `Aes192Cbc` `seal`, `open` |
| JavaScript | [Source](javascript/index.mjs) | `seal`, `open` |
| Kotlin | [Source](kotlin/Aes192Cbc.kt) | `Aes192Cbc` `seal`, `open` |
| Python | [Source](python/abc_aes192_cbc.py) | `seal`, `open` |
| Rust | [Source](rust/src/lib.rs) | `seal`, `open` |
| Swift | [Source](swift/AbcAes192Cbc.swift) | `Aes192Cbc` `seal`, `open` |
| TypeScript | [Source](typescript/index.mts) | `seal`, `open` |

Use the replay to exercise this public SDK against the shared vectors.
[Vectors and Lean](../../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/aes-modes-qualification.md#benchmarks)
