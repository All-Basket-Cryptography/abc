# AES-192-SIV SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/aes-modes/README.md#build-and-consume)

The public byte interface provides `seal(key, context, input)` and `open(key, context, input)`. Supply the profile's exact context encoding. C takes caller-owned output storage and reports the number of bytes written on success. The other SDKs allocate their result. Consult the build guide for each language's provider and rejection contract.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/aes192_siv.h) | `abc_aes192_siv_seal`, `abc_aes192_siv_open` |
| C++ | [Source](cpp/aes192_siv.hpp) | `abc::aes192_siv::seal`, `abc::aes192_siv::open` |
| C# | [Source](csharp/Aes192Siv.cs) | `Aes192Siv` Seal and Open |
| Go | [Source](go/aes192siv.go) | `Seal`, `Open` |
| Java | [Source](java/Aes192Siv.java) | `Aes192Siv` `seal`, `open` |
| JavaScript | [Source](javascript/index.mjs) | `seal`, `open` |
| Kotlin | [Source](kotlin/Aes192Siv.kt) | `Aes192Siv` `seal`, `open` |
| Python | [Source](python/abc_aes192_siv.py) | `seal`, `open` |
| Rust | [Source](rust/src/lib.rs) | `seal`, `open` |
| Swift | [Source](swift/AbcAes192Siv.swift) | `Aes192Siv` `seal`, `open` |
| TypeScript | [Source](typescript/index.mts) | `seal`, `open` |

Use the replay to exercise this public SDK against the shared vectors.
[Vectors and Lean](../../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/aes-modes-qualification.md#benchmarks)
