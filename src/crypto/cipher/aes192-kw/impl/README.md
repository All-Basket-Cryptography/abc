# AES-192-KW SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/aes-modes/README.md#build-and-consume)

The public byte interface provides `seal(key, context, input)` and `open(key, context, input)`. Supply the profile's exact context encoding. C takes caller-owned output storage and reports the number of bytes written on success. The other SDKs allocate their result. Consult the build guide for each language's provider and rejection contract.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/aes192_kw.h) | `abc_aes192_kw_seal`, `abc_aes192_kw_open` |
| C++ | [Source](cpp/aes192_kw.hpp) | `abc::aes192_kw::seal`, `abc::aes192_kw::open` |
| C# | [Source](csharp/Aes192Kw.cs) | `Aes192Kw` Seal and Open |
| Go | [Source](go/aes192kw.go) | `Seal`, `Open` |
| Java | [Source](java/Aes192Kw.java) | `Aes192Kw` `seal`, `open` |
| JavaScript | [Source](javascript/index.mjs) | `seal`, `open` |
| Kotlin | [Source](kotlin/Aes192Kw.kt) | `Aes192Kw` `seal`, `open` |
| Python | [Source](python/abc_aes192_kw.py) | `seal`, `open` |
| Rust | [Source](rust/src/lib.rs) | `seal`, `open` |
| Swift | [Source](swift/AbcAes192Kw.swift) | `Aes192Kw` `seal`, `open` |
| TypeScript | [Source](typescript/index.mts) | `seal`, `open` |

Use the replay to exercise this public SDK against the shared vectors.
[Vectors and Lean](../../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/aes-modes-qualification.md#benchmarks)
