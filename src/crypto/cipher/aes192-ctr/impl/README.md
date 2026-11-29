# AES-192-CTR SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/aes-modes/README.md#build-and-consume)

The public byte interface provides `seal(key, context, input)` and `open(key, context, input)`. Supply the profile's exact context encoding. C takes caller-owned output storage and reports the number of bytes written on success. The other SDKs allocate their result. Consult the build guide for each language's provider and rejection contract.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/aes192_ctr.h) | `abc_aes192_ctr_seal`, `abc_aes192_ctr_open` |
| C++ | [Source](cpp/aes192_ctr.hpp) | `abc::aes192_ctr::seal`, `abc::aes192_ctr::open` |
| C# | [Source](csharp/Aes192Ctr.cs) | `Aes192Ctr` Seal and Open |
| Go | [Source](go/aes192ctr.go) | `Seal`, `Open` |
| Java | [Source](java/Aes192Ctr.java) | `Aes192Ctr` `seal`, `open` |
| JavaScript | [Source](javascript/index.mjs) | `seal`, `open` |
| Kotlin | [Source](kotlin/Aes192Ctr.kt) | `Aes192Ctr` `seal`, `open` |
| Python | [Source](python/abc_aes192_ctr.py) | `seal`, `open` |
| Rust | [Source](rust/src/lib.rs) | `seal`, `open` |
| Swift | [Source](swift/AbcAes192Ctr.swift) | `Aes192Ctr` `seal`, `open` |
| TypeScript | [Source](typescript/index.mts) | `seal`, `open` |

Use the replay to exercise this public SDK against the shared vectors.
[Vectors and Lean](../../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/aes-modes-qualification.md#benchmarks)
