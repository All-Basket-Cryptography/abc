# AES-128-XTS SDKs

[Algorithm and parameters](../README.md) · [Build and consumption](../../../../internal/providers/aes-modes/README.md#build-and-consume)

The public byte interface provides `seal(key, context, input)` and `open(key, context, input)`. Supply the profile's exact context encoding. C takes caller-owned output storage and reports the number of bytes written on success. The other SDKs allocate their result. Consult the build guide for each language's provider and rejection contract.

| Language | Entry file | Callable API |
| --- | --- | --- |
| C | [Source](c/aes128_xts.h) | `abc_aes128_xts_seal`, `abc_aes128_xts_open` |
| C++ | [Source](cpp/aes128_xts.hpp) | `abc::aes128_xts::seal`, `abc::aes128_xts::open` |
| C# | [Source](csharp/Aes128Xts.cs) | `Aes128Xts` Seal and Open |
| Go | [Source](go/aes128xts.go) | `Seal`, `Open` |
| Java | [Source](java/Aes128Xts.java) | `Aes128Xts` `seal`, `open` |
| JavaScript | [Source](javascript/index.mjs) | `seal`, `open` |
| Kotlin | [Source](kotlin/Aes128Xts.kt) | `Aes128Xts` `seal`, `open` |
| Python | [Source](python/abc_aes128_xts.py) | `seal`, `open` |
| Rust | [Source](rust/src/lib.rs) | `seal`, `open` |
| Swift | [Source](swift/AbcAes128Xts.swift) | `Aes128Xts` `seal`, `open` |
| TypeScript | [Source](typescript/index.mts) | `seal`, `open` |

Use the replay to exercise this public SDK against the shared vectors.
[Vectors and Lean](../../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmarks](../../../../../docs/plan/aes-modes-qualification.md#benchmarks)
