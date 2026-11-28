# SHA-256 research SDKs

[Algorithm guide / 演算法指南](../README.md) · [Language implementations](../impl/README.md) · [Release guide](../../../../../tools/release/README.md)

These entries package or bind the portable Rust SHA-256 core for consumers. The native implementation tree also has independent and provider-backed SHA-256 entries. Choose the entry that corresponds to the provider, interface, and evidence you need. The binding paths have separate conformance and platform boundaries.

| Entry | Interface and starting point |
| --- | --- |
| Rust research crate | [Rust core README](../impl/rust/README.md) and [crate packaging](../../../../../tools/release/README.md). |
| [C](c/README.md) | Versioned C ABI, streaming handles and CMake consumption. |
| [C++](cpp/README.md) | C++17 ownership wrapper over the C ABI. |
| [Go](go/README.md) | Go module and native ABI for the documented Windows target. |
| [Java](java/README.md) | JNI research package and JDK consumer. |
| [npm](npm/README.md) | WASM backend, JavaScript entry point and TypeScript declarations. |
| [Python](python/README.md) | PyO3 binding with wheel and source distribution paths. |
| [Swift](swift/README.md) | Swift package over the C ABI with macOS arm64 evidence. |
| [Android](android/README.md) | Kotlin/Android AAR research package and emulator evidence. |
| [.NET](dotnet/README.md) | .NET research package over a platform-specific native provider. |
| [WASI](wasi/README.md) | Component-oriented research interface for the documented WASI runtime. |

Start with the leaf's installation and external-consumer steps. Record the artifact digest, and apply its exact feature, host and platform evidence. Research package support is recorded in the [acceptance history](../../../../../docs/status/acceptance.md) and [native SDK evidence](../../../../../docs/status/native-sdks.md).

這些 SDK 將 Rust SHA-256 封裝為特定語言及平台的研究用介面。請按表查閱安裝、ABI、外部消費端、平台與錯誤處理。獨立實作請從語言實作目錄選擇。各套件的可用性以實際成品、目標和驗證紀錄為準。
