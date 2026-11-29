# Shared provider dependencies

[Cryptographic algorithms](../README.md) · [Language index](../../../docs/guides/languages.md)

| Provider setup | What belongs here |
| --- | --- |
| [ECMAScript](ecmascript/README.md) | Locked dependencies for JavaScript and TypeScript profile providers. |
| [Python](python/README.md) | Python provider dependencies and setup for the profiles that use them. |
| [C#](csharp/README.md) | Shared locked .NET provider setup used by the relevant leaves. |
| [Formal tools](formal/README.md) | Shared formal replay provider setup. |
| [Extended profiles](extended/README.md) | Language-specific implementations and provider entry points for the 20 additional profiles. |
| [AES AEAD profiles](aes-aead/README.md) | Language-specific entries for AES-192-GCM and AES-128/192/256-CCM. |
| [XChaCha profiles](xchacha/README.md) | Language SDKs and shared verification fixtures for XChaCha20 and XChaCha20-Poly1305. |

Each implementation README identifies whether the profile uses an original-language core, a language runtime provider, or a locked external implementation. Record the provider and version when comparing evidence. [Qualification matrix](../../../docs/plan/multi-language-qualification.md) · [Input contracts](../inputs/README.md)

這裡集中共用依賴。各語言的算法葉節點仍各自記錄所選 provider、版本、錯誤處理及適用平台。
