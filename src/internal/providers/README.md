# Shared provider dependencies

[Shared internals](../README.md) · [Cryptographic algorithms](../../crypto/README.md) · [Language index](../../../docs/guides/languages.md)

| Provider setup | What belongs here |
| --- | --- |
| [ECMAScript](ecmascript/README.md) | Locked dependencies for JavaScript and TypeScript profile providers. |
| [Python](python/README.md) | Python provider dependencies and setup for the profiles that use them. |
| [C#](csharp/README.md) | Shared locked .NET provider setup used by the relevant leaves. |
| [Formal tools](formal/README.md) | Shared formal replay provider setup. |
| [Extended profiles](extended/README.md) | Shared cores, language-specific build instructions, and vectors for 20 profiles. |
| [AES AEAD profiles](aes-aead/README.md) | Shared cores and vectors for AES-192-GCM and AES-128/192/256-CCM. |
| [AES mode profiles](aes-modes/README.md) | Shared providers and vectors for CBC, CTR, CMAC, SIV, KW, KWP, and XTS. |
| [AES mode extensions](aes-mode-extensions/README.md) | Shared CFB, OFB, CBC-CS and GMAC providers and vectors. |
| [Cryptographic interoperability](interop/README.md) | Shared digest, HMAC, OTP and KDF implementations and conformance vectors. |
| [Signature verification](signature-verification/README.md) | Shared RSA and ECDSA public-key providers, proof models and conformance corpus. |
| [XChaCha profiles](xchacha/README.md) | Shared HChaCha20 implementations and conformance vectors for XChaCha20 and XChaCha20-Poly1305. |
| [Sponge profiles](sponge/README.md) | Shared Keccak and Ascon composition code, standards vectors, and language build instructions for 20 profiles. |
| [Key derivation profiles](key-derivation/README.md) | Shared derivation code, standards vectors, and language build instructions for 20 profiles. |

Each algorithm's implementation index links to its public language entries and
the provider build instructions. Qualification records identify the provider
and version behind a measured result.
[Qualification matrix](../../../docs/plan/multi-language-qualification.md) · [Input contracts](../inputs/README.md)
