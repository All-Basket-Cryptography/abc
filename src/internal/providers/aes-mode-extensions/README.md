# AES mode extension providers

[Shared providers](../README.md) · [Qualification and references](../../../../docs/plan/aes-mode-extensions-qualification.md) · [Lean proof index](spec/README.md)

Each profile defines its own public entry point. The implementations share
provider code by language. Key length is exact for the profile.

| Profiles | Key sizes | Context and input |
| --- | --- | --- |
| CFB8, CFB128 and OFB | 16, 24, 32 bytes | 16-byte IV. CFB128 accepts whole blocks. CFB8 and OFB accept any byte length. |
| CBC-CS1, CBC-CS2 and CBC-CS3 | 16, 24, 32 bytes | 16-byte IV. At least one 16-byte block. The output length equals the input length. |
| GMAC | 16, 24, 32 bytes | 12-byte nonce, up to 2,147,483,647 AAD bytes and a full 16-byte tag. |

The maximum input length is 2,147,483,647 bytes. Cipher functions are
`seal(key, iv, input)` and `open(key, iv, input)`. GMAC exposes
`authenticate(key, nonce, aad)` and `verify(key, nonce, aad, tag)`.
Verify returns false for a wrong tag or inadmissible input. Other entry
points report invalid input using the language's documented error type.

[Ciphers and SDKs](../../../crypto/cipher/README.md) · [GMAC and SDKs](../../../crypto/mac/README.md)

| Language | Backend and local prerequisites |
| --- | --- |
| C, C++ and Swift | OpenSSL 3 headers and `libcrypto`. SwiftPM resolves `libcrypto` through `pkg-config`. |
| Go | Go 1.27 standard-library AES, CBC and GCM. |
| Java and Kotlin | JDK 17 JCE and Kotlin 2.1.21. |
| C# | .NET 10 platform AES and AES-GCM. |
| JavaScript and TypeScript | Node.js 24.12.0 and its OpenSSL providers. |
| Python | PyCA cryptography 50.0.2. |
| Rust | Rust 1.92 with the locked `aes` and `aes-gcm` dependencies. |

From the repository root, select your installed languages with
`--languages` or run all eleven with the default.

```sh
python -B -m tools.compatibility.portfolio.aes_mode_extensions --output .abc/artifacts/aes-mode-extensions --bench
```

Load the ABC environment first on Windows. The vectors use the format
`id|key|iv_or_nonce|input|output` with hexadecimal bytes and `-` for a
rejection. Save the three reference files in one directory using their
original filenames to regenerate the corpus.
[aesmmt.zip](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/aes/aesmmt.zip) · [gcmtestvectors.zip](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip) · [rfc3962.txt](https://www.rfc-editor.org/rfc/rfc3962.txt)

```sh
python -B -m tools.compatibility.portfolio.aes_mode_extensions_vectors PATH_TO_REFERENCE_FILES
```

[Build setup](../../../../tools/build/README.md) · [Public vectors](vectors.txt)
