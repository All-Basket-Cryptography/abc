# Key derivation profiles

[Key derivation index](../../../crypto/kdf/README.md) · [Language index](../../../../docs/guides/languages.md) · [Qualification](../../../../docs/plan/key-derivation-qualification.md)

This portfolio provides 20 byte-oriented key derivation profiles in C,
C++, C#, Go, Java, JavaScript, Kotlin, Python, Rust, Swift and TypeScript.
Select the exact construction and primitive named in the protocol. These
APIs consume existing secret key material. Password-based applications
have their own KDFs and resource parameters.
[Password KDFs](../../../crypto/kdf/README.md)

## Profiles

| Construction | Profile variants | Input contract |
| --- | --- | --- |
| Counter KBKDF with HMAC | [SHA-256](../../../crypto/kdf/kbkdf-ctr-hmac-sha256/README.md) · [SHA-384](../../../crypto/kdf/kbkdf-ctr-hmac-sha384/README.md) · [SHA-512](../../../crypto/kdf/kbkdf-ctr-hmac-sha512/README.md) · [SHA3-256](../../../crypto/kdf/kbkdf-ctr-hmac-sha3-256/README.md) | PRF key and caller-encoded fixed information. [SP 800-108 r1 §4.1](https://doi.org/10.6028/NIST.SP.800-108r1-upd1) |
| One-Step KDF with a hash | [SHA-256](../../../crypto/kdf/onestep-sha256/README.md) · [SHA-384](../../../crypto/kdf/onestep-sha384/README.md) · [SHA-512](../../../crypto/kdf/onestep-sha512/README.md) · [SHA3-256](../../../crypto/kdf/onestep-sha3-256/README.md) | Shared secret and FixedInfo. The counter precedes the secret. [SP 800-56C r2 §4](https://doi.org/10.6028/NIST.SP.800-56Cr2) |
| One-Step KDF with HMAC | [SHA-256](../../../crypto/kdf/onestep-hmac-sha256/README.md) · [SHA-384](../../../crypto/kdf/onestep-hmac-sha384/README.md) · [SHA-512](../../../crypto/kdf/onestep-hmac-sha512/README.md) · [SHA3-256](../../../crypto/kdf/onestep-hmac-sha3-256/README.md) | Shared secret, FixedInfo and explicit or default salt. [SP 800-56C r2 §4](https://doi.org/10.6028/NIST.SP.800-56Cr2) |
| X9.63 KDF | [SHA-256](../../../crypto/kdf/x963kdf-sha256/README.md) · [SHA-384](../../../crypto/kdf/x963kdf-sha384/README.md) · [SHA-512](../../../crypto/kdf/x963kdf-sha512/README.md) · [SHA3-256](../../../crypto/kdf/x963kdf-sha3-256/README.md) | Shared secret and SharedInfo. The counter follows the secret. [RFC 8418 §2.1](https://www.rfc-editor.org/rfc/rfc8418.html#section-2.1) |
| TLS 1.3 HKDF-Expand-Label | [SHA-256](../../../crypto/kdf/tls13-expand-label-sha256/README.md) · [SHA-384](../../../crypto/kdf/tls13-expand-label-sha384/README.md) | Established TLS secret, unprefixed label and context. [RFC 9846 §7.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1) |
| KBKDF with KMAC | [KMAC128](../../../crypto/kdf/kbkdf-kmac128/README.md) · [KMAC256](../../../crypto/kdf/kbkdf-kmac256/README.md) | PRF key, label and context for fixed-length KMAC. [SP 800-108 r1 §4.4](https://doi.org/10.6028/NIST.SP.800-108r1-upd1) |

Requests use whole bytes and positive lengths. The common output ABI
accepts up to `0x1fffffff` bytes, subject to language and caller allocation
limits. TLS adds tighter wire bounds. Its secret is exactly 32 or 48 bytes,
its label is 1–249 bytes before the `tls13 ` prefix, its context is at most
255 bytes, and its output is at most 255 HMAC blocks. KMAC128 and KMAC256
require keys of at least 16 and 32 bytes respectively.
[SP 800-108r1-upd1](https://doi.org/10.6028/NIST.SP.800-108r1-upd1) · [SP 800-56C Rev. 2](https://doi.org/10.6028/NIST.SP.800-56Cr2) · [RFC 9846 §7.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1)

For raw counter KBKDF, the SDK takes opaque `fixedInfo` and places it
after the 32-bit counter. Apply the protocol's injective encoding of
Label, Context, and the intended output length before calling the API.
One-Step and X9.63 similarly take a protocol-encoded information field.
The TLS and KMAC entry points supply their defined framing.
[Protocol and encoding considerations](../../../../docs/plan/key-derivation-qualification.md#construction-contracts)

## Build and consume

Use the public entry point in the algorithm's `impl/<language>` directory.
C, Go and Rust write to caller-provided output storage. The other SDKs
take a byte length and return the result. Follow each API's argument order
for label, context or salt. Match the selected hash with the negotiated
or persisted algorithm identifier.

| Language | Consume from a checkout |
| --- | --- |
| C | Include the profile header and link the native backend or use the runner's compiler invocation. [C guide](c/README.md) |
| C++ | Include the profile header and link the C++ backend with its documented dependencies. [C++ build driver](cpp/check.py) |
| C# | Reference the .NET 10 project and use the class under `Abc.Cryptography.Algorithms`. [Library project](csharp/Abc.Cryptography.KeyDerivation.csproj) · [Consumer](csharp/tests/Consumer.csproj) |
| Go | Import the profile package from the ABC crypto workspace. [Go guide](go/README.md) |
| Java | Build with JDK 17 and import the class from `org.allbasket.abc.algorithms`. [JVM build driver](java/check.py) |
| JavaScript | Import the profile's `index.mjs` and pass byte arrays. [JavaScript guide](javascript/README.md) |
| Kotlin | Build with Kotlin 2.1.21 on JDK 17 and import the profile object from `org.allbasket.abc.algorithms.kotlin`. [JVM build driver](java/check.py) |
| Python | Import the profile with the checkout root on the module search path. [Python guide](python/README.md) |
| Rust | Use the profile's Cargo manifest as a path dependency. [Rust guide](rust/README.md) |
| Swift | Select the profile-specific product from the local SwiftPM package. [Crypto products](../../../crypto/Package.swift) · [Separate consumer](../../../../tools/compatibility/portfolio/swift/Package.swift) |
| TypeScript | Import the profile's `index.mts` and pass byte arrays. [TypeScript guide](typescript/README.md) |

## Verify and measure

From the repository root, run the shared fixture and Lean replay. Use
fresh output directories and select installed languages with `--languages`.
Run the Swift lane on macOS. On Windows, load `tools/build/abc-env.ps1`
before package management and verification.
[Build setup and Windows storage](../../../../tools/build/README.md#windows-local-storage)

```sh
python -B -m tools.compatibility.portfolio.key_derivation --output .abc/key-derivation-replay
python -B src/internal/providers/key-derivation/spec/check.py
python -B -m tools.benchmarks.key_derivation --output .abc/key-derivation-benchmark
```

The fixture contains 138 known results and 52 expected rejections.
Benchmark workloads derive 32, 64 and 1,024 output bytes for each
profile. The qualification report describes the model, evidence sources
and measurement conditions.
[Shared fixture](vectors.txt) · [Proof and conformance](../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmark procedure](../../../../docs/plan/key-derivation-qualification.md#benchmarks)
