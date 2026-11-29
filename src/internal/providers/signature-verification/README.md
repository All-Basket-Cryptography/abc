# Signature verification providers

[Provider index](../README.md) · [Signature profiles and SDKs](../../../crypto/signature/README.md) · [Qualification and benchmarks](../../../../docs/plan/signature-verification-qualification.md)

Each public SDK verifies a message using the key, digest, signature scheme
and encoding fixed by its profile. The SDKs accept raw byte strings and
return a boolean. The caller selects the profile and obtains the expected
public key from its application or protocol.

| IDs | Family | Fixed contract |
| --- | --- | --- |
| 1–3 | RSA-2048 PKCS #1 v1.5 | SHA-256, SHA-384 and SHA-512 |
| 4–6 | RSA-2048 PSS | SHA-256, SHA-384 and SHA-512 |
| 7–9 | RSA-3072 PKCS #1 v1.5 | SHA-256, SHA-384 and SHA-512 |
| 10–12 | RSA-3072 PSS | SHA-256, SHA-384 and SHA-512 |
| 13–14 | RSA-4096 | PKCS #1 v1.5 with SHA-256 and PSS with SHA-512 |
| 15–17 | ECDSA P-384 | SHA-256, SHA-384 and SHA-512 |
| 18–20 | ECDSA | P-521 with SHA-512, secp256k1 with SHA-256, and P-256 with SHA-384 |

RSA uses an odd, fixed-width big-endian modulus with its top bit set and
the exponent 65,537. Signatures have the same byte width as the modulus.
PSS uses the message digest for MGF1 and a salt exactly as long as that
digest. ECDSA public keys use the SEC 1 uncompressed form
`0x04 || x || y`. Signatures use `r || s` with fixed-width big-endian
integers. The coordinate and scalar widths are 32 bytes for P-256 and
secp256k1, 48 bytes for P-384, and 66 bytes for P-521. Both valid S forms
are accepted. The maximum message length is 2,147,483,647 bytes.

## Build and replay

| Language | Cryptographic provider |
| --- | --- |
| C and C++ | OpenSSL 3 `libcrypto`, using the same C provider. |
| C# | .NET 10 and Bouncy Castle .NET 2.7.0. |
| Go | Go 1.27 standard library and Decred secp256k1 v4.4.1. |
| Java and Kotlin | JDK 17 and Bouncy Castle 1.87, using the same JVM provider. |
| JavaScript and TypeScript | Node.js 24.12.0 `node:crypto` backed by OpenSSL. |
| Python | Python 3.13 and PyCA cryptography 50.0.2. |
| Rust | Rust 1.92, ring 0.17.14 for RSA, and pinned RustCrypto ECDSA and SHA-2 crates. |
| Swift | SwiftPM, tested through an independent package consumer with OpenSSL 3. |

C and C++ need the OpenSSL headers and `libcrypto`. Swift needs the
`libcrypto` package visible to `pkg-config`. The JVM lanes read
`ABC_BCPROV_JAR`, Kotlin reads `ABC_KOTLIN_HOME`, and C# reads
`ABC_BC_NUGET`. Load the Windows environment before building on
Windows. [Windows storage guide](../../../../tools/build/README.md#windows-local-storage)

Import the Rust crate `abc-rsa2048-pss-sha256` as a path dependency
and pass the key and exact signed bytes from the calling protocol.
[Rust SDK directory](../../../crypto/signature/rsa2048-pss-sha256/impl/rust/)

```rust
use abc_rsa2048_pss_sha256::verify;

fn verify_message(modulus: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify(modulus, message, signature)
}
```

`false` indicates an inadmissible input or failed signature check.
For benchmark and conformance replay, run the portfolio driver from
the repository root.

```sh
python -B -m tools.compatibility.portfolio.signature_verification --output .abc/artifacts/signature-verification --bench
```

The public corpus records synthetic and selected published Wycheproof
cases as `profile_id|public_key_hex|message_hex|signature_hex|valid`.
Wycheproof case IDs and the exact upstream revision are recorded with
the vectors. Wycheproof is distributed under Apache-2.0. [Public corpus](vectors.txt) · [Vector generator](../../../../tools/compatibility/portfolio/signature_verification_vectors.py) · [Upstream license](https://github.com/C2SP/wycheproof/blob/65ca494727a52944c204441c860b039e6786b99b/LICENSE)
