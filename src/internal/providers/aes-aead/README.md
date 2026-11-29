# AES-CCM and AES-192-GCM

[Provider index](../README.md) · [Algorithm family](../../../crypto/aead/README.md) · [Qualification and benchmarks](../../../../docs/plan/aes-aead-qualification.md)

The four profiles expose one-shot authenticated encryption and opening. Use the
algorithm-specific entry point for your language. A sealed packet is ciphertext
followed by a 16-byte tag. The caller supplies a 12-byte nonce and may authenticate
associated data. It must allocate a unique nonce for every seal under the same key.
`open` reports authentication failure without returning plaintext.

## Profiles

| Profile | Key (bytes) | Maximum payload | Standard |
| --- | --- | --- | --- |
| [AES-192-GCM](../../../crypto/aead/aes192-gcm/impl/README.md) | 24 | 2³¹−17 bytes in this one-shot API | [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) |
| [AES-128-CCM](../../../crypto/aead/aes128-ccm/impl/README.md) | 16 | 2²⁴−1 bytes | [NIST SP 800-38C](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final) |
| [AES-192-CCM](../../../crypto/aead/aes192-ccm/impl/README.md) | 24 | 2²⁴−1 bytes | [NIST SP 800-38C](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final) |
| [AES-256-CCM](../../../crypto/aead/aes256-ccm/impl/README.md) | 32 | 2²⁴−1 bytes | [NIST SP 800-38C](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final) |

The CCM limit of 16,777,215 bytes follows the three-byte length field implied
by the nonce width.
The GCM bound follows the common signed-length provider boundary for the whole
packet. The AAD length fits a signed 32-bit value. Deployments should set a
smaller resource budget and enforce their protocol's per-key limits.
[FIPS 197](https://csrc.nist.gov/pubs/fips/197/final) · [RFC 3610](https://www.rfc-editor.org/rfc/rfc3610.html)

## Providers by language

The language guides record the build prerequisites and conformance commands.

| Language | Provider |
| --- | --- |
| [C](c/README.md) · [C++](cpp/README.md) | OpenSSL EVP and a typed C++ adapter over the same C provider |
| [C#](csharp/README.md) | Bouncy Castle CCM and .NET AES-GCM |
| [Go](go/README.md) | Standard Go AES and GCM, and a first-party CCM composition |
| [Java](java/README.md) · [Kotlin](kotlin/README.md) | Bouncy Castle CCM and SunJCE GCM |
| [JavaScript](javascript/README.md) · [TypeScript](typescript/README.md) | Node/OpenSSL |
| [Python](python/README.md) | Pinned Python cryptography |
| [Rust](rust/README.md) | RustCrypto AES and GCM, and a first-party CCM composition |
| [Swift](swift/README.md) | SwiftPM library using OpenSSL EVP |

The [shared corpus](vectors.txt) includes an established AES-192-GCM known
answer and reproducible generated cases. The [generator](make_vectors.py)
independently implements CCM framing and composition over AES block encryption,
then compares its output with AESCCM. All language consumers check empty input,
block boundaries, changes to the tag, AAD and nonce. The separate
[Lean model](rust/spec/README.md) documents its trust boundary.

```powershell
. .\tools\build\abc-env.ps1
python -B -m tools.compatibility.portfolio.aes_aead --inventory
python -B -m tools.compatibility.portfolio.aes_aead --output (Join-Path $env:ABC_ARTIFACT_DIR 'aes-aead-replay')
```
