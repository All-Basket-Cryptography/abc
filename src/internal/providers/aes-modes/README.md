# AES modes and key wrapping

[Provider index](../README.md) · [Ciphers](../../../crypto/cipher/README.md) · [MACs](../../../crypto/mac/README.md) · [AEAD](../../../crypto/aead/README.md) · [Qualification](../../../../docs/plan/aes-modes-qualification.md)

The portfolio exposes 20 profiles of seven AES constructions in 11 languages.
Each public SDK lives below its algorithm. Shared code implements common
validation, framing, and platform primitives for the language group.
[FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)

## Byte contract

`seal(key, context, input)` produces a ciphertext or wrapped key and
`open(key, context, input)` recovers the message or rejects the input.
CMAC exposes `authenticate(key, input)` with a full 16-byte tag.
All lengths are in bytes. Payload and associated-data fields have a common
one-shot ceiling of `2^31 − 33` bytes, subject to narrower mode and target
limits. A valid opening packet may include the mode's output overhead.

| Mode | Context and data contract | Output |
| --- | --- | --- |
| CBC | Unpredictable 16-byte IV and a positive multiple of 16 input bytes | Same length as input |
| CTR | 16-byte big-endian initial counter. Every consumed counter under a key must be unique. Empty input is allowed. | Same length as input |
| CMAC | Key and arbitrary message, including empty input | Full 16-byte tag |
| SIV | A single associated-data component, including one empty component. No other AD components are implied. | 16-byte synthetic IV followed by the ciphertext |
| KW | Empty context. Key to wrap is at least 16 bytes and a multiple of eight. | Input length plus eight bytes |
| KWP | Empty context. Key to wrap is nonempty. | Input rounded up to a multiple of eight, plus eight bytes |
| XTS | 16-byte storage tweak. A data unit contains 16 through 16,777,216 bytes and the two AES key halves differ. | Same length as input, including ciphertext stealing |

CBC and CTR provide confidentiality and require independent message
authentication. XTS protects data units on storage devices and requires
separate integrity protection. Deterministic SIV authenticates its AD
and plaintext, and repeated input tuples under the same key repeat the
ciphertext. KW and KWP protect transported key material under a wrapping
key. Their APIs accept an empty context.
[SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final) · [SP 800-38B](https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final) · [SP 800-38E](https://csrc.nist.gov/pubs/sp/800/38/e/final) · [SP 800-38F](https://csrc.nist.gov/pubs/sp/800/38/f/final) · [RFC 5297](https://www.rfc-editor.org/rfc/rfc5297.html)

## Profiles

SIV and XTS profile names identify the AES key size for each of the two
internal AES keys. For example, AES-128-SIV takes a 32-byte combined key,
the suite called SIV-AES-256 in RFC 5297.

| Fixture ID | SDK | Key |
| --- | --- | --- |
| 1 | [AES-128-CBC](../../../crypto/cipher/aes128-cbc/README.md) | 16 bytes. |
| 2 | [AES-192-CBC](../../../crypto/cipher/aes192-cbc/README.md) | 24 bytes. |
| 3 | [AES-256-CBC](../../../crypto/cipher/aes256-cbc/README.md) | 32 bytes. |
| 4 | [AES-128-CTR](../../../crypto/cipher/aes128-ctr/README.md) | 16 bytes. |
| 5 | [AES-192-CTR](../../../crypto/cipher/aes192-ctr/README.md) | 24 bytes. |
| 6 | [AES-256-CTR](../../../crypto/cipher/aes256-ctr/README.md) | 32 bytes. |
| 7 | [AES-128-CMAC](../../../crypto/mac/aes128-cmac/README.md) | 16 bytes. |
| 8 | [AES-192-CMAC](../../../crypto/mac/aes192-cmac/README.md) | 24 bytes. |
| 9 | [AES-256-CMAC](../../../crypto/mac/aes256-cmac/README.md) | 32 bytes. |
| 10 | [AES-128-SIV](../../../crypto/aead/aes128-siv/README.md) | 32 bytes, two 16-byte AES-128 keys. |
| 11 | [AES-192-SIV](../../../crypto/aead/aes192-siv/README.md) | 48 bytes, two 24-byte AES-192 keys. |
| 12 | [AES-256-SIV](../../../crypto/aead/aes256-siv/README.md) | 64 bytes, two 32-byte AES-256 keys. |
| 13 | [AES-128-KW](../../../crypto/cipher/aes128-kw/README.md) | 16 bytes. |
| 14 | [AES-192-KW](../../../crypto/cipher/aes192-kw/README.md) | 24 bytes. |
| 15 | [AES-256-KW](../../../crypto/cipher/aes256-kw/README.md) | 32 bytes. |
| 16 | [AES-128-KWP](../../../crypto/cipher/aes128-kwp/README.md) | 16 bytes. |
| 17 | [AES-192-KWP](../../../crypto/cipher/aes192-kwp/README.md) | 24 bytes. |
| 18 | [AES-256-KWP](../../../crypto/cipher/aes256-kwp/README.md) | 32 bytes. |
| 19 | [AES-128-XTS](../../../crypto/cipher/aes128-xts/README.md) | 32 bytes, two 16-byte AES-128 keys with distinct halves. |
| 20 | [AES-256-XTS](../../../crypto/cipher/aes256-xts/README.md) | 64 bytes, two 32-byte AES-256 keys with distinct halves. |

## Build and consume

| Language | Build and provider | Opening failures |
| --- | --- | --- |
| [C](c/README.md) | Compile the shared C provider with OpenSSL 3 libcrypto. Include the named leaf header. | Non-success status |
| [C++](cpp/README.md) | Include the named leaf header and link the C++ adapter and C provider with libcrypto. | Empty optional or exception |
| C# | .NET SDK pinned for ABC. The AES primitive uses the .NET Cryptography provider. | Argument or cryptographic exception |
| Go | Import the named package from the ABC Go module. AES comes from the Go standard library. | Non-nil error |
| Java | JDK 17 compiles the leaf and the common JCE provider. | Argument or authentication exception |
| [JavaScript](javascript/README.md) | Node.js 24.12.0 and the named ES module. CBC, CTR, XTS and key wrap use OpenSSL. | Exception |
| Kotlin | The Kotlin JVM SDK uses the same core as Java. | Argument or authentication exception |
| [Python](python/README.md) | Python with cryptography 50.0.2, using the named module. | Exception |
| Rust | Add the named algorithm crate from the checkout. Uses the pinned RustCrypto AES implementation. | `Err` |
| Swift | Compile the leaf using SwiftPM and OpenSSL 3 libcrypto. | `nil` or thrown error |
| [TypeScript](typescript/README.md) | Node.js 24.12.0 and the named typed ES module. Uses the JavaScript provider. | Exception |

Run the [conformance and timing driver](../../../../tools/compatibility/portfolio/aes_modes.py)
from the checkout root. Select the toolchains available on the host.
The Swift lane uses a macOS runner. On Windows, load the
[ABC environment](../../../../tools/build/README.md#windows-local-storage)
first to keep temporary storage and logs under the configured data root.

```sh
python -B -m tools.compatibility.portfolio.aes_modes --languages javascript typescript python --output .abc/aes-modes-replay
python -B -m tools.compatibility.portfolio.aes_modes --languages javascript typescript python --bench --output .abc/aes-modes-benchmark
python -B src/internal/providers/aes-modes/spec/check.py
```

[Shared corpus](vectors.txt) · [Proofs and evidence](../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmark method](../../../../docs/plan/aes-modes-qualification.md#benchmarks)
