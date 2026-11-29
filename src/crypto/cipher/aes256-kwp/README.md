# AES-256-KWP

[Cipher family](../README.md) · [Language SDKs](impl/README.md) · [AES mode catalog](../../../internal/providers/aes-modes/README.md)

AES Key Wrap with Padding puts a fixed prefix and a 32-bit big-endian message length in its integrity register. It zero-pads the input to 64-bit semiblocks. The single-semiblock case uses one AES encryption of the register and padded input. [NIST SP 800-38F](https://csrc.nist.gov/pubs/sp/800/38/f/final) · [RFC 5649](https://www.rfc-editor.org/rfc/rfc5649.html)

## Byte contract

| Field | Requirement |
| --- | --- |
| Key | 32 bytes. |
| Context | An empty byte string. |
| Payload | One or more bytes of key material. Length need not be a multiple of eight. |
| Output | A wrapped key with `8 + 8 × ceil(length / 8)` bytes. Opening validates the prefix, encoded length, and zero padding. |

The profile uses the AES primitive defined by FIPS 197. [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)

## Applications and trade-offs

Use KWP where a key transport format requires RFC 5649, including variable-sized keys. Authenticity applies to the recovered key and its embedded length. Key management and protocol context binding remain with the consumer. [NIST SP 800-38F](https://csrc.nist.gov/pubs/sp/800/38/f/final) · [RFC 5649](https://www.rfc-editor.org/rfc/rfc5649.html)

## Evidence

The shared corpus exercises profile boundaries, published known answers, and
generated interoperability cases. The qualification report describes model
assumptions, language replay, and the timing method.
[Shared vectors](../../../internal/providers/aes-modes/vectors.txt) · [Verification](../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmarks](../../../../docs/plan/aes-modes-qualification.md#benchmarks)
