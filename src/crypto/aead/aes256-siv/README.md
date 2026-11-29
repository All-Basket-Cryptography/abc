# AES-256-SIV

[AEAD family](../README.md) · [Language SDKs](impl/README.md) · [AES mode catalog](../../../internal/providers/aes-modes/README.md)

RFC 5297 S2V derives a synthetic IV from the associated data and plaintext using CMAC. AES-CTR uses a masked copy of that IV. The wire format places the unmasked synthetic IV before the ciphertext. [RFC 5297 §§2.4–2.7](https://www.rfc-editor.org/rfc/rfc5297.html#section-2.4)

## Byte contract

| Field | Requirement |
| --- | --- |
| Key | 64 bytes, two 32-byte AES-256 keys. |
| Context | One associated-data component. An empty byte string represents one empty component. |
| Payload | Arbitrary bytes, including empty input. Opening accepts packets at least 16 bytes long. |
| Output | A 16-byte synthetic IV followed by the ciphertext. Opening verifies it before returning plaintext. |

The profile name refers to the size of each AES key. RFC 5297 uses the combined 512-bit key size when naming the SIV suite. [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)

## Applications and trade-offs

Use this SIV profile for a deterministic authenticated format with the stated associated-data convention. Identical key, associated data, and plaintext give identical ciphertext. The construction authenticates the plaintext before encrypting it and needs an additional pass during opening. [RFC 5297 §§2.4–2.7](https://www.rfc-editor.org/rfc/rfc5297.html#section-2.4)

## Evidence

The shared corpus exercises profile boundaries, published known answers, and
generated interoperability cases. The qualification report describes model
assumptions, language replay, and the timing method.
[Shared vectors](../../../internal/providers/aes-modes/vectors.txt) · [Verification](../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmarks](../../../../docs/plan/aes-modes-qualification.md#benchmarks)
