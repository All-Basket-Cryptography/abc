# AES-192-CTR

[Cipher family](../README.md) · [Language SDKs](impl/README.md) · [AES mode catalog](../../../internal/providers/aes-modes/README.md)

CTR encrypts successive 128-bit counter blocks and XORs the resulting keystream with the payload. The counter travels across the full big-endian value. The final keystream block is truncated to the payload length. [NIST SP 800-38A §6.5 and Appendix B](https://csrc.nist.gov/pubs/sp/800/38/a/final)

## Byte contract

| Field | Requirement |
| --- | --- |
| Key | 24 bytes. |
| Context | 16-byte initial counter. Under one key, every counter block consumed by a call must be disjoint from the blocks consumed by other calls. |
| Payload | Arbitrary bytes, including empty input. Calls whose last counter block would wrap are rejected. |
| Output | Ciphertext with the same length as the plaintext. |

The profile uses the AES primitive defined by FIPS 197. [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)

## Applications and trade-offs

Use CTR where a protocol specifies its counter partition and a separate authenticity check. The blocks can be processed independently. The same keystream is used for sealing and opening, so counter reuse exposes relationships between plaintexts. [NIST SP 800-38A §6.5 and Appendix B](https://csrc.nist.gov/pubs/sp/800/38/a/final)

## Evidence

The shared corpus exercises profile boundaries, published known answers, and
generated interoperability cases. The qualification report describes model
assumptions, language replay, and the timing method.
[Shared vectors](../../../internal/providers/aes-modes/vectors.txt) · [Verification](../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmarks](../../../../docs/plan/aes-modes-qualification.md#benchmarks)
