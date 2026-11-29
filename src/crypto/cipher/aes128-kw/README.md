# AES-128-KW

[Cipher family](../README.md) · [Language SDKs](impl/README.md) · [AES mode catalog](../../../internal/providers/aes-modes/README.md)

AES Key Wrap processes 64-bit semiblocks in six rounds and mixes a round counter into the integrity register. This profile uses the standard eight-byte initial value whose bytes are all `0xa6`. [NIST SP 800-38F](https://csrc.nist.gov/pubs/sp/800/38/f/final) · [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394.html)

## Byte contract

| Field | Requirement |
| --- | --- |
| Key | 16 bytes. |
| Context | An empty byte string. |
| Payload | At least 16 bytes of key material, in complete 8-byte units. |
| Output | Wrapped key material, eight bytes longer than the input. Opening validates the recovered integrity register. |

The profile uses the AES primitive defined by FIPS 197. [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)

## Applications and trade-offs

Use AES-KW for protocols that transport fixed-size key material under a wrapping key and specify RFC 3394. Wrap and unwrap use repeated dependent AES operations. Use the padded profile for short or non-aligned keys. [NIST SP 800-38F](https://csrc.nist.gov/pubs/sp/800/38/f/final) · [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394.html)

## Evidence

The shared corpus exercises profile boundaries, published known answers, and
generated interoperability cases. The qualification report describes model
assumptions, language replay, and the timing method.
[Shared vectors](../../../internal/providers/aes-modes/vectors.txt) · [Verification](../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmarks](../../../../docs/plan/aes-modes-qualification.md#benchmarks)
