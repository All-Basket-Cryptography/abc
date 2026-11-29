# AES-128-CMAC

[MAC family](../README.md) · [Language SDKs](impl/README.md) · [AES mode catalog](../../../internal/providers/aes-modes/README.md)

CMAC authenticates the message using AES chaining and one of two derived final-block subkeys. A complete final block and a padded partial final block use different subkeys. An empty message uses the partial-block rule. [NIST SP 800-38B](https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final)

## Byte contract

| Field | Requirement |
| --- | --- |
| Key | 16 bytes. |
| Context | The authentication entry takes only the key and message. |
| Payload | Arbitrary bytes, including empty input. |
| Output | The full 16-byte tag. |

The profile uses the AES primitive defined by FIPS 197. [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)

## Applications and trade-offs

Use CMAC when a protocol specifies an AES-based message authenticator. Compare candidate tags in constant time and include the intended protocol fields in the authenticated message. Verification and message confidentiality are handled by the consumer. [NIST SP 800-38B](https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final)

## Evidence

The shared corpus exercises profile boundaries, published known answers, and
generated interoperability cases. The qualification report describes model
assumptions, language replay, and the timing method.
[Shared vectors](../../../internal/providers/aes-modes/vectors.txt) · [Verification](../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmarks](../../../../docs/plan/aes-modes-qualification.md#benchmarks)
