# AES-128-XTS

[Cipher family](../README.md) · [Language SDKs](impl/README.md) · [AES mode catalog](../../../internal/providers/aes-modes/README.md)

XTS encrypts the data-unit tweak with the second AES key. The first AES key encrypts or decrypts data blocks using the resulting field elements before and after the block permutation. Ciphertext stealing preserves the byte count when the last block is partial. [NIST SP 800-38E](https://csrc.nist.gov/pubs/sp/800/38/e/final) · [IEEE 1619](https://standards.ieee.org/ieee/1619/7152/)

## Byte contract

| Field | Requirement |
| --- | --- |
| Key | 32 bytes, two 16-byte AES-128 keys with distinct halves. |
| Context | 16-byte data-unit tweak encoded by the storage format. |
| Payload | One data unit from 16 through 16,777,216 bytes. |
| Output | Ciphertext with the same length as the data unit. |

The profile name refers to AES-128 for each of the two internal keys. [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)

## Applications and trade-offs

Use XTS for fixed-location storage formats. Generate the data and tweak keys independently and follow the format’s data-unit numbering. XTS provides storage confidentiality. Integrity, replay protection, and rollback protection require a separate mechanism. [NIST SP 800-38E](https://csrc.nist.gov/pubs/sp/800/38/e/final) · [IEEE 1619](https://standards.ieee.org/ieee/1619/7152/)

## Evidence

The shared corpus exercises profile boundaries, published known answers, and
generated interoperability cases. The qualification report describes model
assumptions, language replay, and the timing method.
[Shared vectors](../../../internal/providers/aes-modes/vectors.txt) · [Verification](../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmarks](../../../../docs/plan/aes-modes-qualification.md#benchmarks)
