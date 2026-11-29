# AES-192-CBC

[Cipher family](../README.md) · [Language SDKs](impl/README.md) · [AES mode catalog](../../../internal/providers/aes-modes/README.md)

CBC XORs each plaintext block with the preceding ciphertext block before AES encryption. The first block uses the supplied IV. Decryption applies the inverse AES permutation and XORs the same chaining block. [NIST SP 800-38A §6.2](https://csrc.nist.gov/pubs/sp/800/38/a/final)

## Byte contract

| Field | Requirement |
| --- | --- |
| Key | 24 bytes. |
| Context | 16-byte, unpredictable IV supplied by the caller. |
| Payload | One or more complete 16-byte blocks. The caller applies any protocol padding before sealing. |
| Output | Ciphertext with the same length as the padded plaintext. |

The profile uses the AES primitive defined by FIPS 197. [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)

## Applications and trade-offs

Use CBC for interoperability with an existing CBC format that specifies an IV, padding, and integrity protection. Authenticate the IV and ciphertext before accepting decrypted contents. Each encryption step depends on the preceding block. [NIST SP 800-38A §6.2](https://csrc.nist.gov/pubs/sp/800/38/a/final)

## Evidence

The shared corpus exercises profile boundaries, published known answers, and
generated interoperability cases. The qualification report describes model
assumptions, language replay, and the timing method.
[Shared vectors](../../../internal/providers/aes-modes/vectors.txt) · [Verification](../../../../docs/plan/aes-modes-qualification.md#verification) · [Benchmarks](../../../../docs/plan/aes-modes-qualification.md#benchmarks)
