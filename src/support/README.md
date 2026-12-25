# Cryptographic utilities

[Source guide](../README.md)

| Utility | Scope |
| --- | --- |
| [AEAD envelope](aead-envelope/README.md) | Encode and parse versioned framing. Use the exact header bytes as associated data. |
| [Constant-time equality](constant-time/README.md) | Compare digests and fixed-width authenticators using public input lengths. |
| [Encoding](encoding/README.md) | Encode and decode canonical Base64, Base64url, Base32 and hexadecimal. |
| [X.509 signing certificates](x509/README.md) | Parse DER or PEM certificates and verify a signature with an explicit issuer public key. |
| [EIP-191 personal messages](eip191/impl/rust/README.md) | Recover or check the Ethereum address that signed a `personal_sign` message. |
