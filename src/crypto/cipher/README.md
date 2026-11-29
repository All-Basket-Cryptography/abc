# Symmetric cipher primitives

[Cryptography catalog](../README.md)

Block and stream ciphers supply the confidentiality operation inside a
reviewed construction. They are also useful for studying byte layouts,
round structure, compiler behavior and hardware acceleration.

| Profile | Primitive interface | Composition |
| --- | --- | --- |
| [AES-128](aes128/README.md) · [AES-192](aes192/README.md) | Forward and inverse transforms on one 16-byte block using a 16- or 24-byte key | [AES-GCM and AES-CCM](../aead/README.md) define how the enclosing format uses the block primitive |
| [AES-256](aes256/README.md) | Forward and inverse transforms on one 16-byte block using a 32-byte key | [AES-256-GCM](../aead/aes256-gcm/README.md) uses the forward transform |
| [ChaCha20](chacha20/README.md) | Bytewise XOR with a stream indexed by a 96-bit nonce and a 32-bit block counter | [ChaCha20-Poly1305](../aead/chacha20-poly1305/README.md) supplies the authenticated construction |
| [XChaCha20](xchacha20/README.md) | Bytewise XOR using a 192-bit nonce and a 32-bit block counter | [XChaCha20-Poly1305](../aead/xchacha20-poly1305/README.md) supplies the extended-nonce authenticated construction |

For application records use a protocol-defined
[AEAD](../aead/README.md). For a primitive integration, confirm the key and
byte order, validate the complete input range, and supply authentication
through the enclosing construction. The profile guides link the reference
material, language APIs and measured workloads. The portfolio report
records functional refinement and target-level evidence. [Portfolio verification](../../../docs/plan/portfolio-verification.md)
