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
| AES-CBC · [128](aes128-cbc/README.md) · [192](aes192-cbc/README.md) · [256](aes256-cbc/README.md) | Positive, block-aligned input with a 16-byte IV | Confidentiality mode for specified interoperable formats |
| AES-CTR · [128](aes128-ctr/README.md) · [192](aes192-ctr/README.md) · [256](aes256-ctr/README.md) | Arbitrary byte input with a nonwrapping 128-bit counter | Confidentiality mode for protocols with disjoint counter ranges |
| AES-KW · [128](aes128-kw/README.md) · [192](aes192-kw/README.md) · [256](aes256-kw/README.md) | Integrity-checked wrapping for aligned key data | RFC 3394, with no external IV or padding |
| AES-KWP · [128](aes128-kwp/README.md) · [192](aes192-kwp/README.md) · [256](aes256-kwp/README.md) | Integrity-checked wrapping for variable-length key data | RFC 5649 length field and zero padding |
| AES-XTS · [128](aes128-xts/README.md) · [256](aes256-xts/README.md) | Sector-oriented encryption with two independent keys and a 16-byte tweak | Storage confidentiality with ciphertext stealing |
| AES-CFB8 · [128](aes128-cfb8/README.md) · [192](aes192-cfb8/README.md) · [256](aes256-cfb8/README.md) | One-byte feedback and arbitrary byte length | Fixed format with a 16-byte IV and separate authentication |
| AES-CFB128 · [128](aes128-cfb128/README.md) · [192](aes192-cfb128/README.md) · [256](aes256-cfb128/README.md) | Full-block feedback and block-aligned input | Fixed format with a 16-byte IV and separate authentication |
| AES-OFB · [128](aes128-ofb/README.md) · [192](aes192-ofb/README.md) · [256](aes256-ofb/README.md) | Output feedback with a partial final block | Fixed format with a 16-byte IV and separate authentication |
| AES-CBC-CS1 · [128](aes128-cbc-cs1/README.md) · [192](aes192-cbc-cs1/README.md) · [256](aes256-cbc-cs1/README.md) | Ciphertext stealing with the short piece before the full block | Fixed format with a 16-byte IV and separate authentication |
| AES-CBC-CS2 · [128](aes128-cbc-cs2/README.md) · [192](aes192-cbc-cs2/README.md) · [256](aes256-cbc-cs2/README.md) | Ciphertext stealing with the short piece after the full block for an unaligned message | Fixed format with a 16-byte IV and separate authentication |
| AES-CBC-CS3 · [128](aes128-cbc-cs3/README.md) · [192](aes192-cbc-cs3/README.md) · [256](aes256-cbc-cs3/README.md) | Ciphertext stealing with unconditional reordering when at least two ciphertext blocks are present | Fixed format with a 16-byte IV and separate authentication |

For application records use a protocol-defined
[AEAD](../aead/README.md). For a primitive integration, confirm the key and
byte order, validate the complete input range, and supply authentication
through the enclosing construction. The profile guides link the reference
material, language APIs and measured workloads. The portfolio report
records functional refinement and target-level evidence. [Portfolio verification](../../../docs/plan/portfolio-verification.md)
