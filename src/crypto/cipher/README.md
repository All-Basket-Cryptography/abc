# Symmetric cipher primitives

[Cryptography catalog](../README.md) · [繁體中文](#繁體中文)

Block and stream ciphers supply the confidentiality operation inside a
reviewed construction. They are also useful for studying byte layouts,
round structure, compiler behavior and hardware acceleration.

| Profile | Primitive interface | Composition |
| --- | --- | --- |
| [AES-256](aes256/README.md) | Forward and inverse transforms on one 16-byte block using a 32-byte key | [AES-256-GCM](../aead/aes256-gcm/README.md) uses the forward transform |
| [ChaCha20](chacha20/README.md) | Bytewise XOR with a stream indexed by a 96-bit nonce and a 32-bit block counter | [ChaCha20-Poly1305](../aead/chacha20-poly1305/README.md) supplies the authenticated construction |
| [XChaCha20](xchacha20/README.md) | Bytewise XOR using a 192-bit nonce and a 32-bit block counter | [XChaCha20-Poly1305](../aead/xchacha20-poly1305/README.md) supplies the extended-nonce authenticated construction |

For application records use a protocol-defined
[AEAD](../aead/README.md). For a primitive integration, confirm the key and
byte order, validate the complete input range, and supply authentication
through the enclosing construction. The profile guides link the reference
material, each language's SDK, and measured workloads. See the
[portfolio evidence](../../../docs/plan/portfolio-verification.md) for the
difference between functional refinement and target-level behavior.

## 繁體中文

對稱式密碼原語提供上層模式的機密性，可用於研究輪函數、位元組表示、
編譯器與硬體加速。

- [AES-256](aes256/README.md) 以 32 位元組金鑰處理一個 16 位元組區塊。可追查金鑰排程、正反向輪函數和 GCM 的組合證明。
- [ChaCha20](chacha20/README.md) 依 nonce 與計數器產生金鑰串流並與資料做 XOR。可驗證計數器界線、尾端片段與原地寫入。
- [XChaCha20](xchacha20/README.md) 以 HChaCha20 處理 24 位元組 nonce，再以指定的 32 位元區塊計數器產生金鑰串流。
- 應用程式保護訊息時請使用協定指定的 [AEAD](../aead/README.md)，並依部署平台的資料、互通與效能紀錄選擇 SDK。
